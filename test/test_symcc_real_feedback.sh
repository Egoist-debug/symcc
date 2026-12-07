#!/usr/bin/env bash
set -euo pipefail

# 只使用现有工具链；这是小目标诊断，不是 DNS 实验或 producer 来源夹具。
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRIVER_TMP="$(mktemp -d "${TMPDIR:-/tmp}/symcc-real-feedback-driver.XXXXXX")"
trap 'rm -rf "$DRIVER_TMP"' EXIT

cat <<'CPP' >"$DRIVER_TMP/driver.cpp"
#include <nlohmann/json.hpp>
#include <openssl/sha.h>

#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

volatile sig_atomic_t g_interrupted_sig = 0;

void handleSignal(int sig) {
  g_interrupted_sig = sig;
}

void checkInterrupt() {
  if (g_interrupted_sig != 0) {
    throw std::runtime_error("收到信号 " + std::to_string(static_cast<int>(g_interrupted_sig)) + "，停止并回收本测试");
  }
}

void require(bool cond, const std::string &msg) {
  if (!cond) {
    throw std::runtime_error(msg);
  }
}

bool isRegularFile(const fs::path &p) {
  std::error_code ec;
  return fs::is_regular_file(p, ec);
}

bool isExecutableFile(const fs::path &p) {
  return isRegularFile(p) && ::access(p.c_str(), X_OK) == 0;
}

std::string readTextFile(const fs::path &p) {
  std::ifstream ifs(p, std::ios::binary);
  if (!ifs) {
    return "";
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::vector<uint8_t> readBytesFile(const fs::path &p) {
  std::ifstream ifs(p, std::ios::binary);
  if (!ifs) {
    throw std::runtime_error("读取文件失败: " + p.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
}

std::string toHex(const uint8_t *data, size_t len) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (size_t i = 0; i < len; ++i) {
    oss << std::setw(2) << static_cast<unsigned>(data[i]);
  }
  return oss.str();
}

std::string sha256File(const fs::path &p) {
  auto bytes = readBytesFile(p);
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256(bytes.data(), bytes.size(), digest);
  return toHex(digest, SHA256_DIGEST_LENGTH);
}

json identityJson(const fs::path &p) {
  std::error_code ec;
  fs::path resolved = fs::weakly_canonical(p, ec);
  if (ec) {
    resolved = p;
  }
  return json{
      {"path", p.string()},
      {"resolved_path", resolved.string()},
      {"size_bytes", fs::file_size(p)},
      {"sha256", sha256File(p)},
  };
}

std::vector<pid_t> directChildren(pid_t pid) {
  std::vector<pid_t> out;
  fs::path taskDir = fs::path("/proc") / std::to_string(pid) / "task";
  std::error_code ec;
  if (!fs::exists(taskDir, ec)) {
    return out;
  }
  for (const auto &entry : fs::directory_iterator(taskDir, ec)) {
    std::string txt = readTextFile(entry.path() / "children");
    std::istringstream iss(txt);
    pid_t child = 0;
    while (iss >> child) {
      if (child > 0) {
        out.push_back(child);
      }
    }
  }
  return out;
}

std::vector<pid_t> descendants(pid_t rootPid = -1) {
  if (rootPid <= 0) {
    rootPid = ::getpid();
  }
  std::vector<pid_t> result;
  std::set<pid_t> seen;
  std::vector<pid_t> stack = directChildren(rootPid);
  while (!stack.empty()) {
    pid_t p = stack.back();
    stack.pop_back();
    if (!seen.insert(p).second) {
      continue;
    }
    result.push_back(p);
    for (pid_t c : directChildren(p)) {
      stack.push_back(c);
    }
  }
  return result;
}

std::vector<int> terminateChildren(pid_t watchPid = -1, int *watchStatus = nullptr) {
  std::set<int> killed;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
  while (true) {
    auto pids = descendants();
    for (auto it = pids.rbegin(); it != pids.rend(); ++it) {
      if (::kill(*it, SIGKILL) == 0) {
        killed.insert(static_cast<int>(*it));
      }
    }
    if (watchPid > 0 && watchStatus != nullptr) {
      int st = 0;
      pid_t r = ::waitpid(watchPid, &st, WNOHANG);
      if (r == watchPid) {
        *watchStatus = st;
        watchPid = -1;
      }
    }
    int st = 0;
    while (::waitpid(-1, &st, WNOHANG) > 0) {
    }
    if (descendants().empty()) {
      return std::vector<int>(killed.begin(), killed.end());
    }
    require(std::chrono::steady_clock::now() < deadline, "子孙进程未能在清理时限内退出");
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

std::string shellJoin(const std::vector<std::string> &args) {
  std::string out;
  for (size_t i = 0; i < args.size(); ++i) {
    if (i > 0) {
      out.push_back(' ');
    }
    const std::string &a = args[i];
    bool safe = !a.empty();
    for (unsigned char c : a) {
      if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.' || c == '/' || c == ':' || c == '=')) {
        safe = false;
        break;
      }
    }
    if (safe) {
      out += a;
    } else {
      out.push_back('\'');
      for (char c : a) {
        if (c == '\'') {
          out += "'\"'\"'";
        } else {
          out.push_back(c);
        }
      }
      out.push_back('\'');
    }
  }
  return out;
}

int decodeWaitStatus(int st) {
  if (WIFEXITED(st)) {
    return WEXITSTATUS(st);
  }
  if (WIFSIGNALED(st)) {
    return -WTERMSIG(st);
  }
  return st;
}

std::vector<std::string> splitLines(const std::string &s) {
  std::vector<std::string> lines;
  std::istringstream iss(s);
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    lines.push_back(line);
  }
  return lines;
}

bool startsWith(const std::string &s, const std::string &prefix) {
  return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

}  // namespace

int main(int argc, char **argv, char **envp) {
  if (argc < 2) {
    std::cerr << "用法: " << argv[0] << " <root_dir>\n";
    return 1;
  }

  fs::path root(argv[1]);
  fs::path build = root / "build/linux/x86_64/release";
  std::vector<std::pair<std::string, fs::path>> tools = {
      {"symcc", build / "symcc"},
      {"pass", build / "libsymcc.so"},
      {"runtime", build / "libsymcc-rt.so"},
      {"helper", build / "symcc_fuzzing_helper"},
      {"clang", "/usr/lib/llvm-21/bin/clang"},
      {"afl_cc", "/usr/local/bin/afl-clang-fast"},
      {"afl_fuzz", "/usr/local/bin/afl-fuzz"},
      {"showmap", "/usr/local/bin/afl-showmap"},
      {"timeout", "/usr/bin/timeout"},
      {"ldd", "/usr/bin/ldd"},
  };

  struct utsname uts {};
  bool isLinux = (::uname(&uts) == 0 && std::string(uts.sysname) == "Linux");
  std::vector<std::string> missing;
  for (const auto &[key, path] : tools) {
    bool ok = isRegularFile(path) && ((key == "pass" || key == "runtime") || isExecutableFile(path));
    if (!ok) {
      missing.push_back(path.string());
    }
  }
  if (!isLinux || !missing.empty()) {
    std::cout << "SKIP: 需要 Linux 和现有 LLVM21/QSYM/C++ helper/AFL 工具：";
    for (size_t i = 0; i < missing.size(); ++i) {
      if (i > 0) {
        std::cout << ", ";
      }
      std::cout << missing[i];
    }
    std::cout << "\n";
    return 77;
  }

  const char *b3Root = std::getenv("B3_OUTPUT_ROOT");
  if (b3Root == nullptr || std::string(b3Root) != "/tmp") {
    std::cerr << "FAIL: 必须显式设置 B3_OUTPUT_ROOT=/tmp；不允许写历史结果目录\n";
    return 1;
  }

  if (::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
    std::cerr << "FAIL: 无法启用 PR_SET_CHILD_SUBREAPER\n";
    return 1;
  }

  cpu_set_t mask;
  CPU_ZERO(&mask);
  if (::sched_getaffinity(0, sizeof(mask), &mask) != 0) {
    std::cerr << "FAIL: 无法获取 CPU 亲和性\n";
    return 1;
  }
  int selectedCpu = -1;
  for (int i = 0; i < CPU_SETSIZE; ++i) {
    if (CPU_ISSET(i, &mask)) {
      selectedCpu = i;
      break;
    }
  }
  if (selectedCpu < 0) {
    std::cerr << "FAIL: 未找到可用 CPU\n";
    return 1;
  }
  cpu_set_t pin;
  CPU_ZERO(&pin);
  CPU_SET(selectedCpu, &pin);
  ::sched_setaffinity(0, sizeof(pin), &pin);

  struct rlimit zeroCore {0, 0};
  ::setrlimit(RLIMIT_CORE, &zeroCore);
  struct rlimit fsizeLimit {16ULL * 1024ULL * 1024ULL, 16ULL * 1024ULL * 1024ULL};
  ::setrlimit(RLIMIT_FSIZE, &fsizeLimit);

  std::string tmpl = "/tmp/symcc-real-feedback.XXXXXX";
  std::vector<char> tmplBuf(tmpl.begin(), tmpl.end());
  tmplBuf.push_back('\0');
  char *created = ::mkdtemp(tmplBuf.data());
  if (created == nullptr) {
    std::cerr << "FAIL: mkdtemp 失败\n";
    return 1;
  }
  fs::path work(created);
  auto started = std::chrono::steady_clock::now();
  for (const auto *sub : {"tmp", "solve", "seed", "logs"}) {
    fs::create_directories(work / sub);
  }
  std::cout << "B3_OUTPUT=" << work.string() << std::endl;

  std::map<std::string, std::string> baseEnv;
  std::vector<std::string> allEnvKeys;
  for (char **e = envp; *e != nullptr; ++e) {
    std::string kv(*e);
    size_t pos = kv.find('=');
    if (pos == std::string::npos) {
      continue;
    }
    std::string k = kv.substr(0, pos);
    std::string v = kv.substr(pos + 1);
    allEnvKeys.push_back(k);
    if (!startsWith(k, "SYMCC_") && !startsWith(k, "AFL_") && k != "LD_PRELOAD" && k != "LD_LIBRARY_PATH") {
      baseEnv[k] = v;
    }
  }
  baseEnv["PATH"] = "/usr/local/bin:/usr/bin:/bin";
  baseEnv["TMPDIR"] = (work / "tmp").string();
  baseEnv["LC_ALL"] = "C";
  baseEnv["SYMCC_RANDOM_SEED"] = "1";
  baseEnv["SYMCC_ENABLE_LINEARIZATION"] = "1";
  baseEnv["AFL_NO_UI"] = "1";
  baseEnv["AFL_NO_AFFINITY"] = "1";

  std::vector<std::string> removedKeys;
  for (const auto &k : allEnvKeys) {
    if (baseEnv.find(k) == baseEnv.end()) {
      removedKeys.push_back(k);
    }
  }
  std::sort(removedKeys.begin(), removedKeys.end());

  json envSnapshot = json::object();
  for (const auto &[k, v] : baseEnv) {
    if (startsWith(k, "SYMCC_") || startsWith(k, "AFL_") || k == "PATH" || k == "TMPDIR" || k == "LC_ALL") {
      envSnapshot[k] = v;
    }
  }

  json report = {
      {"status", "failed"},
      {"execution_mode", "bounded_symbolic_feedback_diagnostic"},
      {"dns_b3_verified", false},
      {"helper_fuzzer_stats_is_fixture", true},
      {"cpu", selectedCpu},
      {"budget_seconds", 180},
      {"output_limit_bytes", 64LL * 1024LL * 1024LL},
      {"output_limit_files", 256},
      {"commands", json::array()},
      {"binaries", json::object()},
      {"environment", envSnapshot},
      {"removed_environment_keys", removedKeys},
  };

  uint64_t peakBytes = 0;
  uint64_t peakFiles = 0;
  const uint64_t limitBytes = 64ULL * 1024ULL * 1024ULL;
  const uint64_t limitFiles = 256ULL;

  auto guard = [&]() {
    checkInterrupt();
    uint64_t size = 0;
    uint64_t count = 0;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(work, fs::directory_options::skip_permission_denied, ec), end;
         it != end; ++it) {
      struct stat st {};
      if (::lstat(it->path().c_str(), &st) != 0) {
        continue;
      }
      if (!S_ISDIR(st.st_mode)) {
        ++count;
        uint64_t blockBytes = static_cast<uint64_t>(st.st_blocks) * 512ULL;
        size += std::max(static_cast<uint64_t>(st.st_size), blockBytes);
      }
    }
    peakBytes = std::max(peakBytes, size);
    peakFiles = std::max(peakFiles, count);
    require(size <= limitBytes && count <= limitFiles,
            "输出超限：" + std::to_string(size) + " bytes / " + std::to_string(count) + " files");
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - started).count();
    require(elapsed < 178, "总诊断时限已到，预留 2 秒回收");
  };

  struct sigaction sa {};
  sa.sa_handler = handleSignal;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
  ::sigaction(SIGALRM, &sa, nullptr);
  ::alarm(178);

  auto runCmd = [&](const std::string &label,
                    const std::vector<std::string> &cmdArgs,
                    double seconds,
                    const std::optional<fs::path> &stdinPath = std::nullopt,
                    const std::map<std::string, std::string> &extraEnv = {},
                    const std::function<bool()> &ready = nullptr) -> std::pair<std::string, std::string> {
    guard();
    fs::path outPath = work / "logs" / (label + ".stdout");
    fs::path errPath = work / "logs" / (label + ".stderr");
    json record = {
        {"label", label},
        {"argv", cmdArgs},
        {"command", shellJoin(cmdArgs)},
        {"timeout_seconds", seconds},
        {"stdin", stdinPath.has_value() ? json(stdinPath->string()) : json(nullptr)},
        {"environment_delta", extraEnv},
        {"stdout", outPath.string()},
        {"stderr", errPath.string()},
    };

    std::map<std::string, std::string> childEnvMap = baseEnv;
    for (const auto &[k, v] : extraEnv) {
      childEnvMap[k] = v;
    }
    std::vector<std::string> envStrings;
    envStrings.reserve(childEnvMap.size());
    for (const auto &[k, v] : childEnvMap) {
      envStrings.push_back(k + "=" + v);
    }

    auto begin = std::chrono::steady_clock::now();
    pid_t pid = ::fork();
    require(pid >= 0, "fork 失败");
    if (pid == 0) {
      ::setsid();
      int inFd = ::open(stdinPath.has_value() ? stdinPath->c_str() : "/dev/null", O_RDONLY);
      int outFd = ::open(outPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
      int errFd = ::open(errPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (inFd >= 0) {
        ::dup2(inFd, STDIN_FILENO);
        if (inFd > 2) ::close(inFd);
      }
      if (outFd >= 0) {
        ::dup2(outFd, STDOUT_FILENO);
        if (outFd > 2) ::close(outFd);
      }
      if (errFd >= 0) {
        ::dup2(errFd, STDERR_FILENO);
        if (errFd > 2) ::close(errFd);
      }
      if (::chdir(work.c_str()) != 0) {
        ::_exit(126);
      }
      std::vector<char *> cArgv;
      for (const auto &s : cmdArgs) {
        cArgv.push_back(const_cast<char *>(s.c_str()));
      }
      cArgv.push_back(nullptr);
      std::vector<char *> cEnv;
      for (const auto &s : envStrings) {
        cEnv.push_back(const_cast<char *>(s.c_str()));
      }
      cEnv.push_back(nullptr);
      ::execvpe(cmdArgs[0].c_str(), cArgv.data(), cEnv.data());
      ::_exit(127);
    }

    record["pid"] = pid;
    int waitSt = 0;
    bool exited = false;
    bool readyStopped = false;
    std::exception_ptr pendingErr = nullptr;
    try {
      while (true) {
        pid_t r = ::waitpid(pid, &waitSt, WNOHANG);
        if (r == pid) {
          exited = true;
          break;
        }
        guard();
        if (ready && ready()) {
          record["stop_reason"] = "feedback_observed";
          readyStopped = true;
          ::kill(pid, SIGTERM);
          for (int i = 0; i < 20; ++i) {
            if (::waitpid(pid, &waitSt, WNOHANG) == pid) {
              exited = true;
              break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
          }
          break;
        }
        double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - begin).count();
        require(secs < seconds, label + " 超时（不能当 PASS）");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    } catch (...) {
      pendingErr = std::current_exception();
    }

    auto killed = terminateChildren(exited ? -1 : pid, &waitSt);
    if (!exited) {
      ::waitpid(pid, &waitSt, 0);
    }
    record["killed_descendants"] = killed;
    record["returncode"] = decodeWaitStatus(waitSt);
    double elapsedSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - begin).count();
    record["elapsed_seconds"] = std::round(elapsedSec * 1000.0) / 1000.0;
    report["commands"].push_back(record);

    if (pendingErr) {
      std::rethrow_exception(pendingErr);
    }
    if (!ready) {
      require(record["returncode"].get<int>() == 0,
              label + " 退出 " + std::to_string(record["returncode"].get<int>()) + "，见 " + errPath.string());
    } else {
      require(readyStopped, "helper 未完成回流即退出");
    }
    return {readTextFile(outPath), readTextFile(errPath)};
  };

  auto concrete = [&](const fs::path &p, const std::string &label) -> json {
    auto data = readBytesFile(p);
    require(data.size() == 4, p.string() + " 不是完整的 4 字节整数");
    uint32_t ux = static_cast<uint32_t>(data[0]) |
                  (static_cast<uint32_t>(data[1]) << 8) |
                  (static_cast<uint32_t>(data[2]) << 16) |
                  (static_cast<uint32_t>(data[3]) << 24);
    int32_t x = static_cast<int32_t>(ux);
    int32_t dbl = static_cast<int32_t>(ux * 2u);
    int32_t expected = (dbl < 7) ? x : ((x % 7 != 0) ? 7 : static_cast<int32_t>(ux + 7u));
    auto [_, err] = runCmd(label, {(work / "if.afl").string()}, 2.0, p);
    auto errLines = splitLines(err);
    std::vector<std::string> expLines = {std::to_string(x), std::to_string(expected)};
    require(errLines == expLines, label + " 具体分支结果不符：" + err);
    json obj = identityJson(p);
    obj["hex"] = toHex(data.data(), data.size());
    obj["input_int"] = x;
    obj["foo_result"] = expected;
    return obj;
  };

  std::map<std::string, fs::path> toolMap(tools.begin(), tools.end());

  try {
    report["source"] = identityJson(root / "test/if.c");
    report["script"] = identityJson(root / "test/test_symcc_real_feedback.sh");
    for (const auto &[key, path] : tools) {
      report["binaries"][key] = identityJson(path);
    }

    auto [linked, _unusedErr] = runCmd("runtime-linkage", {toolMap["ldd"].string(), toolMap["runtime"].string()}, 3.0);
    require(linked.find("not found") == std::string::npos, "runtime 共享库依赖缺失");
    for (const auto &[key, pat] : std::vector<std::pair<std::string, std::string>>{
             {"z3", R"(libz3\.so\S*\s+=>\s+(\S+))"},
             {"llvm", R"(libLLVM\S*\s+=>\s+(\S+))"}}) {
      std::smatch m;
      std::regex rx(pat);
      require(std::regex_search(linked, m, rx), "runtime 缺少真实 " + key + " 依赖");
      report["binaries"][key] = identityJson(fs::path(m[1].str()));
    }

    for (const auto &[label, comp, target] : std::vector<std::tuple<std::string, fs::path, std::string>>{
             {"compile-sym", toolMap["symcc"], "if.sym"},
             {"compile-afl", toolMap["afl_cc"], "if.afl"}}) {
      runCmd(label, {comp.string(), "-O0", "-fwrapv", (root / "test/if.c").string(), "-o", (work / target).string()}, 20.0);
      report["binaries"][target] = identityJson(work / target);
    }

    fs::path seed = work / "seed/five";
    {
      std::ofstream ofs(seed, std::ios::binary);
      const uint8_t bytes[4] = {0x05, 0x00, 0x00, 0x00};
      ofs.write(reinterpret_cast<const char *>(bytes), 4);
    }
    report["seed"] = concrete(seed, "baseline");
    require(report["seed"]["foo_result"].get<int>() == 7, "基线必须进入返回 7 的分支");

    auto [_, solver] = runCmd("solver", {(work / "if.sym").string()}, 5.0, seed,
                              {{"SYMCC_OUTPUT_DIR", (work / "solve").string()}});
    require(solver.find("QSYM backend") != std::string::npos &&
                solver.find("[STAT] SMT:") != std::string::npos,
            "缺少 QSYM/SMT 事实");

    json solverStats = json::array();
    bool hasSolvingTime = false;
    std::vector<std::string> numericLines;
    for (const auto &line : splitLines(solver)) {
      if (startsWith(line, "[STAT] SMT:")) {
        auto parsed = json::parse(line.substr(std::strlen("[STAT] SMT:")));
        if (parsed.contains("solving_time") && parsed["solving_time"].is_number() &&
            parsed["solving_time"].get<double>() > 0.0) {
          hasSolvingTime = true;
        }
        solverStats.push_back(parsed);
      } else if (std::regex_match(line, std::regex(R"(-?\d+)"))) {
        numericLines.push_back(line);
      }
    }
    report["solver_stats"] = solverStats;
    require(hasSolvingTime, "没有实际求解耗时记录");
    require(numericLines == std::vector<std::string>({"5", "7"}), "符号基线具体结果不符");

    std::vector<fs::path> candidates;
    for (const auto &entry : fs::directory_iterator(work / "solve")) {
      candidates.push_back(entry.path());
    }
    std::sort(candidates.begin(), candidates.end());
    require(!candidates.empty() && candidates.size() <= 32, "solver 未产生候选或超出小目标预算");

    json solverCandidates = json::array();
    std::set<std::string> candidateHashes;
    for (size_t i = 0; i < candidates.size(); ++i) {
      const auto &p = candidates[i];
      require(isRegularFile(p) && solver.find("New testcase: " + p.string()) != std::string::npos,
              "候选缺少 solver 来源");
      json item = concrete(p, "candidate-" + std::to_string(i));
      if (item["foo_result"].get<int>() != 7) {
        candidateHashes.insert(item["sha256"].get<std::string>());
      }
      solverCandidates.push_back(item);
    }
    report["solver_candidates"] = solverCandidates;
    require(!candidateHashes.empty(), "solver 候选未改变具体 foo 分支");

    fs::path base = work / "afl_out/exp/master";
    fs::create_directories(base / "queue");
    fs::copy_file(seed, base / "queue/id:000000,orig:seed");
    {
      std::ofstream ofs(base / "fuzzer_stats");
      ofs << "command_line : " << toolMap["afl_fuzz"].string()
          << " -i " << (work / "seed").string()
          << " -o " << (work / "afl_out/exp").string()
          << " -- " << (work / "if.afl").string() << "\n";
    }
    fs::path helperQueue = work / "afl_out/exp/exp_symcc/queue";

    auto feedbackReady = [&]() -> bool {
      fs::path log = work / "logs/helper.stderr";
      if (!isRegularFile(log)) {
        return false;
      }
      std::string txt = readTextFile(log);
      if (!std::regex_search(txt, std::regex(R"(Generated \d+ test cases, copied [1-9]\d* to AFL queue)"))) {
        return false;
      }
      std::error_code ec;
      bool hasHelper = false;
      if (fs::exists(helperQueue, ec)) {
        for (const auto &e : fs::directory_iterator(helperQueue, ec)) {
          if (startsWith(e.path().filename().string(), "id:")) {
            hasHelper = true;
            break;
          }
        }
      }
      bool hasMasterSymcc = false;
      for (const auto &e : fs::directory_iterator(base / "queue", ec)) {
        std::string fn = e.path().filename().string();
        if (fn.size() >= 6 && fn.compare(fn.size() - 6, 6, ",symcc") == 0) {
          hasMasterSymcc = true;
          break;
        }
      }
      return hasHelper && hasMasterSymcc;
    };

    runCmd("helper",
           {toolMap["helper"].string(), "-o", (work / "afl_out").string(), "-n", "exp", "-a", "master",
            "-t", (work / "if.afl").string(), "--", toolMap["timeout"].string(), "-k", "1", "5",
            (work / "if.sym").string()},
           10.0, std::nullopt, {}, feedbackReady);

    std::string helperLog = readTextFile(work / "logs/helper.stderr");
    require(helperLog.find("SymCC Fuzzing Helper (C++ version)") != std::string::npos, "未执行预期 C++ helper");
    require(helperLog.find("scanned=1 coverage_updates=1 total_scanned=1") != std::string::npos, "缺少真实 AFL 基线合并");
    require(helperLog.find("The target process was killed") == std::string::npos, "helper 内部 solver 被杀，不能当 PASS");

    auto listMatching = [](const fs::path &dir, const std::string &prefix, const std::string &suffix) {
      std::vector<fs::path> res;
      std::error_code ec;
      if (!fs::exists(dir, ec)) return res;
      for (const auto &e : fs::directory_iterator(dir, ec)) {
        std::string fn = e.path().filename().string();
        if ((prefix.empty() || startsWith(fn, prefix)) &&
            (suffix.empty() || (fn.size() >= suffix.size() && fn.compare(fn.size() - suffix.size(), suffix.size(), suffix) == 0))) {
          res.push_back(e.path());
        }
      }
      std::sort(res.begin(), res.end());
      return res;
    };

    auto helperPaths = listMatching(helperQueue, "id:", "");
    auto masterPaths = listMatching(base / "queue", "", ",symcc");
    report["queues"] = json::object();
    std::set<std::string> helperHashes, masterHashes;
    json selected;
    for (const auto &[qname, paths] : std::vector<std::pair<std::string, std::vector<fs::path>>>{
             {"helper", helperPaths}, {"master", masterPaths}}) {
      require(!paths.empty() && paths.size() <= 32, qname + " 队列候选数量不符");
      json arr = json::array();
      bool hasChanged = false;
      for (size_t i = 0; i < paths.size(); ++i) {
        json item = concrete(paths[i], qname + "-replay-" + std::to_string(i));
        std::string sha = item["sha256"].get<std::string>();
        if (qname == "helper") {
          helperHashes.insert(sha);
          if (selected.is_null() && candidateHashes.count(sha)) {
            selected = item;
          }
        } else {
          masterHashes.insert(sha);
        }
        if (candidateHashes.count(sha)) {
          hasChanged = true;
        }
        arr.push_back(item);
      }
      require(hasChanged, qname + " 未包含已验证的 solver 分支变化候选");
      report["queues"][qname] = arr;
    }
    require(helperHashes == masterHashes, "helper 与 master 的回流内容哈希不一致");
    require(!selected.is_null(), "未选中改变分支的 helper 候选");

    for (const auto &[mname, mpath] : std::vector<std::pair<std::string, fs::path>>{
             {"seed", seed}, {"candidate", fs::path(selected["path"].get<std::string>())}}) {
      runCmd("showmap-" + mname,
             {toolMap["showmap"].string(), "-q", "-e", "-m", "none", "-t", "1000",
              "-o", (work / (mname + ".map")).string(), "--", (work / "if.afl").string()},
             3.0, mpath);
    }

    auto seedMapLines = splitLines(readTextFile(work / "seed.map"));
    auto candMapLines = splitLines(readTextFile(work / "candidate.map"));
    std::set<std::string> knownEdges(seedMapLines.begin(), seedMapLines.end());
    std::vector<std::string> newEdges;
    for (const auto &edge : candMapLines) {
      if (!edge.empty() && !knownEdges.count(edge)) {
        newEdges.push_back(edge);
      }
    }
    std::sort(newEdges.begin(), newEdges.end());
    newEdges.erase(std::unique(newEdges.begin(), newEdges.end()), newEdges.end());
    require(!knownEdges.empty() && !newEdges.empty(), "真实候选未提供相对基线的新 edge");
    report["new_edges"] = newEdges;

    auto [aflLog, _aflErr] = runCmd(
        "afl-import",
        {toolMap["afl_fuzz"].string(), "-M", "master", "-F", helperQueue.string(),
         "-i", (work / "seed").string(), "-o", (work / "live-afl").string(), "-s", "1",
         "-V", "3", "-m", "none", "-t", "1000", "--", (work / "if.afl").string()},
        8.0, std::nullopt,
        {{"AFL_IMPORT_FIRST", "1"}, {"AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1"}});

    fs::path live = work / "live-afl/master";
    json statsJson = json::object();
    for (const auto &line : splitLines(readTextFile(live / "fuzzer_stats"))) {
      size_t c = line.find(':');
      if (c == std::string::npos) continue;
      auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t\r\n");
        size_t b = s.find_last_not_of(" \t\r\n");
        return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
      };
      statsJson[trim(line.substr(0, c))] = trim(line.substr(c + 1));
    }
    report["afl_stats"] = statsJson;
    require(std::stoi(statsJson.value("corpus_imported", "0")) > 0, "真实 AFL 没有记录导入");
    require(statsJson.value("command_line", "").find("-F " + helperQueue.string()) != std::string::npos,
            "真实 AFL 命令缺少 helper 来源");
    require(aflLog.find("Syncing queues from other fuzzer instances first") != std::string::npos &&
                aflLog.find("Time limit was reached") != std::string::npos,
            "缺少真实 AFL 先导入和限时退出日志");

    std::vector<fs::path> imported;
    for (const auto &p : listMatching(live / "queue", "id:", "")) {
      std::string fn = p.filename().string();
      if (fn.find(",sync:foreign_0,src:") != std::string::npos &&
          helperHashes.count(sha256File(p))) {
        imported.push_back(p);
      }
    }
    require(!imported.empty(), "没有带 sync 来源且匹配 helper 哈希的真实 AFL 队列项");

    for (const auto &p : imported) {
      std::string fn = p.filename().string();
      size_t pos = fn.find(",sync:foreign_0,src:");
      std::string source = fn.substr(pos + std::strlen(",sync:foreign_0,src:"));
      auto pBytes = readBytesFile(p);
      bool matched = false;
      for (const auto &hp : listMatching(helperQueue, "id:", "")) {
        std::string hfn = hp.filename().string();
        if ((source == hfn || startsWith(source, hfn + ",")) && readBytesFile(hp) == pBytes) {
          matched = true;
          break;
        }
      }
      require(matched, "真实 AFL 导入的 src 无法对应 helper 原件：" + fn);
    }

    json aflImports = json::array();
    bool importedChanged = false;
    for (size_t i = 0; i < imported.size(); ++i) {
      json item = concrete(imported[i], "import-replay-" + std::to_string(i));
      if (candidateHashes.count(item["sha256"].get<std::string>())) {
        importedChanged = true;
      }
      aflImports.push_back(item);
    }
    report["afl_imports"] = aflImports;
    require(importedChanged, "真实 AFL 未导入改变分支的 solver 候选");
    report["status"] = "passed";
  } catch (const std::exception &exc) {
    report["error"] = exc.what();
    std::cerr << "FAIL: " << exc.what() << "\n";
  }

  ::alarm(0);
  try {
    report["final_cleanup_killed"] = terminateChildren();
    std::vector<int> rem;
    for (pid_t d : descendants()) {
      rem.push_back(static_cast<int>(d));
    }
    report["remaining_descendants"] = rem;
    guard();
  } catch (const std::exception &exc) {
    report["status"] = "failed";
    report["cleanup_error"] = exc.what();
  }

  double totalSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
  report["elapsed_seconds"] = std::round(totalSec * 1000.0) / 1000.0;
  report["peak_output_bytes"] = peakBytes;
  report["peak_output_files"] = peakFiles;
  {
    std::ofstream ofs(work / "result.json");
    ofs << report.dump(2) << "\n";
  }
  bool ok = (report["status"] == "passed");
  std::cout << (ok ? "PASS" : "FAIL") << ": " << (work / "result.json").string() << std::endl;
  return ok ? 0 : 1;
}
CPP

"${CXX:-g++}" -std=c++17 -O2 -Wall -Wextra -Werror "$DRIVER_TMP/driver.cpp" -lcrypto -o "$DRIVER_TMP/driver"
"$DRIVER_TMP/driver" "$ROOT_DIR"
