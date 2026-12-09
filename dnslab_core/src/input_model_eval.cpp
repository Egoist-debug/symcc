#include "dnslab_core/input_model_eval.hpp"

#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/oracle.hpp"
#include "dnslab_core/statistics.hpp"
#include "dnslab_core/transcript.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <optional>
#include <poll.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char **environ;

namespace dnslab {

namespace {

constexpr int kExitDependency = 3;
constexpr int kExitSubprocess = 4;

std::filesystem::path normalizePath(const std::filesystem::path &Input) {
  std::error_code Error;
  if (std::filesystem::exists(Input, Error)) {
    const auto Canonical = std::filesystem::weakly_canonical(Input, Error);
    if (!Error) {
      return Canonical;
    }
  }
  const auto Abs = std::filesystem::absolute(Input, Error);
  if (Error) {
    return Input.lexically_normal();
  }
  return Abs.lexically_normal();
}

std::vector<uint8_t> readBinaryFile(const std::filesystem::path &Path) {
  std::ifstream In(Path, std::ios::binary);
  if (!In) {
    throw InputModelEvalError("无法读取文件: " + Path.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)),
                              std::istreambuf_iterator<char>());
}

std::string readTextFile(const std::filesystem::path &Path) {
  std::ifstream In(Path);
  if (!In) {
    throw InputModelEvalError("读取模板失败 " + Path.string());
  }
  std::ostringstream Buffer;
  Buffer << In.rdbuf();
  return Buffer.str();
}

std::string replaceAll(std::string Text, std::string_view Needle,
                       std::string_view Replacement) {
  if (Needle.empty()) {
    return Text;
  }
  size_t Pos = 0;
  while ((Pos = Text.find(Needle, Pos)) != std::string::npos) {
    Text.replace(Pos, Needle.size(), Replacement);
    Pos += Replacement.size();
  }
  return Text;
}

std::string collectDotLibs(const std::filesystem::path &TreeRoot) {
  std::vector<std::string> Libs;
  std::error_code Error;
  for (std::filesystem::recursive_directory_iterator It(TreeRoot, Error), End;
       It != End; It.increment(Error)) {
    if (Error) {
      continue;
    }
    if (It->is_directory(Error) && It->path().filename() == ".libs") {
      Libs.push_back(normalizePath(It->path()).string());
    }
  }
  std::sort(Libs.begin(), Libs.end());
  if (Libs.empty()) {
    throw InputModelEvalError(
        "未找到 " + TreeRoot.string() + " 下的 .libs 目录，请先构建",
        kExitDependency);
  }
  std::string Joined;
  for (size_t I = 0; I < Libs.size(); ++I) {
    if (I != 0) {
      Joined.push_back(':');
    }
    Joined += Libs[I];
  }
  return Joined;
}

std::vector<std::filesystem::path>
loadSamples(const std::filesystem::path &InputPath) {
  const auto Candidate = normalizePath(InputPath);
  if (std::filesystem::is_regular_file(Candidate)) {
    return {Candidate};
  }
  if (std::filesystem::is_directory(Candidate)) {
    std::vector<std::filesystem::path> Samples;
    for (const auto &Entry : std::filesystem::directory_iterator(Candidate)) {
      if (Entry.is_regular_file()) {
        Samples.push_back(Entry.path());
      }
    }
    std::sort(Samples.begin(), Samples.end(),
              [](const std::filesystem::path &A,
                 const std::filesystem::path &B) {
                return A.filename().string() < B.filename().string();
              });
    return Samples;
  }
  throw InputModelEvalError("输入路径不存在或不可读: " + InputPath.string());
}

std::string extractPortOrDefault(const std::string &Addr,
                                 const std::string &Fallback) {
  const auto Colon = Addr.rfind(':');
  if (Colon == std::string::npos || Colon + 1U >= Addr.size()) {
    return Fallback;
  }
  const std::string Port = Addr.substr(Colon + 1U);
  for (unsigned char Ch : Port) {
    if (Ch < '0' || Ch > '9') {
      return Fallback;
    }
  }
  return Port;
}

void renderNamedConf(const std::filesystem::path &TemplatePath,
                     const std::filesystem::path &RuntimeDir,
                     const std::filesystem::path &OutputPath,
                     const std::string &ListenPort = "55301",
                     const std::string &ForwardPort = "55300") {
  std::string Text;
  try {
    Text = readTextFile(TemplatePath);
  } catch (const std::exception &Err) {
    throw InputModelEvalError("读取 named.conf 模板失败 " +
                              TemplatePath.string() + ": " + Err.what());
  }
  Text = replaceAll(Text, "__RUNTIME_STATE_DIR__", RuntimeDir.string());
  Text = replaceAll(Text, "__LISTEN_PORT__", ListenPort);
  Text = replaceAll(Text, "__FORWARD_PORT__", ForwardPort);
  std::filesystem::create_directories(OutputPath.parent_path());
  json::atomicWriteText(OutputPath, Text);
}

json::Value::Object byteIdentity(const std::vector<uint8_t> &Data) {
  json::Value::Object Obj;
  Obj["sha256"] = sha256Hex(Data);
  Obj["byte_length"] = static_cast<std::int64_t>(Data.size());
  return Obj;
}

json::Value::Object freezeFile(const std::filesystem::path &Source,
                               const std::filesystem::path &Snapshot) {
  const auto Data = readBinaryFile(Source);
  const int Fd =
      ::open(Snapshot.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
  if (Fd < 0) {
    throw InputModelEvalError("冻结输入失败 " + Source.string() + ": " +
                              std::strerror(errno));
  }
  size_t Written = 0;
  while (Written < Data.size()) {
    const ssize_t N =
        ::write(Fd, Data.data() + Written, Data.size() - Written);
    if (N < 0) {
      const int SavedErrno = errno;
      ::close(Fd);
      throw InputModelEvalError("写入冻结快照失败 " + Snapshot.string() + ": " +
                                std::strerror(SavedErrno));
    }
    Written += static_cast<size_t>(N);
  }
  ::close(Fd);
  if (::chmod(Snapshot.c_str(), 0444) != 0) {
    throw InputModelEvalError("设置只读权限失败 " + Snapshot.string() + ": " +
                              std::strerror(errno));
  }

  json::Value::Object Obj = byteIdentity(Data);
  Obj["source_path"] = normalizePath(Source).string();
  Obj["snapshot_path"] = normalizePath(Snapshot).string();
  return Obj;
}

std::uint16_t readU16Le(const std::vector<uint8_t> &Data, size_t Offset) {
  return static_cast<std::uint16_t>(Data[Offset]) |
         (static_cast<std::uint16_t>(Data[Offset + 1]) << 8U);
}

json::Value::Object parseTranscriptIdentity(const std::filesystem::path &Path) {
  const auto Data = readBinaryFile(Path);
  const auto MakeError = [](const std::string &Reason) {
    json::Value::Object Err;
    Err["status"] = "unverified";
    Err["reason"] = Reason;
    return Err;
  };

  if (Data.size() < 8U || Data[0] != 'D' || Data[1] != 'S' ||
      Data[2] != 'T' || Data[3] != '1') {
    return MakeError("invalid DST1 transcript header");
  }
  const size_t ResponseCount = Data[4];
  if (ResponseCount > 16U) {
    return MakeError("unsupported response count: " +
                     std::to_string(ResponseCount));
  }
  std::uint16_t QueryLen = 0;
  std::optional<size_t> ExplicitPostLen;
  size_t Offset = 0;
  if (Data.size() >= 10U && Data[5] == 0U) {
    QueryLen = readU16Le(Data, 6);
    ExplicitPostLen = static_cast<size_t>(readU16Le(Data, 8));
    Offset = 10U;
  } else if (Data[5] == 2U) {
    QueryLen = readU16Le(Data, 6);
    Offset = 8U;
  } else {
    return MakeError("unsupported transcript header flag: " +
                     std::to_string(static_cast<unsigned int>(Data[5])));
  }

  std::vector<size_t> Lengths;
  Lengths.reserve(ResponseCount);
  for (size_t I = 0; I < ResponseCount; ++I) {
    if (Offset + 2U > Data.size()) {
      return MakeError("truncated response length table");
    }
    Lengths.push_back(readU16Le(Data, Offset));
    Offset += 2U;
  }
  if (Offset + QueryLen > Data.size()) {
    return MakeError("truncated client query");
  }
  std::vector<uint8_t> ClientQuery(
      Data.begin() + static_cast<std::ptrdiff_t>(Offset),
      Data.begin() + static_cast<std::ptrdiff_t>(Offset + QueryLen));
  Offset += QueryLen;

  json::Value::Array ResponsesJson;
  ResponsesJson.reserve(ResponseCount);
  for (const size_t Len : Lengths) {
    if (Offset + Len > Data.size()) {
      return MakeError("truncated forged response");
    }
    std::vector<uint8_t> Resp(
        Data.begin() + static_cast<std::ptrdiff_t>(Offset),
        Data.begin() + static_cast<std::ptrdiff_t>(Offset + Len));
    ResponsesJson.emplace_back(byteIdentity(Resp));
    Offset += Len;
  }

  std::vector<uint8_t> PostCheck;
  if (ExplicitPostLen.has_value()) {
    if (Offset + *ExplicitPostLen != Data.size()) {
      return MakeError("truncated post-check query");
    }
    PostCheck.assign(Data.begin() + static_cast<std::ptrdiff_t>(Offset),
                     Data.end());
  } else {
    PostCheck.assign(Data.begin() + static_cast<std::ptrdiff_t>(Offset),
                     Data.end());
  }

  json::Value::Object Parsed;
  Parsed["status"] = "parsed";
  Parsed["client_query"] = byteIdentity(ClientQuery);
  Parsed["responses"] = std::move(ResponsesJson);
  Parsed["post_check"] = byteIdentity(PostCheck);
  return Parsed;
}

bool sameByteIdentity(const json::Value::Object &A,
                      const json::Value::Object &B) {
  const auto *ShaA = json::findField(A, "sha256");
  const auto *ShaB = json::findField(B, "sha256");
  const auto *LenA = json::findField(A, "byte_length");
  const auto *LenB = json::findField(B, "byte_length");
  if (ShaA == nullptr || ShaB == nullptr || LenA == nullptr ||
      LenB == nullptr) {
    return false;
  }
  return json::getNonEmptyString(ShaA) == json::getNonEmptyString(ShaB) &&
         json::getStrictInt64(LenA) == json::getStrictInt64(LenB);
}

bool sameByteIdentityList(const json::Value::Array &A,
                          const json::Value::Array &B) {
  if (A.size() != B.size()) {
    return false;
  }
  for (size_t I = 0; I < A.size(); ++I) {
    const auto *ObjA = std::get_if<json::Value::Object>(&A[I].storage());
    const auto *ObjB = std::get_if<json::Value::Object>(&B[I].storage());
    if (ObjA == nullptr || ObjB == nullptr || !sameByteIdentity(*ObjA, *ObjB)) {
      return false;
    }
  }
  return true;
}

json::Value::Object
computeInputRelation(const std::string &ModelName,
                     const json::Value::Object &Sample,
                     const std::vector<json::Value::Object> &Dst1Samples) {
  json::Value::Object Relation;
  Relation["status"] = "unverified";
  Relation["reason"] = "no_matching_dst1_projection";
  Relation["conversion"] =
      ModelName == "query_only"
          ? "dst1.client_query"
          : "dst1.client_query+ordered_responses";
  Relation["dst1_snapshot"] = json::Value(nullptr);
  Relation["semantic_equivalence_claimed"] = false;

  if (ModelName == "random_packet") {
    Relation["status"] = "negative_control";
    Relation["reason"] = "random_not_semantically_equivalent";
    Relation["conversion"] = json::Value(nullptr);
    return Relation;
  }

  if (ModelName == "dst1_transcript") {
    const auto *Tr =
        std::get_if<json::Value::Object>(&Sample.at("transcript").storage());
    const bool ParsedOk =
        Tr != nullptr &&
        json::getNonEmptyString(json::findField(*Tr, "status")) == "parsed";
    Relation["status"] = ParsedOk ? "source_transcript" : "unverified";
    Relation["reason"] = "original_dst1_input";
    Relation["conversion"] = json::Value(nullptr);
    return Relation;
  }

  const auto *RespSnaps =
      std::get_if<json::Value::Array>(&Sample.at("response_snapshots").storage());
  std::vector<std::string> Candidates;
  for (const auto &Source : Dst1Samples) {
    const auto *Parsed =
        std::get_if<json::Value::Object>(&Source.at("transcript").storage());
    if (Parsed == nullptr ||
        json::getNonEmptyString(json::findField(*Parsed, "status")) !=
            "parsed") {
      continue;
    }
    const auto *ClientQ =
        std::get_if<json::Value::Object>(&Parsed->at("client_query").storage());
    if (ClientQ == nullptr || !sameByteIdentity(*ClientQ, Sample)) {
      continue;
    }
    if (ModelName == "legacy_response_tail") {
      const auto *ParsedResps =
          std::get_if<json::Value::Array>(&Parsed->at("responses").storage());
      if (ParsedResps == nullptr || RespSnaps == nullptr ||
          !sameByteIdentityList(*ParsedResps, *RespSnaps)) {
        continue;
      }
    }
    if (const auto SnapPath =
            json::getNonEmptyString(json::findField(Source, "snapshot_path"));
        SnapPath.has_value()) {
      Candidates.push_back(*SnapPath);
    }
  }

  if (Candidates.size() == 1U) {
    Relation["status"] = "verified";
    Relation["reason"] = "exact_byte_projection";
    Relation["dst1_snapshot"] = Candidates[0];
  } else if (!Candidates.empty()) {
    Relation["reason"] = "ambiguous_dst1_match";
  }
  return Relation;
}

CommandResult defaultExecProcess(
    const std::vector<std::string> &Command,
    const std::filesystem::path &WorkingDir,
    const std::map<std::string, std::string> &Environment) {
  if (Command.empty()) {
    throw InputModelEvalError("子进程参数不能为空");
  }

  int StdoutPipe[2] = {-1, -1};
  int StderrPipe[2] = {-1, -1};
  int ErrPipe[2] = {-1, -1};
  if (::pipe(StdoutPipe) != 0 || ::pipe(StderrPipe) != 0 ||
      ::pipe(ErrPipe) != 0) {
    throw InputModelEvalError("创建管道失败", kExitSubprocess);
  }
  ::fcntl(ErrPipe[1], F_SETFD, FD_CLOEXEC);

  std::vector<std::string> EnvStorage;
  EnvStorage.reserve(Environment.size());
  for (const auto &[Key, Val] : Environment) {
    EnvStorage.push_back(Key + "=" + Val);
  }
  std::vector<char *> Envp;
  Envp.reserve(EnvStorage.size() + 1U);
  for (auto &Entry : EnvStorage) {
    Envp.push_back(Entry.data());
  }
  Envp.push_back(nullptr);

  std::vector<std::string> ArgStorage = Command;
  std::vector<char *> Argv;
  Argv.reserve(ArgStorage.size() + 1U);
  for (auto &Arg : ArgStorage) {
    Argv.push_back(Arg.data());
  }
  Argv.push_back(nullptr);

  const pid_t Pid = ::fork();
  if (Pid < 0) {
    ::close(StdoutPipe[0]);
    ::close(StdoutPipe[1]);
    ::close(StderrPipe[0]);
    ::close(StderrPipe[1]);
    ::close(ErrPipe[0]);
    ::close(ErrPipe[1]);
    throw InputModelEvalError("fork 失败", kExitSubprocess);
  }

  if (Pid == 0) {
    ::close(StdoutPipe[0]);
    ::close(StderrPipe[0]);
    ::close(ErrPipe[0]);
    ::dup2(StdoutPipe[1], STDOUT_FILENO);
    ::dup2(StderrPipe[1], STDERR_FILENO);
    ::close(StdoutPipe[1]);
    ::close(StderrPipe[1]);
    if (!WorkingDir.empty() && ::chdir(WorkingDir.c_str()) != 0) {
      const int Err = errno;
      (void)::write(ErrPipe[1], &Err, sizeof(Err));
      ::_exit(127);
    }
    ::execvpe(Argv[0], Argv.data(), Envp.data());
    const int Err = errno;
    (void)::write(ErrPipe[1], &Err, sizeof(Err));
    ::_exit(127);
  }

  ::close(StdoutPipe[1]);
  ::close(StderrPipe[1]);
  ::close(ErrPipe[1]);

  std::string StdoutText;
  std::string StderrText;
  struct pollfd Fds[2]{
      {StdoutPipe[0], POLLIN, 0},
      {StderrPipe[0], POLLIN, 0},
  };
  bool OpenOut = true;
  bool OpenErr = true;
  char Buf[4096];
  while (OpenOut || OpenErr) {
    Fds[0].fd = OpenOut ? StdoutPipe[0] : -1;
    Fds[1].fd = OpenErr ? StderrPipe[0] : -1;
    const int PollRc = ::poll(Fds, 2, -1);
    if (PollRc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (OpenOut && (Fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      const ssize_t N = ::read(StdoutPipe[0], Buf, sizeof(Buf));
      if (N > 0) {
        StdoutText.append(Buf, static_cast<size_t>(N));
      } else {
        OpenOut = false;
      }
    }
    if (OpenErr && (Fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      const ssize_t N = ::read(StderrPipe[0], Buf, sizeof(Buf));
      if (N > 0) {
        StderrText.append(Buf, static_cast<size_t>(N));
      } else {
        OpenErr = false;
      }
    }
  }
  ::close(StdoutPipe[0]);
  ::close(StderrPipe[0]);

  int ChildErrno = 0;
  const ssize_t ErrRead = ::read(ErrPipe[0], &ChildErrno, sizeof(ChildErrno));
  ::close(ErrPipe[0]);

  int Status = 0;
  while (::waitpid(Pid, &Status, 0) < 0 && errno == EINTR) {
  }

  if (ErrRead == static_cast<ssize_t>(sizeof(ChildErrno)) && ChildErrno != 0) {
    if (ChildErrno == ENOENT) {
      throw InputModelEvalError("缺少命令: " + Command[0], kExitDependency);
    }
    throw InputModelEvalError(
        std::string("执行 bind9 输入模型探针失败: ") + std::strerror(ChildErrno),
        kExitSubprocess);
  }

  CommandResult Result;
  Result.ProcessStarted = true;
  Result.StdoutText = std::move(StdoutText);
  Result.StderrText = std::move(StderrText);
  if (WIFEXITED(Status)) {
    Result.ExitCode = WEXITSTATUS(Status);
  } else if (WIFSIGNALED(Status)) {
    Result.ExitCode = 128 + WTERMSIG(Status);
  } else {
    Result.ExitCode = Status;
  }
  return Result;
}

std::optional<double> safeRate(int Numerator, int Denominator) {
  if (Denominator <= 0) {
    return std::nullopt;
  }
  return static_cast<double>(Numerator) / static_cast<double>(Denominator);
}

std::string formatRateOrNa(const json::Value *Item) {
  if (Item == nullptr || std::holds_alternative<std::nullptr_t>(Item->storage())) {
    return "NA";
  }
  if (const auto *Val = std::get_if<double>(&Item->storage())) {
    return formatFloat6(*Val);
  }
  if (const auto *Val = std::get_if<std::int64_t>(&Item->storage())) {
    return formatFloat6(static_cast<double>(*Val));
  }
  return "NA";
}

std::string jsonScalarCell(const json::Value *Item) {
  if (Item == nullptr || std::holds_alternative<std::nullptr_t>(Item->storage())) {
    return "None";
  }
  if (const auto *Str = std::get_if<std::string>(&Item->storage())) {
    return *Str;
  }
  if (const auto *Int = std::get_if<std::int64_t>(&Item->storage())) {
    return std::to_string(*Int);
  }
  if (const auto *Bool = std::get_if<bool>(&Item->storage())) {
    return *Bool ? "True" : "False";
  }
  return Item->dump(0);
}

} // namespace

json::Value::Object runSingleInputModelSample(
    const std::filesystem::path &Bind9Tree,
    const std::filesystem::path &NamedConfTemplate,
    const std::filesystem::path &WorkRootRaw,
    const std::filesystem::path &SamplePath,
    const std::optional<std::filesystem::path> &ResponseDir,
    int SeedTimeoutSec, int ReplyTimeoutMs,
    const InputModelProcessRunner &Runner) {
  const auto WorkRoot = normalizePath(WorkRootRaw);
  if (std::filesystem::exists(WorkRoot)) {
    throw InputModelEvalError("必须使用新的样本运行目录 " + WorkRoot.string());
  }
  std::error_code MkdirErr;
  if (!std::filesystem::create_directories(WorkRoot, MkdirErr) || MkdirErr) {
    throw InputModelEvalError("必须使用新的样本运行目录 " + WorkRoot.string() +
                              ": " + MkdirErr.message());
  }

  auto Meta = freezeFile(SamplePath, WorkRoot / "input.bin");
  const auto SnapshotPath =
      std::filesystem::path(std::get<std::string>(Meta.at("snapshot_path").storage()));
  const auto Transcript = parseTranscriptIdentity(SnapshotPath);

  json::Value::Array ResponseSnapshots;
  std::optional<std::filesystem::path> FrozenResponses;
  if (ResponseDir.has_value()) {
    const auto RespDir = WorkRoot / "responses";
    std::filesystem::create_directory(RespDir);
    FrozenResponses = RespDir;
    std::vector<std::filesystem::path> RespFiles;
    for (const auto &Entry : std::filesystem::directory_iterator(*ResponseDir)) {
      const auto Name = Entry.path().filename().string();
      if (!Name.empty() && Name[0] != '.' && Entry.is_regular_file()) {
        RespFiles.push_back(Entry.path());
      }
    }
    std::sort(RespFiles.begin(), RespFiles.end(),
              [](const std::filesystem::path &A,
                 const std::filesystem::path &B) {
                return A.filename().string() < B.filename().string();
              });
    for (const auto &RespFile : RespFiles) {
      ResponseSnapshots.emplace_back(
          freezeFile(RespFile, RespDir / RespFile.filename()));
    }
  }

  const auto RuntimeDir = WorkRoot / "runtime";
  const auto NamedConf = RuntimeDir / "named.conf";
  const auto CacheDump = WorkRoot / "bind9.cache.txt";
  const auto StderrPath = WorkRoot / "bind9.stderr";
  const auto StdoutPath = WorkRoot / "bind9.stdout";
  const char *TargetEnvEarly = std::getenv("BIND9_TARGET_ADDR");
  const std::string EffectiveTargetAddr =
      (TargetEnvEarly != nullptr && *TargetEnvEarly != '\0') ? TargetEnvEarly
                                                             : "127.0.0.1:55301";
  const char *MutatorEnvEarly = std::getenv("BIND9_MUTATOR_ADDR");
  const std::string EffectiveMutatorAddr =
      (MutatorEnvEarly != nullptr && *MutatorEnvEarly != '\0') ? MutatorEnvEarly
                                                               : "127.0.0.1:55300";
  renderNamedConf(NamedConfTemplate, RuntimeDir, NamedConf,
                  extractPortOrDefault(EffectiveTargetAddr, "55301"),
                  extractPortOrDefault(EffectiveMutatorAddr, "55300"));

  const auto Bind9Binary = Bind9Tree / "bin" / "named" / ".libs" / "named";
  if (!std::filesystem::is_regular_file(Bind9Binary) ||
      ::access(Bind9Binary.c_str(), X_OK) != 0) {
    throw InputModelEvalError("缺少 bind9 可执行文件: " + Bind9Binary.string(),
                              kExitDependency);
  }

  std::map<std::string, std::string> ChildEnv;
  if (environ != nullptr) {
    for (char **EnvIt = environ; *EnvIt != nullptr; ++EnvIt) {
      const std::string_view Entry(*EnvIt);
      const size_t Eq = Entry.find('=');
      if (Eq != std::string_view::npos) {
        ChildEnv[std::string(Entry.substr(0, Eq))] =
            std::string(Entry.substr(Eq + 1));
      }
    }
  }
  ChildEnv["LD_LIBRARY_PATH"] = collectDotLibs(Bind9Tree);
  const char *TargetEnv = std::getenv("BIND9_TARGET_ADDR");
  ChildEnv["NAMED_RESOLVER_AFL_SYMCC_TARGET"] =
      (TargetEnv != nullptr && *TargetEnv != '\0') ? TargetEnv
                                                   : "127.0.0.1:55301";
  ChildEnv["NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS"] =
      std::to_string(ReplyTimeoutMs);
  ChildEnv["NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"] = CacheDump.string();
  ChildEnv["NAMED_RESOLVER_AFL_SYMCC_LOG"] = "1";
  ChildEnv.erase("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL");
  ChildEnv.erase("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_SYMBOLIC_SUFFIX");
  ChildEnv.erase("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_PRESERVE");
  if (FrozenResponses.has_value()) {
    ChildEnv["NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_DIR"] =
        FrozenResponses->string();
  } else {
    ChildEnv.erase("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_DIR");
  }

  const char *MutatorEnv = std::getenv("BIND9_MUTATOR_ADDR");
  const std::string MutatorAddr =
      (MutatorEnv != nullptr && *MutatorEnv != '\0') ? MutatorEnv
                                                     : "127.0.0.1:55300";
  const std::vector<std::string> Command = {
      "timeout",
      "-k",
      "2",
      std::to_string(SeedTimeoutSec),
      Bind9Binary.string(),
      "-g",
      "-c",
      NamedConf.string(),
      "-A",
      "resolver-afl-symcc:" + MutatorAddr + ",input=" + SnapshotPath.string(),
  };

  bool PostCheckPresent = false;
  if (json::getNonEmptyString(json::findField(Transcript, "status")) ==
      "parsed") {
    if (const auto *PostObj = std::get_if<json::Value::Object>(
            &Transcript.at("post_check").storage())) {
      if (const auto PostLen =
              json::getStrictInt64(json::findField(*PostObj, "byte_length"));
          PostLen.has_value() && *PostLen > 0) {
        PostCheckPresent = true;
      }
    }
  }

  json::Value::Array CommandArr;
  for (const auto &Arg : Command) {
    CommandArr.emplace_back(Arg);
  }

  Meta["sample_path"] = Meta.at("source_path");
  Meta["response_source_dir"] =
      ResponseDir.has_value()
          ? json::Value(normalizePath(*ResponseDir).string())
          : json::Value(nullptr);
  Meta["response_snapshot_dir"] = FrozenResponses.has_value()
                                      ? json::Value(FrozenResponses->string())
                                      : json::Value(nullptr);
  Meta["response_snapshots"] = std::move(ResponseSnapshots);
  Meta["transcript"] = Transcript;
  Meta["post_check_present"] = PostCheckPresent;
  Meta["command"] = std::move(CommandArr);
  Meta["execution_status"] = "prepared";
  Meta["stderr_path"] = StderrPath.string();
  Meta["stdout_path"] = StdoutPath.string();
  Meta["cache_dump_path"] = CacheDump.string();

  const auto MetaPath = WorkRoot / "sample.meta.json";
  json::atomicWriteJson(MetaPath, json::Value(Meta), 2);

  const auto ExecResult =
      Runner ? Runner(Command, Bind9Tree, ChildEnv)
             : defaultExecProcess(Command, Bind9Tree, ChildEnv);

  json::atomicWriteText(StderrPath, ExecResult.StderrText);
  json::atomicWriteText(StdoutPath, ExecResult.StdoutText);

  const auto Oracle = parseOracleSummary(ExecResult.StderrText, "bind9");
  const auto OracleVal = toJson(Oracle);
  const auto &OracleObj = std::get<json::Value::Object>(OracleVal.storage());
  const bool IsTimeout = Oracle.Timeout.value_or(false);
  const std::string ExecStatus =
      (ExecResult.ExitCode != 0 || IsTimeout)
          ? "failed"
          : (Oracle.StderrParseStatus == "ok" ? "observed"
                                              : "missing_observation");

  Meta["returncode"] = static_cast<std::int64_t>(ExecResult.ExitCode);
  Meta["oracle"] = OracleVal;
  Meta["execution_status"] = ExecStatus;
  (void)OracleObj;
  json::atomicWriteJson(MetaPath, json::Value(Meta), 2);
  return Meta;
}

json::Value::Object summarizeInputModelResults(
    const std::string &ModelName,
    const std::vector<json::Value::Object> &SampleResults) {
  static constexpr const char *kObservedFields[] = {
      "parse_ok",
      "resolver_fetch_started",
      "response_accepted",
      "second_query_hit",
  };
  static constexpr const char *kAllOracleFields[] = {
      "parse_ok",
      "resolver_fetch_started",
      "response_accepted",
      "second_query_hit",
      "cache_entry_created",
      "timeout",
  };

  std::map<std::string, int> Positives;
  std::map<std::string, int> Observed;
  for (const char *Field : kObservedFields) {
    Positives[Field] = 0;
    Observed[Field] = 0;
  }

  const int SampleCount = static_cast<int>(SampleResults.size());
  int PostCheckCapable = 0;
  int FailedExecution = 0;
  int MissingObservation = 0;

  for (const auto &Item : SampleResults) {
    const auto *OraclePtr = json::findField(Item, "oracle");
    const json::Value::Object EmptyObj;
    const auto *OracleObj =
        OraclePtr ? std::get_if<json::Value::Object>(&OraclePtr->storage())
                  : nullptr;
    const auto &Oracle = OracleObj != nullptr ? *OracleObj : EmptyObj;

    const bool PostPresent =
        json::getStrictBool(json::findField(Item, "post_check_present"))
            .value_or(false);
    const bool ParseOk =
        json::getStrictBool(json::findField(Oracle, "bind9.parse_ok"))
            .value_or(false);
    const bool Capable = PostPresent && ParseOk;
    if (Capable) {
      ++PostCheckCapable;
    }

    const auto ReturnCode =
        json::getStrictInt64(json::findField(Item, "returncode"));
    const bool Timeout =
        json::getStrictBool(json::findField(Oracle, "bind9.timeout"))
            .value_or(false);
    if (!ReturnCode.has_value() || *ReturnCode != 0 || Timeout) {
      ++FailedExecution;
    }

    bool MissingAny = false;
    for (const char *Field : kAllOracleFields) {
      const auto Val = json::getStrictBool(
          json::findField(Oracle, std::string("bind9.") + Field));
      if (!Val.has_value()) {
        MissingAny = true;
        break;
      }
    }
    if (MissingAny) {
      ++MissingObservation;
    }

    for (const char *Field : kObservedFields) {
      if (std::string_view(Field) == "second_query_hit" && !Capable) {
        continue;
      }
      const auto Val = json::getStrictBool(
          json::findField(Oracle, std::string("bind9.") + Field));
      if (Val.has_value()) {
        ++Observed[Field];
        if (*Val) {
          ++Positives[Field];
        }
      }
    }
  }

  const auto optDoubleJson = [](const std::optional<double> &V) {
    return V.has_value() ? json::Value(*V) : json::Value(nullptr);
  };

  json::Value::Object Summary;
  Summary["model_name"] = ModelName;
  Summary["sample_count"] = static_cast<std::int64_t>(SampleCount);
  Summary["parse_ok_count"] = static_cast<std::int64_t>(Positives["parse_ok"]);
  Summary["parse_accept_rate"] =
      optDoubleJson(safeRate(Positives["parse_ok"], Observed["parse_ok"]));
  Summary["resolver_fetch_started_count"] =
      static_cast<std::int64_t>(Positives["resolver_fetch_started"]);
  Summary["recursive_or_cache_path_rate"] = optDoubleJson(
      safeRate(Positives["resolver_fetch_started"],
               Observed["resolver_fetch_started"]));
  Summary["response_accepted_count"] =
      static_cast<std::int64_t>(Positives["response_accepted"]);
  Summary["response_accept_rate"] = optDoubleJson(
      safeRate(Positives["response_accepted"], Observed["response_accepted"]));
  Summary["post_check_capable_count"] =
      static_cast<std::int64_t>(PostCheckCapable);
  Summary["second_query_hit_count"] =
      static_cast<std::int64_t>(Positives["second_query_hit"]);
  Summary["effective_post_check_rate"] = optDoubleJson(
      safeRate(Positives["second_query_hit"], Observed["second_query_hit"]));
  for (const char *Field : kObservedFields) {
    Summary[std::string(Field) + "_observed_count"] =
        static_cast<std::int64_t>(Observed[Field]);
    const int Total =
        std::string_view(Field) == "second_query_hit" ? PostCheckCapable
                                                      : SampleCount;
    Summary[std::string(Field) + "_missing_count"] =
        static_cast<std::int64_t>(Total - Observed[Field]);
  }
  Summary["failed_execution_count"] =
      static_cast<std::int64_t>(FailedExecution);
  Summary["missing_observation_count"] =
      static_cast<std::int64_t>(MissingObservation);
  return Summary;
}

int runInputModelEval(const InputModelEvalOptions &Options,
                      const InputModelProcessRunner &Runner) {
  const auto ResolvedOutputDir = normalizePath(Options.OutputDir);
  if (std::filesystem::exists(ResolvedOutputDir)) {
    throw InputModelEvalError("必须使用新的输出目录 " +
                              ResolvedOutputDir.string());
  }
  std::error_code MkdirErr;
  if (!std::filesystem::create_directories(ResolvedOutputDir, MkdirErr) ||
      MkdirErr) {
    throw InputModelEvalError("必须使用新的输出目录 " +
                              ResolvedOutputDir.string() + ": " +
                              MkdirErr.message());
  }

  const auto Bind9Tree = normalizePath(Options.Bind9Tree);
  const auto NamedConfTemplate = normalizePath(Options.NamedConfTemplate);
  const auto LegacyResponseDir = normalizePath(Options.LegacyResponseDir);
  if (!std::filesystem::is_directory(LegacyResponseDir)) {
    throw InputModelEvalError(
        "legacy response 目录不存在: " + LegacyResponseDir.string(),
        kExitDependency);
  }

  struct ModelSpec {
    std::string Name;
    std::filesystem::path InputPath;
    std::optional<std::filesystem::path> ResponseDir;
  };
  const std::vector<ModelSpec> Specs = {
      {"dst1_transcript", Options.Dst1Input, std::nullopt},
      {"query_only", Options.QueryOnlyInput, std::nullopt},
      {"random_packet", Options.RandomInput, std::nullopt},
      {"legacy_response_tail", Options.LegacyInput, LegacyResponseDir},
  };

  std::vector<json::Value::Object> Summaries;
  std::vector<json::Value::Object> Dst1Samples;
  for (const auto &Spec : Specs) {
    const auto Samples = loadSamples(Spec.InputPath);
    if (Samples.empty()) {
      throw InputModelEvalError("输入目录为空: " + Spec.InputPath.string());
    }
    std::vector<json::Value::Object> SampleResults;
    const auto ModelRoot = ResolvedOutputDir / Spec.Name;
    std::filesystem::create_directories(ModelRoot);

    for (size_t Index = 0; Index < Samples.size(); ++Index) {
      char SampleDirName[32] = {};
      std::snprintf(SampleDirName, sizeof(SampleDirName), "sample-%02zu",
                    Index + 1U);
      const auto SampleRoot = ModelRoot / SampleDirName;
      auto Result = runSingleInputModelSample(
          Bind9Tree, NamedConfTemplate, SampleRoot, Samples[Index],
          Spec.ResponseDir, Options.SeedTimeoutSec, Options.ReplyTimeoutMs,
          Runner);
      Result["input_relation"] =
          computeInputRelation(Spec.Name, Result, Dst1Samples);
      json::atomicWriteJson(SampleRoot / "sample.meta.json",
                            json::Value(Result), 2);
      SampleResults.push_back(std::move(Result));
    }

    if (Spec.Name == "dst1_transcript") {
      Dst1Samples = SampleResults;
    }
    const auto Summary = summarizeInputModelResults(Spec.Name, SampleResults);
    Summaries.push_back(Summary);
    json::atomicWriteJson(ModelRoot / "summary.json", json::Value(Summary), 2);
  }

  const std::vector<std::string> Header = {
      "model_name",
      "sample_count",
      "parse_ok_count",
      "parse_accept_rate",
      "resolver_fetch_started_count",
      "recursive_or_cache_path_rate",
      "response_accepted_count",
      "response_accept_rate",
      "post_check_capable_count",
      "second_query_hit_count",
      "effective_post_check_rate",
      "parse_ok_observed_count",
      "resolver_fetch_started_observed_count",
      "response_accepted_observed_count",
      "second_query_hit_observed_count",
      "parse_ok_missing_count",
      "resolver_fetch_started_missing_count",
      "response_accepted_missing_count",
      "second_query_hit_missing_count",
      "failed_execution_count",
      "missing_observation_count",
  };

  std::ostringstream Tsv;
  for (size_t Col = 0; Col < Header.size(); ++Col) {
    if (Col != 0) {
      Tsv << '\t';
    }
    Tsv << Header[Col];
  }
  Tsv << '\n';

  bool AnySubprocessFailure = false;
  json::Value::Array RowsJson;
  for (const auto &Row : Summaries) {
    for (size_t Col = 0; Col < Header.size(); ++Col) {
      if (Col != 0) {
        Tsv << '\t';
      }
      const auto &ColName = Header[Col];
      const auto *Item = json::findField(Row, ColName);
      const bool IsRate = ColName.size() >= 5U &&
                          ColName.compare(ColName.size() - 5U, 5U, "_rate") ==
                              0;
      Tsv << (IsRate ? formatRateOrNa(Item) : jsonScalarCell(Item));
    }
    Tsv << '\n';
    if (json::getStrictInt64(json::findField(Row, "failed_execution_count"))
                .value_or(0) > 0 ||
        json::getStrictInt64(json::findField(Row, "missing_observation_count"))
                .value_or(0) > 0) {
      AnySubprocessFailure = true;
    }
    RowsJson.emplace_back(Row);
  }

  json::atomicWriteText(ResolvedOutputDir / "summary.tsv", Tsv.str());
  json::Value::Object TopJson;
  TopJson["rows"] = std::move(RowsJson);
  json::atomicWriteJson(ResolvedOutputDir / "summary.json",
                        json::Value(TopJson), 2);
  return AnySubprocessFailure ? kExitSubprocess : 0;
}

} // namespace dnslab
