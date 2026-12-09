#include "dnslab_core/matrix_runner.hpp"

#include "dnslab_core/aggregation.hpp"
#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/follow_diff.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/statistics.hpp"
#include "dnslab_core/transcript.hpp"

#include <uuid/uuid.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <poll.h>
#include <random>
#include <set>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char **environ;

namespace dnslab {

namespace {

constexpr const char *kProducerExecContractName =
    "rq3_producer_execution_manifest";
constexpr const char *kProducerExecManifestName =
    "producer_execution_manifest.json";
constexpr const char *kQueueSnapshotDirName = "queue_snapshot";
constexpr const char *kBaselineVariantName = "full_stack";

const std::vector<std::string> kCanonicalVariants = {
    "full_stack",
    "afl_only",
    "no_mutator",
};

const std::vector<std::string> kToggleEnvOrder = {
    "ENABLE_DST1_MUTATOR",
    "ENABLE_CACHE_DELTA",
    "ENABLE_TRIAGE",
    "ENABLE_SYMCC",
};

const std::vector<std::string> kBaselineCompareKeyFields = {
    "resolver_pair",
    "producer_profile",
    "input_model",
    "source_queue_dir",
    "budget_sec",
    "seed_timeout_sec",
    "repeat_count",
    "contract_version",
};

std::string toggleAblationKey(const std::string &EnvName) {
  if (EnvName == "ENABLE_DST1_MUTATOR") return "mutator";
  if (EnvName == "ENABLE_CACHE_DELTA") return "cache-delta";
  if (EnvName == "ENABLE_TRIAGE") return "triage";
  if (EnvName == "ENABLE_SYMCC") return "symcc";
  return EnvName;
}

std::map<std::string, std::string> expectedVariantEnv(const std::string &Name) {
  if (Name == "full_stack") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  if (Name == "afl_only") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "0"}};
  }
  if (Name == "no_mutator") {
    return {{"ENABLE_DST1_MUTATOR", "0"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  return {};
}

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

std::string trimCopy(std::string_view Input) {
  size_t Start = 0;
  while (Start < Input.size() &&
         std::isspace(static_cast<unsigned char>(Input[Start]))) {
    ++Start;
  }
  size_t End = Input.size();
  while (End > Start &&
         std::isspace(static_cast<unsigned char>(Input[End - 1]))) {
    --End;
  }
  return std::string(Input.substr(Start, End - Start));
}

bool endsWith(std::string_view Haystack, std::string_view Suffix) {
  return Haystack.size() >= Suffix.size() &&
         Haystack.compare(Haystack.size() - Suffix.size(), Suffix.size(),
                          Suffix) == 0;
}

std::string getEnvString(const char *Name) {
  const char *Val = std::getenv(Name);
  return Val == nullptr ? "" : std::string(Val);
}

std::filesystem::path stripTrailingSeparators(std::filesystem::path Input) {
  while (Input.filename().empty() && Input != Input.root_path()) {
    Input = Input.parent_path();
  }
  return Input;
}

std::filesystem::path canonicalOrAbsolutePath(const std::filesystem::path &Input) {
  std::error_code Error;
  const auto Canonical = std::filesystem::weakly_canonical(Input, Error);
  if (!Error) {
    return stripTrailingSeparators(Canonical);
  }
  return stripTrailingSeparators(normalizePath(Input));
}

bool hasSharedQueueSuffix(const std::filesystem::path &QueueDir) {
  const auto P1 = QueueDir.parent_path();
  const auto P2 = P1.parent_path();
  return QueueDir.filename() == "queue" && P1.filename() == "master" &&
         P2.filename() == "afl_out";
}

std::optional<std::int64_t> parseEnvInt(const char *Name) {
  const std::string Raw = trimCopy(getEnvString(Name));
  if (Raw.empty()) {
    return std::nullopt;
  }
  errno = 0;
  char *EndPtr = nullptr;
  const long long Parsed = std::strtoll(Raw.c_str(), &EndPtr, 10);
  if (errno == ERANGE || EndPtr == Raw.c_str() || *EndPtr != '\0') {
    throw MatrixRunnerError(std::string(Name) + " 必须是整数: " + Raw);
  }
  return static_cast<std::int64_t>(Parsed);
}

std::optional<int> parseNonNegativeEnvInt32(const char *Name) {
  const auto Parsed = parseEnvInt(Name);
  if (!Parsed.has_value()) {
    return std::nullopt;
  }
  const auto MaxInt =
      static_cast<std::int64_t>(std::numeric_limits<int>::max());
  if (*Parsed < 0 || *Parsed > MaxInt) {
    throw MatrixRunnerError(std::string(Name) + " 必须在 0.." +
                            std::to_string(MaxInt) + " 范围内: " +
                            std::to_string(*Parsed));
  }
  return static_cast<int>(*Parsed);
}

std::vector<uint8_t> readBinaryFile(const std::filesystem::path &Path) {
  std::ifstream In(Path, std::ios::binary);
  if (!In) {
    throw MatrixRunnerError("无法读取文件: " + Path.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)),
                              std::istreambuf_iterator<char>());
}

std::string generateUuid4Hex32() {
  uuid_t Raw;
  uuid_generate_random(Raw);
  char Formatted[37] = {};
  uuid_unparse_lower(Raw, Formatted);
  std::string Out;
  Out.reserve(32U);
  for (const char Ch : Formatted) {
    if (Ch == '\0') {
      break;
    }
    if (Ch != '-') {
      Out.push_back(Ch);
    }
  }
  return Out;
}

std::string stableKeyFingerprint(const json::Value::Object *Obj) {
  if (Obj == nullptr) {
    return "<null>";
  }
  return json::Value(*Obj).dump(0);
}

const json::Value::Object *
extractObjectField(const json::Value::Object &Parent, std::string_view Key) {
  const auto *Item = json::findField(Parent, Key);
  if (Item == nullptr) {
    return nullptr;
  }
  return std::get_if<json::Value::Object>(&Item->storage());
}

json::Value numberKeyJson(double Value) {
  if (std::isfinite(Value) && std::trunc(Value) == Value &&
      Value >= static_cast<double>(std::numeric_limits<std::int64_t>::min()) &&
      Value <= static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
    return json::Value(static_cast<std::int64_t>(std::llround(Value)));
  }
  return json::Value(Value);
}

struct ScopedEnvOverride {
  explicit ScopedEnvOverride(const std::map<std::string, std::string> &NewVars) {
    for (const auto &[Key, Val] : NewVars) {
      const char *Prev = std::getenv(Key.c_str());
      if (Prev == nullptr) {
        Previous_.emplace(Key, std::nullopt);
      } else {
        Previous_.emplace(Key, std::string(Prev));
      }
      ::setenv(Key.c_str(), Val.c_str(), 1);
    }
  }
  ~ScopedEnvOverride() {
    for (const auto &[Key, Prev] : Previous_) {
      if (Prev.has_value()) {
        ::setenv(Key.c_str(), Prev->c_str(), 1);
      } else {
        ::unsetenv(Key.c_str());
      }
    }
  }

  std::map<std::string, std::optional<std::string>> Previous_;
};

int runChildWithCleanEnv(const std::vector<std::string> &Command,
                         const std::map<std::string, std::string> &Overrides) {
  std::map<std::string, std::string> Env;
  if (environ != nullptr) {
    for (char **It = environ; *It != nullptr; ++It) {
      const std::string_view Entry(*It);
      const size_t Eq = Entry.find('=');
      if (Eq != std::string_view::npos) {
        Env[std::string(Entry.substr(0, Eq))] = std::string(Entry.substr(Eq + 1));
      }
    }
  }
  for (const auto &[Key, Val] : Overrides) {
    Env[Key] = Val;
  }

  std::vector<std::string> EnvStorage;
  EnvStorage.reserve(Env.size());
  for (const auto &[Key, Val] : Env) {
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

  int ErrPipe[2] = {-1, -1};
  if (::pipe(ErrPipe) != 0) {
    throw MatrixRunnerError("创建管道失败");
  }
  ::fcntl(ErrPipe[1], F_SETFD, FD_CLOEXEC);

  const pid_t Pid = ::fork();
  if (Pid < 0) {
    ::close(ErrPipe[0]);
    ::close(ErrPipe[1]);
    throw MatrixRunnerError("fork 失败");
  }
  if (Pid == 0) {
    ::close(ErrPipe[0]);
    const int DevNull = ::open("/dev/null", O_WRONLY);
    if (DevNull >= 0) {
      ::dup2(DevNull, STDOUT_FILENO);
      ::close(DevNull);
    }
    ::execvpe(Argv[0], Argv.data(), Envp.data());
    const int Err = errno;
    (void)::write(ErrPipe[1], &Err, sizeof(Err));
    ::_exit(127);
  }
  ::close(ErrPipe[1]);
  int ChildErrno = 0;
  const ssize_t ReadBytes = ::read(ErrPipe[0], &ChildErrno, sizeof(ChildErrno));
  ::close(ErrPipe[0]);

  int Status = 0;
  while (::waitpid(Pid, &Status, 0) < 0 && errno == EINTR) {
  }
  if (ReadBytes == static_cast<ssize_t>(sizeof(ChildErrno)) && ChildErrno != 0) {
    throw MatrixRunnerError("执行子命令失败: " + Command[0] + ": " +
                            std::strerror(ChildErrno));
  }
  if (WIFEXITED(Status)) {
    return WEXITSTATUS(Status);
  }
  if (WIFSIGNALED(Status)) {
    return 128 + WTERMSIG(Status);
  }
  return Status;
}

std::string normalizeToggleValue(const json::Value *Val,
                                 const std::string &Label) {
  if (Val == nullptr) {
    throw MatrixRunnerError(Label + " 只能是 0 或 1");
  }
  if (const auto IntVal = json::getStrictInt64(Val); IntVal.has_value()) {
    if (*IntVal == 0 || *IntVal == 1) {
      return std::to_string(*IntVal);
    }
  }
  if (const auto StrVal = json::getNonEmptyString(Val); StrVal.has_value()) {
    if (*StrVal == "0" || *StrVal == "1") {
      return *StrVal;
    }
  }
  throw MatrixRunnerError(Label + " 只能是 0 或 1");
}

struct MatrixVariantSpec {
  std::string VariantName;
  std::map<std::string, std::string> Env;
};

struct MatrixConfig {
  std::string MatrixName;
  std::filesystem::path MatrixFile;
  std::filesystem::path SourceQueueDir;
  std::map<std::string, std::string> RuntimeEnv;
  std::string ResolverPair;
  std::string ProducerProfile;
  std::string InputModel;
  double SeedTimeoutSec = 5.0;
  std::int64_t ContractVersion = 1;
  std::vector<MatrixVariantSpec> Variants;
};

std::vector<std::string> toggleDiffFields(
    const std::map<std::string, std::string> &BaselineEnv,
    const std::map<std::string, std::string> &CandidateEnv) {
  std::vector<std::string> Diffs;
  for (const auto &EnvName : kToggleEnvOrder) {
    const auto B = BaselineEnv.find(EnvName);
    const auto C = CandidateEnv.find(EnvName);
    const std::string BVal = B == BaselineEnv.end() ? "" : B->second;
    const std::string CVal = C == CandidateEnv.end() ? "" : C->second;
    if (BVal != CVal) {
      Diffs.push_back(toggleAblationKey(EnvName));
    }
  }
  return Diffs;
}

MatrixConfig loadMatrixConfig(const std::filesystem::path &MatrixFile,
                              const std::filesystem::path &WorkRoot) {
  const auto MatrixPath = normalizePath(MatrixFile);
  if (!std::filesystem::is_regular_file(MatrixPath)) {
    throw MatrixRunnerError("matrix-file 不存在或不是文件: " +
                            MatrixPath.string());
  }

  json::Value::Object RootPayload;
  try {
    RootPayload = json::loadRequiredJsonObject(MatrixPath);
  } catch (const std::exception &Err) {
    throw MatrixRunnerError("读取 matrix-file 失败 " + MatrixPath.string() +
                            ": " + Err.what());
  }

  const std::string MatrixName =
      json::getNonEmptyString(json::findField(RootPayload, "matrix_name"))
          .value_or(MatrixPath.stem().string());
  const auto *CompPtr = extractObjectField(RootPayload, "comparability");
  if (CompPtr == nullptr) {
    throw MatrixRunnerError("comparability 必须是对象");
  }
  const auto requireCompText = [&](const std::string &Field) {
    const auto Val = json::getNonEmptyString(json::findField(*CompPtr, Field));
    if (!Val.has_value() || trimCopy(*Val).empty()) {
      throw MatrixRunnerError("comparability." + Field + " 必须是非空字符串");
    }
    return trimCopy(*Val);
  };

  const std::string RawQueueDir = requireCompText("source_queue_dir");
  std::filesystem::path QueuePath(RawQueueDir);
  if (QueuePath.is_relative()) {
    QueuePath = WorkRoot / QueuePath;
  }
  const auto ResolvedQueueDir = normalizePath(QueuePath);

  const auto SeedTimeoutVal =
      json::getStrictDouble(json::findField(*CompPtr, "seed_timeout_sec"));
  if (!SeedTimeoutVal.has_value() || *SeedTimeoutVal <= 0.0) {
    throw MatrixRunnerError("comparability.seed_timeout_sec 必须大于 0");
  }

  std::int64_t ContractVersion = kContractVersion;
  if (const auto *CvVal = json::findField(*CompPtr, "contract_version")) {
    const auto ParsedCv = json::getStrictInt64(CvVal);
    if (!ParsedCv.has_value()) {
      throw MatrixRunnerError("comparability.contract_version 必须是正整数");
    }
    ContractVersion = *ParsedCv;
  }
  if (ContractVersion < 1) {
    throw MatrixRunnerError("comparability.contract_version 必须大于等于 1");
  }

  std::map<std::string, std::string> RuntimeEnv;
  if (const auto *RuntimePtr = json::findField(RootPayload, "runtime_env")) {
    if (!std::holds_alternative<std::nullptr_t>(RuntimePtr->storage())) {
      const auto *Obj =
          std::get_if<json::Value::Object>(&RuntimePtr->storage());
      if (Obj == nullptr) {
        throw MatrixRunnerError("runtime_env 必须是对象");
      }
      for (const auto &[Key, Val] : *Obj) {
        if (trimCopy(Key).empty()) {
          throw MatrixRunnerError("runtime_env 键必须是非空字符串");
        }
        const auto StrVal = json::getNonEmptyString(&Val);
        if (!StrVal.has_value() || trimCopy(*StrVal).empty()) {
          throw MatrixRunnerError("runtime_env." + Key + " 必须是非空字符串");
        }
        RuntimeEnv[trimCopy(Key)] = *StrVal;
      }
    }
  }

  const auto *VariantsVal = json::findField(RootPayload, "variants");
  const auto *VariantsArr =
      VariantsVal ? std::get_if<json::Value::Array>(&VariantsVal->storage())
                  : nullptr;
  if (VariantsArr == nullptr) {
    throw MatrixRunnerError("variants 必须是数组");
  }
  if (VariantsArr->size() != kCanonicalVariants.size()) {
    throw MatrixRunnerError("variants 必须固定包含 " +
                            std::to_string(kCanonicalVariants.size()) +
                            " 个变体");
  }

  std::vector<MatrixVariantSpec> Variants;
  std::vector<std::string> VariantNames;
  for (size_t I = 0; I < VariantsArr->size(); ++I) {
    const auto *Entry =
        std::get_if<json::Value::Object>(&(*VariantsArr)[I].storage());
    if (Entry == nullptr) {
      throw MatrixRunnerError("variants[" + std::to_string(I) + "] 必须是对象");
    }
    const auto VariantNameOpt =
        json::getNonEmptyString(json::findField(*Entry, "variant_name"));
    if (!VariantNameOpt.has_value() || trimCopy(*VariantNameOpt).empty()) {
      throw MatrixRunnerError("variants[" + std::to_string(I) +
                              "].variant_name 必须是非空字符串");
    }
    const std::string VariantName = trimCopy(*VariantNameOpt);
    VariantNames.push_back(VariantName);

    const auto *EnvObj = extractObjectField(*Entry, "env");
    if (EnvObj == nullptr) {
      throw MatrixRunnerError("variants[" + VariantName + "].env 必须是对象");
    }
    const auto Expected = expectedVariantEnv(VariantName);
    if (Expected.empty()) {
      throw MatrixRunnerError("variants[" + std::to_string(I) +
                              "] 含未支持变体: " + VariantName);
    }
    std::map<std::string, std::string> NormalizedEnv;
    for (const auto &EnvName : kToggleEnvOrder) {
      NormalizedEnv[EnvName] = normalizeToggleValue(
          json::findField(*EnvObj, EnvName),
          "variants[" + VariantName + "].env." + EnvName);
    }
    for (const auto &[Key, Val] : *EnvObj) {
      (void)Val;
      if (std::find(kToggleEnvOrder.begin(), kToggleEnvOrder.end(), Key) ==
          kToggleEnvOrder.end()) {
        throw MatrixRunnerError("variants[" + VariantName +
                                "].env 包含未支持键: " + Key);
      }
    }
    if (NormalizedEnv != Expected) {
      throw MatrixRunnerError("variants[" + VariantName + "] env 配置不匹配期望模板");
    }
    Variants.push_back({VariantName, std::move(NormalizedEnv)});
  }

  if (VariantNames != kCanonicalVariants) {
    throw MatrixRunnerError(
        "variants 顺序必须固定为 full_stack, afl_only, no_mutator");
  }

  const auto BaselineEnv = expectedVariantEnv(kBaselineVariantName);
  for (const auto &Variant : Variants) {
    if (Variant.VariantName == kBaselineVariantName) {
      continue;
    }
    const auto Diffs = toggleDiffFields(BaselineEnv, Variant.Env);
    if (Diffs.size() != 1U) {
      throw MatrixRunnerError("变体 " + Variant.VariantName +
                              " 与 baseline 必须只差一个 toggle");
    }
  }

  MatrixConfig Config;
  Config.MatrixName = MatrixName;
  Config.MatrixFile = MatrixPath;
  Config.SourceQueueDir = ResolvedQueueDir;
  Config.RuntimeEnv = std::move(RuntimeEnv);
  Config.ResolverPair = requireCompText("resolver_pair");
  Config.ProducerProfile = requireCompText("producer_profile");
  Config.InputModel = requireCompText("input_model");
  Config.SeedTimeoutSec = *SeedTimeoutVal;
  Config.ContractVersion = ContractVersion;
  Config.Variants = std::move(Variants);
  return Config;
}

std::optional<std::string>
preparedQueueSourceName(const std::string &FileName) {
  const std::string Marker = ",orig:";
  const size_t Pos = FileName.find(Marker);
  if (FileName.rfind("id:", 0) != 0 || Pos == std::string::npos) {
    return std::nullopt;
  }
  const std::string RawIndex = FileName.substr(3, Pos - 3);
  if (RawIndex.size() != 6U ||
      !std::all_of(RawIndex.begin(), RawIndex.end(), ::isdigit)) {
    return std::nullopt;
  }
  const std::string SourceName = FileName.substr(Pos + Marker.size());
  if (SourceName.empty()) {
    return std::nullopt;
  }
  return SourceName;
}

std::optional<int> preparedQueueIndex(const std::string &FileName) {
  const std::string Marker = ",orig:";
  const size_t Pos = FileName.find(Marker);
  if (FileName.rfind("id:", 0) != 0 || Pos == std::string::npos) {
    return std::nullopt;
  }
  const std::string RawIndex = FileName.substr(3, Pos - 3);
  if (RawIndex.size() != 6U ||
      !std::all_of(RawIndex.begin(), RawIndex.end(), ::isdigit)) {
    return std::nullopt;
  }
  return std::stoi(RawIndex);
}

void syncLiveSourceQueueForMatrix(const std::filesystem::path &TargetQueueDir) {
  const std::string RawSource =
      trimCopy(getEnvString("CAMPAIGN_MATRIX_LIVE_SOURCE_QUEUE_DIR"));
  if (RawSource.empty()) {
    return;
  }
  int SourceLimit = 0;
  if (const auto ParsedLimit =
          parseNonNegativeEnvInt32("CAMPAIGN_MATRIX_LIVE_SOURCE_QUEUE_LIMIT");
      ParsedLimit.has_value()) {
    SourceLimit = *ParsedLimit;
  }

  const auto SourceQueueDir = normalizePath(RawSource);
  if (!std::filesystem::is_directory(SourceQueueDir)) {
    throw MatrixRunnerError("live source queue 目录不存在或不是目录: " +
                            SourceQueueDir.string());
  }

  std::filesystem::create_directories(TargetQueueDir);
  std::vector<std::filesystem::path> SourceFiles;
  for (const auto &Entry : std::filesystem::directory_iterator(SourceQueueDir)) {
    if (Entry.is_regular_file()) {
      SourceFiles.push_back(Entry.path());
    }
  }
  std::sort(SourceFiles.begin(), SourceFiles.end());
  if (SourceLimit > 0 && static_cast<size_t>(SourceLimit) < SourceFiles.size()) {
    SourceFiles.resize(static_cast<size_t>(SourceLimit));
  }

  std::set<std::string> ExistingNames;
  for (const auto &Entry : std::filesystem::directory_iterator(TargetQueueDir)) {
    if (Entry.is_regular_file()) {
      ExistingNames.insert(Entry.path().filename().string());
    }
  }
  std::set<std::string> SourceNames;
  for (const auto &Src : SourceFiles) {
    SourceNames.insert(Src.filename().string());
  }

  std::set<std::string> MaterializedSourceNames;
  int NextPreparedIndex = 1;
  bool PreparedMode = false;
  for (const auto &Name : ExistingNames) {
    if (const auto Idx = preparedQueueIndex(Name); Idx.has_value()) {
      NextPreparedIndex = std::max(NextPreparedIndex, *Idx + 1);
    }
    const auto SrcName = preparedQueueSourceName(Name);
    if (!SrcName.has_value()) {
      continue;
    }
    MaterializedSourceNames.insert(*SrcName);
    if (SourceNames.count(*SrcName) != 0U) {
      PreparedMode = true;
    }
  }

  for (const auto &SourceFile : SourceFiles) {
    const std::string FileName = SourceFile.filename().string();
    if (ExistingNames.count(FileName) != 0U ||
        MaterializedSourceNames.count(FileName) != 0U) {
      continue;
    }
    std::string TargetName;
    if (PreparedMode) {
      while (true) {
        char Prefix[64] = {};
        std::snprintf(Prefix, sizeof(Prefix), "id:%06d,orig:",
                      NextPreparedIndex++);
        TargetName = std::string(Prefix) + FileName;
        if (ExistingNames.count(TargetName) == 0U) {
          break;
        }
      }
    } else {
      TargetName = FileName;
    }
    const auto TargetFile = TargetQueueDir / TargetName;
    const auto TmpFile = TargetQueueDir / (TargetName + ".tmp");
    std::filesystem::copy_file(
        SourceFile, TmpFile, std::filesystem::copy_options::overwrite_existing);
    std::filesystem::rename(TmpFile, TargetFile);
    ExistingNames.insert(TargetName);
    if (PreparedMode) {
      MaterializedSourceNames.insert(FileName);
    }
  }
}

void writeMatrixReplayProducerManifest(
    const std::filesystem::path &RunDir,
    const std::filesystem::path &SourceQueueDir,
    const MatrixVariantSpec &Variant, int RepeatIndex,
    const std::string &StartedAt, const std::string &FinishedAt) {
  const auto CloseSummary =
      json::loadRequiredJsonObject(RunDir / "campaign_close.summary.json");
  const std::string ProducerRunId =
      json::getNonEmptyString(json::findField(CloseSummary, "run_id"))
          .value_or("matrix-run-" + RunDir.filename().string());

  const auto SnapshotDir = RunDir / kQueueSnapshotDirName;
  std::filesystem::remove_all(SnapshotDir);
  std::filesystem::create_directories(SnapshotDir);
  std::vector<std::filesystem::path> SourceFiles;
  for (const auto &Entry : std::filesystem::directory_iterator(SourceQueueDir)) {
    if (Entry.is_regular_file() &&
        !endsWith(Entry.path().filename().string(), ".meta.json")) {
      SourceFiles.push_back(Entry.path());
    }
  }
  std::sort(SourceFiles.begin(), SourceFiles.end());
  for (const auto &Src : SourceFiles) {
    std::filesystem::copy_file(
        Src, SnapshotDir / Src.filename(),
        std::filesystem::copy_options::overwrite_existing);
  }

  json::Value::Object MetaSidecar;
  MetaSidecar["producer_run_id"] = ProducerRunId;
  MetaSidecar["variant_name"] = Variant.VariantName;
  MetaSidecar["repeat_index"] = static_cast<std::int64_t>(RepeatIndex);
  MetaSidecar["recorded_at"] = FinishedAt;
  json::atomicWriteJson(SnapshotDir / "queue_snapshot.meta.json",
                        json::Value(MetaSidecar), 2);

  const auto Digest = computeQueueSnapshotDigestV2(SnapshotDir);
  const auto SymccIt = Variant.Env.find("ENABLE_SYMCC");
  const bool SymccEnabled =
      SymccIt != Variant.Env.end() && SymccIt->second == "1";

  json::Value::Object TogglesJson;
  for (const auto &[K, V] : Variant.Env) {
    TogglesJson[K] = V;
  }
  json::Value::Object SymccComp;
  SymccComp["enabled"] = SymccEnabled;
  SymccComp["started"] = false;
  SymccComp["note"] = "共享队列回放，未独立启动 SymCC 生成器进程。";
  json::Value::Object Components;
  Components["symcc"] = std::move(SymccComp);

  json::Value::Object SnapshotObj;
  SnapshotObj["algorithm"] = kQueueSnapshotDigestAlgorithm;
  SnapshotObj["path"] = Digest.Path.string();
  SnapshotObj["sha256"] = Digest.SnapshotId;
  SnapshotObj["file_count"] = Digest.FileCount;
  SnapshotObj["size_bytes"] = Digest.SizeBytes;
  SnapshotObj["snapshot_id"] = Digest.SnapshotId;

  json::Value::Object Payload;
  Payload["contract_name"] = kProducerExecContractName;
  Payload["contract_version"] = static_cast<std::int64_t>(kContractVersion);
  Payload["status"] = "success";
  Payload["exit_code"] = static_cast<std::int64_t>(0);
  Payload["execution_mode"] = "shared_queue_replay";
  Payload["variant_name"] = Variant.VariantName;
  Payload["repeat_index"] = static_cast<std::int64_t>(RepeatIndex);
  Payload["started_at"] = StartedAt;
  Payload["finished_at"] = FinishedAt;
  Payload["producer_run_id"] = ProducerRunId;
  Payload["random_seed"] = json::Value(nullptr);
  Payload["run_dir"] = RunDir.string();
  Payload["toggles"] = std::move(TogglesJson);
  Payload["components"] = std::move(Components);
  Payload["queue_snapshot"] = std::move(SnapshotObj);
  json::atomicWriteJson(RunDir / kProducerExecManifestName,
                        json::Value(Payload), 2);
}

struct MatrixRunRecord {
  std::string VariantName;
  int RepeatIndex = 0;
  std::filesystem::path RunDir;
  std::filesystem::path ReportDir;
  std::filesystem::path SummaryPath;
  std::filesystem::path CloseSummaryPath;
  json::Value::Object Summary;
};

struct VariantAggregate {
  std::string VariantName;
  std::map<std::string, std::string> Env;
  std::vector<MatrixRunRecord> RunRecords;
  int RunCount = 0;
  std::string VarianceStatus;
  std::optional<json::Value::Object> AggregationKey;
  std::optional<json::Value::Object> BaselineCompareKey;
  std::string BaselineCompareKeyStatus;
  std::map<std::string, MetricStatistics> Aggregates;
  std::map<std::string, std::vector<std::optional<double>>> MetricSamples;
};

bool isCompleteContractKey(const json::Value::Object *Payload,
                           const std::vector<std::string> &Fields) {
  if (Payload == nullptr) {
    return false;
  }
  for (const auto &Field : Fields) {
    const auto *Item = json::findField(*Payload, Field);
    if (Item == nullptr ||
        std::holds_alternative<std::nullptr_t>(Item->storage())) {
      return false;
    }
    if (const auto *Str = std::get_if<std::string>(&Item->storage())) {
      if (trimCopy(*Str).empty()) {
        return false;
      }
    }
  }
  return true;
}

VariantAggregate aggregateMatrixVariant(
    const MatrixVariantSpec &Variant,
    const std::vector<MatrixRunRecord> &Records) {
  VariantAggregate Output;
  Output.VariantName = Variant.VariantName;
  Output.Env = Variant.Env;
  Output.RunRecords = Records;
  Output.RunCount = static_cast<int>(Records.size());

  std::set<std::string> AggSignatures;
  bool MissingComparability = false;
  bool MissingAnyMetrics = false;
  std::vector<std::map<std::string, std::optional<double>>> ExtractedList;
  ExtractedList.reserve(Records.size());

  for (const auto &Record : Records) {
    const auto *Comp = extractObjectField(Record.Summary, "comparability");
    const auto *AggKey =
        Comp ? extractObjectField(*Comp, "aggregation_key") : nullptr;
    AggSignatures.insert(stableKeyFingerprint(AggKey));
    if (Comp == nullptr || AggKey == nullptr || AggKey->empty()) {
      MissingComparability = true;
    } else if (!Output.AggregationKey.has_value()) {
      Output.AggregationKey = *AggKey;
    }

    auto Metrics = extractCampaignMetrics(Record.Summary);
    for (const char *Name : kMetricNames) {
      const auto &Val = Metrics.at(Name);
      Output.MetricSamples[Name].push_back(Val);
      if (!Val.has_value()) {
        MissingAnyMetrics = true;
      }
    }
    ExtractedList.push_back(std::move(Metrics));
  }

  if (AggSignatures.size() > 1U) {
    Output.VarianceStatus = "incompatible_aggregation_key";
  } else if (MissingComparability) {
    Output.VarianceStatus = "missing_comparability_metadata";
  } else if (MissingAnyMetrics) {
    Output.VarianceStatus = "missing_metrics";
  } else if (Records.size() < 2U) {
    Output.VarianceStatus = "insufficient_runs";
  } else {
    Output.VarianceStatus = "ok";
    for (const char *NamePtr : kMetricNames) {
      const std::string Name = NamePtr;
      std::vector<double> Values;
      Values.reserve(Records.size());
      for (const auto &Extracted : ExtractedList) {
        Values.push_back(*Extracted.at(Name));
      }
      Output.Aggregates[Name] = computeMetricStatistics(Values);
    }
  }

  std::set<std::string> BaseSignatures;
  std::optional<json::Value::Object> SharedBaseKey;
  bool MissingBase = false;
  for (const auto &Record : Records) {
    const auto *Comp = extractObjectField(Record.Summary, "comparability");
    const auto *BaseKey =
        Comp ? extractObjectField(*Comp, "baseline_compare_key") : nullptr;
    if (!isCompleteContractKey(BaseKey, kBaselineCompareKeyFields)) {
      MissingBase = true;
      break;
    }
    BaseSignatures.insert(stableKeyFingerprint(BaseKey));
    if (!SharedBaseKey.has_value()) {
      SharedBaseKey = *BaseKey;
    }
  }

  if (MissingBase) {
    Output.BaselineCompareKeyStatus = "missing_comparability_metadata";
    Output.BaselineCompareKey = std::nullopt;
  } else if (BaseSignatures.size() > 1U) {
    Output.BaselineCompareKeyStatus = "incompatible_baseline_compare_key";
    Output.BaselineCompareKey = std::nullopt;
  } else {
    Output.BaselineCompareKeyStatus = "ok";
    Output.BaselineCompareKey = SharedBaseKey;
  }
  return Output;
}

std::string formatMatrixKeyCell(const std::optional<json::Value::Object> &Key,
                                const std::string &Status,
                                const std::string &MixedStatus) {
  if (Status == "missing_comparability_metadata") {
    return "<missing>";
  }
  if (Status == MixedStatus) {
    return "<mixed>";
  }
  return Key.has_value() ? json::Value(*Key).dump(0) : "<null>";
}

struct DeltaStatusResult {
  std::string Status;
  std::string Reason;
  std::vector<std::string> DiffFields;
};

DeltaStatusResult computeBaselineDeltaStatus(const VariantAggregate &Baseline,
                                             const VariantAggregate &Candidate) {
  if (Candidate.VariantName == Baseline.VariantName) {
    return {"baseline", "baseline", {}};
  }
  const auto Diffs = toggleDiffFields(Baseline.Env, Candidate.Env);
  if (Baseline.BaselineCompareKeyStatus != "ok") {
    return {"non-comparable", "baseline_missing_baseline_compare_key", Diffs};
  }
  if (Candidate.BaselineCompareKeyStatus != "ok") {
    return {"non-comparable", Candidate.BaselineCompareKeyStatus, Diffs};
  }
  const std::string BaseFp =
      Baseline.BaselineCompareKey.has_value()
          ? json::Value(*Baseline.BaselineCompareKey).dump(0)
          : "<null>";
  const std::string CandFp =
      Candidate.BaselineCompareKey.has_value()
          ? json::Value(*Candidate.BaselineCompareKey).dump(0)
          : "<null>";
  if (BaseFp != CandFp) {
    return {"non-comparable", "baseline_compare_key_mismatch", Diffs};
  }
  if (Diffs.size() != 1U) {
    return {"non-comparable", "toggle_diff_count_ne_1", Diffs};
  }
  if (Baseline.VarianceStatus != "ok" || Candidate.VarianceStatus != "ok") {
    return {"aggregate-unavailable",
            "baseline=" + Baseline.VarianceStatus +
                ";candidate=" + Candidate.VarianceStatus,
            Diffs};
  }
  return {"ok", "ok", Diffs};
}

void writeTsvLines(const std::filesystem::path &OutputPath,
                   const std::vector<std::vector<std::string>> &Lines) {
  std::ostringstream Stream;
  for (const auto &Fields : Lines) {
    for (size_t I = 0; I < Fields.size(); ++I) {
      if (I != 0) {
        Stream << '\t';
      }
      Stream << sanitizeTsvCell(Fields[I]);
    }
    Stream << '\n';
  }
  json::atomicWriteText(OutputPath, Stream.str());
}

std::string sha1SnapshotDirOrNull(const std::optional<std::filesystem::path> &Dir,
                                  bool &HasDigest) {
  HasDigest = false;
  if (!Dir.has_value() || !std::filesystem::is_directory(*Dir)) {
    return "";
  }
  std::vector<std::filesystem::path> Files;
  for (const auto &Entry : std::filesystem::recursive_directory_iterator(*Dir)) {
    if (Entry.is_regular_file()) {
      Files.push_back(Entry.path());
    }
  }
  std::sort(Files.begin(), Files.end());
  if (Files.empty()) {
    return "";
  }
  Sha1Hasher Hasher;
  for (const auto &File : Files) {
    const std::string Rel =
        File.lexically_relative(*Dir).generic_string();
    const auto Data = readBinaryFile(File);
    Hasher.update(Rel);
    Hasher.update(std::string_view("\0", 1));
    Hasher.update(std::to_string(Data.size()));
    Hasher.update(std::string_view("\0", 1));
    Hasher.update(sha1Hex(Data));
    Hasher.update(std::string_view("\0", 1));
  }
  HasDigest = true;
  return Hasher.finalHex();
}

} // namespace

QueueSnapshotDigestResult
computeQueueSnapshotDigestV2(const std::filesystem::path &Dir) {
  QueueSnapshotDigestResult Output;
  Output.Path = normalizePath(Dir);
  Output.Algorithm = kQueueSnapshotDigestAlgorithm;

  Sha256Hasher Hasher;
  std::error_code SymErr;
  const auto RootSym = std::filesystem::symlink_status(Dir, SymErr);
  if (!SymErr && std::filesystem::is_symlink(RootSym)) {
    throw MatrixRunnerError("queue_snapshot 不允许包含符号链接: " + Dir.string());
  }
  if (!std::filesystem::exists(Dir)) {
    Output.SnapshotId = Hasher.finalHex();
    return Output;
  }
  if (!std::filesystem::is_directory(Dir)) {
    Output.SnapshotId = Hasher.finalHex();
    return Output;
  }

  struct FileItem {
    std::string RelPosix;
    std::vector<std::string> RelParts;
    std::filesystem::path FullPath;
  };
  std::vector<FileItem> Items;

  std::filesystem::recursive_directory_iterator It(
      Dir, std::filesystem::directory_options::none),
      End;
  for (; It != End; ++It) {
    const auto &EntryPath = It->path();
    // 注意：必须在 *.meta.json 过滤之前检查 symlink_status，
    // 确保 symlinked queue_snapshot.meta.json 或样本都会被拒绝。
    const auto Sym = std::filesystem::symlink_status(EntryPath);
    if (std::filesystem::is_symlink(Sym)) {
      throw MatrixRunnerError("queue_snapshot 不允许包含符号链接: " +
                              EntryPath.string());
    }
    if (Sym.type() != std::filesystem::file_type::regular) {
      continue;
    }
    if (endsWith(EntryPath.filename().string(), ".meta.json")) {
      continue;
    }
    const auto RelPath = EntryPath.lexically_relative(Dir);
    std::vector<std::string> Parts;
    for (const auto &Part : RelPath) {
      Parts.push_back(Part.string());
    }
    Items.push_back(
        {RelPath.generic_string(), std::move(Parts), EntryPath});
  }

  std::sort(Items.begin(), Items.end(),
            [](const FileItem &A, const FileItem &B) {
              return A.RelParts < B.RelParts;
            });

  for (const auto &Item : Items) {
    const auto Bytes = readBinaryFile(Item.FullPath);
    const std::string SizeText = std::to_string(Bytes.size());
    Hasher.update(Item.RelPosix);
    Hasher.update(std::string_view("\0", 1));
    Hasher.update(SizeText);
    Hasher.update(std::string_view("\0", 1));
    if (!Bytes.empty()) {
      Hasher.update(Bytes.data(), Bytes.size());
    }
    Hasher.update(std::string_view("\0", 1));
    Output.FileCount += 1;
    Output.SizeBytes += static_cast<std::int64_t>(Bytes.size());
  }
  Output.SnapshotId = Hasher.finalHex();
  return Output;
}

FileIntegrityInfo computeFileIntegrity(const std::filesystem::path &Path) {
  std::error_code Error;
  if (!std::filesystem::is_regular_file(Path, Error) || Error) {
    return {};
  }
  FileIntegrityInfo Info;
  const auto Size = std::filesystem::file_size(Path, Error);
  if (Error) {
    return {};
  }
  Info.SizeBytes = static_cast<std::int64_t>(Size);
  Info.Sha256 = sha256FileHex(Path);
  return Info;
}

std::optional<std::int64_t>
parseStrictProducerRandomSeed(std::string_view RawSeed) {
  if (RawSeed.empty()) {
    return std::nullopt;
  }
  for (const unsigned char Ch : RawSeed) {
    if (Ch < '0' || Ch > '9') {
      return std::nullopt;
    }
  }
  size_t FirstNonZero = 0;
  while (FirstNonZero < RawSeed.size() && RawSeed[FirstNonZero] == '0') {
    ++FirstNonZero;
  }
  const std::string_view Stripped = RawSeed.substr(FirstNonZero);
  if (Stripped.empty()) {
    return 0;
  }
  if (Stripped.size() > 19U) {
    return std::nullopt;
  }
  const std::string Text(Stripped);
  char *EndPtr = nullptr;
  errno = 0;
  const unsigned long long Parsed = std::strtoull(Text.c_str(), &EndPtr, 10);
  if (errno == ERANGE || EndPtr == Text.c_str() || *EndPtr != '\0' ||
      Parsed > 9223372036854775807ULL) {
    return std::nullopt;
  }
  return static_cast<std::int64_t>(Parsed);
}

int runCampaignMatrix(const std::filesystem::path &MatrixFile, double BudgetSec,
                      int Repeat, const std::filesystem::path &WorkRoot) {
  if (!std::isfinite(BudgetSec) || BudgetSec <= 0.0) {
    throw MatrixRunnerError("--budget-sec 必须大于 0");
  }
  if (Repeat <= 0) {
    throw MatrixRunnerError("--repeat 必须大于 0");
  }

  const auto ResolvedWorkRoot = normalizePath(WorkRoot);
  std::filesystem::create_directories(ResolvedWorkRoot);
  const auto Config = loadMatrixConfig(MatrixFile, ResolvedWorkRoot);
  if (!std::filesystem::is_directory(Config.SourceQueueDir)) {
    throw MatrixRunnerError("matrix source queue 目录不存在或不是目录: " +
                            Config.SourceQueueDir.string());
  }

  const auto MatrixRunsRoot = ResolvedWorkRoot / "matrix_runs";
  const auto SummaryOutputDir = ResolvedWorkRoot / "_summary";
  std::filesystem::create_directories(SummaryOutputDir);

  std::map<std::string, std::vector<MatrixRunRecord>> RunRecordsByVariant;
  for (const auto &Variant : Config.Variants) {
    const auto VariantRoot = MatrixRunsRoot / Variant.VariantName;
    std::filesystem::create_directories(VariantRoot);
    auto &VariantRecords = RunRecordsByVariant[Variant.VariantName];

    for (int RepeatIndex = 1; RepeatIndex <= Repeat; ++RepeatIndex) {
      char RunDirName[32] = {};
      std::snprintf(RunDirName, sizeof(RunDirName), "run-%02d", RepeatIndex);
      const auto RunDir = VariantRoot / RunDirName;
      if (std::filesystem::exists(RunDir)) {
        if (!std::filesystem::is_empty(RunDir)) {
          throw MatrixRunnerError("run 目录非空，拒绝覆盖: " + RunDir.string());
        }
      } else {
        std::filesystem::create_directories(RunDir);
      }

      syncLiveSourceQueueForMatrix(Config.SourceQueueDir);

      std::map<std::string, std::string> EnvOverrides = Variant.Env;
      for (const auto &[K, V] : Config.RuntimeEnv) {
        EnvOverrides[K] = V;
      }
      EnvOverrides["WORK_DIR"] = RunDir.string();
      EnvOverrides["FOLLOW_DIFF_SOURCE_DIR"] = Config.SourceQueueDir.string();
      EnvOverrides["SEED_TIMEOUT_SEC"] =
          std::to_string(static_cast<int>(Config.SeedTimeoutSec));
      EnvOverrides["FOLLOW_DIFF_REPEAT_COUNT"] = std::to_string(Repeat);

      const std::string StartedAt = utcTimestampNow();
      int ExitCode = 0;
      const std::string SelfExe = trimCopy(getEnvString("DNSLAB_SELF_EXECUTABLE"));
      if (!SelfExe.empty() && std::filesystem::is_regular_file(SelfExe)) {
        std::ostringstream BudgetStr;
        BudgetStr << BudgetSec;
        ExitCode = runChildWithCleanEnv(
            {SelfExe, "campaign-close", "--budget-sec", BudgetStr.str()},
            EnvOverrides);
      } else {
        ScopedEnvOverride Guard(EnvOverrides);
        const auto CloseArtifacts = runCampaignClose(BudgetSec);
        ExitCode = CloseArtifacts.ExitCode;
      }
      if (ExitCode != 0) {
        throw MatrixRunnerError("variant=" + Variant.VariantName + " " +
                                    RunDirName + " campaign-close 返回非零退出码: " +
                                    std::to_string(ExitCode),
                                ExitCode);
      }
      const std::string FinishedAt = utcTimestampNow();

      writeMatrixReplayProducerManifest(RunDir, Config.SourceQueueDir, Variant,
                                        RepeatIndex, StartedAt, FinishedAt);

      const auto ReportBase = RunDir / "campaign_reports";
      if (!std::filesystem::is_directory(ReportBase)) {
        throw MatrixRunnerError("campaign-close 未生成 campaign_reports: " +
                                ReportBase.string());
      }
      std::vector<std::filesystem::path> ReportDirs;
      for (const auto &Entry : std::filesystem::directory_iterator(ReportBase)) {
        if (Entry.is_directory()) {
          ReportDirs.push_back(Entry.path());
        }
      }
      if (ReportDirs.empty()) {
        throw MatrixRunnerError("campaign-close 未生成 report 目录: " +
                                ReportBase.string());
      }
      std::sort(ReportDirs.begin(), ReportDirs.end());
      const auto ReportDir = ReportDirs.back();
      const auto SummaryPath = ReportDir / "summary.json";
      const auto CloseSummaryPath = RunDir / "campaign_close.summary.json";
      json::Value::Object Summary;
      try {
        Summary = json::loadRequiredJsonObject(SummaryPath);
      } catch (const std::exception &Err) {
        throw MatrixRunnerError("读取 summary.json 失败 " +
                                SummaryPath.string() + ": " + Err.what());
      }

      VariantRecords.push_back({Variant.VariantName, RepeatIndex, RunDir,
                                ReportDir, SummaryPath, CloseSummaryPath,
                                std::move(Summary)});
    }
  }

  std::map<std::string, VariantAggregate> AggregatesByVariant;
  for (const auto &Variant : Config.Variants) {
    AggregatesByVariant[Variant.VariantName] = aggregateMatrixVariant(
        Variant, RunRecordsByVariant.at(Variant.VariantName));
  }
  const auto &Baseline = AggregatesByVariant.at(kBaselineVariantName);

  // 1. matrix_manifest.json
  {
    json::Value::Object RuntimeEnvJson;
    for (const auto &[K, V] : Config.RuntimeEnv) {
      RuntimeEnvJson[K] = V;
    }
    json::Value::Object SummaryOutputs;
    SummaryOutputs["matrix_manifest_json"] =
        (SummaryOutputDir / "matrix_manifest.json").string();
    SummaryOutputs["variant_summary_tsv"] =
        (SummaryOutputDir / "variant_summary.tsv").string();
    SummaryOutputs["delta_vs_baseline_tsv"] =
        (SummaryOutputDir / "delta_vs_baseline.tsv").string();
    SummaryOutputs["statistical_tests_json"] =
        (SummaryOutputDir / "statistical_tests.json").string();
    SummaryOutputs["timeseries_tsv"] =
        (SummaryOutputDir / "timeseries.tsv").string();
    SummaryOutputs["comparability_tsv"] =
        (SummaryOutputDir / "comparability.tsv").string();

    json::Value::Array VariantsJson;
    for (const auto &Variant : Config.Variants) {
      json::Value::Object EnvJson;
      for (const auto &[K, V] : Variant.Env) {
        EnvJson[K] = V;
      }
      json::Value::Array RunsJson;
      for (const auto &Rec : RunRecordsByVariant.at(Variant.VariantName)) {
        const auto EvidenceBundle = Rec.ReportDir / "evidence_bundle.json";
        const auto Integrity = computeFileIntegrity(EvidenceBundle);
        json::Value::Object IntegrityObj;
        IntegrityObj["size_bytes"] =
            Integrity.SizeBytes.has_value() ? json::Value(*Integrity.SizeBytes)
                                            : json::Value(nullptr);
        IntegrityObj["sha256"] = Integrity.Sha256.has_value()
                                     ? json::Value(*Integrity.Sha256)
                                     : json::Value(nullptr);
        json::Value::Object RunObj;
        RunObj["repeat_index"] = static_cast<std::int64_t>(Rec.RepeatIndex);
        RunObj["run_dir"] = Rec.RunDir.string();
        RunObj["report_dir"] = Rec.ReportDir.string();
        RunObj["summary_path"] = Rec.SummaryPath.string();
        RunObj["close_summary_path"] = Rec.CloseSummaryPath.string();
        RunObj["evidence_bundle_path"] = EvidenceBundle.string();
        RunObj["evidence_bundle_integrity"] = std::move(IntegrityObj);
        RunsJson.emplace_back(std::move(RunObj));
      }

      json::Value::Object VObj;
      VObj["variant_name"] = Variant.VariantName;
      VObj["repeat_count"] = static_cast<std::int64_t>(Repeat);
      VObj["env"] = std::move(EnvJson);
      VObj["runs"] = std::move(RunsJson);
      VariantsJson.emplace_back(std::move(VObj));
    }

    json::Value::Object ManifestPayload;
    ManifestPayload["generated_at"] = utcTimestampNow();
    ManifestPayload["matrix_name"] = Config.MatrixName;
    ManifestPayload["matrix_file"] = Config.MatrixFile.string();
    ManifestPayload["baseline_variant_name"] = kBaselineVariantName;
    ManifestPayload["matrix_internal_baseline_variant"] = kBaselineVariantName;
    ManifestPayload["budget_sec"] = numberKeyJson(BudgetSec);
    ManifestPayload["repeat_count"] = static_cast<std::int64_t>(Repeat);
    ManifestPayload["work_root"] = ResolvedWorkRoot.string();
    ManifestPayload["resolver_pair"] = Config.ResolverPair;
    ManifestPayload["producer_profile"] = Config.ProducerProfile;
    ManifestPayload["input_model"] = Config.InputModel;
    ManifestPayload["seed_timeout_sec"] = numberKeyJson(Config.SeedTimeoutSec);
    ManifestPayload["contract_version"] = Config.ContractVersion;
    ManifestPayload["statistics"] = json::Value(statisticsContract());
    ManifestPayload["source_queue_dir"] = Config.SourceQueueDir.string();
    ManifestPayload["runtime_env"] = std::move(RuntimeEnvJson);
    ManifestPayload["variants"] = std::move(VariantsJson);
    ManifestPayload["summary_outputs"] = std::move(SummaryOutputs);
    json::atomicWriteJson(SummaryOutputDir / "matrix_manifest.json",
                          json::Value(ManifestPayload), 2);
  }

  // 2. variant_summary.tsv
  {
    std::vector<std::string> Header = {
        "variant_name",
        "run_count",
        "variance_status",
        "mutator",
        "cache-delta",
        "triage",
        "symcc",
        "aggregation_key",
        "baseline_compare_key",
    };
    for (const char *NamePtr : kMetricNames) {
      const std::string M(NamePtr);
      Header.push_back(M + "_mean");
      Header.push_back(M + "_stddev");
      Header.push_back(M + "_sample_stddev");
      Header.push_back(M + "_standard_error");
      Header.push_back(M + "_ci95_lower");
      Header.push_back(M + "_ci95_upper");
    }
    std::vector<std::vector<std::string>> Lines = {Header};
    for (const auto &VariantName : kCanonicalVariants) {
      const auto &Agg = AggregatesByVariant.at(VariantName);
      const std::string AggStatusForCell =
          (!Agg.AggregationKey.has_value() &&
           Agg.VarianceStatus == "missing_comparability_metadata")
              ? "missing_comparability_metadata"
              : (Agg.VarianceStatus == "incompatible_aggregation_key"
                     ? "incompatible_aggregation_key"
                     : "ok");
      std::vector<std::string> Row = {
          VariantName,
          std::to_string(Agg.RunCount),
          Agg.VarianceStatus,
          Agg.Env.at("ENABLE_DST1_MUTATOR") == "1" ? "on" : "off",
          Agg.Env.at("ENABLE_CACHE_DELTA") == "1" ? "on" : "off",
          Agg.Env.at("ENABLE_TRIAGE") == "1" ? "on" : "off",
          Agg.Env.at("ENABLE_SYMCC") == "1" ? "on" : "off",
          formatMatrixKeyCell(Agg.AggregationKey, AggStatusForCell,
                              "incompatible_aggregation_key"),
          formatMatrixKeyCell(Agg.BaselineCompareKey,
                              Agg.BaselineCompareKeyStatus,
                              "incompatible_baseline_compare_key"),
      };
      for (const char *NamePtr : kMetricNames) {
        const auto It = Agg.Aggregates.find(NamePtr);
        if (It != Agg.Aggregates.end()) {
          const auto &S = It->second;
          Row.push_back(formatFloat6(S.Mean));
          Row.push_back(formatFloat6(S.Stddev));
          Row.push_back(formatStatOrNa(S.SampleStddev));
          Row.push_back(formatStatOrNa(S.StandardError));
          Row.push_back(formatStatOrNa(S.Ci95Lower));
          Row.push_back(formatStatOrNa(S.Ci95Upper));
        } else {
          for (int K = 0; K < 6; ++K) {
            Row.emplace_back("NA");
          }
        }
      }
      Lines.push_back(std::move(Row));
    }
    writeTsvLines(SummaryOutputDir / "variant_summary.tsv", Lines);
  }

  // 3. delta_vs_baseline.tsv & statistical_tests.json
  {
    std::vector<std::vector<std::string>> Lines = {
        {"baseline_variant", "variant_name", "metric", "status", "reason",
         "toggle_diff_field", "baseline_mean", "variant_mean", "delta",
         "baseline_variant_scope", "stat_test_status", "stat_test_method",
         "mann_whitney_u", "mann_whitney_p_two_sided", "vargha_delaney_a12",
         "a12_magnitude"},
    };
    json::Value::Array StatComparisons;
    for (const auto &VariantName : kCanonicalVariants) {
      if (VariantName == kBaselineVariantName) {
        continue;
      }
      const auto &Agg = AggregatesByVariant.at(VariantName);
      const auto Delta = computeBaselineDeltaStatus(Baseline, Agg);
      const std::string DiffField =
          Delta.DiffFields.size() == 1U ? Delta.DiffFields[0] : "-";
      for (const char *NamePtr : kMetricNames) {
        std::string BaseMeanStr = "NA";
        std::string CandMeanStr = "NA";
        std::string DeltaStr = "NA";
        TwoSampleTestResult StatRes;
        StatRes.Status =
            (Delta.Status == "ok") ? "insufficient_runs" : Delta.Status;
        StatRes.Method = "none";
        StatRes.A12Magnitude = "NA";

        const auto BaseSampleIt = Baseline.MetricSamples.find(NamePtr);
        const auto CandSampleIt = Agg.MetricSamples.find(NamePtr);
        const std::vector<std::optional<double>> EmptySamples;
        const auto &BaseSamples = (BaseSampleIt != Baseline.MetricSamples.end())
                                      ? BaseSampleIt->second
                                      : EmptySamples;
        const auto &CandSamples = (CandSampleIt != Agg.MetricSamples.end())
                                      ? CandSampleIt->second
                                      : EmptySamples;
        StatRes.N1 = CandSamples.size();
        StatRes.N2 = BaseSamples.size();

        if (Delta.Status == "ok") {
          const auto BIt = Baseline.Aggregates.find(NamePtr);
          const auto CIt = Agg.Aggregates.find(NamePtr);
          if (BIt != Baseline.Aggregates.end() && CIt != Agg.Aggregates.end()) {
            BaseMeanStr = formatFloat6(BIt->second.Mean);
            CandMeanStr = formatFloat6(CIt->second.Mean);
            DeltaStr = formatFloat6(CIt->second.Mean - BIt->second.Mean);
          }
          StatRes = computeMannWhitneyUAndA12Optional(CandSamples, BaseSamples);
        }

        Lines.push_back({kBaselineVariantName, VariantName, NamePtr,
                         Delta.Status, Delta.Reason, DiffField, BaseMeanStr,
                         CandMeanStr, DeltaStr, "matrix_internal",
                         StatRes.Status, StatRes.Method,
                         formatStatOrNa(StatRes.U1),
                         formatStatOrNa(StatRes.PValueTwoSided),
                         formatStatOrNa(StatRes.VarghaDelaneyA12),
                         StatRes.VarghaDelaneyA12.has_value()
                             ? StatRes.A12Magnitude
                             : "NA"});

        json::Value::Object CompEntry;
        CompEntry["baseline_variant"] = kBaselineVariantName;
        CompEntry["variant_name"] = VariantName;
        CompEntry["metric"] = std::string(NamePtr);
        CompEntry["comparability_status"] = Delta.Status;
        CompEntry["comparability_reason"] = Delta.Reason;
        const auto BIt = Baseline.Aggregates.find(NamePtr);
        const auto CIt = Agg.Aggregates.find(NamePtr);
        CompEntry["baseline_stats"] = (Delta.Status == "ok" &&
                                       BIt != Baseline.Aggregates.end())
                                          ? toJson(BIt->second)
                                          : json::Value(nullptr);
        CompEntry["variant_stats"] = (Delta.Status == "ok" &&
                                      CIt != Agg.Aggregates.end())
                                         ? toJson(CIt->second)
                                         : json::Value(nullptr);
        CompEntry["test"] = toJson(StatRes);
        StatComparisons.emplace_back(std::move(CompEntry));
      }
    }
    writeTsvLines(SummaryOutputDir / "delta_vs_baseline.tsv", Lines);

    json::Value::Object StatPayload;
    StatPayload["contract_name"] = "nonparametric_statistical_tests";
    StatPayload["contract_version"] = static_cast<std::int64_t>(1);
    StatPayload["generated_at"] = utcTimestampNow();
    StatPayload["matrix_name"] = Config.MatrixName;
    StatPayload["baseline_variant"] = kBaselineVariantName;
    StatPayload["statistics_contract"] =
        json::Value(nonParametricStatisticsContract());
    StatPayload["comparisons"] = std::move(StatComparisons);
    json::atomicWriteJson(SummaryOutputDir / "statistical_tests.json",
                          json::Value(StatPayload), 2);
  }

  // 4. comparability.tsv
  {
    std::vector<std::vector<std::string>> Lines = {
        {"variant_name", "run_count", "variance_status",
         "baseline_delta_status", "baseline_delta_reason", "toggle_diff_fields",
         "aggregation_key", "baseline_compare_key",
         "baseline_compare_key_status"},
    };
    for (const auto &VariantName : kCanonicalVariants) {
      const auto &Agg = AggregatesByVariant.at(VariantName);
      const auto Delta = computeBaselineDeltaStatus(Baseline, Agg);
      std::string JoinedDiffs;
      for (size_t I = 0; I < Delta.DiffFields.size(); ++I) {
        if (I != 0) JoinedDiffs.push_back(',');
        JoinedDiffs += Delta.DiffFields[I];
      }
      if (JoinedDiffs.empty()) {
        JoinedDiffs = "-";
      }
      const std::string AggStatusForCell =
          (!Agg.AggregationKey.has_value() &&
           Agg.VarianceStatus == "missing_comparability_metadata")
              ? "missing_comparability_metadata"
              : (Agg.VarianceStatus == "incompatible_aggregation_key"
                     ? "incompatible_aggregation_key"
                     : "ok");
      Lines.push_back({
          VariantName,
          std::to_string(Agg.RunCount),
          Agg.VarianceStatus,
          Delta.Status,
          Delta.Reason,
          JoinedDiffs,
          formatMatrixKeyCell(Agg.AggregationKey, AggStatusForCell,
                              "incompatible_aggregation_key"),
          formatMatrixKeyCell(Agg.BaselineCompareKey,
                              Agg.BaselineCompareKeyStatus,
                              "incompatible_baseline_compare_key"),
          Agg.BaselineCompareKeyStatus,
      });
    }
    writeTsvLines(SummaryOutputDir / "comparability.tsv", Lines);
  }

  // 5. timeseries.tsv (periodic coverage snapshots if provided, else run-end snapshot)
  {
    std::vector<TimeseriesPoint> Points;
    for (const auto &VariantName : kCanonicalVariants) {
      const auto &Recs = RunRecordsByVariant.at(VariantName);
      for (const auto &Rec : Recs) {
        const auto SampleFile = Rec.RunDir / "timeseries_samples.tsv";
        bool LoadedPeriodic = false;
        if (std::filesystem::is_regular_file(SampleFile)) {
          const auto Table = parseTsvFile(SampleFile);
          for (const auto &Row : Table.Rows) {
            const auto ElIt = Row.find("elapsed_sec");
            if (ElIt == Row.end()) continue;
            char *EndPtr = nullptr;
            const double El = std::strtod(ElIt->second.c_str(), &EndPtr);
            if (EndPtr == ElIt->second.c_str() || !std::isfinite(El) ||
                El < 0.0) {
              continue;
            }
            const auto optCol = [&](const std::string &Col) -> std::optional<double> {
              const auto It = Row.find(Col);
              if (It == Row.end() || It->second.empty() || It->second == "NA") {
                return std::nullopt;
              }
              char *Ep = nullptr;
              const double V = std::strtod(It->second.c_str(), &Ep);
              if (Ep == It->second.c_str() || !std::isfinite(V)) {
                return std::nullopt;
              }
              return V;
            };
            Points.push_back({Config.ResolverPair, VariantName, Rec.RepeatIndex,
                              El, optCol("stable_unique_edges"),
                              optCol("corpus_imported"),
                              optCol("valid_corpus_size")});
            LoadedPeriodic = true;
          }
        }
        if (!LoadedPeriodic) {
          const auto Metrics = extractCampaignMetrics(Rec.Summary);
          const auto TotalIt = Metrics.find("total_samples");
          Points.push_back({Config.ResolverPair, VariantName, Rec.RepeatIndex,
                            BudgetSec, std::nullopt, std::nullopt,
                            TotalIt != Metrics.end() ? TotalIt->second
                                                     : std::nullopt});
        }
      }
    }
    writeTimeseriesTsv(SummaryOutputDir / "timeseries.tsv", Points);
  }

  return 0;
}

int runQueueSnapshotDigestCommand(const std::filesystem::path &QueueDir) {
  const auto Res = computeQueueSnapshotDigestV2(QueueDir);
  json::Value::Object Obj;
  Obj["path"] = Res.Path.string();
  Obj["snapshot_id"] = Res.SnapshotId;
  Obj["algorithm"] = Res.Algorithm;
  Obj["file_count"] = Res.FileCount;
  Obj["size_bytes"] = Res.SizeBytes;
  Obj["sha256"] = Res.SnapshotId;
  std::cout << json::Value(Obj).dump(2) << '\n';
  return 0;
}

int runPrepareSharedQueue(
    const std::filesystem::path &SourceDir,
    const std::filesystem::path &QueueDir, int Limit, const std::string &Mode,
    const std::optional<std::filesystem::path> &WorkRootOverride) {
  if (Limit < 0) {
    throw MatrixRunnerError("QUEUE_LIMIT 不能为负数");
  }
  if (Mode == "rq3" && Limit <= 0) {
    throw MatrixRunnerError("QUEUE_LIMIT 必须大于 0");
  }
  const auto SrcResolved = canonicalOrAbsolutePath(SourceDir);
  if (!std::filesystem::is_directory(SrcResolved)) {
    throw MatrixRunnerError("source-dir 不存在或不是目录: " +
                            SrcResolved.string());
  }
  const auto QueueResolved = canonicalOrAbsolutePath(QueueDir);

  std::filesystem::path WorkRoot;
  if (WorkRootOverride.has_value() && !WorkRootOverride->empty()) {
    WorkRoot = canonicalOrAbsolutePath(*WorkRootOverride);
    if (WorkRoot.empty() || WorkRoot == WorkRoot.root_path()) {
      throw MatrixRunnerError("非法 --work-root 路径: " + WorkRoot.string());
    }
    const auto Rel = QueueResolved.lexically_relative(WorkRoot);
    if (Rel.empty() || Rel == "." || *Rel.begin() == "..") {
      throw MatrixRunnerError(
          "queue-dir 必须位于 --work-root 内部: queue=" +
          QueueResolved.string() + " work_root=" + WorkRoot.string());
    }
  } else {
    if (!hasSharedQueueSuffix(QueueResolved)) {
      throw MatrixRunnerError(
          "queue-dir 必须匹配 <work_root>/afl_out/master/queue 或显式指定 --work-root: " +
          QueueResolved.string());
    }
    WorkRoot = stripTrailingSeparators(
        QueueResolved.parent_path().parent_path().parent_path());
    if (WorkRoot.empty() || WorkRoot == WorkRoot.root_path()) {
      throw MatrixRunnerError(
          "queue-dir 推导的 work_root 无效，请显式指定 --work-root: " +
          QueueResolved.string());
    }
  }

  std::vector<std::filesystem::path> Files;
  for (const auto &Entry : std::filesystem::directory_iterator(SrcResolved)) {
    if (Entry.is_regular_file() &&
        !endsWith(Entry.path().filename().string(), ".meta.json")) {
      Files.push_back(Entry.path());
    }
  }
  std::sort(Files.begin(), Files.end());
  if (Limit > 0 && static_cast<size_t>(Limit) < Files.size()) {
    Files.resize(static_cast<size_t>(Limit));
  }
  if (Mode == "rq3" && Files.empty()) {
    throw MatrixRunnerError("source-dir 中没有可用 seed 文件: " +
                            SrcResolved.string());
  }

  std::filesystem::create_directories(QueueResolved);

  for (size_t I = 0; I < Files.size(); ++I) {
    char NameBuf[64] = {};
    std::snprintf(NameBuf, sizeof(NameBuf), "id:%06zu,orig:", I + 1U);
    const auto Target =
        QueueResolved / (std::string(NameBuf) + Files[I].filename().string());
    std::filesystem::copy_file(
        Files[I], Target, std::filesystem::copy_options::overwrite_existing);
  }

  const auto ProvenancePath = WorkRoot / "producer_seed_provenance.json";

  if (Mode == "rq3") {
    const auto Digest = computeQueueSnapshotDigestV2(QueueResolved);
    json::Value::Object Payload;
    Payload["cold_start"] = false;
    Payload["seed_source_dir"] = SrcResolved.string();
    Payload["seed_materialization_method"] = "copied_shared_queue";
    Payload["seed_snapshot_id"] = Digest.SnapshotId;
    Payload["seed_snapshot_algorithm"] = kQueueSnapshotDigestAlgorithm;
    Payload["regen_seeds"] = false;
    Payload["refilter_queries"] = false;
    Payload["stable_input_dir"] = QueueResolved.string();
    Payload["recorded_at"] = utcTimestampNow();
    Payload["execution_mode"] = "shared_queue_replay";
    Payload["generation_evidence"] = false;
    json::atomicWriteJson(ProvenancePath, json::Value(Payload), 2);
  } else {
    char SnapBuf[32] = {};
    std::snprintf(SnapBuf, sizeof(SnapBuf), "queue%06d", std::max(0, Limit));
    json::Value::Object Payload;
    Payload["cold_start"] = false;
    Payload["seed_source_dir"] = QueueResolved.string();
    Payload["seed_materialization_method"] = "reused_filtered_corpus";
    Payload["seed_snapshot_id"] = std::string(SnapBuf);
    Payload["regen_seeds"] = false;
    Payload["refilter_queries"] = false;
    Payload["stable_input_dir"] = QueueResolved.string();
    Payload["recorded_at"] = "2026-05-22T07:30:00Z";
    json::atomicWriteJson(ProvenancePath, json::Value(Payload), 2);
  }
  return 0;
}

int runPrepareWorkRoot(const std::filesystem::path &WorkRoot) {
  const auto Root = normalizePath(WorkRoot);
  const auto QueueDir = Root / "afl_out" / "master" / "queue";
  std::filesystem::create_directories(QueueDir);

  int QueueLimit = 0;
  if (const auto RawLimit = parseNonNegativeEnvInt32("QUEUE_LIMIT");
      RawLimit.has_value()) {
    QueueLimit = *RawLimit;
  }
  const std::string ProducerQueueRaw =
      trimCopy(getEnvString("PRODUCER_QUEUE_DIR"));
  const std::string TranscriptSrcRaw =
      trimCopy(getEnvString("TRANSCRIPT_SOURCE_DIR"));
  const std::string ProvenanceRaw =
      trimCopy(getEnvString("PRODUCER_PROVENANCE_FILE"));

  std::vector<std::filesystem::path> SourceFiles;
  auto pickDir = [&](const std::string &Raw) -> std::optional<std::filesystem::path> {
    if (Raw.empty()) {
      return std::nullopt;
    }
    const auto Cand = normalizePath(Raw);
    return std::filesystem::is_directory(Cand)
               ? std::optional<std::filesystem::path>(Cand)
               : std::nullopt;
  };
  std::optional<std::filesystem::path> SrcDir = pickDir(ProducerQueueRaw);
  if (!SrcDir.has_value()) {
    SrcDir = pickDir(TranscriptSrcRaw);
  }
  if (SrcDir.has_value()) {
    for (const auto &Entry : std::filesystem::directory_iterator(*SrcDir)) {
      if (Entry.is_regular_file()) {
        SourceFiles.push_back(Entry.path());
      }
    }
    std::sort(SourceFiles.begin(), SourceFiles.end());
    if (QueueLimit > 0 && static_cast<size_t>(QueueLimit) < SourceFiles.size()) {
      SourceFiles.resize(static_cast<size_t>(QueueLimit));
    }
  }

  size_t Copied = 0;
  for (size_t I = 0; I < SourceFiles.size(); ++I) {
    char Prefix[64] = {};
    std::snprintf(Prefix, sizeof(Prefix), "id:%06zu,orig:", I + 1U);
    const auto Target =
        QueueDir / (std::string(Prefix) + SourceFiles[I].filename().string());
    std::filesystem::copy_file(
        SourceFiles[I], Target, std::filesystem::copy_options::overwrite_existing);
    ++Copied;
  }

  if (Copied == 0U) {
    TranscriptView Synth;
    const std::vector<uint8_t> Qname = {
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    auto appendBytes = [](std::vector<uint8_t> &Dst,
                          const std::vector<uint8_t> &Src) {
      Dst.insert(Dst.end(), Src.begin(), Src.end());
    };
    Synth.ClientQuery = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    appendBytes(Synth.ClientQuery, Qname);
    appendBytes(Synth.ClientQuery, {0x00, 0x01, 0x00, 0x01});

    std::vector<uint8_t> Resp = {0x56, 0x78, 0x81, 0x80, 0x00, 0x01,
                                 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    appendBytes(Resp, Qname);
    appendBytes(Resp, {0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01,
                       0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                       0x01, 0x02, 0x03, 0x04});
    Synth.ForgedResponses.push_back(std::move(Resp));

    Synth.PostCheckQuery = {0x9a, 0xbc, 0x01, 0x00, 0x00, 0x01,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    appendBytes(Synth.PostCheckQuery, Qname);
    appendBytes(Synth.PostCheckQuery, {0x00, 0x01, 0x00, 0x01});

    const auto Wire = serializeTranscript(Synth);
    const auto Target = QueueDir / "id:000001,orig:matrix-seed";
    std::ofstream Out(Target, std::ios::binary);
    Out.write(reinterpret_cast<const char *>(Wire.data()),
              static_cast<std::streamsize>(Wire.size()));
    Copied = 1U;
  }

  if (!ProvenanceRaw.empty() && std::filesystem::is_regular_file(ProvenanceRaw)) {
    std::filesystem::copy_file(
        ProvenanceRaw, Root / "producer_seed_provenance.json",
        std::filesystem::copy_options::overwrite_existing);
  } else {
    json::Value::Object Payload;
    Payload["cold_start"] = false;
    Payload["seed_source_dir"] = QueueDir.string();
    Payload["seed_materialization_method"] = "reused_filtered_corpus";
    Payload["seed_snapshot_id"] =
        "matrixseed000000000000000000000000000000000000";
    Payload["regen_seeds"] = false;
    Payload["refilter_queries"] = false;
    Payload["stable_input_dir"] = QueueDir.string();
    Payload["transcript_format_version"] = static_cast<std::int64_t>(2);
    Payload["transcript_max_responses"] = static_cast<std::int64_t>(16);
    Payload["response_preserve"] = static_cast<std::int64_t>(20);
    Payload["recorded_at"] = "2026-05-25T00:00:00Z";
    json::atomicWriteJson(Root / "producer_seed_provenance.json",
                          json::Value(Payload), 2);
  }

  std::cout << Copied << '\n';
  return 0;
}

int runProducerManifestValidateSeed(const std::string &Seed) {
  if (Seed.empty()) {
    return 0;
  }
  if (!parseStrictProducerRandomSeed(Seed).has_value()) {
    std::cerr << "PRODUCER_RANDOM_SEED 必须是 0..9223372036854775807 的十进制整数\n";
    return 2;
  }
  return 0;
}

int runProducerManifestInitIdentity(const std::string &Seed) {
  std::string EffectiveSeed = Seed;
  if (!EffectiveSeed.empty()) {
    if (!parseStrictProducerRandomSeed(EffectiveSeed).has_value()) {
      std::cerr << "PRODUCER_RANDOM_SEED 必须是 0..9223372036854775807 的十进制整数\n";
      return 2;
    }
  } else {
    std::random_device Rd;
    std::uniform_int_distribution<std::int32_t> Dist(1, 0x7FFFFFFF);
    EffectiveSeed = std::to_string(Dist(Rd));
  }
  std::cout << generateUuid4Hex32() << ' ' << EffectiveSeed << '\n';
  return 0;
}

struct WorkerTimeSample {
  bool Measured = false;
  double UserSec = 0.0;
  double SysSec = 0.0;
  double WallSec = 0.0;
};

WorkerTimeSample parseGnuTimeFile(const std::filesystem::path &TimeFile) {
  WorkerTimeSample Sample;
  if (TimeFile.empty() || !std::filesystem::is_regular_file(TimeFile)) {
    return Sample;
  }
  std::ifstream In(TimeFile);
  if (!In) {
    return Sample;
  }
  std::string Line;
  while (std::getline(In, Line)) {
    const std::string Trimmed = trimCopy(Line);
    if (Trimmed.empty()) {
      continue;
    }
    std::istringstream Iss(Trimmed);
    double U = 0.0;
    double S = 0.0;
    double E = 0.0;
    std::string Extra;
    if ((Iss >> U >> S >> E) && !(Iss >> Extra) &&
        std::isfinite(U) && std::isfinite(S) && std::isfinite(E) &&
        U >= 0.0 && S >= 0.0 && E >= 0.0) {
      Sample.Measured = true;
      Sample.UserSec = U;
      Sample.SysSec = S;
      Sample.WallSec = E;
    }
  }
  return Sample;
}

json::Value::Object workerTimeToJson(const WorkerTimeSample &Sample) {
  json::Value::Object Obj;
  Obj["measured"] = Sample.Measured;
  if (Sample.Measured) {
    Obj["user_sec"] = Sample.UserSec;
    Obj["sys_sec"] = Sample.SysSec;
    Obj["cpu_sec"] = Sample.UserSec + Sample.SysSec;
    Obj["wall_sec"] = Sample.WallSec;
  } else {
    Obj["user_sec"] = json::Value(nullptr);
    Obj["sys_sec"] = json::Value(nullptr);
    Obj["cpu_sec"] = json::Value(nullptr);
    Obj["wall_sec"] = json::Value(nullptr);
  }
  return Obj;
}

std::optional<double> computeWallSecFromStartFile(
    const std::filesystem::path &StartNsFile) {
  if (StartNsFile.empty() || !std::filesystem::is_regular_file(StartNsFile)) {
    return std::nullopt;
  }
  std::ifstream In(StartNsFile);
  std::string Raw;
  if (!In || !(In >> Raw)) {
    return std::nullopt;
  }
  try {
    size_t Pos = 0;
    const long long StartNs = std::stoll(Raw, &Pos, 10);
    if (Pos != Raw.size() || StartNs <= 0) {
      return std::nullopt;
    }
    const auto NowNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    if (NowNs < StartNs) {
      return 0.0;
    }
    return static_cast<double>(NowNs - StartNs) / 1e9;
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

int runProducerManifestWriteFromEnv() {
  const std::string OutRaw = getEnvString("EXECUTION_MANIFEST_OUT");
  const std::string WorkDirRaw = getEnvString("EXECUTION_MANIFEST_WORK_DIR");
  const std::string QueueDirRaw = getEnvString("EXECUTION_MANIFEST_QUEUE_DIR");
  const std::string Status = getEnvString("EXECUTION_MANIFEST_STATUS");
  if (OutRaw.empty() || WorkDirRaw.empty() || Status.empty()) {
    throw MatrixRunnerError(
        "缺少 EXECUTION_MANIFEST_OUT / WORK_DIR / STATUS 环境变量");
  }

  const auto OutputPath = normalizePath(OutRaw);
  const auto WorkDir = normalizePath(WorkDirRaw);
  const auto QueueDir = std::filesystem::path(QueueDirRaw);
  const auto ExitCode = parseEnvInt("EXECUTION_MANIFEST_EXIT_CODE");

  json::Value::Object Existing;
  if (std::filesystem::is_regular_file(OutputPath)) {
    try {
      Existing = json::loadRequiredJsonObject(OutputPath);
    } catch (const std::exception &) {
      Existing.clear();
    }
  }

  json::Value::Object NewToggles;
  NewToggles["ENABLE_DST1_MUTATOR"] =
      getEnvString("EXECUTION_MANIFEST_ENABLE_DST1_MUTATOR");
  NewToggles["ENABLE_CACHE_DELTA"] =
      getEnvString("EXECUTION_MANIFEST_ENABLE_CACHE_DELTA");
  NewToggles["ENABLE_TRIAGE"] = getEnvString("EXECUTION_MANIFEST_ENABLE_TRIAGE");
  NewToggles["ENABLE_SYMCC"] = getEnvString("EXECUTION_MANIFEST_ENABLE_SYMCC");

  json::Value::Object Toggles = NewToggles;
  if (Status != "running") {
    if (const auto *OldToggles = extractObjectField(Existing, "toggles")) {
      Toggles = *OldToggles;
    }
  }

  json::Value RunIdVal = json::Value(nullptr);
  json::Value RandomSeedVal = json::Value(nullptr);
  if (Status == "running") {
    const std::string RunId = trimCopy(getEnvString("EXECUTION_MANIFEST_RUN_ID"));
    RunIdVal = json::Value(RunId);
    const std::string SeedRaw =
        trimCopy(getEnvString("EXECUTION_MANIFEST_RANDOM_SEED"));
    if (!SeedRaw.empty()) {
      const auto ParsedSeed = parseStrictProducerRandomSeed(SeedRaw);
      if (!ParsedSeed.has_value()) {
        throw MatrixRunnerError(
            "EXECUTION_MANIFEST_RANDOM_SEED 必须是 0..9223372036854775807 "
            "的十进制整数");
      }
      RandomSeedVal = json::Value(*ParsedSeed);
    }
  } else {
    if (const auto *Item = json::findField(Existing, "producer_run_id")) {
      RunIdVal = *Item;
    }
    if (const auto *Item = json::findField(Existing, "random_seed")) {
      RandomSeedVal = *Item;
    }
  }

  std::string VariantName;
  if (Status != "running") {
    if (const auto ExistingVar = json::getNonEmptyString(
            json::findField(Existing, "variant_name"));
        ExistingVar.has_value()) {
      VariantName = *ExistingVar;
    }
  }
  if (VariantName.empty()) {
    const std::string ConfiguredVar =
        trimCopy(getEnvString("EXECUTION_MANIFEST_VARIANT"));
    if (!ConfiguredVar.empty()) {
      VariantName = ConfiguredVar;
    } else {
      const std::string A =
          json::getNonEmptyString(json::findField(Toggles, "ENABLE_DST1_MUTATOR"))
              .value_or("");
      const std::string B =
          json::getNonEmptyString(json::findField(Toggles, "ENABLE_CACHE_DELTA"))
              .value_or("");
      const std::string C =
          json::getNonEmptyString(json::findField(Toggles, "ENABLE_TRIAGE"))
              .value_or("");
      const std::string D =
          json::getNonEmptyString(json::findField(Toggles, "ENABLE_SYMCC"))
              .value_or("");
      if (A == "1" && B == "1" && C == "1" && D == "1") {
        VariantName = "full_stack";
      } else if (A == "1" && B == "1" && C == "1" && D == "0") {
        VariantName = "afl_only";
      } else if (A == "0" && B == "1" && C == "1" && D == "1") {
        VariantName = "no_mutator";
      } else if (A == "1" && B == "0" && C == "1" && D == "1") {
        VariantName = "no_cache_delta";
      } else {
        VariantName = "custom";
      }
    }
  }

  std::optional<std::int64_t> RepeatIndex;
  if (Status != "running") {
    RepeatIndex = json::getStrictInt64(json::findField(Existing, "repeat_index"));
  }
  if (!RepeatIndex.has_value()) {
    RepeatIndex = parseEnvInt("EXECUTION_MANIFEST_REPEAT_INDEX");
  }
  if (!RepeatIndex.has_value()) {
    const std::string WorkName = WorkDir.filename().string();
    if (WorkName.rfind("run-", 0) == 0 && WorkName.size() > 4U &&
        std::all_of(WorkName.begin() + 4, WorkName.end(), ::isdigit)) {
      RepeatIndex = std::stoll(WorkName.substr(4));
    } else {
      RepeatIndex = 1;
    }
  }

  const std::string StartedAt =
      json::getNonEmptyString(json::findField(Existing, "started_at"))
          .value_or(utcTimestampNow());
  json::Value ExecModeVal = json::Value(nullptr);
  if (Status == "running") {
    ExecModeVal = json::Value("independent_producer_generation");
  } else if (const auto *OldMode = json::findField(Existing, "execution_mode")) {
    ExecModeVal = *OldMode;
  }

  const auto *ExistingComps = extractObjectField(Existing, "components");
  const auto buildComponent =
      [&](const std::string &CompName, bool DefaultEnabled,
          const char *StartedEnv, const char *PidEnv, const char *CommandEnv) {
        const json::Value::Object EmptyObj;
        const json::Value::Object *PrevComp =
            ExistingComps ? extractObjectField(*ExistingComps, CompName)
                          : nullptr;
        const json::Value::Object &Prev =
            PrevComp != nullptr ? *PrevComp : EmptyObj;

        bool Enabled = DefaultEnabled;
        std::optional<std::string> Command = std::nullopt;
        {
          const std::string RawCmd = getEnvString(CommandEnv);
          if (!RawCmd.empty()) {
            Command = RawCmd;
          }
        }
        if (Status != "running" && PrevComp != nullptr) {
          Enabled = json::getStrictBool(json::findField(Prev, "enabled"))
                        .value_or(DefaultEnabled);
          Command =
              json::getNonEmptyString(json::findField(Prev, "command_summary"));
        }

        const std::string StartedStr = trimCopy(getEnvString(StartedEnv));
        bool Started =
            StartedStr.empty()
                ? json::getStrictBool(json::findField(Prev, "started"))
                      .value_or(false)
                : (StartedStr == "1");

        std::optional<std::int64_t> Pid = parseEnvInt(PidEnv);
        if (!Pid.has_value()) {
          Pid = json::getStrictInt64(json::findField(Prev, "pid"));
        }

        if (!Enabled) {
          Started = false;
          Pid = std::nullopt;
        }

        json::Value::Object CompObj;
        CompObj["enabled"] = Enabled;
        CompObj["started"] = Started;
        CompObj["pid"] =
            Pid.has_value() ? json::Value(*Pid) : json::Value(nullptr);
        CompObj["exit_status"] = json::Value(nullptr);
        CompObj["command_summary"] =
            (Enabled && Command.has_value() && !Command->empty())
                ? json::Value(*Command)
                : json::Value(nullptr);
        return CompObj;
      };

  const auto Snapshot = computeQueueSnapshotDigestV2(QueueDir);
  json::Value::Object SnapshotJson;
  SnapshotJson["path"] = Snapshot.Path.string();
  SnapshotJson["snapshot_id"] = Snapshot.SnapshotId;
  SnapshotJson["algorithm"] = Snapshot.Algorithm;
  SnapshotJson["file_count"] = Snapshot.FileCount;
  SnapshotJson["size_bytes"] = Snapshot.SizeBytes;
  SnapshotJson["sha256"] = Snapshot.SnapshotId;

  json::Value::Object ComponentsJson;
  ComponentsJson["afl_master"] = buildComponent(
      "afl_master", true, "EXECUTION_MANIFEST_MASTER_STARTED",
      "EXECUTION_MANIFEST_MASTER_PID", "EXECUTION_MANIFEST_MASTER_COMMAND");
  ComponentsJson["afl_secondary"] = buildComponent(
      "afl_secondary", getEnvString("EXECUTION_MANIFEST_ENABLE_SECONDARY") == "1",
      "EXECUTION_MANIFEST_SECONDARY_STARTED", "EXECUTION_MANIFEST_SECONDARY_PID",
      "EXECUTION_MANIFEST_SECONDARY_COMMAND");
  ComponentsJson["symcc"] = buildComponent(
      "symcc", getEnvString("EXECUTION_MANIFEST_ENABLE_SYMCC") == "1",
      "EXECUTION_MANIFEST_SYMCC_STARTED", "EXECUTION_MANIFEST_SYMCC_PID",
      "EXECUTION_MANIFEST_SYMCC_COMMAND");

  json::Value::Object NewVariantSwitches;
  NewVariantSwitches["ENABLE_DST1_MUTATOR"] =
      getEnvString("EXECUTION_MANIFEST_ENABLE_DST1_MUTATOR");
  NewVariantSwitches["ENABLE_SECONDARY"] =
      getEnvString("EXECUTION_MANIFEST_ENABLE_SECONDARY");
  NewVariantSwitches["ENABLE_SYMCC"] =
      getEnvString("EXECUTION_MANIFEST_ENABLE_SYMCC");
  NewVariantSwitches["SYMCC_SELECTIVE_MODE"] =
      getEnvString("EXECUTION_MANIFEST_SYMCC_SELECTIVE_MODE");
  NewVariantSwitches["SYMCC_SOLVER_TIMEOUT_MS"] =
      getEnvString("EXECUTION_MANIFEST_SYMCC_SOLVER_TIMEOUT_MS");
  NewVariantSwitches["SYMCC_SYMBOLIC_RANGES"] =
      getEnvString("EXECUTION_MANIFEST_SYMCC_SYMBOLIC_RANGES");
  NewVariantSwitches["REPLY_TIMEOUT_MS"] =
      getEnvString("EXECUTION_MANIFEST_REPLY_TIMEOUT_MS");
  NewVariantSwitches["SYMCC_REPLY_TIMEOUT_MS"] =
      getEnvString("EXECUTION_MANIFEST_SYMCC_REPLY_TIMEOUT_MS");
  NewVariantSwitches["HELPER_FOREIGN_SYNC_ONLY"] =
      getEnvString("EXECUTION_MANIFEST_FOREIGN_SYNC_ONLY");

  json::Value::Object VariantSwitches = NewVariantSwitches;
  if (Status != "running") {
    if (const auto *OldSwitches =
            extractObjectField(Existing, "variant_switches")) {
      VariantSwitches = *OldSwitches;
    }
  }

  const auto resolveTimePath = [&](const char *EnvName,
                                   const char *DefaultFileName) {
    const std::string Raw = trimCopy(getEnvString(EnvName));
    if (!Raw.empty()) {
      return std::filesystem::path(Raw);
    }
    return WorkDir / "pids" / DefaultFileName;
  };
  const WorkerTimeSample MasterTime = parseGnuTimeFile(
      resolveTimePath("EXECUTION_MANIFEST_MASTER_TIME_FILE", "afl_master.time"));
  const WorkerTimeSample SecondaryTime = parseGnuTimeFile(resolveTimePath(
      "EXECUTION_MANIFEST_SECONDARY_TIME_FILE", "afl_secondary.time"));
  const WorkerTimeSample HelperTime = parseGnuTimeFile(
      resolveTimePath("EXECUTION_MANIFEST_SYMCC_TIME_FILE", "helper.time"));

  const bool AnyCpuMeasured =
      MasterTime.Measured || SecondaryTime.Measured || HelperTime.Measured;
  double TotalCpuSec = 0.0;
  double MaxWorkerWallSec = 0.0;
  for (const auto *Sample : {&MasterTime, &SecondaryTime, &HelperTime}) {
    if (Sample->Measured) {
      TotalCpuSec += (Sample->UserSec + Sample->SysSec);
      MaxWorkerWallSec = std::max(MaxWorkerWallSec, Sample->WallSec);
    }
  }
  const auto WallFromStart = computeWallSecFromStartFile(resolveTimePath(
      "EXECUTION_MANIFEST_WALL_START_NS_FILE", "run_wall_start_ns"));

  json::Value::Object CpuComponentsJson;
  CpuComponentsJson["afl_master"] = workerTimeToJson(MasterTime);
  CpuComponentsJson["afl_secondary"] = workerTimeToJson(SecondaryTime);
  CpuComponentsJson["symcc_helper"] = workerTimeToJson(HelperTime);

  json::Value::Object CpuAccountingJson;
  if (Status == "running") {
    CpuAccountingJson["wall_sec"] = json::Value(nullptr);
    CpuAccountingJson["total_measured_cpu_sec"] = json::Value(nullptr);
  } else {
    if (WallFromStart.has_value()) {
      CpuAccountingJson["wall_sec"] = *WallFromStart;
    } else if (AnyCpuMeasured) {
      CpuAccountingJson["wall_sec"] = MaxWorkerWallSec;
    } else {
      CpuAccountingJson["wall_sec"] = json::Value(nullptr);
    }
    CpuAccountingJson["total_measured_cpu_sec"] =
        AnyCpuMeasured ? json::Value(TotalCpuSec) : json::Value(nullptr);
  }
  CpuAccountingJson["components"] = std::move(CpuComponentsJson);

  json::Value::Object Payload;
  Payload["contract_name"] = kProducerExecContractName;
  Payload["contract_version"] = static_cast<std::int64_t>(kContractVersion);
  Payload["execution_mode"] = std::move(ExecModeVal);
  Payload["status"] = Status;
  Payload["exit_code"] =
      ExitCode.has_value() ? json::Value(*ExitCode) : json::Value(nullptr);
  Payload["producer_run_id"] = std::move(RunIdVal);
  Payload["random_seed"] = std::move(RandomSeedVal);
  Payload["variant_name"] = VariantName;
  Payload["repeat_index"] = *RepeatIndex;
  Payload["producer_profile"] = getEnvString("EXECUTION_MANIFEST_PROFILE");
  Payload["run_dir"] = WorkDir.string();
  Payload["started_at"] = StartedAt;
  Payload["finished_at"] =
      Status == "running" ? json::Value(nullptr) : json::Value(utcTimestampNow());
  Payload["toggles"] = std::move(Toggles);
  Payload["variant_switches"] = std::move(VariantSwitches);
  Payload["cpu_accounting"] = std::move(CpuAccountingJson);
  Payload["queue_snapshot"] = std::move(SnapshotJson);
  Payload["components"] = std::move(ComponentsJson);

  json::atomicWriteJson(OutputPath, json::Value(Payload), 2);
  return 0;
}

int runProducerManifestCheckRunning(const std::filesystem::path &ManifestPath) {
  if (!std::filesystem::is_regular_file(ManifestPath)) {
    return 1;
  }
  try {
    const auto Obj = json::loadRequiredJsonObject(ManifestPath);
    const auto Status = json::getNonEmptyString(json::findField(Obj, "status"));
    const auto Mode =
        json::getNonEmptyString(json::findField(Obj, "execution_mode"));
    return (Status == "running" && Mode == "independent_producer_generation")
               ? 0
               : 1;
  } catch (const std::exception &) {
    return 1;
  }
}

int runProducerManifestSeedProvenanceWriteFromEnv() {
  const std::string OutRaw = getEnvString("SEED_PROVENANCE_OUT");
  if (OutRaw.empty()) {
    throw MatrixRunnerError("缺少 SEED_PROVENANCE_OUT 环境变量");
  }
  const auto optResolvedPath =
      [](const char *EnvName) -> std::optional<std::filesystem::path> {
    const std::string Val = trimCopy(getEnvString(EnvName));
    if (Val.empty()) {
      return std::nullopt;
    }
    return normalizePath(Val);
  };

  const auto SourceDir = optResolvedPath("SEED_PROVENANCE_SOURCE_DIR");
  const auto StableInputDir =
      optResolvedPath("SEED_PROVENANCE_STABLE_INPUT_DIR");
  const std::string Method = trimCopy(getEnvString("SEED_PROVENANCE_METHOD"));
  const auto TfmtVer = parseEnvInt("SEED_PROVENANCE_TRANSCRIPT_FORMAT_VERSION");
  const auto TmaxResp = parseEnvInt("SEED_PROVENANCE_TRANSCRIPT_MAX_RESPONSES");
  const auto RespPres = parseEnvInt("SEED_PROVENANCE_RESPONSE_PRESERVE");

  bool HasSnap = false;
  const std::string SnapId = sha1SnapshotDirOrNull(StableInputDir, HasSnap);

  json::Value::Object Payload;
  Payload["cold_start"] = getEnvString("SEED_PROVENANCE_COLD_START") == "1";
  Payload["seed_source_dir"] =
      SourceDir.has_value() ? json::Value(SourceDir->string())
                            : json::Value(nullptr);
  Payload["seed_materialization_method"] =
      Method.empty() ? json::Value(nullptr) : json::Value(Method);
  Payload["seed_snapshot_id"] =
      HasSnap ? json::Value(SnapId) : json::Value(nullptr);
  Payload["regen_seeds"] = getEnvString("SEED_PROVENANCE_REGEN_SEEDS") == "1";
  Payload["refilter_queries"] =
      getEnvString("SEED_PROVENANCE_REFILTER_QUERIES") == "1";
  Payload["stable_input_dir"] =
      StableInputDir.has_value() ? json::Value(StableInputDir->string())
                                 : json::Value(nullptr);
  Payload["transcript_format_version"] =
      TfmtVer.has_value() ? json::Value(*TfmtVer) : json::Value(nullptr);
  Payload["transcript_max_responses"] =
      TmaxResp.has_value() ? json::Value(*TmaxResp) : json::Value(nullptr);
  Payload["response_preserve"] =
      RespPres.has_value() ? json::Value(*RespPres) : json::Value(nullptr);
  Payload["recorded_at"] = utcTimestampNow();
  json::atomicWriteJson(normalizePath(OutRaw), json::Value(Payload), 2);
  return 0;
}

int runProducerManifestSeedProvenanceShow(
    const std::filesystem::path &FilePath) {
  const auto Obj = json::loadRequiredJsonObject(normalizePath(FilePath));
  const auto strOrUnset = [&](const char *Key) -> std::string {
    const auto Val = json::getNonEmptyString(json::findField(Obj, Key));
    return Val.has_value() ? *Val : "<unset>";
  };
  const auto pyBoolOrNone = [&](const char *Key) -> std::string {
    const auto *Item = json::findField(Obj, Key);
    if (Item == nullptr ||
        std::holds_alternative<std::nullptr_t>(Item->storage())) {
      return "None";
    }
    if (const auto *B = std::get_if<bool>(&Item->storage())) {
      return *B ? "True" : "False";
    }
    return "None";
  };
  const auto pyIntOrNone = [&](const char *Key) -> std::string {
    const auto *Item = json::findField(Obj, Key);
    if (Item == nullptr ||
        std::holds_alternative<std::nullptr_t>(Item->storage())) {
      return "None";
    }
    if (const auto Int = json::getStrictInt64(Item); Int.has_value()) {
      return std::to_string(*Int);
    }
    return "None";
  };

  auto print14 = [](const char *Label, const std::string &Val) {
    char Buf[64] = {};
    std::snprintf(Buf, sizeof(Buf), "  %-14s ", Label);
    std::cout << Buf << Val << '\n';
  };
  auto print28 = [](const char *Label, const std::string &Val) {
    char Buf[64] = {};
    std::snprintf(Buf, sizeof(Buf), "  %-28s ", Label);
    std::cout << Buf << Val << '\n';
  };

  print14("status", "ready");
  print14("method", strOrUnset("seed_materialization_method"));
  print14("cold_start", pyBoolOrNone("cold_start"));
  print14("seed_source", strOrUnset("seed_source_dir"));
  print14("stable_input", strOrUnset("stable_input_dir"));
  print14("snapshot_id", strOrUnset("seed_snapshot_id"));
  print28("transcript_format_version", pyIntOrNone("transcript_format_version"));
  print28("transcript_max_responses", pyIntOrNone("transcript_max_responses"));
  print28("response_preserve", pyIntOrNone("response_preserve"));
  return 0;
}

int runLiveSeedSync(const std::filesystem::path &ManifestPath,
                    const std::filesystem::path &SourceQueue,
                    const std::filesystem::path &SourceProvenance,
                    const std::filesystem::path &TargetQueue,
                    const std::filesystem::path &TargetProvenance) {
  const auto SrcQueue = normalizePath(SourceQueue);
  const auto SrcProv = normalizePath(SourceProvenance);
  const auto DstQueue = normalizePath(TargetQueue);
  const auto DstProv = normalizePath(TargetProvenance);
  const auto Manifest = normalizePath(ManifestPath);

  std::filesystem::create_directories(DstQueue);
  if (!DstProv.parent_path().empty()) {
    std::filesystem::create_directories(DstProv.parent_path());
  }

  std::int64_t Copied = 0;
  if (std::filesystem::is_directory(SrcQueue)) {
    std::vector<std::filesystem::path> SrcFiles;
    for (const auto &Entry : std::filesystem::directory_iterator(SrcQueue)) {
      if (Entry.is_regular_file() &&
          !endsWith(Entry.path().filename().string(), ".tmp")) {
        SrcFiles.push_back(Entry.path());
      }
    }
    std::sort(SrcFiles.begin(), SrcFiles.end());
    for (const auto &SrcFile : SrcFiles) {
      const auto DstFile = DstQueue / SrcFile.filename();
      if (std::filesystem::exists(DstFile)) {
        continue;
      }
      const auto TmpFile =
          DstQueue / (SrcFile.filename().string() + ".tmp");
      std::error_code CopyErr;
      if (!std::filesystem::copy_file(
              SrcFile, TmpFile,
              std::filesystem::copy_options::overwrite_existing, CopyErr) ||
          CopyErr) {
        continue;
      }
      std::error_code RenErr;
      std::filesystem::rename(TmpFile, DstFile, RenErr);
      if (!RenErr) {
        ++Copied;
      }
    }
  }

  if (std::filesystem::is_regular_file(SrcProv)) {
    const auto TmpProv =
        DstProv.parent_path() / (DstProv.filename().string() + ".tmp");
    std::filesystem::copy_file(
        SrcProv, TmpProv, std::filesystem::copy_options::overwrite_existing);
    std::filesystem::rename(TmpProv, DstProv);
  }

  Sha1Hasher Hasher;
  json::Value::Array FilesJson;
  std::vector<std::filesystem::path> DstFiles;
  for (const auto &Entry : std::filesystem::directory_iterator(DstQueue)) {
    if (Entry.is_regular_file()) {
      DstFiles.push_back(Entry.path());
    }
  }
  std::sort(DstFiles.begin(), DstFiles.end());
  for (const auto &File : DstFiles) {
    const auto Data = readBinaryFile(File);
    const std::string Name = File.filename().string();
    Hasher.update(Name);
    Hasher.update(std::string_view("\0", 1));
    Hasher.update(std::to_string(Data.size()));
    Hasher.update(std::string_view("\0", 1));
    Hasher.update(sha1Hex(Data));
    Hasher.update(std::string_view("\0", 1));

    json::Value::Object FObj;
    FObj["name"] = Name;
    FObj["size"] = static_cast<std::int64_t>(Data.size());
    FilesJson.emplace_back(std::move(FObj));
  }

  json::Value::Object Payload;
  Payload["source_queue_dir"] = SrcQueue.string();
  Payload["source_provenance_file"] = SrcProv.string();
  Payload["target_queue_dir"] = DstQueue.string();
  Payload["target_provenance_file"] = DstProv.string();
  Payload["live_seed_batch_id"] =
      FilesJson.empty() ? json::Value(nullptr) : json::Value(Hasher.finalHex());
  Payload["file_count"] = static_cast<std::int64_t>(FilesJson.size());
  Payload["copied_count"] = Copied;
  Payload["files"] = std::move(FilesJson);
  Payload["recorded_at"] = utcTimestampNow();
  json::atomicWriteJson(Manifest, json::Value(Payload), 2);
  return 0;
}

int runFrontierSync(const std::filesystem::path &FeedbackRoot,
                    const std::filesystem::path &TextManifest,
                    const std::filesystem::path &JsonManifest,
                    const std::filesystem::path &ProducerRoot, bool InitOnly) {
  const auto ResolvedProducer = normalizePath(ProducerRoot);
  const auto ResolvedJson = normalizePath(JsonManifest);
  const auto ResolvedText = normalizePath(TextManifest);
  const auto ResolvedFeedback = normalizePath(FeedbackRoot);

  if (InitOnly) {
    if (!std::filesystem::is_regular_file(ResolvedJson)) {
      json::Value::Object Empty;
      Empty["contract_name"] = "semantic_frontier_manifest";
      Empty["contract_version"] = static_cast<std::int64_t>(1);
      Empty["generated_at"] = utcTimestampNow();
      Empty["root"] = ResolvedProducer.string();
      Empty["entries"] = json::Value::Array{};
      json::atomicWriteJson(ResolvedJson, json::Value(Empty), 2);
    }
    return 0;
  }

  const auto ProducerQueue = ResolvedProducer / "afl_out" / "master" / "queue";
  auto producerQueueEquivalent =
      [&](const std::filesystem::path &Sample) -> std::filesystem::path {
    const std::string Name = Sample.filename().string();
    std::vector<std::string> Candidates = {Name};
    const size_t Pos = Name.find(",orig:");
    if (Pos != std::string::npos) {
      const std::string Tail = Name.substr(Pos + 6U);
      if (!Tail.empty() && Tail != Name) {
        Candidates.push_back(Tail);
      }
    }
    for (const auto &CandName : Candidates) {
      const auto CandPath = ProducerQueue / CandName;
      std::error_code Error;
      if (!std::filesystem::is_regular_file(CandPath, Error) || Error) {
        continue;
      }
      const auto CandNorm = normalizePath(CandPath);
      if (CandNorm == Sample) {
        return CandNorm;
      }
      try {
        if (readBinaryFile(CandPath) == readBinaryFile(Sample)) {
          return CandNorm;
        }
      } catch (const std::exception &) {
        continue;
      }
    }
    return Sample;
  };

  struct FrontierEntry {
    std::string SamplePath;
    std::string SampleId;
    std::string AnalysisState;
    std::string SemanticOutcome;
    bool OracleAuditCandidate = false;
    bool NeedsManualReview = false;
    int PriorityTier = 0;
    std::string SourceManifest;
  };
  std::map<std::string, FrontierEntry> EntriesByPath;

  if (std::filesystem::is_directory(ResolvedFeedback)) {
    std::vector<std::filesystem::path> ManifestPaths;
    for (const auto &Entry :
         std::filesystem::recursive_directory_iterator(ResolvedFeedback)) {
      if (Entry.is_regular_file() &&
          Entry.path().filename() == "semantic_frontier_manifest.json") {
        ManifestPaths.push_back(Entry.path());
      }
    }
    std::sort(ManifestPaths.begin(), ManifestPaths.end());

    for (const auto &ManifestPath : ManifestPaths) {
      json::Value::Object Doc;
      try {
        Doc = json::loadRequiredJsonObject(ManifestPath);
      } catch (const std::exception &) {
        continue;
      }
      const auto *RawEntriesVal = json::findField(Doc, "entries");
      const auto *RawEntries =
          RawEntriesVal
              ? std::get_if<json::Value::Array>(&RawEntriesVal->storage())
              : nullptr;
      if (RawEntries == nullptr) {
        continue;
      }

      for (const auto &RawItem : *RawEntries) {
        const auto *EntryObj =
            std::get_if<json::Value::Object>(&RawItem.storage());
        if (EntryObj == nullptr) {
          continue;
        }
        const auto RawPathOpt = json::getNonEmptyString(
            json::findField(*EntryObj, "sample_path"));
        if (!RawPathOpt.has_value() || trimCopy(*RawPathOpt).empty()) {
          continue;
        }
        const auto ResolvedSample = normalizePath(*RawPathOpt);
        std::error_code FileErr;
        if (!std::filesystem::is_regular_file(ResolvedSample, FileErr) ||
            FileErr) {
          continue;
        }
        const auto TierOpt =
            json::getStrictInt64(json::findField(*EntryObj, "priority_tier"));
        if (!TierOpt.has_value()) {
          continue;
        }
        const int ClampedTier =
            static_cast<int>(std::max<std::int64_t>(0, std::min<std::int64_t>(*TierOpt, 3)));
        if (ClampedTier <= 0) {
          continue;
        }
        const auto MappedSample = producerQueueEquivalent(ResolvedSample);

        FrontierEntry Normalized;
        Normalized.SamplePath = MappedSample.string();
        Normalized.SampleId =
            json::getNonEmptyString(json::findField(*EntryObj, "sample_id"))
                .value_or(MappedSample.filename().string());
        Normalized.AnalysisState =
            json::getNonEmptyString(json::findField(*EntryObj, "analysis_state"))
                .value_or("unknown");
        Normalized.SemanticOutcome =
            json::getNonEmptyString(json::findField(*EntryObj, "semantic_outcome"))
                .value_or("unknown");
        Normalized.OracleAuditCandidate =
            json::getStrictBool(
                json::findField(*EntryObj, "oracle_audit_candidate"))
                .value_or(false);
        Normalized.NeedsManualReview =
            json::getStrictBool(
                json::findField(*EntryObj, "needs_manual_review"))
                .value_or(false);
        Normalized.PriorityTier = ClampedTier;
        Normalized.SourceManifest = normalizePath(ManifestPath).string();

        const auto It = EntriesByPath.find(Normalized.SamplePath);
        if (It == EntriesByPath.end() ||
            Normalized.PriorityTier > It->second.PriorityTier) {
          EntriesByPath[Normalized.SamplePath] = std::move(Normalized);
        }
      }
    }
  }

  std::vector<FrontierEntry> SortedEntries;
  SortedEntries.reserve(EntriesByPath.size());
  for (auto &[Path, Entry] : EntriesByPath) {
    (void)Path;
    SortedEntries.push_back(std::move(Entry));
  }
  std::sort(SortedEntries.begin(), SortedEntries.end(),
            [](const FrontierEntry &A, const FrontierEntry &B) {
              if (A.PriorityTier != B.PriorityTier) {
                return A.PriorityTier > B.PriorityTier;
              }
              if (A.SemanticOutcome != B.SemanticOutcome) {
                return A.SemanticOutcome < B.SemanticOutcome;
              }
              return A.SamplePath < B.SamplePath;
            });

  std::ostringstream TextOut;
  json::Value::Array JsonEntries;
  for (const auto &Entry : SortedEntries) {
    TextOut << Entry.SamplePath << '\n';
    json::Value::Object Obj;
    Obj["sample_path"] = Entry.SamplePath;
    Obj["sample_id"] = Entry.SampleId;
    Obj["analysis_state"] = Entry.AnalysisState;
    Obj["semantic_outcome"] = Entry.SemanticOutcome;
    Obj["oracle_audit_candidate"] = Entry.OracleAuditCandidate;
    Obj["needs_manual_review"] = Entry.NeedsManualReview;
    Obj["priority_tier"] = static_cast<std::int64_t>(Entry.PriorityTier);
    Obj["source_manifest"] = Entry.SourceManifest;
    JsonEntries.emplace_back(std::move(Obj));
  }
  json::atomicWriteText(ResolvedText, TextOut.str());

  json::Value::Object Payload;
  Payload["contract_name"] = "semantic_frontier_manifest";
  Payload["contract_version"] = static_cast<std::int64_t>(1);
  Payload["generated_at"] = utcTimestampNow();
  Payload["root"] = ResolvedProducer.string();
  Payload["feedback_result_root"] = ResolvedFeedback.string();
  Payload["entries"] = std::move(JsonEntries);
  json::atomicWriteJson(ResolvedJson, json::Value(Payload), 2);
  std::cout << "entries=" << SortedEntries.size() << '\n';
  return 0;
}

} // namespace dnslab
