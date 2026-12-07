#include "dnslab_core/target_ops.hpp"

#include "dnslab_core/concrete_adapters.hpp"
#include "dnslab_core/experiment_config.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/replay_failure.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <unistd.h>

namespace dnslab {

namespace {

constexpr int kExitUsage = 2;
constexpr int kExitDependency = 3;
constexpr int kExitSubprocess = 4;

std::string toLowerTrimmed(std::string_view Input) {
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
  std::string Output;
  Output.reserve(End - Start);
  for (size_t Index = Start; Index < End; ++Index) {
    Output.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(Input[Index]))));
  }
  return Output;
}

std::filesystem::path resolvePathEnv(const char *Name,
                                     const std::filesystem::path &Fallback) {
  if (const char *Value = std::getenv(Name);
      Value != nullptr && *Value != '\0') {
    return normalizeFsPath(Value);
  }
  return normalizeFsPath(Fallback);
}

std::vector<std::uint8_t>
readBinaryFile(const std::filesystem::path &InputPath) {
  std::ifstream Input(InputPath, std::ios::binary);
  if (!Input) {
    throw TargetOpsError("无法读取文件: " + InputPath.string(), kExitUsage);
  }
  return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(Input)),
                                   std::istreambuf_iterator<char>());
}

std::optional<std::string> optionalArgValue(const std::vector<std::string> &Args,
                                            const std::string &Name) {
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == Name) {
      return Args[Index + 1];
    }
  }
  return std::nullopt;
}

std::string requireArgValue(const std::vector<std::string> &Args,
                            const std::string &Name) {
  if (const auto Found = optionalArgValue(Args, Name)) {
    return *Found;
  }
  throw TargetOpsError("缺少参数: " + Name, kExitUsage);
}

std::vector<std::string> splitCsv(const std::string &Input) {
  std::vector<std::string> Output;
  std::stringstream Stream(Input);
  std::string Token;
  while (std::getline(Stream, Token, ',')) {
    const auto TrimmedStart = std::find_if(
        Token.begin(), Token.end(),
        [](unsigned char Ch) { return !std::isspace(Ch); });
    const auto TrimmedEnd =
        std::find_if(Token.rbegin(), Token.rend(),
                     [](unsigned char Ch) { return !std::isspace(Ch); })
            .base();
    if (TrimmedStart < TrimmedEnd) {
      Output.emplace_back(TrimmedStart, TrimmedEnd);
    }
  }
  return Output;
}

struct ResolverPathSpec {
  const char *Name;
  const char *BuildEnvName;
  const char *PrimarySourceEnvName;
  const char *SecondarySourceEnvName;
  const char *DefaultBuildRelative;
  const char *PreferredSubjectBuildRelative;
  const char *RuntimeBuildRootEnvName;
  const char *FallbackTag;
};

const ResolverPathSpec *findResolverPathSpec(const std::string &ResolverName) {
  static const ResolverPathSpec Specs[] = {
      {"bind9", "BIND9_AFL_TREE", "BIND9_SRC_TREE", nullptr,
       "bind-9.18.46-afl", "experiments/subjects/bind9/v9.20.22-afl",
       "DNSLAB_BIND9_BUILD_ROOT", "v9.20.22"},
      {"unbound", "AFL_TREE", "UNBOUND_SRC_TREE", "SRC_TREE",
       "unbound-1.24.2-afl",
       "experiments/subjects/unbound/release-1.24.2-build/unbound-afl",
       "DNSLAB_UNBOUND_BUILD_ROOT", "release-1.24.2"},
      {"dnsmasq", "DNSMASQ_BUILD_TREE", "DNSMASQ_SRC_TREE", nullptr,
       "experiments/subjects/dnsmasq/v2.92-build", nullptr,
       "DNSLAB_DNSMASQ_BUILD_ROOT", "v2.92"},
      {"smartdns", "SMARTDNS_BUILD_TREE", "SMARTDNS_SRC_TREE", nullptr,
       "experiments/subjects/smartdns/Release47.1-build", nullptr,
       "DNSLAB_SMARTDNS_BUILD_ROOT", "Release47.1"},
      {"maradns", "MARADNS_BUILD_TREE", "MARADNS_SRC_TREE", nullptr,
       "experiments/subjects/maradns/deadwood-3.3.02-build", nullptr,
       "DNSLAB_MARADNS_BUILD_ROOT", "deadwood-3.3.02"},
      {"knot-resolver", "KNOT_RESOLVER_BUILD_TREE", "KNOT_RESOLVER_SRC_TREE",
       nullptr, "experiments/subjects/knot-resolver/v6.2.0-build", nullptr,
       "DNSLAB_KNOT_RESOLVER_BUILD_ROOT", "v6.2.0"},
  };
  for (const auto &Spec : Specs) {
    if (ResolverName == Spec.Name) {
      return &Spec;
    }
  }
  return nullptr;
}

std::filesystem::path
resolveWorkspaceBinaryForTarget(const std::string &Target,
                                const std::filesystem::path &BuildRoot) {
  if (Target == "unbound") {
    for (const auto &Candidate :
         {BuildRoot / ".libs" / "unbound-fuzzme",
          BuildRoot / "unbound-afl" / ".libs" / "unbound-fuzzme"}) {
      if (std::filesystem::is_regular_file(Candidate)) {
        return Candidate;
      }
    }
    return BuildRoot / ".libs" / "unbound-fuzzme";
  }
  if (Target == "dnsmasq") {
    for (const auto &Candidate :
         {BuildRoot / "dnsmasq", BuildRoot / "dnsmasq-afl" / "dnsmasq"}) {
      if (std::filesystem::is_regular_file(Candidate)) {
        return Candidate;
      }
    }
    return BuildRoot / "dnsmasq";
  }
  if (Target == "smartdns") {
    for (const auto &Candidate :
         {BuildRoot / "src" / "smartdns",
          BuildRoot / "smartdns-build" / "src" / "smartdns",
          BuildRoot / "smartdns"}) {
      if (std::filesystem::is_regular_file(Candidate)) {
        return Candidate;
      }
    }
    return BuildRoot / "src" / "smartdns";
  }
  if (Target == "maradns") {
    for (const auto &Candidate :
         {BuildRoot / "deadwood-build" / "deadwood-github" / "src" /
              "Deadwood",
          BuildRoot / "src" / "Deadwood", BuildRoot / "deadwood"}) {
      if (std::filesystem::is_regular_file(Candidate)) {
        return Candidate;
      }
    }
    return BuildRoot / "deadwood-build" / "deadwood-github" / "src" / "Deadwood";
  }
  if (Target == "knot-resolver") {
    for (const auto &Candidate :
         {BuildRoot / "sbin" / "kresd", BuildRoot / "daemon" / "kresd",
          BuildRoot / "kresd"}) {
      if (std::filesystem::is_regular_file(Candidate)) {
        return Candidate;
      }
    }
    return BuildRoot / "sbin" / "kresd";
  }
  throw TargetOpsError("不支持的 dump-cache 目标: " + Target, kExitUsage);
}

bool isExecutableFile(const std::filesystem::path &Path) {
  std::error_code Error;
  if (!std::filesystem::is_regular_file(Path, Error)) {
    return false;
  }
  return ::access(Path.c_str(), X_OK) == 0;
}

struct ResolverExecution {
  ResolverRunResult Run;
  std::optional<std::vector<CacheRecord>> BeforeRows;
  std::optional<std::vector<CacheRecord>> AfterRows;
  json::Value::Object OracleFields;
};

struct ResolverExecutionMaps {
  std::map<std::string, std::vector<CacheRecord>> BeforeByResolver;
  std::map<std::string, std::vector<CacheRecord>> AfterByResolver;
  std::map<std::string, json::Value::Object> OracleByResolver;
};

struct SyncReplayResolverRoots {
  std::vector<std::string> RequestedResolvers;
  std::map<std::string, std::filesystem::path> BuildRoots;
  std::map<std::string, std::filesystem::path> SourceRoots;
};

struct SyncReplayResolverExecutions {
  std::map<std::string, ResolverExecution> ExecutedResolvers;
  std::map<std::string, std::string> SkippedResolvers;
  std::optional<FailureEvidence> Failure;
};

std::vector<std::string> orderedResolversForReplay(
    const std::vector<std::string> &AvailableResolvers,
    const std::string &CompatibilitySecondaryResolver,
    const std::optional<std::string> &RequestedResolversCsv) {
  std::vector<std::string> Requested =
      RequestedResolversCsv.has_value() ? splitCsv(*RequestedResolversCsv)
                                        : AvailableResolvers;
  if (std::find(Requested.begin(), Requested.end(), "bind9") ==
      Requested.end()) {
    Requested.push_back("bind9");
  }
  if (std::find(Requested.begin(), Requested.end(),
                CompatibilitySecondaryResolver) == Requested.end()) {
    Requested.push_back(CompatibilitySecondaryResolver);
  }
  std::sort(Requested.begin(), Requested.end());
  Requested.erase(std::unique(Requested.begin(), Requested.end()),
                  Requested.end());
  auto MoveToFront = [&](const std::string &Resolver) {
    const auto Found = std::find(Requested.begin(), Requested.end(), Resolver);
    if (Found == Requested.end()) {
      return;
    }
    std::rotate(Requested.begin(), Found, Found + 1);
  };
  MoveToFront(CompatibilitySecondaryResolver);
  MoveToFront("bind9");
  return Requested;
}

std::string buildReplayCommandEnvPrefix(
    const std::vector<std::string> &ExecutedResolvers,
    const std::string &SecondaryResolver,
    const std::map<std::string, std::filesystem::path> &ResolverBuildRoots,
    const std::map<std::string, std::filesystem::path> &ResolverSourceRoots) {
  std::string Output;
  for (const auto &ResolverName : ExecutedResolvers) {
    if (ResolverName == "bind9" || ResolverName == SecondaryResolver ||
        ResolverName == "unbound") {
      continue;
    }
    if (const auto EnvName = buildRootEnvNameForResolver(ResolverName);
        EnvName.has_value()) {
      Output +=
          *EnvName + "=" + ResolverBuildRoots.at(ResolverName).string() + " ";
    }
    if (const auto EnvName = sourceRootEnvNameForResolver(ResolverName);
        EnvName.has_value()) {
      Output +=
          *EnvName + "=" + ResolverSourceRoots.at(ResolverName).string() + " ";
    }
  }
  return Output;
}

SyncReplayResolverRoots prepareSyncReplayResolverRoots(
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock,
    const ResolverRegistry &RuntimeRegistry,
    const std::string &SecondaryResolverName,
    const std::optional<std::string> &RequestedResolversCsv,
    const std::filesystem::path &Bind9BuildRoot,
    const std::filesystem::path &SecondaryBuildRoot,
    const std::filesystem::path &Bind9SourceRoot,
    const std::filesystem::path &SecondarySourceRoot) {
  SyncReplayResolverRoots Output;
  Output.RequestedResolvers = orderedResolversForReplay(
      RuntimeRegistry.names(), SecondaryResolverName, RequestedResolversCsv);
  for (const auto &ResolverName : Output.RequestedResolvers) {
    auto BuildRoot = defaultBuildRootForResolver(WorkspaceRoot, ResolverName);
    if (ResolverName == "bind9") {
      BuildRoot = Bind9BuildRoot;
    } else if (ResolverName == SecondaryResolverName) {
      BuildRoot = SecondaryBuildRoot;
    }
    Output.BuildRoots[ResolverName] = BuildRoot;
    auto SourceRoot = resolveDefaultSourceRootForWorkspace(
        WorkspaceRoot, DefaultResolverLock, ResolverName,
        defaultSourceRootForResolver(BuildRoot, ResolverName));
    if (ResolverName == "bind9") {
      SourceRoot = Bind9SourceRoot;
    } else if (ResolverName == SecondaryResolverName) {
      SourceRoot = SecondarySourceRoot;
    }
    Output.SourceRoots[ResolverName] = SourceRoot;
  }
  return Output;
}

ResolverRunResult runSyncReplayResolver(
    const std::string &ResolverName, const ResolverAdapter &Adapter,
    const std::filesystem::path &ArtifactRoot,
    const std::filesystem::path &SamplePath, const std::string &SampleId,
    const std::filesystem::path &SourceRoot,
    const std::filesystem::path &BuildRoot) {
  const auto ResolverRunRoot = ArtifactRoot / ResolverName;
  std::filesystem::create_directories(ResolverRunRoot);
  ResolverRunResult Result;
  Result.BeforeCache = ResolverRunRoot / (ResolverName + ".before.cache.txt");
  Result.AfterCache = ResolverRunRoot / (ResolverName + ".after.cache.txt");
  Result.StderrPath = ResolverRunRoot / (ResolverName + ".stderr");
  const auto RootStderrPath = ArtifactRoot / (ResolverName + ".stderr");

  std::error_code Error;
  std::filesystem::remove(Result.BeforeCache, Error);
  std::filesystem::remove(Result.AfterCache, Error);
  std::filesystem::remove(Result.StderrPath, Error);
  std::filesystem::remove(RootStderrPath, Error);

  const auto MirrorStderr = [&]() {
    std::error_code CopyError;
    if (std::filesystem::is_regular_file(Result.StderrPath, CopyError)) {
      std::filesystem::copy_file(
          Result.StderrPath, RootStderrPath,
          std::filesystem::copy_options::overwrite_existing, CopyError);
    }
  };
  const auto BuildStageContext = [&](const std::string &Stage,
                                     const std::filesystem::path &Artifact) {
    ReplayStageContext Context;
    Context.Resolver = ResolverName;
    Context.Stage = ResolverName + "." + Stage;
    Context.StderrPath = RootStderrPath.filename();
    Context.ArtifactPath = Artifact;
    Context.TimeoutSec = resolveSeedTimeoutSec();
    Context.OkReturnCodes = ResolverName == "unbound"
                                ? std::vector<int>{0, 1}
                                : std::vector<int>{0};
    return Context;
  };

  try {
    Result.DumpResult = Adapter.dumpCache(ResolverRunRoot, Result.BeforeCache);
  } catch (const ResolverExecutableError &ExecutableError) {
    Result.Failure = buildMissingExecutableFailure(
        ResolverName, ExecutableError.executablePath(), ExecutableError.what());
    return Result;
  } catch (const std::exception &Exception) {
    auto Context = BuildStageContext("preflight", {});
    Context.ArtifactPath.reset();
    Result.Failure = buildReplayLaunchFailure(Context, Exception.what());
    return Result;
  }
  MirrorStderr();
  const auto BeforeContext = BuildStageContext("before", Result.BeforeCache);
  Result.Failure = classifyReplayCommandResult(BeforeContext, Result.DumpResult);
  if (!Result.Failure.has_value()) {
    Result.Failure = classifyMissingReplayArtifact(
        BeforeContext, Result.DumpResult.ProcessStarted);
  }
  if (Result.Failure.has_value()) {
    Result.Logs = Adapter.collectLogs(ResolverRunRoot);
    return Result;
  }

  try {
    Result.RunResult = Adapter.runSample(
        {SourceRoot, BuildRoot, ResolverRunRoot, SamplePath, SampleId, {}});
  } catch (const ResolverExecutableError &ExecutableError) {
    Result.Failure = buildMissingExecutableFailure(
        ResolverName, ExecutableError.executablePath(), ExecutableError.what());
    return Result;
  } catch (const std::exception &Exception) {
    auto Context = BuildStageContext("after", Result.AfterCache);
    Result.Failure = buildReplayLaunchFailure(Context, Exception.what());
    return Result;
  }
  MirrorStderr();
  const auto AfterContext = BuildStageContext("after", Result.AfterCache);
  Result.Failure = classifyReplayCommandResult(AfterContext, Result.RunResult);
  if (!Result.Failure.has_value()) {
    Result.Failure = classifyMissingReplayArtifact(
        AfterContext, Result.RunResult.ProcessStarted);
  }
  if (Result.Failure.has_value()) {
    Result.Logs = Adapter.collectLogs(ResolverRunRoot);
    return Result;
  }

  Result.Oracle = Adapter.parseOracle(Result.StderrPath);
  Result.Logs = Adapter.collectLogs(ResolverRunRoot);
  return Result;
}

ResolverExecution buildResolverExecution(const std::string &ResolverName,
                                         ResolverRunResult Run) {
  ResolverExecution Execution;
  Execution.BeforeRows = tryParseCacheDump(ResolverName, Run.BeforeCache);
  Execution.AfterRows = tryParseCacheDump(ResolverName, Run.AfterCache);
  Execution.OracleFields = Run.Oracle.Fields;
  Execution.Run = std::move(Run);
  return Execution;
}

SyncReplayResolverExecutions executeSyncReplayResolvers(
    const ResolverRegistry &RuntimeRegistry,
    const std::vector<std::string> &RequestedResolvers,
    const std::string &SecondaryResolverName,
    const std::map<std::string, std::filesystem::path> &BuildRoots,
    const std::map<std::string, std::filesystem::path> &SourceRoots,
    const std::filesystem::path &ArtifactRoot,
    const std::filesystem::path &SamplePath,
    const SampleIdentity &SampleIdentity) {
  SyncReplayResolverExecutions Output;
  for (const auto &ResolverName : RequestedResolvers) {
    const bool RequiredResolver =
        ResolverName == "bind9" || ResolverName == SecondaryResolverName;
    try {
      setResolverBuildEnvForResolver(ResolverName, BuildRoots.at(ResolverName));
      const auto &Adapter = RuntimeRegistry.require(ResolverName);
      auto Run = runSyncReplayResolver(ResolverName, Adapter, ArtifactRoot,
                                       SamplePath, SampleIdentity.SampleId,
                                       SourceRoots.at(ResolverName),
                                       BuildRoots.at(ResolverName));
      const auto Failure = Run.Failure;
      if (Failure.has_value() && !RequiredResolver) {
        Output.SkippedResolvers[ResolverName] =
            Failure->Message.value_or("resolver replay 失败");
        continue;
      }
      Output.ExecutedResolvers.emplace(
          ResolverName, buildResolverExecution(ResolverName, std::move(Run)));
      if (Failure.has_value()) {
        Output.Failure = Failure;
        break;
      }
    } catch (const ResolverExecutableError &Error) {
      if (RequiredResolver) {
        Output.Failure = buildMissingExecutableFailure(
            ResolverName, Error.executablePath(), Error.what());
        break;
      }
      Output.SkippedResolvers[ResolverName] = Error.what();
    } catch (const std::exception &Error) {
      if (RequiredResolver) {
        ReplayStageContext Context;
        Context.Resolver = ResolverName;
        Context.Stage = ResolverName + ".preflight";
        Output.Failure = buildReplayLaunchFailure(Context, Error.what());
        break;
      }
      Output.SkippedResolvers[ResolverName] = Error.what();
    }
  }
  return Output;
}

ResolverExecutionMaps buildResolverExecutionMaps(
    const std::map<std::string, ResolverExecution> &ExecutedResolvers) {
  ResolverExecutionMaps Output;
  for (const auto &[ResolverName, Execution] : ExecutedResolvers) {
    if (Execution.BeforeRows.has_value()) {
      Output.BeforeByResolver[ResolverName] = *Execution.BeforeRows;
    }
    if (Execution.AfterRows.has_value()) {
      Output.AfterByResolver[ResolverName] = *Execution.AfterRows;
    }
    Output.OracleByResolver[ResolverName] = Execution.OracleFields;
  }
  return Output;
}

json::Value::Object buildSyncReplayOraclePayload(
    const std::map<std::string, json::Value::Object> &OracleByResolver,
    const std::string &SecondaryResolverName) {
  auto Output = OracleByResolver.at("bind9");
  const auto &SecondaryOracle = OracleByResolver.at(SecondaryResolverName);
  for (const auto &[Key, Value] : SecondaryOracle) {
    Output[Key] = Value;
    const std::string Prefix = SecondaryResolverName + ".";
    if (SecondaryResolverName != "unbound" && Key.rfind(Prefix, 0) == 0) {
      Output["unbound." + Key.substr(Prefix.size())] = Value;
    }
  }
  return Output;
}

json::Value::Array
buildExecutedResolversJson(const std::vector<std::string> &Resolvers) {
  json::Value::Array Output;
  for (const auto &ResolverName : Resolvers) {
    Output.emplace_back(ResolverName);
  }
  return Output;
}

void appendSyncReplayContractFields(
    json::Value::Object &Payload, const std::string &SecondaryResolverName,
    const std::vector<std::string> &ExecutedResolvers,
    const std::map<std::string, std::string> &SkippedResolvers,
    const TriageRecord &Triage,
    const std::optional<std::map<std::string, json::Value::Object>>
        &ResolverPayloads = std::nullopt) {
  Payload["secondary_resolver"] = SecondaryResolverName;
  Payload["executed_resolvers"] = buildExecutedResolversJson(ExecutedResolvers);
  Payload["skipped_resolvers"] = buildSkippedResolversJson(SkippedResolvers);
  Payload["diff_detected"] = Triage.DiffDetected;
  Payload["resolver_diffs"] = buildResolverDiffsJson(Triage);
  if (ResolverPayloads.has_value()) {
    json::Value::Object ResolverObjects;
    for (const auto &[ResolverName, ResolverPayload] : *ResolverPayloads) {
      ResolverObjects[ResolverName] = json::Value(ResolverPayload);
    }
    Payload["resolvers"] = json::Value(ResolverObjects);
  }
}

json::Value::Object buildSyncReplayArtifactsPayload(
    const std::map<std::string, ResolverExecution> &ExecutedResolvers,
    bool ReplayFailed) {
  json::Value::Object Artifacts;
  Artifacts["sample_bin"] = "sample.bin";
  if (!ReplayFailed) {
    Artifacts["oracle"] = "oracle.json";
  }
  for (const auto &[ResolverName, Execution] : ExecutedResolvers) {
    const auto ResolverPrefix = ResolverName + "/";
    Artifacts[ResolverName + "_stderr"] =
        ResolverPrefix + Execution.Run.StderrPath.filename().string();
    Artifacts[ResolverName + "_before_cache"] =
        ResolverPrefix + Execution.Run.BeforeCache.filename().string();
    Artifacts[ResolverName + "_after_cache"] =
        ResolverPrefix + Execution.Run.AfterCache.filename().string();
  }
  return Artifacts;
}

json::Value::Object buildSyncReplayOracleProvenancePayload(
    const std::map<std::string, ResolverExecution> &ExecutedResolvers) {
  json::Value::Object Provenance;
  Provenance["mode"] = "same_replay_after_cache";
  for (const auto &[ResolverName, Execution] : ExecutedResolvers) {
    json::Value::Object ResolverProvenance;
    const auto ResolverPrefix = ResolverName + "/";
    ResolverProvenance["stderr"] =
        ResolverPrefix + Execution.Run.StderrPath.filename().string();
    ResolverProvenance["after_cache"] =
        ResolverPrefix + Execution.Run.AfterCache.filename().string();
    ResolverProvenance["stage_marker"] =
        "===== " + ResolverName + ".after =====";
    Provenance[ResolverName] = json::Value(ResolverProvenance);
  }
  return Provenance;
}

StateFingerprint buildSyncReplayFingerprint(
    const SampleIdentity &SampleIdentity,
    const ResolverExecutionMaps &ExecutionMaps) {
  StateFingerprint Fingerprint;
  Fingerprint.SchemaVersion = kSchemaVersion;
  Fingerprint.GeneratedAt = utcTimestampNow();
  Fingerprint.SampleId = SampleIdentity.SampleId;

  const auto FillSignals = [](const std::vector<CacheRecord> &Rows,
                              bool &MsgSeen, bool &RrsetSeen,
                              bool &NegativeSeen) {
    for (const auto &Row : Rows) {
      if (Row.Section == "MSG") {
        MsgSeen = true;
      }
      if (Row.CacheType == "rrset") {
        RrsetSeen = true;
      }
      if (Row.CacheType == "negative" || Row.Section == "SERVFAIL" ||
          Row.CacheType == "servfail" || Row.CacheType == "badcache") {
        NegativeSeen = true;
      }
    }
  };

  if (const auto It = ExecutionMaps.AfterByResolver.find("bind9");
      It != ExecutionMaps.AfterByResolver.end()) {
    bool Msg = false, Rrset = false, Neg = false;
    FillSignals(It->second, Msg, Rrset, Neg);
    Fingerprint.Bind9MsgCacheSeen = Msg;
    Fingerprint.Bind9RrsetCacheSeen = Rrset;
    Fingerprint.Bind9NegativeCacheSeen = Neg;
  }
  if (const auto It = ExecutionMaps.AfterByResolver.find("unbound");
      It != ExecutionMaps.AfterByResolver.end()) {
    bool Msg = false, Rrset = false, Neg = false;
    FillSignals(It->second, Msg, Rrset, Neg);
    Fingerprint.UnboundMsgCacheSeen = Msg;
    Fingerprint.UnboundRrsetCacheSeen = Rrset;
    Fingerprint.UnboundNegativeCacheSeen = Neg;
  }
  return Fingerprint;
}

double readSyncReplayBudgetSec() {
  if (const char *BudgetEnv = std::getenv("DNSLAB_SYNC_REPLAY_BUDGET_SEC")) {
    try {
      return std::stod(BudgetEnv);
    } catch (const std::exception &) {
      return 0.0;
    }
  }
  return 0.0;
}

SampleMeta buildSyncReplayMeta(const SampleIdentity &SampleIdentity,
                               const std::filesystem::path &SamplePath,
                               const std::vector<std::uint8_t> &SampleBytes,
                               const std::string &SecondaryResolverName,
                               double ReplayBudgetSec,
                               const TriageRecord &Triage,
                               const std::optional<FailureEvidence> &Failure) {
  auto Meta = buildSampleMeta(SampleIdentity.SampleId);
  Meta.QueueEventId = SampleIdentity.QueueEventId;
  Meta.SourceQueueFile = SamplePath.string();
  Meta.SourceResolver = "bind9";
  Meta.SampleSha1 = SampleIdentity.SampleSha1;
  Meta.SampleSize = static_cast<int>(SampleIdentity.SampleSize);
  Meta.IsStateful = parseTranscript(SampleBytes).has_value();
  Meta.Status = Failure.has_value() ? "failed" : "completed";
  Meta.State = analysisStateFromString(Triage.AnalysisState);
  Meta.ExcludeReason = Triage.ExcludeReason;
  Meta.Aggregation.ResolverPair = "bind9_vs_" + SecondaryResolverName;
  Meta.Aggregation.ProducerProfile = "poison-stateful";
  Meta.Aggregation.InputModel = "DST1 transcript";
  Meta.Aggregation.SourceQueueDir = SamplePath.parent_path().string();
  Meta.Aggregation.BudgetSec = ReplayBudgetSec;
  const auto Ablation = resolveAblationConfig();
  Meta.Aggregation.SeedTimeoutSec = resolveSeedTimeoutSec();
  Meta.Aggregation.VariantName = Ablation.variantName();
  Meta.Aggregation.AblationStatus = Ablation.status();
  Meta.BaselineCompare.ResolverPair = "bind9_vs_" + SecondaryResolverName;
  Meta.BaselineCompare.ProducerProfile = "poison-stateful";
  Meta.BaselineCompare.InputModel = "DST1 transcript";
  Meta.BaselineCompare.SourceQueueDir = SamplePath.parent_path().string();
  Meta.BaselineCompare.BudgetSec = ReplayBudgetSec;
  Meta.BaselineCompare.SeedTimeoutSec = resolveSeedTimeoutSec();
  Meta.BaselineCompare.RepeatCount = 1;
  Meta.Failure = Failure;
  return Meta;
}

void writeSyncReplayArtifacts(
    const std::filesystem::path &ArtifactRoot,
    const std::string &SecondaryResolverName, const CacheDiffResult &CacheDiff,
    const std::map<std::string, std::string> &SkippedResolvers,
    const ResolverExecutionMaps &ExecutionMaps,
    const std::map<std::string, ResolverExecution> &ExecutedResolvers,
    const json::Value::Object &OraclePayload, const TriageRecord &Triage,
    const SampleMeta &Meta, const StateFingerprint &Fingerprint) {
  std::error_code CopyError;
  for (const auto &[ResolverName, Execution] : ExecutedResolvers) {
    if (std::filesystem::is_regular_file(Execution.Run.BeforeCache)) {
      std::filesystem::copy_file(
          Execution.Run.BeforeCache,
          ArtifactRoot / (ResolverName + ".before.cache.txt"),
          std::filesystem::copy_options::overwrite_existing, CopyError);
    }
    if (std::filesystem::is_regular_file(Execution.Run.AfterCache)) {
      std::filesystem::copy_file(
          Execution.Run.AfterCache,
          ArtifactRoot / (ResolverName + ".after.cache.txt"),
          std::filesystem::copy_options::overwrite_existing, CopyError);
    }
  }

  if (!Meta.Failure.has_value()) {
    json::Value::Object OracleDocument = OraclePayload;
    appendSyncReplayContractFields(
        OracleDocument, SecondaryResolverName, CacheDiff.ExecutedResolvers,
        SkippedResolvers, Triage, ExecutionMaps.OracleByResolver);
    json::atomicWriteJson(ArtifactRoot / "oracle.json",
                          json::Value(OracleDocument));
  } else {
    std::error_code Error;
    std::filesystem::remove(ArtifactRoot / "oracle.json", Error);
  }

  auto MetaPayload =
      std::get<json::Value::Object>(toJson(Meta).storage());
  MetaPayload["artifacts"] = json::Value(buildSyncReplayArtifactsPayload(
      ExecutedResolvers, Meta.Failure.has_value()));
  MetaPayload["oracle_provenance"] = json::Value(
      buildSyncReplayOracleProvenancePayload(ExecutedResolvers));
  MetaPayload["output_dir"] = ArtifactRoot.string();
  appendSyncReplayContractFields(MetaPayload, SecondaryResolverName,
                                 CacheDiff.ExecutedResolvers, SkippedResolvers,
                                 Triage);
  json::atomicWriteJson(ArtifactRoot / "sample.meta.json",
                        json::Value(MetaPayload));
  json::atomicWriteJson(ArtifactRoot / "cache_diff.json", toJson(CacheDiff));
  json::atomicWriteJson(ArtifactRoot / "state_fingerprint.json",
                        toJson(Fingerprint));
  json::atomicWriteJson(ArtifactRoot / "triage.json", toJson(Triage));
}

} // namespace

std::filesystem::path normalizeFsPath(const std::filesystem::path &InputPath) {
  std::error_code Error;
  const auto Absolute = std::filesystem::absolute(InputPath, Error);
  if (Error) {
    return InputPath.lexically_normal();
  }
  return Absolute.lexically_normal();
}

std::vector<std::string> registeredCacheResolvers() {
  return {"bind9", "dnsmasq", "knot-resolver", "maradns", "smartdns", "unbound"};
}

std::vector<std::string> registeredTargetNames() {
  return {"dnsmasq", "knot-resolver", "maradns", "smartdns", "unbound"};
}

std::string resolveCacheResolverAlias(std::string_view Input) {
  const auto Key = toLowerTrimmed(Input);
  if (Key == "bind9" || Key == "named") return "bind9";
  if (Key == "unbound") return "unbound";
  if (Key == "dnsmasq") return "dnsmasq";
  if (Key == "smartdns") return "smartdns";
  if (Key == "maradns") return "maradns";
  if (Key == "knot-resolver" || Key == "kresd") return "knot-resolver";
  throw TargetOpsError(
      "未注册 resolver: '" + std::string(Input) +
          "'（已注册: bind9, dnsmasq, knot-resolver, maradns, smartdns, unbound）",
      kExitUsage);
}

std::string resolveTargetAlias(std::string_view Input) {
  const auto Key = toLowerTrimmed(Input);
  if (Key == "unbound" || Key == "unbound-fuzzme") return "unbound";
  if (Key == "dnsmasq" || Key == "dnsmasq-replay") return "dnsmasq";
  if (Key == "smartdns" || Key == "smartdns-resolver") return "smartdns";
  if (Key == "maradns" || Key == "deadwood") return "maradns";
  if (Key == "knot-resolver" || Key == "kresd") return "knot-resolver";
  throw TargetOpsError(
      "未注册 target: '" + std::string(Input) +
          "'（已注册: dnsmasq, knot-resolver, maradns, smartdns, unbound）",
      kExitUsage);
}

std::filesystem::path
defaultBuildRootForResolver(const std::filesystem::path &WorkspaceRoot,
                            const std::string &ResolverName) {
  if (const auto *Spec = findResolverPathSpec(ResolverName)) {
    if (const char *Env = std::getenv(Spec->BuildEnvName);
        Env != nullptr && *Env != '\0') {
      return normalizeFsPath(Env);
    }
    if (Spec->PreferredSubjectBuildRelative != nullptr) {
      const auto Candidate = WorkspaceRoot / Spec->PreferredSubjectBuildRelative;
      if (std::filesystem::is_directory(Candidate)) {
        return Candidate;
      }
    }
    return WorkspaceRoot / Spec->DefaultBuildRelative;
  }
  throw TargetOpsError("不支持的 resolver: " + ResolverName, kExitUsage);
}

std::filesystem::path
defaultSourceRootForResolver(const std::filesystem::path &BuildRoot,
                             const std::string &ResolverName) {
  if (const auto *Spec = findResolverPathSpec(ResolverName)) {
    for (const char *EnvName :
         {Spec->PrimarySourceEnvName, Spec->SecondarySourceEnvName}) {
      if (EnvName == nullptr || *EnvName == '\0') continue;
      if (const char *Env = std::getenv(EnvName);
          Env != nullptr && *Env != '\0') {
        return normalizeFsPath(Env);
      }
    }
  }
  return BuildRoot;
}

std::filesystem::path resolveDefaultSourceRootForWorkspace(
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock,
    const std::string &ResolverName,
    const std::filesystem::path &FallbackRoot) {
  if (DefaultResolverLock.has_value()) {
    if (const auto Tag =
            resolveLockedTag(*DefaultResolverLock, ResolverName)) {
      const auto LockedSourceRoot =
          defaultSubjectRoot(WorkspaceRoot, ResolverName, *Tag);
      if (std::filesystem::exists(LockedSourceRoot)) {
        return LockedSourceRoot;
      }
    }
  }
  return FallbackRoot;
}

void setResolverBuildEnvForResolver(const std::string &ResolverName,
                                    const std::filesystem::path &BuildRoot) {
  if (const auto *Spec = findResolverPathSpec(ResolverName);
      Spec != nullptr && Spec->RuntimeBuildRootEnvName != nullptr &&
      *Spec->RuntimeBuildRootEnvName != '\0') {
    ::setenv(Spec->RuntimeBuildRootEnvName, BuildRoot.c_str(), 1);
  }
}

std::optional<std::string>
buildRootEnvNameForResolver(const std::string &ResolverName) {
  if (const auto *Spec = findResolverPathSpec(ResolverName)) {
    return std::string(Spec->BuildEnvName);
  }
  return std::nullopt;
}

std::optional<std::string>
sourceRootEnvNameForResolver(const std::string &ResolverName) {
  if (const auto *Spec = findResolverPathSpec(ResolverName);
      Spec != nullptr && Spec->PrimarySourceEnvName != nullptr &&
      *Spec->PrimarySourceEnvName != '\0') {
    return std::string(Spec->PrimarySourceEnvName);
  }
  return std::nullopt;
}

std::filesystem::path resolveSourceRootOverride(
    const std::vector<std::string> &Args, const std::string &OptionName,
    const std::filesystem::path &DefaultValue) {
  if (const auto Overridden = optionalArgValue(Args, OptionName)) {
    return normalizeFsPath(*Overridden);
  }
  return DefaultValue;
}

SyncReplayCommandContext resolveSyncReplayCommandContext(
    const std::vector<std::string> &Args,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock) {
  SyncReplayCommandContext Output;
  Output.Bind9BuildRoot =
      normalizeFsPath(requireArgValue(Args, "--bind9-build-root"));
  Output.SecondaryResolverName =
      optionalArgValue(Args, "--secondary-resolver").value_or("unbound");
  const auto SecondaryBuildRootArg =
      optionalArgValue(Args, "--secondary-build-root");
  const auto LegacyUnboundBuildRootArg =
      optionalArgValue(Args, "--unbound-build-root");
  if (!SecondaryBuildRootArg.has_value() &&
      !LegacyUnboundBuildRootArg.has_value()) {
    throw TargetOpsError(
        "缺少参数: --secondary-build-root 或 --unbound-build-root", kExitUsage);
  }
  Output.SecondaryBuildRoot =
      normalizeFsPath(SecondaryBuildRootArg.value_or(*LegacyUnboundBuildRootArg));
  Output.Bind9SourceRoot = resolveDefaultSourceRootForWorkspace(
      WorkspaceRoot, DefaultResolverLock, "bind9", Output.Bind9BuildRoot);
  Output.SecondarySourceRoot = resolveDefaultSourceRootForWorkspace(
      WorkspaceRoot, DefaultResolverLock, Output.SecondaryResolverName,
      Output.SecondaryBuildRoot);
  Output.RequestedResolversCsv = optionalArgValue(Args, "--resolvers");
  Output.Bind9SourceRoot = resolveSourceRootOverride(
      Args, "--bind9-source-root", Output.Bind9SourceRoot);
  Output.SecondarySourceRoot = resolveSourceRootOverride(
      Args, "--unbound-source-root", Output.SecondarySourceRoot);
  Output.SecondarySourceRoot = resolveSourceRootOverride(
      Args, "--secondary-source-root", Output.SecondarySourceRoot);
  return Output;
}

SyncReplayResult executeSyncReplay(
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock,
    const ResolverRegistry &RuntimeRegistry,
    const std::filesystem::path &SamplePath,
    const std::filesystem::path &RunRoot, bool NestBySampleId,
    const std::filesystem::path &Bind9BuildRoot,
    const std::filesystem::path &SecondaryBuildRoot,
    const std::filesystem::path &Bind9SourceRoot,
    const std::filesystem::path &SecondarySourceRoot,
    const std::string &SecondaryResolverName,
    const std::optional<std::string> &RequestedResolversCsv,
    const std::optional<std::string> &QueueEventId) {
  const auto SampleBytes = readBinaryFile(SamplePath);
  const auto SampleIdentity =
      buildSampleIdentity(QueueEventId.value_or("manual"), SampleBytes);
  const auto ArtifactRoot =
      NestBySampleId ? (RunRoot / SampleIdentity.SampleId) : RunRoot;

  const auto ResolverRoots = prepareSyncReplayResolverRoots(
      WorkspaceRoot, DefaultResolverLock, RuntimeRegistry,
      SecondaryResolverName, RequestedResolversCsv, Bind9BuildRoot,
      SecondaryBuildRoot, Bind9SourceRoot, SecondarySourceRoot);

  auto ResolverExecutions = executeSyncReplayResolvers(
      RuntimeRegistry, ResolverRoots.RequestedResolvers, SecondaryResolverName,
      ResolverRoots.BuildRoots, ResolverRoots.SourceRoots, ArtifactRoot,
      SamplePath, SampleIdentity);
  auto &ExecutedResolvers = ResolverExecutions.ExecutedResolvers;
  auto &SkippedResolvers = ResolverExecutions.SkippedResolvers;
  auto Failure = ResolverExecutions.Failure;

  const auto Bind9Found = ExecutedResolvers.find("bind9");
  const auto SecondaryFound = ExecutedResolvers.find(SecondaryResolverName);
  if (!Failure.has_value() &&
      (Bind9Found == ExecutedResolvers.end() ||
       SecondaryFound == ExecutedResolvers.end())) {
    const std::string MissingResolver =
        Bind9Found == ExecutedResolvers.end() ? "bind9" : SecondaryResolverName;
    ReplayStageContext Context;
    Context.Resolver = MissingResolver;
    Context.Stage = MissingResolver + ".preflight";
    Failure = buildReplayLaunchFailure(
        Context, "缺少必要 resolver 执行结果: " + MissingResolver);
  }

  const auto ExecutionMaps = buildResolverExecutionMaps(ExecutedResolvers);
  const auto PreliminaryCacheDiff = buildCacheDiff(
      SampleIdentity.SampleId, ExecutionMaps.BeforeByResolver,
      ExecutionMaps.AfterByResolver, false, SecondaryResolverName);
  bool Triggered = false;
  for (const auto &[ResolverName, Diff] : PreliminaryCacheDiff.Resolvers) {
    (void)ResolverName;
    if (Diff.HasCacheDiff) {
      Triggered = true;
      break;
    }
  }
  const auto CacheDiff = buildCacheDiff(
      SampleIdentity.SampleId, ExecutionMaps.BeforeByResolver,
      ExecutionMaps.AfterByResolver, Triggered, SecondaryResolverName);

  json::Value::Object OraclePayload;
  if (!Failure.has_value()) {
    OraclePayload = buildSyncReplayOraclePayload(
        ExecutionMaps.OracleByResolver, SecondaryResolverName);
  }

  const auto Fingerprint =
      buildSyncReplayFingerprint(SampleIdentity, ExecutionMaps);
  std::filesystem::create_directories(ArtifactRoot);
  std::filesystem::copy_file(
      SamplePath, ArtifactRoot / "sample.bin",
      std::filesystem::copy_options::overwrite_existing);

  const auto Triage =
      buildTriageRecord(SampleIdentity.SampleId, ExecutionMaps.OracleByResolver,
                        CacheDiff, Fingerprint, Failure);
  const auto ReplayBudgetSec = readSyncReplayBudgetSec();
  auto Meta = buildSyncReplayMeta(SampleIdentity, SamplePath, SampleBytes,
                                  SecondaryResolverName, ReplayBudgetSec, Triage,
                                  Failure);
  writeSyncReplayArtifacts(ArtifactRoot, SecondaryResolverName, CacheDiff,
                           SkippedResolvers, ExecutionMaps, ExecutedResolvers,
                           OraclePayload, Triage, Meta, Fingerprint);

  SyncReplayResult Result;
  Result.Identity = SampleIdentity;
  Result.Meta = Meta;
  Result.Fingerprint = Fingerprint;
  Result.CacheDiff = CacheDiff;
  Result.Triage = Triage;
  Result.OraclePayload = OraclePayload;
  Result.OracleByResolver = ExecutionMaps.OracleByResolver;
  for (const auto &[ResolverName, Execution] : ExecutedResolvers) {
    Result.ResolverRuns.emplace(ResolverName, Execution.Run);
  }
  Result.SkippedResolvers = SkippedResolvers;
  Result.ResolverBuildRoots = ResolverRoots.BuildRoots;
  Result.ResolverSourceRoots = ResolverRoots.SourceRoots;
  Result.ExecutedResolvers = CacheDiff.ExecutedResolvers;
  if (const auto Found = ExecutedResolvers.find("bind9");
      Found != ExecutedResolvers.end()) {
    Result.Bind9 = Found->second.Run;
  }
  if (const auto Found = ExecutedResolvers.find(SecondaryResolverName);
      Found != ExecutedResolvers.end()) {
    Result.Secondary = Found->second.Run;
  }
  Result.SecondaryResolver = SecondaryResolverName;
  Result.ArtifactDir = ArtifactRoot;
  Result.Failure = Failure;
  Result.ExitCode =
      Failure.has_value()
          ? Failure->ExitCode.value_or(kReplayExitRuntimeFailure)
          : 0;
  Result.Failed = Failure.has_value();
  return Result;
}

json::Value buildSkippedResolversJson(
    const std::map<std::string, std::string> &SkippedResolvers) {
  json::Value::Object Output;
  for (const auto &[ResolverName, Reason] : SkippedResolvers) {
    Output[ResolverName] = Reason;
  }
  return json::Value(Output);
}

json::Value buildResolverDiffsJson(const TriageRecord &Triage) {
  json::Value::Array Output;
  for (const auto &Difference : Triage.ResolverDifferences) {
    Output.emplace_back(toJson(Difference));
  }
  return json::Value(Output);
}

json::Value::Object buildResolverRunJson(const ResolverRunResult &Result) {
  json::Value::Object Output;
  Output["dump_cache_exit_code"] = Result.DumpResult.ExitCode;
  Output["run_sample_exit_code"] = Result.RunResult.ExitCode;
  Output["before_cache"] = normalizeFsPath(Result.BeforeCache).string();
  Output["after_cache"] = normalizeFsPath(Result.AfterCache).string();
  Output["stderr"] = normalizeFsPath(Result.StderrPath).string();
  Output["oracle"] = json::Value(Result.Oracle.Fields);
  json::Value::Array Logs;
  for (const auto &Path : Result.Logs) {
    Logs.emplace_back(normalizeFsPath(Path).string());
  }
  Output["logs"] = std::move(Logs);
  return Output;
}

json::Value::Object
buildSyncReplayCliOutput(const SyncReplayResult &ReplayResult) {
  json::Value::Object Output;
  Output["status"] = ReplayResult.Failed ? "failed" : "completed";
  Output["exit_code"] = ReplayResult.ExitCode;
  Output["sample_id"] = ReplayResult.Identity.SampleId;
  Output["queue_event_id"] = ReplayResult.Identity.QueueEventId;
  Output["sample_sha1"] = ReplayResult.Identity.SampleSha1;
  Output["sample_size"] =
      static_cast<std::int64_t>(ReplayResult.Identity.SampleSize);
  Output["bind9"] = buildResolverRunJson(ReplayResult.Bind9);
  Output["secondary_resolver"] = ReplayResult.SecondaryResolver;
  Output[ReplayResult.SecondaryResolver] =
      buildResolverRunJson(ReplayResult.Secondary);
  json::Value::Object Resolvers;
  for (const auto &[ResolverName, ResolverResult] : ReplayResult.ResolverRuns) {
    Resolvers[ResolverName] = buildResolverRunJson(ResolverResult);
  }
  Output["resolvers"] = json::Value(Resolvers);
  Output["executed_resolvers"] =
      buildExecutedResolversJson(ReplayResult.ExecutedResolvers);
  Output["skipped_resolvers"] =
      buildSkippedResolversJson(ReplayResult.SkippedResolvers);
  Output["diff_detected"] = ReplayResult.Triage.DiffDetected;
  Output["resolver_diffs"] = buildResolverDiffsJson(ReplayResult.Triage);
  Output["artifact_dir"] = normalizeFsPath(ReplayResult.ArtifactDir).string();
  if (ReplayResult.Failure.has_value()) {
    Output["failure"] = toJson(*ReplayResult.Failure);
  }
  return Output;
}

std::string buildSyncReplayReplayCommand(
    const std::string &SelfExecutableCommand,
    const std::string &SourceQueueFile,
    const std::filesystem::path &ArtifactDir,
    const std::filesystem::path &Bind9BuildRoot,
    const std::filesystem::path &SecondaryBuildRoot,
    const std::string &SecondaryResolver,
    const std::map<std::string, std::filesystem::path> &ResolverBuildRoots,
    const std::map<std::string, std::filesystem::path> &ResolverSourceRoots,
    const std::vector<std::string> &ExecutedResolvers) {
  auto Output = buildReplayCommandEnvPrefix(ExecutedResolvers, SecondaryResolver,
                                            ResolverBuildRoots,
                                            ResolverSourceRoots);
  Output += SelfExecutableCommand + " sync-replay --sample " + SourceQueueFile +
            " --run-root " + ArtifactDir.string() + " --bind9-build-root " +
            Bind9BuildRoot.string() + " --bind9-source-root " +
            ResolverSourceRoots.at("bind9").string();
  if (ResolverBuildRoots.count("unbound")) {
    Output +=
        " --unbound-build-root " + ResolverBuildRoots.at("unbound").string();
  } else {
    Output += " --unbound-build-root " + SecondaryBuildRoot.string();
  }
  if (SecondaryResolver != "unbound") {
    Output += " --secondary-resolver " + SecondaryResolver +
              " --secondary-build-root " +
              ResolverBuildRoots.at(SecondaryResolver).string() +
              " --secondary-source-root " +
              ResolverSourceRoots.at(SecondaryResolver).string();
  }
  Output += " --resolvers ";
  for (size_t Index = 0; Index < ExecutedResolvers.size(); ++Index) {
    if (Index != 0) Output.push_back(',');
    Output += ExecutedResolvers[Index];
  }
  return Output;
}

std::filesystem::path
runParseCache(const std::string &Resolver,
              const std::filesystem::path &DumpPath,
              const std::optional<std::filesystem::path> &OutputPath) {
  const auto Canonical = resolveCacheResolverAlias(Resolver);
  const auto NormalizedDump = normalizeFsPath(DumpPath);
  const auto NormalizedOutput =
      OutputPath.has_value()
          ? std::optional<std::filesystem::path>(normalizeFsPath(*OutputPath))
          : std::nullopt;
  try {
    return writeCacheTsv(Canonical, NormalizedDump, NormalizedOutput);
  } catch (const TargetOpsError &) {
    throw;
  } catch (const std::exception &Err) {
    throw TargetOpsError(Err.what(), kExitUsage);
  }
}

int runFetchTarget(const std::filesystem::path &WorkspaceRoot,
                   const std::string &Target) {
  const auto Canonical = resolveTargetAlias(Target);
  const auto RootDir = resolvePathEnv("ROOT_DIR", WorkspaceRoot);
  const auto LockPath = defaultResolverLockFilePath(RootDir);

  std::optional<std::string> Tag;
  if (Canonical == "unbound") {
    if (const char *EnvTag = std::getenv("UNBOUND_TAG");
        EnvTag != nullptr && *EnvTag != '\0') {
      Tag = EnvTag;
    }
  }
  if (!Tag.has_value() && std::filesystem::is_regular_file(LockPath)) {
    try {
      const auto LockFile = loadResolverLockFileJson(LockPath);
      Tag = resolveLockedTag(LockFile, Canonical);
    } catch (const std::exception &) {
    }
  }
  if (!Tag.has_value()) {
    if (const auto *Spec = findResolverPathSpec(Canonical); Spec != nullptr) {
      Tag = Spec->FallbackTag;
    }
  }
  if (!Tag.has_value()) {
    throw TargetOpsError("未找到 target 的 tag: " + Canonical, kExitDependency);
  }

  const auto Registry = makeDefaultResolverRegistry(RootDir);
  const auto &Adapter = Registry.require(Canonical);
  try {
    const auto Prepared = Adapter.prepareSource(RootDir, *Tag);
    json::Value::Object Output;
    Output["target"] = Canonical;
    Output["tag"] = *Tag;
    Output["subject_root"] = Prepared.string();
    std::cout << json::Value(Output).dump(2) << '\n';
    return 0;
  } catch (const std::exception &Err) {
    throw TargetOpsError(Err.what(), kExitSubprocess);
  }
}

int runDumpCache(const std::filesystem::path &WorkspaceRoot,
                 const std::string &Target,
                 const std::optional<std::filesystem::path> &SamplePath,
                 const std::optional<std::filesystem::path> &OutputPath) {
  const auto Canonical = resolveTargetAlias(Target);
  const auto RootDir = resolvePathEnv("ROOT_DIR", WorkspaceRoot);
  const auto WorkDir = resolvePathEnv("WORK_DIR", RootDir / "work");
  const auto CacheDumpDir = WorkDir / "cache_dumps";

  std::optional<std::filesystem::path> ResolvedSample;
  std::string BaseName = "empty";
  if (SamplePath.has_value()) {
    ResolvedSample = normalizeFsPath(*SamplePath);
    if (!std::filesystem::is_regular_file(*ResolvedSample)) {
      throw TargetOpsError("样本不存在或不可读: " + SamplePath->string(),
                           kExitUsage);
    }
    BaseName = ResolvedSample->filename().string();
  }

  const std::string Suffix = Canonical == "smartdns"
                                 ? (".smartdns.cache.bin")
                                 : ("." + Canonical + ".cache.txt");
  const auto OutputFile = OutputPath.has_value()
                              ? normalizeFsPath(*OutputPath)
                              : (CacheDumpDir / (BaseName + Suffix));

  const auto LockPath = defaultResolverLockFilePath(RootDir);
  std::optional<ResolverLockFile> LockFile;
  if (std::filesystem::is_regular_file(LockPath)) {
    try {
      LockFile = loadResolverLockFileJson(LockPath);
    } catch (const std::exception &) {
    }
  }

  const auto BuildRoot = defaultBuildRootForResolver(RootDir, Canonical);
  const auto SourceRoot = resolveDefaultSourceRootForWorkspace(
      RootDir, LockFile, Canonical,
      defaultSourceRootForResolver(BuildRoot, Canonical));
  const auto RuntimeRoot = WorkDir / (Canonical + "_dump_runtime");
  std::filesystem::create_directories(CacheDumpDir);
  std::filesystem::create_directories(OutputFile.parent_path());
  std::filesystem::create_directories(RuntimeRoot);

  const auto Registry = makeDefaultResolverRegistry(RootDir);
  const auto &Adapter = Registry.require(Canonical);

  const auto ExpectedBinary =
      resolveWorkspaceBinaryForTarget(Canonical, BuildRoot);
  if (!isExecutableFile(ExpectedBinary)) {
    const auto BuildResult = Adapter.build(SourceRoot, BuildRoot);
    if (BuildResult.ExitCode != 0) {
      throw TargetOpsError(Canonical + " adapter-build 失败: rc=" +
                               std::to_string(BuildResult.ExitCode),
                           kExitSubprocess);
    }
    if (!isExecutableFile(ExpectedBinary)) {
      throw TargetOpsError("缺少可执行目标: " + ExpectedBinary.string(),
                           kExitDependency);
    }
  }

  setResolverBuildEnvForResolver(Canonical, BuildRoot);
  CommandResult DumpResult;
  try {
    if (ResolvedSample.has_value()) {
      const auto Bytes = readBinaryFile(*ResolvedSample);
      const auto Identity =
          buildSampleIdentity(ResolvedSample->filename().string(), Bytes);
      DumpResult = Adapter.runSample(
          {SourceRoot, BuildRoot, RuntimeRoot, *ResolvedSample, Identity.SampleId, {}});
      const auto AfterFile = RuntimeRoot / (Canonical + ".after.cache.txt");
      if (DumpResult.ExitCode == 0 && std::filesystem::is_regular_file(AfterFile) &&
          AfterFile != OutputFile) {
        std::filesystem::copy_file(
            AfterFile, OutputFile,
            std::filesystem::copy_options::overwrite_existing);
      }
    } else {
      DumpResult = Adapter.dumpCache(RuntimeRoot, OutputFile);
    }
  } catch (const ResolverExecutableError &Err) {
    throw TargetOpsError(Err.what(), kExitDependency);
  } catch (const std::exception &Err) {
    throw TargetOpsError(Err.what(), kExitSubprocess);
  }

  const bool OkExit =
      DumpResult.ExitCode == 0 ||
      (Canonical == "unbound" && DumpResult.ExitCode == 1);
  if (!OkExit) {
    throw TargetOpsError(Canonical + " dump-cache 异常退出: rc=" +
                             std::to_string(DumpResult.ExitCode),
                         kExitSubprocess);
  }
  std::error_code SizeErr;
  if (!std::filesystem::is_regular_file(OutputFile, SizeErr) ||
      std::filesystem::file_size(OutputFile, SizeErr) == 0U || SizeErr) {
    throw TargetOpsError("cache dump 为空: " + OutputFile.string(),
                         kExitSubprocess);
  }

  json::Value::Object Output;
  Output["target"] = Canonical;
  Output["output_file"] = OutputFile.string();
  Output["exit_code"] = DumpResult.ExitCode;
  std::cout << json::Value(Output).dump(2) << '\n';
  return 0;
}

SyncReplayResult
runReplayDiffCache(const std::filesystem::path &WorkspaceRoot,
                   const std::filesystem::path &SamplePath,
                   const std::optional<std::filesystem::path> &OutputDir) {
  const auto RootDir = resolvePathEnv("ROOT_DIR", WorkspaceRoot);
  const auto WorkDir = resolvePathEnv("WORK_DIR", RootDir / "work");
  const auto ResolvedSample = normalizeFsPath(SamplePath);
  if (!std::filesystem::is_regular_file(ResolvedSample)) {
    throw TargetOpsError("样本不存在或不可读: " + SamplePath.string(),
                         kExitUsage);
  }

  std::string SecondaryResolver = "unbound";
  if (const char *SecEnv = std::getenv("DNS_DIFF_SECONDARY_RESOLVER");
      SecEnv != nullptr && *SecEnv != '\0') {
    SecondaryResolver = resolveCacheResolverAlias(SecEnv);
  }

  const auto EffectiveOutputDir =
      OutputDir.has_value()
          ? normalizeFsPath(*OutputDir)
          : (WorkDir / "cache_dumps" /
             (ResolvedSample.filename().string() + ".replay_diff"));

  const auto LockPath = defaultResolverLockFilePath(RootDir);
  std::optional<ResolverLockFile> LockFile;
  if (std::filesystem::is_regular_file(LockPath)) {
    try {
      LockFile = loadResolverLockFileJson(LockPath);
    } catch (const std::exception &) {
    }
  }

  const auto Bind9BuildRoot = defaultBuildRootForResolver(RootDir, "bind9");
  const auto SecondaryBuildRoot =
      defaultBuildRootForResolver(RootDir, SecondaryResolver);
  const auto Bind9SourceRoot = resolveDefaultSourceRootForWorkspace(
      RootDir, LockFile, "bind9",
      defaultSourceRootForResolver(Bind9BuildRoot, "bind9"));
  const auto SecondarySourceRoot = resolveDefaultSourceRootForWorkspace(
      RootDir, LockFile, SecondaryResolver,
      defaultSourceRootForResolver(SecondaryBuildRoot, SecondaryResolver));

  const auto Registry = makeDefaultResolverRegistry(RootDir);
  const std::string ResolversCsv = "bind9," + SecondaryResolver;
  return executeSyncReplay(
      RootDir, LockFile, Registry, ResolvedSample, EffectiveOutputDir, false,
      Bind9BuildRoot, SecondaryBuildRoot, Bind9SourceRoot, SecondarySourceRoot,
      SecondaryResolver, ResolversCsv, ResolvedSample.filename().string());
}

TranscriptValidationResult
validateDst1TwoPartTranscript(const std::vector<std::uint8_t> &Bytes,
                              const std::string &Label) {
  TranscriptValidationResult Result;
  Result.TotalBytes = Bytes.size();
  if (Bytes.size() < 10U) {
    Result.ErrorMessage =
        Label + ": transcript seed 太短，无法解析现行 DST1 header";
    return Result;
  }
  if (std::memcmp(Bytes.data(), "DST1", 4) != 0) {
    Result.ErrorMessage =
        Label + ": transcript magic 非 DST1，拒绝作为现行 DST1 seed";
    return Result;
  }

  const int ResponseCount = static_cast<int>(Bytes[4]);
  const int ReservedOrVersion = static_cast<int>(Bytes[5]);
  const std::uint16_t QueryLen =
      static_cast<std::uint16_t>(Bytes[6]) |
      (static_cast<std::uint16_t>(Bytes[7]) << 8U);
  const std::uint16_t PostCheckLen =
      static_cast<std::uint16_t>(Bytes[8]) |
      (static_cast<std::uint16_t>(Bytes[9]) << 8U);

  Result.ResponseCount = ResponseCount;
  Result.HeaderVersion = ReservedOrVersion;
  Result.QueryLength = QueryLen;
  Result.PostCheckLength = PostCheckLen;

  constexpr int kMaxResponses = 16;
  if (ResponseCount > kMaxResponses) {
    Result.ErrorMessage = Label + ": response_count=" +
                          std::to_string(ResponseCount) + " 超出上限 " +
                          std::to_string(kMaxResponses);
    return Result;
  }

  size_t Offset = 10U;
  const size_t TableBytes = static_cast<size_t>(ResponseCount) * 2U;
  if (Bytes.size() < Offset + TableBytes) {
    Result.ErrorMessage =
        Label + ": transcript seed 不完整，缺少 response length 表";
    return Result;
  }

  size_t TotalResponsePayload = 0;
  for (int Index = 0; Index < ResponseCount; ++Index) {
    const std::uint16_t RespLen =
        static_cast<std::uint16_t>(Bytes[Offset]) |
        (static_cast<std::uint16_t>(Bytes[Offset + 1]) << 8U);
    TotalResponsePayload += RespLen;
    Offset += 2U;
  }

  const size_t ExpectedTotal =
      Offset + static_cast<size_t>(QueryLen) + TotalResponsePayload +
      static_cast<size_t>(PostCheckLen);
  if (ReservedOrVersion == 0 && QueryLen > 0 && ExpectedTotal == Bytes.size()) {
    Result.Valid = true;
    return Result;
  }

  if (ReservedOrVersion == 0) {
    Result.ErrorMessage =
        Label + ": transcript version=0，布局不符合现行 DST1 两段式格式";
  } else {
    Result.ErrorMessage = Label + ": transcript header[5]=" +
                          std::to_string(ReservedOrVersion) +
                          "，布局不符合现行 DST1 两段式格式";
  }
  return Result;
}

int runTranscriptValidate(const std::filesystem::path &SamplePath) {
  const auto Resolved = normalizeFsPath(SamplePath);
  const auto Bytes = readBinaryFile(Resolved);
  const auto Validation =
      validateDst1TwoPartTranscript(Bytes, Resolved.string());
  if (!Validation.Valid) {
    std::cerr << Validation.ErrorMessage << '\n';
    return kExitUsage;
  }
  return 0;
}

} // namespace dnslab
