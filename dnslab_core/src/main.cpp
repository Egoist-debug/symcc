#include "dnslab_core/aggregation.hpp"
#include "dnslab_core/concrete_adapters.hpp"
#include "dnslab_core/cache_analysis.hpp"
#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/experiment_config.hpp"
#include "dnslab_core/follow_diff.hpp"
#include "dnslab_core/input_model_eval.hpp"
#include "dnslab_core/matrix_runner.hpp"
#include "dnslab_core/oracle.hpp"
#include "dnslab_core/publication_audit.hpp"
#include "dnslab_core/release_analysis.hpp"
#include "dnslab_core/replay_failure.hpp"
#include "dnslab_core/reporting.hpp"
#include "dnslab_core/resolver_lock.hpp"
#include "dnslab_core/target_ops.hpp"
#include "dnslab_core/transcript.hpp"

#include <CLI/CLI.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace {

std::vector<uint8_t> readBinaryFile(const std::filesystem::path &InputPath) {
  std::ifstream Input(InputPath, std::ios::binary);
  if (!Input) {
    throw std::runtime_error("无法读取文件: " + InputPath.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(Input)),
                              std::istreambuf_iterator<char>());
}

std::string readTextFile(const std::filesystem::path &InputPath) {
  std::ifstream Input(InputPath);
  if (!Input) {
    throw std::runtime_error("无法读取文件: " + InputPath.string());
  }
  return std::string((std::istreambuf_iterator<char>(Input)),
                     std::istreambuf_iterator<char>());
}

void writeJsonFile(const std::filesystem::path &OutputPath,
                   const dnslab::json::Value &Payload) {
  std::filesystem::create_directories(OutputPath.parent_path());
  std::ofstream Output(OutputPath);
  if (!Output) {
    throw std::runtime_error("无法写入文件: " + OutputPath.string());
  }
  Output << Payload.dump(2) << '\n';
}

std::filesystem::path normalizePath(const std::filesystem::path &InputPath) {
  std::error_code Error;
  const auto Absolute = std::filesystem::absolute(InputPath, Error);
  if (Error) {
    return InputPath.lexically_normal();
  }
  return Absolute.lexically_normal();
}

std::optional<std::filesystem::path>
resolveSelfExecutableFromArgv0(const char *Argv0) {
  if (Argv0 == nullptr || *Argv0 == '\0') {
    return std::nullopt;
  }
  const std::filesystem::path Candidate(Argv0);
  if (Candidate.is_absolute()) {
    return normalizePath(Candidate);
  }
  if (Candidate.has_parent_path()) {
    return normalizePath(std::filesystem::current_path() / Candidate);
  }
  if (const char *PathEnv = std::getenv("PATH")) {
    std::stringstream Stream(PathEnv);
    std::string Entry;
    while (std::getline(Stream, Entry, ':')) {
      if (Entry.empty()) {
        continue;
      }
      const auto Resolved = std::filesystem::path(Entry) / Candidate;
      if (std::filesystem::exists(Resolved)) {
        return normalizePath(Resolved);
      }
    }
  }
  return std::nullopt;
}

std::filesystem::path resolveSelfExecutablePath(const char *Argv0 = nullptr) {
  if (const char *SelfExecutable = std::getenv("DNSLAB_SELF_EXECUTABLE");
      SelfExecutable != nullptr && *SelfExecutable != '\0') {
    return normalizePath(SelfExecutable);
  }
  std::error_code Error;
  const auto SelfPath = std::filesystem::read_symlink("/proc/self/exe", Error);
  if (!Error && !SelfPath.empty()) {
    return normalizePath(SelfPath);
  }
  if (const auto Argv0Path = resolveSelfExecutableFromArgv0(Argv0);
      Argv0Path.has_value()) {
    return *Argv0Path;
  }
  return normalizePath(std::filesystem::current_path() /
                       "build/linux/x86_64/release/dnslabctl");
}

std::string requireOption(const std::vector<std::string> &Args,
                          const std::string &Name) {
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == Name) {
      return Args[Index + 1];
    }
  }
  throw std::runtime_error("缺少参数: " + Name);
}

std::optional<std::string> optionalOption(const std::vector<std::string> &Args,
                                          const std::string &Name) {
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == Name) {
      return Args[Index + 1];
    }
  }
  return std::nullopt;
}

std::filesystem::path requireCommandPath(const std::vector<std::string> &Args,
                                         const std::string &Name) {
  return normalizePath(requireOption(Args, Name));
}

void printJsonValue(const dnslab::json::Value &Value) {
  std::cout << Value.dump(2) << '\n';
}

std::optional<dnslab::ResolverLockFile>
loadDefaultResolverLockIfPresent(const std::filesystem::path &WorkspaceRoot) {
  const auto LockPath = dnslab::defaultResolverLockFilePath(WorkspaceRoot);
  if (!std::filesystem::is_regular_file(LockPath)) {
    return std::nullopt;
  }
  try {
    return dnslab::loadResolverLockFileJson(LockPath);
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

struct AdapterCommandContext {
  std::string ResolverName;
  std::filesystem::path BuildRoot;
  std::filesystem::path SourceRoot;
  const dnslab::ResolverAdapter *Adapter = nullptr;
};

struct MainCommandContext {
  std::filesystem::path WorkspaceRoot;
  std::string SelfExecutableCommand;
  std::optional<dnslab::ResolverLockFile> DefaultResolverLock;
  dnslab::ResolverRegistry RuntimeRegistry;
};

std::string compactJson(const dnslab::json::Value &Value) {
  return Value.dump(0);
}

std::string joinNotes(const std::vector<std::string> &Notes) {
  if (Notes.empty()) {
    return "_";
  }
  std::ostringstream Stream;
  for (size_t Index = 0; Index < Notes.size(); ++Index) {
    if (Index != 0) {
      Stream << " | ";
    }
    Stream << Notes[Index];
  }
  return Stream.str();
}

std::string joinValues(const std::vector<std::string> &Values,
                       const std::string &Separator) {
  std::ostringstream Stream;
  for (size_t Index = 0; Index < Values.size(); ++Index) {
    if (Index != 0) {
      Stream << Separator;
    }
    Stream << Values[Index];
  }
  return Stream.str();
}

dnslab::json::Value::Object buildAdapterCommandOutput(
    const std::string &ResolverName, const std::filesystem::path &SourceRoot,
    const std::filesystem::path &BuildRoot,
    const dnslab::CommandResult &CommandResult,
    const std::optional<std::filesystem::path> &RunRoot = std::nullopt,
    const std::optional<std::filesystem::path> &SamplePath = std::nullopt,
    const std::optional<std::filesystem::path> &OutputFile = std::nullopt) {
  dnslab::json::Value::Object Output;
  Output["resolver"] = ResolverName;
  Output["source_root"] = normalizePath(SourceRoot).string();
  Output["build_root"] = normalizePath(BuildRoot).string();
  if (RunRoot.has_value()) {
    Output["run_root"] = normalizePath(*RunRoot).string();
  }
  if (SamplePath.has_value()) {
    Output["sample"] = normalizePath(*SamplePath).string();
  }
  if (OutputFile.has_value()) {
    Output["output_file"] = normalizePath(*OutputFile).string();
  }
  Output["exit_code"] = CommandResult.ExitCode;
  Output["stdout"] = CommandResult.StdoutText;
  Output["stderr"] = CommandResult.StderrText;
  return Output;
}

dnslab::json::Value::Object
buildAdapterReplayOutput(const std::string &ResolverName,
                         const dnslab::ResolverRunResult &ReplayResult) {
  auto Output = dnslab::buildResolverRunJson(ReplayResult);
  Output["resolver"] = ResolverName;
  return Output;
}

void writeCaseStudyMarkdown(const std::filesystem::path &CaseStudyPath,
                            const dnslab::SyncReplayResult &Result,
                            const std::string &ReplayCommand) {
  const auto ExecutedResolversText =
      joinValues(Result.ExecutedResolvers, ",");
  const auto SkippedResolversJson =
      dnslab::buildSkippedResolversJson(Result.SkippedResolvers);
  const auto ResolverDiffsJson =
      dnslab::buildResolverDiffsJson(Result.Triage);
  std::ofstream CaseStudyFile(CaseStudyPath);
  CaseStudyFile << "# " << Result.Identity.SampleId << "\n\n";
  CaseStudyFile << "- semantic_outcome: " << Result.Triage.SemanticOutcome
                << "\n";
  CaseStudyFile << "- manual_truth_status: "
                << Result.Triage.ManualTruthStatus << "\n";
  CaseStudyFile << "- executed_resolvers: " << ExecutedResolversText << "\n";
  CaseStudyFile << "- skipped_resolvers_json: "
                << compactJson(SkippedResolversJson) << "\n";
  CaseStudyFile << "- diff_detected: "
                << (Result.Triage.DiffDetected ? "true" : "false") << "\n";
  CaseStudyFile << "- resolver_diffs_json: "
                << compactJson(ResolverDiffsJson) << "\n";
  CaseStudyFile << "- notes: " << joinNotes(Result.Triage.Notes) << "\n";
  CaseStudyFile << "- transcript: "
                << (Result.ArtifactDir / "sample.bin").string() << "\n";
  CaseStudyFile << "- oracle: "
                << (Result.ArtifactDir / "oracle.json").string() << "\n";
  for (const auto &ResolverName : Result.ExecutedResolvers) {
    const auto ResolverFound = Result.ResolverRuns.find(ResolverName);
    if (ResolverFound == Result.ResolverRuns.end()) {
      continue;
    }
    CaseStudyFile << "- " << ResolverName
                  << "_before_cache: "
                  << ResolverFound->second.BeforeCache.string() << "\n";
    CaseStudyFile << "- " << ResolverName
                  << "_after_cache: "
                  << ResolverFound->second.AfterCache.string() << "\n";
  }
  for (const auto &ResolverName : Result.ExecutedResolvers) {
    const auto ResolverFound = Result.ResolverRuns.find(ResolverName);
    if (ResolverFound == Result.ResolverRuns.end()) {
      continue;
    }
    CaseStudyFile << "- " << ResolverName << "_logs:\n";
    for (const auto &Path : ResolverFound->second.Logs) {
      CaseStudyFile << "  - " << Path.string() << "\n";
    }
  }
  CaseStudyFile << "- replay_command: `" << ReplayCommand << "`\n";
}

void appendCaseStudyIndexRow(std::ostream &CaseStudyIndex,
                             const dnslab::SyncReplayResult &Result,
                             const std::filesystem::path &CaseStudyPath,
                             const std::string &ReplayCommand) {
  CaseStudyIndex << Result.Identity.SampleId << '\t'
                 << Result.Triage.SemanticOutcome << '\t'
                 << "oracle_audit_candidate" << '\t'
                 << CaseStudyPath.string() << '\t' << ReplayCommand << '\t'
                 << joinValues(Result.ExecutedResolvers, ",") << '\t'
                 << (Result.Triage.DiffDetected ? "true" : "false")
                 << '\t'
                 << compactJson(dnslab::buildResolverDiffsJson(Result.Triage))
                 << '\n';
}

std::optional<bool> objectBoolValue(const dnslab::json::Value::Object &Object,
                                    const std::string &Key) {
  const auto Found = Object.find(Key);
  if (Found == Object.end()) {
    return std::nullopt;
  }
  if (const auto *BoolValue = std::get_if<bool>(&Found->second.storage())) {
    return *BoolValue;
  }
  return std::nullopt;
}

bool anyResolverTrue(const dnslab::json::Value::Object &Object) {
  for (const auto &[ResolverName, Value] : Object) {
    (void)ResolverName;
    if (const auto *BoolValue = std::get_if<bool>(&Value.storage())) {
      if (*BoolValue) {
        return true;
      }
    }
  }
  return false;
}

struct BatchReplayRowData {
  dnslab::json::Value::Object ResponseAcceptedByResolver;
  dnslab::json::Value::Object SecondQueryHitByResolver;
  dnslab::json::Value::Object CacheEntryCreatedByResolver;
  std::string ExecutedResolversText;
  dnslab::json::Value SkippedResolversJson;
  dnslab::json::Value ResolverDiffsJson;
  bool ResponseAcceptedAny = false;
  bool SecondQueryHitAny = false;
  bool CacheEntryCreatedAny = false;
  bool OracleDiffAny = false;
  bool CacheDiffAny = false;
  bool OracleEligible = false;
};

BatchReplayRowData buildBatchReplayRowData(const dnslab::SyncReplayResult &Result) {
  const auto buildResolverBoolMap =
      [&](const std::string &FieldSuffix) {
        dnslab::json::Value::Object Output;
        for (const auto &ResolverName : Result.ExecutedResolvers) {
          const auto OracleFound = Result.OracleByResolver.find(ResolverName);
          const auto Value =
              OracleFound == Result.OracleByResolver.end()
                  ? std::optional<bool>()
                  : objectBoolValue(OracleFound->second,
                                    ResolverName + "." + FieldSuffix);
          if (Value.has_value()) {
            Output[ResolverName] = *Value;
          } else {
            Output[ResolverName] = dnslab::json::Value();
          }
        }
        return Output;
      };

  BatchReplayRowData Output;
  Output.ResponseAcceptedByResolver =
      buildResolverBoolMap("response_accepted");
  Output.SecondQueryHitByResolver = buildResolverBoolMap("second_query_hit");
  Output.CacheEntryCreatedByResolver =
      buildResolverBoolMap("cache_entry_created");
  Output.ExecutedResolversText = joinValues(Result.ExecutedResolvers, ",");
  Output.SkippedResolversJson =
      dnslab::buildSkippedResolversJson(Result.SkippedResolvers);
  Output.ResolverDiffsJson = dnslab::buildResolverDiffsJson(Result.Triage);
  Output.ResponseAcceptedAny =
      anyResolverTrue(Output.ResponseAcceptedByResolver);
  Output.SecondQueryHitAny =
      anyResolverTrue(Output.SecondQueryHitByResolver);
  Output.CacheEntryCreatedAny =
      anyResolverTrue(Output.CacheEntryCreatedByResolver);
  Output.OracleEligible =
      Result.Triage.AnalysisState == "included" &&
      Result.Triage.OracleAuditCandidate;
  Output.OracleDiffAny = std::any_of(
      Result.Triage.ResolverDifferences.begin(),
      Result.Triage.ResolverDifferences.end(),
      [](const dnslab::ResolverPairDifference &Difference) {
        return !Difference.OracleDiffFields.empty();
      });
  Output.CacheDiffAny = Result.CacheDiff.DiffDetected;
  return Output;
}

struct BatchReplayAccumulator {
  std::vector<dnslab::SampleMeta> MetaRecords;
  std::vector<dnslab::ClusterRecord> ClusterRecords;
  size_t CompletedCount = 0;
  size_t FailedCount = 0;
  size_t IncludedCount = 0;
  size_t ExcludedCount = 0;
  size_t UnknownCount = 0;
  size_t OracleAuditCount = 0;
  size_t CaseStudyCount = 0;
  size_t DiffDetectedCount = 0;
  std::map<std::string, int> FailurePrimaryCounts;
  std::map<std::string, int> SignalEligibleCounts;
  std::map<std::string, int> SignalPendingCounts;
  std::map<std::string, int> ExecutedResolverSampleCounts;
  std::map<std::string, int> SkippedResolverSampleCounts;
  std::map<std::string, int> ResolverPairDiffCounts;
};

void updateBatchReplaySignal(BatchReplayAccumulator &Accumulator,
                             const std::string &Name,
                             bool EligibleCondition) {
  if (!EligibleCondition) {
    return;
  }
  ++Accumulator.SignalEligibleCounts[Name];
  ++Accumulator.SignalPendingCounts[Name];
}

void accumulateBatchReplayResult(BatchReplayAccumulator &Accumulator,
                                 const dnslab::SyncReplayResult &Result) {
  Accumulator.MetaRecords.push_back(Result.Meta);
  Accumulator.ClusterRecords.push_back({Result.Meta, Result.Fingerprint});
  if (Result.Failed) {
    ++Accumulator.FailedCount;
  } else {
    ++Accumulator.CompletedCount;
  }

  if (Result.Triage.AnalysisState == "included") {
    ++Accumulator.IncludedCount;
  } else if (Result.Triage.AnalysisState == "excluded") {
    ++Accumulator.ExcludedCount;
  } else {
    ++Accumulator.UnknownCount;
  }
  ++Accumulator.FailurePrimaryCounts[Result.Triage.FailureBucketPrimary];
  if (Result.Triage.OracleAuditCandidate) {
    ++Accumulator.OracleAuditCount;
  }
  if (Result.Triage.DiffDetected) {
    ++Accumulator.DiffDetectedCount;
  }
  for (const auto &ResolverName : Result.ExecutedResolvers) {
    ++Accumulator.ExecutedResolverSampleCounts[ResolverName];
  }
  for (const auto &[ResolverName, Reason] : Result.SkippedResolvers) {
    (void)Reason;
    ++Accumulator.SkippedResolverSampleCounts[ResolverName];
  }
  for (const auto &Difference : Result.Triage.ResolverDifferences) {
    const std::string PairName =
        Difference.LeftResolver + "_vs_" + Difference.RightResolver;
    ++Accumulator.ResolverPairDiffCounts[PairName];
  }
}

void writeOracleAuditRow(std::ostream &OracleAudit,
                         const dnslab::SyncReplayResult &Result,
                         const BatchReplayRowData &RowData) {
  OracleAudit << Result.Identity.SampleId << '\t'
              << Result.Triage.AnalysisState << '\t'
              << Result.Triage.Status << '\t'
              << Result.Triage.SemanticOutcome << '\t'
              << (Result.Triage.OracleAuditCandidate ? "true" : "false")
              << '\t'
              << (Result.Triage.CaseStudyCandidate ? "true" : "false")
              << '\t' << RowData.ExecutedResolversText << '\t'
              << compactJson(RowData.SkippedResolversJson) << '\t'
              << (Result.Triage.DiffDetected ? "true" : "false") << '\t'
              << compactJson(RowData.ResolverDiffsJson) << '\t'
              << (RowData.ResponseAcceptedAny ? "true" : "false") << '\t'
              << (RowData.SecondQueryHitAny ? "true" : "false") << '\t'
              << (RowData.CacheEntryCreatedAny ? "true" : "false") << '\t'
              << compactJson(dnslab::json::Value(RowData.ResponseAcceptedByResolver))
              << '\t'
              << compactJson(dnslab::json::Value(RowData.SecondQueryHitByResolver))
              << '\t'
              << compactJson(dnslab::json::Value(RowData.CacheEntryCreatedByResolver))
              << '\n';
}

void writeFailureTaxonomyRow(std::ostream &FailureTaxonomy,
                             const dnslab::SyncReplayResult &Result) {
  FailureTaxonomy << Result.Identity.SampleId << '\t'
                  << Result.Triage.FailureBucketPrimary << '\t'
                  << Result.Triage.FailureBucketDetail << '\t'
                  << Result.Triage.AnalysisState << '\t'
                  << Result.Triage.ExcludeReason.value_or("_") << '\t'
                  << Result.Triage.SemanticOutcome << '\n';
}

dnslab::json::Value::Object
buildBatchOracleReliabilityPayload(const BatchReplayAccumulator &Accumulator) {
  const auto signalCount =
      [](const std::map<std::string, int> &Counts, const std::string &Name) {
        const auto Found = Counts.find(Name);
        return static_cast<std::int64_t>(Found == Counts.end() ? 0 : Found->second);
      };
  dnslab::json::Value::Object OracleReliability;
  dnslab::json::Value::Object Signals;
  for (const auto &SignalName : {"response_accepted_any", "second_query_hit_any",
                                 "cache_entry_created_any", "oracle_diff_any"}) {
    dnslab::json::Value::Object Bucket;
    Bucket["eligible_count"] =
        signalCount(Accumulator.SignalEligibleCounts, SignalName);
    Bucket["pending_manual_count"] =
        signalCount(Accumulator.SignalPendingCounts, SignalName);
    Bucket["judged_count"] = static_cast<std::int64_t>(0);
    Bucket["confirmed_relevant_count"] = static_cast<std::int64_t>(0);
    Bucket["false_positive_count"] = static_cast<std::int64_t>(0);
    Bucket["inconclusive_count"] = static_cast<std::int64_t>(0);
    Signals[SignalName] = Bucket;
  }
  dnslab::json::Value::Object SignalCombos;
  dnslab::json::Value::Object ComboBucket;
  ComboBucket["eligible_count"] =
      signalCount(Accumulator.SignalEligibleCounts,
                  "oracle_diff_plus_cache_diff");
  ComboBucket["pending_manual_count"] =
      signalCount(Accumulator.SignalPendingCounts,
                  "oracle_diff_plus_cache_diff");
  ComboBucket["judged_count"] = static_cast<std::int64_t>(0);
  ComboBucket["confirmed_relevant_count"] = static_cast<std::int64_t>(0);
  ComboBucket["false_positive_count"] = static_cast<std::int64_t>(0);
  ComboBucket["inconclusive_count"] = static_cast<std::int64_t>(0);
  SignalCombos["oracle_diff_plus_cache_diff"] = ComboBucket;
  OracleReliability["signals"] = Signals;
  OracleReliability["signal_combos"] = SignalCombos;
  return OracleReliability;
}

dnslab::json::Value::Object buildBatchSummaryPayload(
    const BatchReplayAccumulator &Accumulator, const std::string &SecondaryResolver,
    size_t SampleCount, size_t ClusterCount, size_t ManifestSize,
    size_t ReproducedCount, double ReproRate,
    const dnslab::RunComparabilityPayload &Comparability) {
  dnslab::json::Value::Object Summary;
  Summary["generated_at"] = dnslab::utcTimestampNow();
  Summary["status"] =
      Accumulator.FailedCount == 0 ? "success" : "partial_failure";
  Summary["compatibility_secondary_resolver"] = SecondaryResolver;
  Summary["sample_count"] = static_cast<std::int64_t>(SampleCount);
  Summary["completed_count"] =
      static_cast<std::int64_t>(Accumulator.CompletedCount);
  Summary["failed_count"] = static_cast<std::int64_t>(Accumulator.FailedCount);
  Summary["diff_detected_sample_count"] =
      static_cast<std::int64_t>(Accumulator.DiffDetectedCount);
  dnslab::json::Value::Object AnalysisStateCounts;
  AnalysisStateCounts["included"] =
      static_cast<std::int64_t>(Accumulator.IncludedCount);
  AnalysisStateCounts["excluded"] =
      static_cast<std::int64_t>(Accumulator.ExcludedCount);
  AnalysisStateCounts["unknown"] =
      static_cast<std::int64_t>(Accumulator.UnknownCount);
  Summary["analysis_state"] = AnalysisStateCounts;
  dnslab::json::Value::Array ExecutedResolversSummary;
  for (const auto &[ResolverName, Count] :
       Accumulator.ExecutedResolverSampleCounts) {
    (void)Count;
    ExecutedResolversSummary.emplace_back(ResolverName);
  }
  Summary["executed_resolvers"] = ExecutedResolversSummary;
  dnslab::json::Value::Object ExecutedResolverCounts;
  for (const auto &[ResolverName, Count] :
       Accumulator.ExecutedResolverSampleCounts) {
    ExecutedResolverCounts[ResolverName] = static_cast<std::int64_t>(Count);
  }
  Summary["executed_resolver_sample_counts"] =
      dnslab::json::Value(ExecutedResolverCounts);
  dnslab::json::Value::Object SkippedResolverCounts;
  for (const auto &[ResolverName, Count] :
       Accumulator.SkippedResolverSampleCounts) {
    SkippedResolverCounts[ResolverName] = static_cast<std::int64_t>(Count);
  }
  Summary["skipped_resolver_sample_counts"] =
      dnslab::json::Value(SkippedResolverCounts);
  dnslab::json::Value::Object ResolverDiffCounts;
  for (const auto &[ResolverPair, Count] :
       Accumulator.ResolverPairDiffCounts) {
    ResolverDiffCounts[ResolverPair] = static_cast<std::int64_t>(Count);
  }
  Summary["resolver_pair_diff_counts"] =
      dnslab::json::Value(ResolverDiffCounts);
  Summary["oracle_audit_candidate_count"] =
      static_cast<std::int64_t>(Accumulator.OracleAuditCount);
  Summary["case_study_candidate_count"] =
      static_cast<std::int64_t>(Accumulator.CaseStudyCount);
  Summary["cluster_count"] = static_cast<std::int64_t>(ClusterCount);
  Summary["contract_version"] = dnslab::kContractVersion;
  Summary["manifest_size"] = static_cast<std::int64_t>(ManifestSize);
  Summary["reproduced_count"] = static_cast<std::int64_t>(ReproducedCount);
  Summary["repro_rate"] = ReproRate;
  Summary["comparability"] = dnslab::toJson(Comparability);
  return Summary;
}

void writeBatchAblationMatrix(const std::filesystem::path &RunRoot) {
  std::ofstream AblationMatrix(RunRoot / "ablation_matrix.tsv");
  AblationMatrix << "module\tstatus\n";
  AblationMatrix << "mutator\ton\n";
  AblationMatrix << "cache-delta\ton\n";
  AblationMatrix << "triage\ton\n";
  AblationMatrix << "symcc\ton\n";
}

void writeBatchClusterCounts(
    const std::filesystem::path &RunRoot,
    const std::vector<dnslab::ClusterSummary> &Clusters) {
  std::ofstream ClusterCounts(RunRoot / "cluster_counts.tsv");
  ClusterCounts << "cluster_key\tcount\n";
  if (Clusters.empty()) {
    ClusterCounts << "_\t0\n";
    return;
  }
  for (const auto &Cluster : Clusters) {
    ClusterCounts << Cluster.ClusterKey << '\t' << Cluster.SampleCount << '\n';
  }
}

void writeBatchExclusionSummary(const std::filesystem::path &RunRoot,
                                const BatchReplayAccumulator &Accumulator,
                                size_t SampleCount) {
  std::ofstream ExclusionSummary(RunRoot / "exclusion_summary.tsv");
  ExclusionSummary << "failure_bucket_primary\tanalysis_state\tcount\n";
  const auto failureCount =
      [&](const std::string &Primary) {
        const auto Found = Accumulator.FailurePrimaryCounts.find(Primary);
        return Found == Accumulator.FailurePrimaryCounts.end() ? 0
                                                               : Found->second;
      };
  const std::vector<std::pair<std::string, std::string>> FailureOrder = {
      {"semantic_diff", "included"},
      {"valid_negative", "included"},
      {"input_parse_failure", "unknown"},
      {"infra_artifact_failure", "excluded"},
      {"orchestrator_compat_failure", "excluded"},
      {"target_runtime_failure", "unknown"},
  };
  for (const auto &[Primary, AnalysisState] : FailureOrder) {
    ExclusionSummary << Primary << '\t' << AnalysisState << '\t'
                     << failureCount(Primary) << '\n';
  }
  ExclusionSummary << "__total__\t-\t" << SampleCount << '\n';
}

void writeBatchReproRate(const std::filesystem::path &RunRoot,
                         size_t ManifestSize, size_t ReproducedCount,
                         double ReproRate) {
  std::ofstream ReproRateFile(RunRoot / "repro_rate.tsv");
  ReproRateFile << "metric\tvalue\n";
  ReproRateFile << "manifest_size\t" << ManifestSize << '\n';
  ReproRateFile << "reproduced_count\t" << ReproducedCount << '\n';
  ReproRateFile << "repro_rate\t" << ReproRate << '\n';
}

std::vector<dnslab::ReportArtifact>
buildBatchReportArtifacts(const std::filesystem::path &RunRoot,
                          const std::string &BatchSyncReplayCommand) {
  return {
      {"summary", (RunRoot / "summary.json").string(), BatchSyncReplayCommand},
      {"ablation_matrix", (RunRoot / "ablation_matrix.tsv").string(),
       BatchSyncReplayCommand},
      {"cluster_counts", (RunRoot / "cluster_counts.tsv").string(),
       BatchSyncReplayCommand},
      {"repro_rate", (RunRoot / "repro_rate.tsv").string(),
       BatchSyncReplayCommand},
      {"oracle_audit", (RunRoot / "oracle_audit.tsv").string(),
       BatchSyncReplayCommand},
      {"oracle_reliability", (RunRoot / "oracle_reliability.json").string(),
       BatchSyncReplayCommand},
      {"failure_taxonomy", (RunRoot / "failure_taxonomy.tsv").string(),
       BatchSyncReplayCommand},
      {"exclusion_summary", (RunRoot / "exclusion_summary.tsv").string(),
       BatchSyncReplayCommand},
      {"cluster", (RunRoot / "cluster.tsv").string(), BatchSyncReplayCommand},
      {"case_studies_index", (RunRoot / "case_studies/index.tsv").string(),
       BatchSyncReplayCommand},
  };
}

std::filesystem::path resolveCommandWorkspaceRoot(
    const std::vector<std::string> &Args,
    const std::filesystem::path &DefaultWorkspaceRoot);
std::filesystem::path resolveCommandLockFilePath(
    const std::vector<std::string> &Args,
    const std::filesystem::path &DefaultLockPath);
std::optional<std::string> resolveCommandOptionalText(
    const std::vector<std::string> &Args, const std::string &OptionName);
std::optional<std::filesystem::path> resolveCommandOptionalPath(
    const std::vector<std::string> &Args, const std::string &OptionName);
std::filesystem::path resolveAdapterSourceRootForWorkspace(
    const std::vector<std::string> &CommandArgs,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const std::string &ResolverName,
    const std::filesystem::path &BuildRoot);
AdapterCommandContext buildAdapterCommandContext(
    const std::vector<std::string> &CommandArgs,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const dnslab::ResolverRegistry &RuntimeRegistry);

int runAdapterBuildCommand(const AdapterCommandContext &Context) {
  const auto BuildResult =
      Context.Adapter->build(Context.SourceRoot, Context.BuildRoot);
  const auto Output = buildAdapterCommandOutput(
      Context.ResolverName, Context.SourceRoot, Context.BuildRoot, BuildResult);
  printJsonValue(dnslab::json::Value(Output));
  return BuildResult.ExitCode;
}

template <typename SetResolverBuildEnvFn>
int runAdapterDumpCacheCommand(const std::vector<std::string> &Args,
                               const AdapterCommandContext &Context,
                               SetResolverBuildEnvFn SetResolverBuildEnv) {
  const auto RunRoot = requireCommandPath(Args, "--run-root");
  std::optional<std::filesystem::path> SamplePath;
  std::optional<std::filesystem::path> OutputFile;
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == "--sample") {
      SamplePath = normalizePath(Args[Index + 1]);
    } else if (Args[Index] == "--output-file") {
      OutputFile = normalizePath(Args[Index + 1]);
    }
  }

  std::filesystem::create_directories(RunRoot);
  SetResolverBuildEnv(Context.ResolverName, Context.BuildRoot);

  dnslab::CommandResult DumpResult;
  std::filesystem::path EffectiveOutput;
  if (SamplePath.has_value()) {
    const auto SampleBytes = readBinaryFile(*SamplePath);
    const auto SampleIdentity = dnslab::buildSampleIdentity(
        SamplePath->filename().string(), SampleBytes);
    DumpResult = Context.Adapter->runSample(
        {Context.SourceRoot, Context.BuildRoot, RunRoot, *SamplePath,
         SampleIdentity.SampleId, {}});
    EffectiveOutput = RunRoot / (Context.ResolverName + ".after.cache.txt");
  } else {
    EffectiveOutput = OutputFile.value_or(
        RunRoot / (Context.ResolverName + ".before.cache.txt"));
    DumpResult = Context.Adapter->dumpCache(RunRoot, EffectiveOutput);
  }

  if (OutputFile.has_value() && EffectiveOutput != *OutputFile &&
      std::filesystem::is_regular_file(EffectiveOutput)) {
    std::filesystem::create_directories(OutputFile->parent_path());
    std::filesystem::copy_file(EffectiveOutput, *OutputFile,
                               std::filesystem::copy_options::overwrite_existing);
    EffectiveOutput = *OutputFile;
  }

  const auto Output = buildAdapterCommandOutput(
      Context.ResolverName, Context.SourceRoot, Context.BuildRoot, DumpResult,
      RunRoot, SamplePath, EffectiveOutput);
  printJsonValue(dnslab::json::Value(Output));
  return DumpResult.ExitCode;
}

template <typename SetResolverBuildEnvFn>
int runAdapterReplayCommand(const std::vector<std::string> &Args,
                            const AdapterCommandContext &Context,
                            SetResolverBuildEnvFn SetResolverBuildEnv) {
  const auto RunRoot = requireCommandPath(Args, "--run-root");
  const auto SamplePath = requireCommandPath(Args, "--sample");
  std::filesystem::create_directories(RunRoot);
  SetResolverBuildEnv(Context.ResolverName, Context.BuildRoot);

  const auto BeforeCache = RunRoot / (Context.ResolverName + ".before.cache.txt");
  const auto DumpResult = Context.Adapter->dumpCache(RunRoot, BeforeCache);
  if (DumpResult.ExitCode != 0) {
    std::cerr << "adapter dump-cache 失败\n";
    return DumpResult.ExitCode;
  }

  const auto RunResult = Context.Adapter->runSample(
      {Context.SourceRoot, Context.BuildRoot, RunRoot, SamplePath,
       SamplePath.filename().string(), {}});
  const auto Oracle =
      Context.Adapter->parseOracle(RunRoot / (Context.ResolverName + ".stderr"));

  dnslab::ResolverRunResult ReplayResultRow;
  ReplayResultRow.DumpResult = DumpResult;
  ReplayResultRow.RunResult = RunResult;
  ReplayResultRow.Oracle = Oracle;
  ReplayResultRow.BeforeCache = BeforeCache;
  ReplayResultRow.AfterCache = RunRoot / (Context.ResolverName + ".after.cache.txt");
  ReplayResultRow.StderrPath = RunRoot / (Context.ResolverName + ".stderr");
  ReplayResultRow.Logs = Context.Adapter->collectLogs(RunRoot);
  const auto Output =
      buildAdapterReplayOutput(Context.ResolverName, ReplayResultRow);
  printJsonValue(dnslab::json::Value(Output));
  return RunResult.ExitCode;
}

int runSyncReplayCliCommand(
    const std::vector<std::string> &Args,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const dnslab::ResolverRegistry &RuntimeRegistry) {
  const auto SamplePath = requireCommandPath(Args, "--sample");
  const auto RunRoot = requireCommandPath(Args, "--run-root");
  const auto QueueEventId = optionalOption(Args, "--queue-event-id");
  const auto Context =
      dnslab::resolveSyncReplayCommandContext(Args, WorkspaceRoot, DefaultResolverLock);

  const auto ReplayResult = dnslab::executeSyncReplay(
      WorkspaceRoot, DefaultResolverLock, RuntimeRegistry, SamplePath, RunRoot,
      false, Context.Bind9BuildRoot, Context.SecondaryBuildRoot,
      Context.Bind9SourceRoot, Context.SecondarySourceRoot,
      Context.SecondaryResolverName, Context.RequestedResolversCsv,
      QueueEventId);

  const auto Output = dnslab::buildSyncReplayCliOutput(ReplayResult);
  printJsonValue(dnslab::json::Value(Output));
  return ReplayResult.ExitCode;
}

int runBatchSyncReplayCommand(
    const std::vector<std::string> &Args,
    const std::string &SelfExecutableCommand,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const dnslab::ResolverRegistry &RuntimeRegistry) {
  const auto SampleDir = requireCommandPath(Args, "--sample-dir");
  const auto RunRoot = requireCommandPath(Args, "--run-root");
  const auto Context =
      dnslab::resolveSyncReplayCommandContext(Args, WorkspaceRoot, DefaultResolverLock);
  std::optional<size_t> Limit;
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == "--limit") {
      Limit = static_cast<size_t>(std::stoul(Args[Index + 1]));
    }
  }

  if (!std::filesystem::is_directory(SampleDir)) {
    throw std::runtime_error("sample-dir 不是目录: " + SampleDir.string());
  }

  std::vector<std::filesystem::path> Samples;
  for (const auto &Entry : std::filesystem::directory_iterator(SampleDir)) {
    if (Entry.is_regular_file()) {
      Samples.push_back(Entry.path());
    }
  }
  std::sort(Samples.begin(), Samples.end());
  if (Limit.has_value() && *Limit < Samples.size()) {
    Samples.resize(*Limit);
  }

  std::filesystem::create_directories(RunRoot / "samples");
  std::filesystem::create_directories(RunRoot / "case_studies");

  std::vector<dnslab::SyncReplayResult> Results;
  Results.reserve(Samples.size());
  for (const auto &SamplePath : Samples) {
    Results.push_back(dnslab::executeSyncReplay(
        WorkspaceRoot, DefaultResolverLock, RuntimeRegistry, SamplePath,
        RunRoot / "samples", true, Context.Bind9BuildRoot,
        Context.SecondaryBuildRoot, Context.Bind9SourceRoot,
        Context.SecondarySourceRoot, Context.SecondaryResolverName,
        Context.RequestedResolversCsv));
  }

  std::ofstream OracleAudit(RunRoot / "oracle_audit.tsv");
  OracleAudit
      << "sample_id\tanalysis_state\tstatus\tsemantic_outcome\toracle_audit_candidate\tcase_study_candidate\texecuted_resolvers\tskipped_resolvers_json\tdiff_detected\tresolver_diffs_json\tresponse_accepted_any\tsecond_query_hit_any\tcache_entry_created_any\tresponse_accepted_by_resolver_json\tsecond_query_hit_by_resolver_json\tcache_entry_created_by_resolver_json\n";

  std::ofstream FailureTaxonomy(RunRoot / "failure_taxonomy.tsv");
  FailureTaxonomy
      << "sample_id\tfailure_bucket_primary\tfailure_bucket_detail\tanalysis_state\texclude_reason\tsemantic_outcome\n";

  std::ofstream ClusterFile(RunRoot / "cluster.tsv");
  ClusterFile
      << "cluster_key\tanalysis_state\tresolver_pair\tvariant_name\tfingerprint_key\tsample_count\tsample_ids\n";

  std::ofstream CaseStudyIndex(RunRoot / "case_studies" / "index.tsv");
  CaseStudyIndex
      << "sample_id\tsemantic_outcome\tselection_reason\tcase_study_path\treplay_command\texecuted_resolvers\tdiff_detected\tresolver_diffs_json\n";

  BatchReplayAccumulator Accumulator;

  for (const auto &Result : Results) {
    accumulateBatchReplayResult(Accumulator, Result);
    const auto RowData = buildBatchReplayRowData(Result);

    if (Result.Triage.CaseStudyCandidate) {
      ++Accumulator.CaseStudyCount;
      const auto CaseStudyPath =
          RunRoot / "case_studies" / (Result.Identity.SampleId + ".md");
      const auto ReplayCommand = dnslab::buildSyncReplayReplayCommand(
          SelfExecutableCommand, Result.Meta.SourceQueueFile.value_or("_"),
          Result.ArtifactDir, Context.Bind9BuildRoot, Context.SecondaryBuildRoot,
          Result.SecondaryResolver, Result.ResolverBuildRoots,
          Result.ResolverSourceRoots, Result.ExecutedResolvers);
      writeCaseStudyMarkdown(CaseStudyPath, Result, ReplayCommand);
      appendCaseStudyIndexRow(CaseStudyIndex, Result, CaseStudyPath,
                              ReplayCommand);
    }

    updateBatchReplaySignal(Accumulator, "response_accepted_any",
                            RowData.OracleEligible &&
                                RowData.ResponseAcceptedAny);
    updateBatchReplaySignal(Accumulator, "second_query_hit_any",
                            RowData.OracleEligible &&
                                RowData.SecondQueryHitAny);
    updateBatchReplaySignal(Accumulator, "cache_entry_created_any",
                            RowData.OracleEligible &&
                                RowData.CacheEntryCreatedAny);
    updateBatchReplaySignal(Accumulator, "oracle_diff_any",
                            RowData.OracleEligible &&
                                RowData.OracleDiffAny);
    updateBatchReplaySignal(Accumulator, "oracle_diff_plus_cache_diff",
                            RowData.OracleEligible &&
                                RowData.OracleDiffAny &&
                                RowData.CacheDiffAny);

    writeOracleAuditRow(OracleAudit, Result, RowData);
    writeFailureTaxonomyRow(FailureTaxonomy, Result);
  }

  const auto Comparability =
      dnslab::buildRunComparabilityPayload(Accumulator.MetaRecords);
  const auto Clusters =
      dnslab::clusterByFingerprint(Accumulator.ClusterRecords);
  for (const auto &Cluster : Clusters) {
    std::string SampleIds;
    for (size_t Index = 0; Index < Cluster.SampleIds.size(); ++Index) {
      if (Index != 0) {
        SampleIds.push_back(',');
      }
      SampleIds += Cluster.SampleIds[Index];
    }
    ClusterFile << Cluster.ClusterKey << '\t'
                << dnslab::toString(Cluster.State) << '\t'
                << Cluster.ResolverPair.value_or("_") << '\t'
                << Cluster.VariantName.value_or("_") << '\t'
                << Cluster.FingerprintKey << '\t'
                << Cluster.SampleCount << '\t' << SampleIds << '\n';
  }

  const size_t ManifestSize = Results.size();
  const size_t ReproducedCount = Accumulator.CompletedCount;
  const double ReproRate =
      ManifestSize == 0 ? 0.0
                        : static_cast<double>(ReproducedCount) /
                              static_cast<double>(ManifestSize);
  writeBatchAblationMatrix(RunRoot);
  writeBatchClusterCounts(RunRoot, Clusters);
  writeBatchExclusionSummary(RunRoot, Accumulator, Results.size());
  writeBatchReproRate(RunRoot, ManifestSize, ReproducedCount, ReproRate);

  const auto OracleReliability = buildBatchOracleReliabilityPayload(Accumulator);
  writeJsonFile(RunRoot / "oracle_reliability.json",
                dnslab::json::Value(OracleReliability));

  const auto Summary = buildBatchSummaryPayload(
      Accumulator, Context.SecondaryResolverName, Results.size(),
      Clusters.size(), ManifestSize, ReproducedCount, ReproRate, Comparability);
  writeJsonFile(RunRoot / "summary.json", dnslab::json::Value(Summary));

  const auto BatchSyncReplayCommand =
      SelfExecutableCommand + " batch-sync-replay";
  auto Artifacts = buildBatchReportArtifacts(RunRoot, BatchSyncReplayCommand);
  const auto Bundle = dnslab::buildEvidenceBundle(
      std::optional<std::string>("manual-batch"), std::nullopt, Comparability,
      Clusters, Artifacts);
  writeJsonFile(RunRoot / "evidence_bundle.json", dnslab::toJson(Bundle));

  dnslab::json::Value::Object Output;
  Output["run_root"] = normalizePath(RunRoot).string();
  Output["sample_count"] = static_cast<std::int64_t>(Results.size());
  Output["summary"] = Summary;
  Output["evidence_bundle"] =
      normalizePath(RunRoot / "evidence_bundle.json").string();
  printJsonValue(dnslab::json::Value(Output));
  return Accumulator.FailedCount == 0 ? 0 : 4;
}

int runLockGenerateCommand(const std::vector<std::string> &Args) {
  const auto Manifest =
      dnslab::loadResolverManifestTsv(requireCommandPath(Args, "--manifest"));
  const auto LockFile =
      dnslab::generateResolverLockFile(Manifest, dnslab::runCommand);
  dnslab::writeResolverLockFile(requireCommandPath(Args, "--output"), LockFile);
  printJsonValue(dnslab::toJson(LockFile));
  return 0;
}

int runLockResolvedTagCommand(const std::vector<std::string> &Args,
                              const std::filesystem::path &WorkspaceRoot) {
  std::string ResolverName;
  std::string LockFileArg;
  std::string Fallback;
  const CLI::Option *FallbackOpt = nullptr;
  CLI::App App{"查询 resolvers.lock.json 中锁定的 tag", "lock-resolved-tag"};
  App.add_option("--resolver", ResolverName, "resolver 名称")->required();
  App.add_option("--lock-file", LockFileArg, "可选 lock 文件路径");
  FallbackOpt = App.add_option("--fallback", Fallback, "缺失时回退 tag");
  std::vector<const char *> Argv = {"lock-resolved-tag"};
  for (const auto &Arg : Args) {
    Argv.push_back(Arg.c_str());
  }
  try {
    App.parse(static_cast<int>(Argv.size()), Argv.data());
  } catch (const CLI::CallForHelp &) {
    std::cout << App.help();
    return 0;
  } catch (const CLI::ParseError &Err) {
    std::cerr << App.get_name() << ": " << Err.what() << '\n';
    return 2;
  }
  const auto LockPath =
      LockFileArg.empty()
          ? dnslab::defaultResolverLockFilePath(WorkspaceRoot)
          : normalizePath(LockFileArg);
  try {
    const auto LockFile = dnslab::loadResolverLockFileJson(LockPath);
    if (const auto Tag = dnslab::resolveLockedTag(LockFile, ResolverName);
        Tag.has_value() && !Tag->empty()) {
      std::cout << *Tag << '\n';
      return 0;
    }
  } catch (const std::exception &) {
    if (FallbackOpt != nullptr && FallbackOpt->count() > 0U) {
      std::cout << Fallback << '\n';
      return 0;
    }
    throw;
  }
  if (FallbackOpt != nullptr && FallbackOpt->count() > 0U) {
    std::cout << Fallback << '\n';
    return 0;
  }
  std::cerr << "resolver 未在 lock 中找到或缺少 tag\n";
  return 1;
}

std::filesystem::path resolveCommandWorkspaceRoot(
    const std::vector<std::string> &Args,
    const std::filesystem::path &DefaultWorkspaceRoot) {
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == "--workspace-root") {
      return normalizePath(Args[Index + 1]);
    }
  }
  return normalizePath(DefaultWorkspaceRoot);
}

std::filesystem::path resolveCommandLockFilePath(
    const std::vector<std::string> &Args,
    const std::filesystem::path &DefaultLockPath) {
  for (size_t Index = 0; Index + 1 < Args.size(); ++Index) {
    if (Args[Index] == "--lock-file") {
      return normalizePath(Args[Index + 1]);
    }
  }
  return normalizePath(DefaultLockPath);
}

std::optional<std::string> resolveCommandOptionalText(
    const std::vector<std::string> &Args, const std::string &OptionName) {
  return optionalOption(Args, OptionName);
}

std::optional<std::filesystem::path> resolveCommandOptionalPath(
    const std::vector<std::string> &Args, const std::string &OptionName) {
  const auto Value = optionalOption(Args, OptionName);
  if (!Value.has_value()) {
    return std::nullopt;
  }
  return normalizePath(*Value);
}

std::filesystem::path resolveAdapterSourceRootForWorkspace(
    const std::vector<std::string> &CommandArgs,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const std::string &ResolverName,
    const std::filesystem::path &BuildRoot) {
  return dnslab::resolveSourceRootOverride(
      CommandArgs, "--source-root",
      dnslab::resolveDefaultSourceRootForWorkspace(
          WorkspaceRoot, DefaultResolverLock, ResolverName, BuildRoot));
}

AdapterCommandContext buildAdapterCommandContext(
    const std::vector<std::string> &CommandArgs,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<dnslab::ResolverLockFile> &DefaultResolverLock,
    const dnslab::ResolverRegistry &RuntimeRegistry) {
  AdapterCommandContext Context;
  Context.ResolverName = requireOption(CommandArgs, "--resolver");
  Context.BuildRoot = requireCommandPath(CommandArgs, "--build-root");
  Context.SourceRoot = resolveAdapterSourceRootForWorkspace(
      CommandArgs, WorkspaceRoot, DefaultResolverLock, Context.ResolverName,
      Context.BuildRoot);
  Context.Adapter = &RuntimeRegistry.require(Context.ResolverName);
  return Context;
}

std::optional<std::string>
resolveResolverTagForCommand(const std::filesystem::path &LockPath,
                             const std::string &ResolverName,
                             const std::optional<std::string> &ExplicitTag) {
  if (ExplicitTag.has_value()) {
    return ExplicitTag;
  }
  const auto LockFile = dnslab::loadResolverLockFileJson(LockPath);
  return dnslab::resolveLockedTag(LockFile, ResolverName);
}

dnslab::json::Value::Object buildSubjectCommandOutput(
    const std::string &ResolverName, const std::string &Tag,
    const std::filesystem::path &SubjectRoot) {
  dnslab::json::Value::Object Output;
  Output["resolver"] = ResolverName;
  Output["tag"] = Tag;
  Output["subject_root"] = SubjectRoot.string();
  return Output;
}

dnslab::json::Value::Object buildExportPatchOutput(
    const std::string &ResolverName, const std::string &Purpose,
    const std::string &Tag, const std::filesystem::path &SourceRoot,
    const std::filesystem::path &OutputPath,
    std::int64_t PatchBytes) {
  dnslab::json::Value::Object Output;
  Output["resolver"] = ResolverName;
  Output["purpose"] = Purpose;
  Output["tag"] = Tag;
  Output["source_root"] = SourceRoot.string();
  Output["output_path"] = OutputPath.string();
  Output["patch_bytes"] = PatchBytes;
  return Output;
}

void printUsage();

int runPrepareSubjectCommand(const std::vector<std::string> &Args,
                             const std::filesystem::path &WorkspaceRoot) {
  const auto WorkspacePath =
      resolveCommandWorkspaceRoot(Args, WorkspaceRoot);
  const auto LockPath = resolveCommandLockFilePath(
      Args, dnslab::defaultResolverLockFilePath(WorkspaceRoot));
  const auto ExplicitTag = resolveCommandOptionalText(Args, "--tag");
  const auto ResolverName = requireOption(Args, "--resolver");
  const auto Tag =
      resolveResolverTagForCommand(LockPath, ResolverName, ExplicitTag);
  if (!Tag.has_value()) {
    std::cerr << "resolver 未在 lock 中找到或缺少 tag\n";
    return 1;
  }
  const auto Registry = dnslab::makeDefaultResolverRegistry(WorkspacePath);
  const auto &Adapter = Registry.require(ResolverName);
  const auto SubjectRoot = Adapter.prepareSource(WorkspacePath, *Tag);
  const auto Output =
      buildSubjectCommandOutput(ResolverName, *Tag, SubjectRoot);
  printJsonValue(dnslab::json::Value(Output));
  return 0;
}

int runPrepareSubjectsCommand(const std::vector<std::string> &Args,
                              const std::filesystem::path &WorkspaceRoot) {
  const auto WorkspacePath =
      resolveCommandWorkspaceRoot(Args, WorkspaceRoot);
  const auto LockPath = resolveCommandLockFilePath(
      Args, dnslab::defaultResolverLockFilePath(WorkspaceRoot));
  const auto ResolverCsv = resolveCommandOptionalText(Args, "--resolvers");

  std::set<std::string> RequestedResolvers;
  if (ResolverCsv.has_value()) {
    std::stringstream Stream(*ResolverCsv);
    std::string Token;
    while (std::getline(Stream, Token, ',')) {
      if (!Token.empty()) {
        RequestedResolvers.insert(Token);
      }
    }
  }

  const auto LockFile = dnslab::loadResolverLockFileJson(LockPath);
  const auto Registry = dnslab::makeDefaultResolverRegistry(WorkspacePath);
  dnslab::json::Value::Array Output;
  for (const auto &Entry : LockFile.Resolvers) {
    if (!RequestedResolvers.empty() &&
        !RequestedResolvers.count(Entry.Resolver)) {
      continue;
    }
    const auto Tag = Entry.ResolvedTag.value_or(Entry.DesiredTag);
    if (Tag.empty()) {
      std::cerr << "resolver 缺少 tag: " << Entry.Resolver << '\n';
      return 1;
    }
    const auto &Adapter = Registry.require(Entry.Resolver);
    const auto SubjectRoot = Adapter.prepareSource(WorkspacePath, Tag);
    Output.emplace_back(buildSubjectCommandOutput(Entry.Resolver, Tag,
                                                 SubjectRoot));
  }
  printJsonValue(dnslab::json::Value(Output));
  return 0;
}

int runExportPatchCommand(const std::vector<std::string> &Args,
                          const std::filesystem::path &WorkspaceRoot) {
  const auto WorkspacePath =
      resolveCommandWorkspaceRoot(Args, WorkspaceRoot);
  const auto LockPath = resolveCommandLockFilePath(
      Args, dnslab::defaultResolverLockFilePath(WorkspaceRoot));
  const auto ExplicitTag = resolveCommandOptionalText(Args, "--tag");
  const auto ExplicitSourceRoot =
      resolveCommandOptionalPath(Args, "--source-root");
  const auto ExplicitOutputPath =
      resolveCommandOptionalPath(Args, "--output");
  const auto ResolverName = requireOption(Args, "--resolver");
  const auto Purpose = requireOption(Args, "--purpose");
  const auto Tag =
      resolveResolverTagForCommand(LockPath, ResolverName, ExplicitTag);
  if (!Tag.has_value()) {
    std::cerr << "resolver 未在 lock 中找到或缺少 tag\n";
    return 1;
  }
  const auto SourceRoot =
      ExplicitSourceRoot.value_or(
          dnslab::defaultSubjectRoot(WorkspacePath, ResolverName, *Tag));
  const auto OutputPath = ExplicitOutputPath.value_or(
      dnslab::patchPathFor(WorkspacePath / "patch", Purpose, ResolverName, *Tag));
  std::filesystem::create_directories(OutputPath.parent_path());
  const auto Diff = dnslab::runCommand(
      {"git", "-C", SourceRoot.string(), "diff", "--binary"});
  if (Diff.ExitCode != 0) {
    std::cerr << "git diff 导出 patch 失败\n";
    return Diff.ExitCode;
  }
  std::ofstream OutputFile(OutputPath);
  if (!OutputFile) {
    throw std::runtime_error("无法写入 patch 文件: " + OutputPath.string());
  }
  OutputFile << Diff.StdoutText;
  const auto Output = buildExportPatchOutput(
      ResolverName, Purpose, *Tag, SourceRoot, OutputPath,
      static_cast<std::int64_t>(Diff.StdoutText.size()));
  printJsonValue(dnslab::json::Value(Output));
  return 0;
}

std::optional<std::filesystem::path> resolveHighValueManifestArg(
    const std::vector<std::string> &Args) {
  const auto Option = resolveCommandOptionalPath(Args, "--high-value-manifest");
  if (Option.has_value()) {
    return Option;
  }
  if (const char *EnvManifest = std::getenv("SYMCC_HIGH_VALUE_MANIFEST")) {
    if (*EnvManifest != '\0') {
      return std::filesystem::path(EnvManifest);
    }
  }
  return std::nullopt;
}

int runReportCommand(const std::vector<std::string> &Args) {
  const auto Root = requireCommandPath(Args, "--root");
  const auto HighValueManifestPath = resolveHighValueManifestArg(Args);
  const auto Artifacts =
      dnslab::generateTriageReportArtifacts(Root, HighValueManifestPath);
  printJsonValue(dnslab::toJson(Artifacts));
  return 0;
}

int runCampaignReportCommand(const std::vector<std::string> &Args) {
  const auto Root = requireCommandPath(Args, "--root");
  const auto OutputDir = resolveCommandOptionalPath(Args, "--output-dir");
  const auto Artifacts =
      dnslab::generateCampaignReportArtifacts(Root, OutputDir);
  printJsonValue(dnslab::toJson(Artifacts));
  return 0;
}

size_t resolveCaseStudyTopN(const std::vector<std::string> &Args) {
  if (const auto Option = optionalOption(Args, "--top-n")) {
    const auto Parsed = std::stoll(*Option);
    if (Parsed < 0) {
      throw std::runtime_error("--top-n 不能为负数: " + *Option);
    }
    return static_cast<size_t>(Parsed);
  }
  return 5;
}

int runCaseStudyExportCommand(const std::vector<std::string> &Args) {
  const auto Root = requireCommandPath(Args, "--root");
  const auto ReportDir = requireCommandPath(Args, "--campaign-report-dir");
  const auto TopN = resolveCaseStudyTopN(Args);
  const auto Artifacts = dnslab::exportCaseStudies(Root, ReportDir, TopN);
  printJsonValue(dnslab::toJson(Artifacts));
  return 0;
}

dnslab::ReportArtifact buildEvidenceBundleArtifactCommand(
    const std::vector<std::string> &Args, const std::string &Kind,
    const std::string &PathArg, const std::string &CmdArg) {
  dnslab::ReportArtifact Artifact;
  Artifact.Kind = Kind;
  Artifact.Path = requireCommandPath(Args, PathArg).string();
  Artifact.RegenerateCommand = optionalOption(Args, CmdArg);
  return Artifact;
}

struct EvidenceBundleArtifactCommandSpec {
  std::string Kind;
  std::string PathArg;
  std::string CommandArg;
};

std::vector<dnslab::ReportArtifact>
buildEvidenceBundleArtifactCommands(const std::vector<std::string> &Args) {
  const std::vector<EvidenceBundleArtifactCommandSpec> Specs = {
      {"summary", "--summary", "--summary-cmd"},
      {"oracle_audit", "--oracle-audit", "--oracle-audit-cmd"},
      {"failure_taxonomy", "--failure-taxonomy", "--failure-taxonomy-cmd"},
      {"cluster", "--cluster", "--cluster-cmd"},
      {"case_studies_index", "--case-index", "--case-index-cmd"},
  };

  std::vector<dnslab::ReportArtifact> Artifacts;
  Artifacts.reserve(Specs.size());
  for (const auto &Spec : Specs) {
    Artifacts.push_back(buildEvidenceBundleArtifactCommand(
        Args, Spec.Kind, Spec.PathArg, Spec.CommandArg));
  }
  return Artifacts;
}

int runEvidenceBundleCommand(const std::vector<std::string> &Args) {
  const auto RunId = resolveCommandOptionalText(Args, "--run-id");
  const auto Artifacts = buildEvidenceBundleArtifactCommands(Args);

  const auto Bundle = dnslab::buildEvidenceBundle(
      RunId, std::nullopt, dnslab::RunComparabilityPayload{}, {}, Artifacts);
  const auto BundleJson = dnslab::toJson(Bundle);
  const auto OutputPath = requireCommandPath(Args, "--output");
  writeJsonFile(OutputPath, BundleJson);
  printJsonValue(BundleJson);
  return 0;
}

template <typename RegistryT>
int runAdapterListCommand(const RegistryT &RuntimeRegistry) {
  dnslab::json::Value::Array Names;
  for (const auto &Name : RuntimeRegistry.names()) {
    Names.emplace_back(Name);
  }
  printJsonValue(dnslab::json::Value(Names));
  return 0;
}

int runTranscriptSummaryCommand(const std::vector<std::string> &Args) {
  const auto Input = readBinaryFile(requireCommandPath(Args, "--input"));
  const auto Parsed = dnslab::parseTranscript(Input);
  if (!Parsed.has_value()) {
    std::cerr << "DST1 transcript 解析失败\n";
    return 1;
  }
  const auto Summary = dnslab::summarizeTranscript(*Parsed);
  dnslab::json::Value::Object Output;
  Output["response_count"] = static_cast<std::int64_t>(Summary.ResponseCount);
  Output["client_query_size"] =
      static_cast<std::int64_t>(Summary.ClientQuerySize);
  Output["post_check_query_size"] =
      static_cast<std::int64_t>(Summary.PostCheckQuerySize);
  Output["total_response_bytes"] =
      static_cast<std::int64_t>(Summary.TotalResponseBytes);
  Output["total_transcript_bytes"] =
      static_cast<std::int64_t>(Summary.TotalTranscriptBytes);
  printJsonValue(dnslab::json::Value(Output));
  return 0;
}

int runSampleIdCommand(const std::vector<std::string> &Args) {
  const auto Input = readBinaryFile(requireCommandPath(Args, "--input"));
  const auto Identity = dnslab::buildSampleIdentity(
      requireOption(Args, "--queue-event-id"), Input);
  dnslab::json::Value::Object Output;
  Output["queue_event_id"] = Identity.QueueEventId;
  Output["sample_sha1"] = Identity.SampleSha1;
  Output["sample_id"] = Identity.SampleId;
  Output["sample_size"] = static_cast<std::int64_t>(Identity.SampleSize);
  printJsonValue(dnslab::json::Value(Output));
  return 0;
}

int runOracleParseCommand(const std::vector<std::string> &Args) {
  const auto Parsed = dnslab::parseOracleSummary(
      readTextFile(requireCommandPath(Args, "--stderr-file")),
      requireOption(Args, "--resolver"));
  printJsonValue(dnslab::toJson(Parsed));
  return 0;
}

int runFollowDiffOnceCommand() {
  const auto Artifacts = dnslab::runFollowDiffOnce();
  printJsonValue(dnslab::toJson(Artifacts));
  return Artifacts.ExitCode;
}

MainCommandContext buildMainCommandContext(const char *Argv0) {
  MainCommandContext Context;
  Context.WorkspaceRoot = std::filesystem::current_path();
  const auto SelfExecutablePath = resolveSelfExecutablePath(Argv0);
  Context.SelfExecutableCommand = SelfExecutablePath.string();
  if (::setenv("DNSLAB_SELF_EXECUTABLE", Context.SelfExecutableCommand.c_str(),
               1) != 0) {
    throw std::runtime_error("无法设置 DNSLAB_SELF_EXECUTABLE 环境变量");
  }
  Context.DefaultResolverLock =
      loadDefaultResolverLockIfPresent(Context.WorkspaceRoot);
  Context.RuntimeRegistry =
      dnslab::makeDefaultResolverRegistry(std::filesystem::current_path());
  return Context;
}

template <typename ConfigureFn>
int parseCliSubcommand(const std::string &Name, const std::string &Description,
                       const std::vector<std::string> &Args,
                       ConfigureFn Configure,
                       const std::function<int()> &Execute) {
  CLI::App App{Description, Name};
  Configure(App);
  std::vector<const char *> Argv;
  Argv.reserve(Args.size() + 1U);
  Argv.push_back(Name.c_str());
  for (const auto &Arg : Args) {
    Argv.push_back(Arg.c_str());
  }
  try {
    App.parse(static_cast<int>(Argv.size()), Argv.data());
  } catch (const CLI::CallForHelp &) {
    std::cout << App.help();
    return 0;
  } catch (const CLI::ParseError &Err) {
    std::cerr << App.get_name() << ": " << Err.what() << '\n';
    return 2;
  }
  return Execute();
}

int runFollowDiffWindowCommand(const std::vector<std::string> &Args) {
  double BudgetSec = 0.0;
  bool RetryFailed = false;
  std::string QueueTailId;
  CLI::Option *QueueTailOpt = nullptr;
  return parseCliSubcommand(
      "follow-diff-window", "在有限预算窗口内执行 bounded follow-diff", Args,
      [&](CLI::App &App) {
        App.add_option("--budget-sec", BudgetSec, "时间预算秒数")->required();
        App.add_flag("--retry-failed", RetryFailed, "重试此前失败的样本");
        QueueTailOpt = App.add_option("--queue-tail-id", QueueTailId,
                                      "可选队列尾部截断事件 ID");
      },
      [&]() {
        const std::optional<std::string> EffectiveQueueTail =
            (QueueTailOpt != nullptr && QueueTailOpt->count() > 0 &&
             !QueueTailId.empty())
                ? std::optional<std::string>(QueueTailId)
                : std::nullopt;
        const auto Artifacts = dnslab::runFollowDiffWindow(
            BudgetSec, RetryFailed, EffectiveQueueTail);
        printJsonValue(dnslab::toJson(Artifacts));
        return Artifacts.ExitCode;
      });
}

int runCampaignCloseCommand(const std::vector<std::string> &Args) {
  double BudgetSec = 0.0;
  return parseCliSubcommand(
      "campaign-close", "收尾 bounded follow-diff 并导出 triage/campaign 工件",
      Args,
      [&](CLI::App &App) {
        App.add_option("--budget-sec", BudgetSec, "时间预算秒数")->required();
      },
      [&]() {
        const auto Artifacts = dnslab::runCampaignClose(BudgetSec);
        printJsonValue(dnslab::toJson(Artifacts));
        return Artifacts.ExitCode;
      });
}

int dispatchCommand(const MainCommandContext &Context, const std::string &Command,
                    const std::vector<std::string> &Args) {
  if (Command == "follow-diff") {
    return parseCliSubcommand(
        "follow-diff", "跟随 queue 进行持续差分消费", Args,
        [](CLI::App &) {},
        []() { return dnslab::runFollowDiffLoop(); });
  }

  if (Command == "triage") {
    std::string Root;
    bool Rewrite = false;
    return parseCliSubcommand(
        "triage", "离线重写 triage 标签与 cluster key", Args,
        [&](CLI::App &App) {
          App.add_option("--root", Root, "follow_diff 根目录")->required();
          App.add_flag("--rewrite", Rewrite,
                       "扫描根目录并重写 triage.json");
        },
        [&]() {
          if (!Rewrite) {
            std::cerr << "dns-diff: triage 当前仅实现 --rewrite 离线重写模式\n";
            return 2;
          }
          return dnslab::rewriteTriageRoot(Root);
        });
  }

  if (Command == "triage-report") {
    std::string Root;
    std::string HighValueManifest;
    return parseCliSubcommand(
        "triage-report", "执行 triage rewrite 并汇总 report", Args,
        [&](CLI::App &App) {
          App.add_option("--root", Root, "可选 follow_diff 根目录");
          App.add_option("--high-value-manifest", HighValueManifest,
                         "可选高价值样本清单输出路径");
        },
        [&]() {
          const auto EffectiveRoot =
              Root.empty() ? dnslab::defaultFollowDiffRoot()
                           : normalizePath(Root);
          std::filesystem::create_directories(EffectiveRoot);
          const int RewriteRc = dnslab::rewriteTriageRoot(EffectiveRoot);
          if (RewriteRc != 0) {
            return RewriteRc;
          }
          std::optional<std::filesystem::path> ManifestPath;
          if (!HighValueManifest.empty()) {
            ManifestPath = normalizePath(HighValueManifest);
          } else if (const char *Env =
                         std::getenv("SYMCC_HIGH_VALUE_MANIFEST");
                     Env != nullptr && *Env != '\0') {
            ManifestPath = std::filesystem::path(Env);
          }
          const auto Artifacts =
              dnslab::generateTriageReportArtifacts(EffectiveRoot, ManifestPath);
          printJsonValue(dnslab::toJson(Artifacts));
          return 0;
        });
  }

  if (Command == "parse-cache") {
    std::string ResolverOpt;
    std::string DumpOpt;
    std::string OutputOpt;
    std::vector<std::string> PosArgs;
    return parseCliSubcommand(
        "parse-cache", "解析 resolver cache dump", Args,
        [&](CLI::App &App) {
          App.add_option("--resolver", ResolverOpt, "resolver 名称");
          App.add_option("--dump-file", DumpOpt, "cache dump 文件路径");
          App.add_option("--output-file", OutputOpt, "可选输出 TSV 路径");
          App.add_option("args", PosArgs,
                         "<resolver> <dump_file> [output_file]");
        },
        [&]() {
          if (PosArgs.size() > 3U) {
            std::cerr << "parse-cache: 位置参数过多\n";
            return 2;
          }
          const std::string Resolver =
              !ResolverOpt.empty() ? ResolverOpt
                                   : (PosArgs.size() >= 1U ? PosArgs[0] : "");
          const std::string DumpFile =
              !DumpOpt.empty() ? DumpOpt
                               : (PosArgs.size() >= 2U ? PosArgs[1] : "");
          const std::string OutFile =
              !OutputOpt.empty() ? OutputOpt
                                 : (PosArgs.size() >= 3U ? PosArgs[2] : "");
          if (Resolver.empty() || DumpFile.empty()) {
            std::cerr << "parse-cache: 需要 <resolver> 与 <dump_file>\n";
            return 2;
          }
          std::optional<std::filesystem::path> OutPath;
          if (!OutFile.empty()) {
            OutPath = std::filesystem::path(OutFile);
          }
          dnslab::runParseCache(Resolver, DumpFile, OutPath);
          return 0;
        });
  }

  if (Command == "dump-cache") {
    std::string Target = "unbound";
    std::string SampleOpt;
    std::string OutputOpt;
    std::vector<std::string> PosArgs;
    return parseCliSubcommand(
        "dump-cache", "直接调用目标并导出 cache dump", Args,
        [&](CLI::App &App) {
          App.add_option("--target", Target, "目标名称（默认 unbound）");
          App.add_option("--sample", SampleOpt, "可选输入样本路径");
          App.add_option("--output-file", OutputOpt, "可选输出文件路径");
          App.add_option("args", PosArgs, "[sample] [output_file]");
        },
        [&]() {
          if (PosArgs.size() > 2U) {
            std::cerr << "dump-cache: 位置参数过多\n";
            return 2;
          }
          const std::string SampleStr =
              !SampleOpt.empty() ? SampleOpt
                                 : (PosArgs.size() >= 1U ? PosArgs[0] : "");
          const std::string OutStr =
              !OutputOpt.empty() ? OutputOpt
                                 : (PosArgs.size() >= 2U ? PosArgs[1] : "");
          std::optional<std::filesystem::path> SamplePath;
          std::optional<std::filesystem::path> OutputPath;
          if (!SampleStr.empty()) SamplePath = std::filesystem::path(SampleStr);
          if (!OutStr.empty()) OutputPath = std::filesystem::path(OutStr);
          return dnslab::runDumpCache(Context.WorkspaceRoot, Target, SamplePath,
                                      OutputPath);
        });
  }

  if (Command == "fetch") {
    std::string Target = "unbound";
    return parseCliSubcommand(
        "fetch", "获取并准备 resolver 源码", Args,
        [&](CLI::App &App) {
          App.add_option("--target", Target, "目标名称（默认 unbound）");
        },
        [&]() { return dnslab::runFetchTarget(Context.WorkspaceRoot, Target); });
  }

  if (Command == "replay-diff-cache") {
    std::string SampleOpt;
    std::string OutDirOpt;
    std::vector<std::string> PosArgs;
    return parseCliSubcommand(
        "replay-diff-cache", "执行 paired replay/cache 对比", Args,
        [&](CLI::App &App) {
          App.add_option("--sample", SampleOpt, "输入样本路径");
          App.add_option("--output-dir", OutDirOpt, "可选输出目录");
          App.add_option("args", PosArgs, "<sample> [output_dir]");
        },
        [&]() {
          if (PosArgs.size() > 2U) {
            std::cerr << "replay-diff-cache: 位置参数过多\n";
            return 2;
          }
          const std::string SampleStr =
              !SampleOpt.empty() ? SampleOpt
                                 : (PosArgs.size() >= 1U ? PosArgs[0] : "");
          const std::string OutStr =
              !OutDirOpt.empty() ? OutDirOpt
                                 : (PosArgs.size() >= 2U ? PosArgs[1] : "");
          if (SampleStr.empty()) {
            std::cerr << "replay-diff-cache: 缺少 <sample>\n";
            return 2;
          }
          std::optional<std::filesystem::path> OutDir;
          if (!OutStr.empty()) OutDir = std::filesystem::path(OutStr);
          const auto Result =
              dnslab::runReplayDiffCache(Context.WorkspaceRoot, SampleStr, OutDir);
          printJsonValue(dnslab::json::Value(
              dnslab::buildSyncReplayCliOutput(Result)));
          return Result.ExitCode;
        });
  }

  if (Command == "transcript-validate") {
    std::string InputOpt;
    std::vector<std::string> PosArgs;
    return parseCliSubcommand(
        "transcript-validate", "校验 DST1 两段式 transcript 布局", Args,
        [&](CLI::App &App) {
          App.add_option("--input", InputOpt, "样本路径");
          App.add_option("args", PosArgs, "<sample>");
        },
        [&]() {
          if (PosArgs.size() > 1U) {
            std::cerr << "transcript-validate: 位置参数过多\n";
            return 2;
          }
          const std::string SampleStr =
              !InputOpt.empty() ? InputOpt
                                : (!PosArgs.empty() ? PosArgs[0] : "");
          if (SampleStr.empty()) {
            std::cerr << "transcript-validate: 缺少样本路径\n";
            return 2;
          }
          return dnslab::runTranscriptValidate(SampleStr);
        });
  }

  if (Command == "transcript-summary") {
    return runTranscriptSummaryCommand(Args);
  }

  if (Command == "sample-id") {
    return runSampleIdCommand(Args);
  }

  if (Command == "lock-generate") {
    return runLockGenerateCommand(Args);
  }

  if (Command == "lock-resolved-tag") {
    return runLockResolvedTagCommand(Args, Context.WorkspaceRoot);
  }

  if (Command == "prepare-subject") {
    return runPrepareSubjectCommand(Args, Context.WorkspaceRoot);
  }

  if (Command == "prepare-subjects") {
    return runPrepareSubjectsCommand(Args, Context.WorkspaceRoot);
  }

  if (Command == "export-patch") {
    return runExportPatchCommand(Args, Context.WorkspaceRoot);
  }

  if (Command == "adapter-list") {
    return runAdapterListCommand(Context.RuntimeRegistry);
  }

  if (Command == "adapter-build") {
    const auto AdapterContext = buildAdapterCommandContext(
        Args, Context.WorkspaceRoot, Context.DefaultResolverLock,
        Context.RuntimeRegistry);
    return runAdapterBuildCommand(AdapterContext);
  }

  if (Command == "adapter-dump-cache") {
    const auto AdapterContext = buildAdapterCommandContext(
        Args, Context.WorkspaceRoot, Context.DefaultResolverLock,
        Context.RuntimeRegistry);
    return runAdapterDumpCacheCommand(Args, AdapterContext,
                                      dnslab::setResolverBuildEnvForResolver);
  }

  if (Command == "adapter-replay") {
    const auto AdapterContext = buildAdapterCommandContext(
        Args, Context.WorkspaceRoot, Context.DefaultResolverLock,
        Context.RuntimeRegistry);
    return runAdapterReplayCommand(Args, AdapterContext,
                                   dnslab::setResolverBuildEnvForResolver);
  }

  if (Command == "sync-replay") {
    return runSyncReplayCliCommand(Args, Context.WorkspaceRoot,
                                   Context.DefaultResolverLock,
                                   Context.RuntimeRegistry);
  }

  if (Command == "batch-sync-replay") {
    return runBatchSyncReplayCommand(Args, Context.SelfExecutableCommand,
                                     Context.WorkspaceRoot,
                                     Context.DefaultResolverLock,
                                     Context.RuntimeRegistry);
  }

  if (Command == "oracle-parse") {
    return runOracleParseCommand(Args);
  }

  if (Command == "report") {
    return runReportCommand(Args);
  }

  if (Command == "follow-diff-once") {
    return runFollowDiffOnceCommand();
  }

  if (Command == "follow-diff-window") {
    return runFollowDiffWindowCommand(Args);
  }

  if (Command == "campaign-close") {
    return runCampaignCloseCommand(Args);
  }

  if (Command == "campaign-report") {
    return runCampaignReportCommand(Args);
  }

  if (Command == "case-study-export") {
    return runCaseStudyExportCommand(Args);
  }

  if (Command == "evidence-bundle") {
    return runEvidenceBundleCommand(Args);
  }

  if (Command == "campaign-aggregate") {
    std::string ReportsRoot;
    std::string OutputDir;
    return parseCliSubcommand(
        "campaign-aggregate", "汇总多次独立 run 的指标均值、标准差与 95% 置信区间",
        Args,
        [&](CLI::App &App) {
          App.add_option("--reports-root", ReportsRoot,
                         "campaign_reports 根目录")
              ->required();
          App.add_option("--output-dir", OutputDir, "可选输出根目录");
        },
        [&]() {
          std::optional<std::filesystem::path> OutOpt;
          if (!OutputDir.empty()) OutOpt = std::filesystem::path(OutputDir);
          return dnslab::runCampaignAggregate(ReportsRoot, OutOpt);
        });
  }

  if (Command == "equal-wall-aggregate") {
    std::string InputPath;
    std::string OutputDir;
    std::string BaselineArm;
    return parseCliSubcommand(
        "equal-wall-aggregate",
        "汇总多目标 2 核同墙钟实验结果（含 Mann-Whitney U / A12 与 timeseries.tsv）",
        Args,
        [&](CLI::App &App) {
          App.add_option("--input", InputPath, "输入 runs manifest JSON 路径")
              ->required();
          App.add_option("--output-dir", OutputDir, "输出目录")->required();
          App.add_option("--baseline-arm", BaselineArm,
                         "可选基线对照名称（默认取 manifest baseline_arm 或 afl_pp）");
        },
        [&]() {
          return dnslab::runEqualWallAggregate(InputPath, OutputDir,
                                               BaselineArm);
        });
  }

  if (Command == "resolver-matrix-aggregate") {
    std::vector<std::string> MatrixRoots;
    std::string OutputDir;
    return parseCliSubcommand(
        "resolver-matrix-aggregate", "汇总多个 resolver matrix 根目录", Args,
        [&](CLI::App &App) {
          App.add_option("--matrix-root", MatrixRoots,
                         "matrix 根目录（可重复）")
              ->required();
          App.add_option("--output-dir", OutputDir, "可选输出目录");
        },
        [&]() {
          std::vector<std::filesystem::path> Roots;
          Roots.reserve(MatrixRoots.size());
          for (const auto &Item : MatrixRoots) {
            Roots.emplace_back(Item);
          }
          std::optional<std::filesystem::path> OutOpt;
          if (!OutputDir.empty()) OutOpt = std::filesystem::path(OutputDir);
          return dnslab::runResolverMatrixAggregate(Roots, OutOpt);
        });
  }

  if (Command == "rq3-snapshot") {
    std::string VariantSummaryTsv;
    std::string OutputDir;
    return parseCliSubcommand(
        "rq3-snapshot", "归一化生成 RQ3 消融快照表", Args,
        [&](CLI::App &App) {
          App.add_option("--resolver-variant-summary-tsv", VariantSummaryTsv,
                         "输入 resolver_variant_summary.tsv 路径")
              ->required();
          App.add_option("--output-dir", OutputDir, "输出目录")->required();
        },
        [&]() { return dnslab::runRq3Snapshot(VariantSummaryTsv, OutputDir); });
  }

  if (Command == "resolver-capability-report") {
    std::string ReplayMatrixDir;
    std::string MatrixBatchDir;
    std::string OutputDir;
    return parseCliSubcommand(
        "resolver-capability-report", "生成多 resolver 能力矩阵与成本报告",
        Args,
        [&](CLI::App &App) {
          App.add_option("--replay-matrix-dir", ReplayMatrixDir,
                         "replay matrix 目录")
              ->required();
          App.add_option("--matrix-batch-dir", MatrixBatchDir,
                         "matrix batch 目录")
              ->required();
          App.add_option("--output-dir", OutputDir, "可选输出目录");
        },
        [&]() {
          std::optional<std::filesystem::path> OutOpt;
          if (!OutputDir.empty()) OutOpt = std::filesystem::path(OutputDir);
          return dnslab::runResolverCapabilityReport(ReplayMatrixDir,
                                                     MatrixBatchDir, OutOpt);
        });
  }

  if (Command == "replay-matrix-manifest") {
    std::string MatrixTsv;
    std::string OutputJson;
    std::string OutputDir;
    return parseCliSubcommand(
        "replay-matrix-manifest", "将 matrix.tsv 转换为 manifest.json", Args,
        [&](CLI::App &App) {
          App.add_option("--matrix-tsv", MatrixTsv, "输入 matrix.tsv 路径")
              ->required();
          App.add_option("--output-json", OutputJson, "输出 manifest.json 路径")
              ->required();
          App.add_option("--output-dir", OutputDir, "记录于 manifest 的目录")
              ->required();
        },
        [&]() {
          return dnslab::runReplayMatrixManifest(MatrixTsv, OutputJson,
                                                 OutputDir);
        });
  }

  if (Command == "batch-summary-rollup") {
    std::string Mode;
    std::string BaseDir;
    std::string QueueLimit;
    std::string BudgetSec;
    return parseCliSubcommand(
        "batch-summary-rollup", "汇总批量 multi-resolver 实验结果", Args,
        [&](CLI::App &App) {
          App.add_option("--mode", Mode, "模式: full-stack 或 rq3-ablation")
              ->required();
          App.add_option("--base-dir", BaseDir, "实验结果根目录")->required();
          App.add_option("--queue-limit", QueueLimit, "队列限制")->required();
          App.add_option("--budget-sec", BudgetSec, "实验预算秒数")->required();
        },
        [&]() {
          return dnslab::runBatchSummaryRollup(Mode, BaseDir, QueueLimit,
                                               BudgetSec);
        });
  }

  if (Command == "input-model-eval") {
    dnslab::InputModelEvalOptions Opts;
    std::string OutputDir;
    std::string Bind9Tree;
    std::string NamedConfTemplate;
    std::string Dst1Input;
    std::string QueryOnlyInput;
    std::string RandomInput;
    std::string LegacyInput;
    std::string LegacyResponseDir;
    return parseCliSubcommand(
        "input-model-eval",
        "对比 DST1/query-only/random/legacy-response-tail 输入模型有效性", Args,
        [&](CLI::App &App) {
          App.add_option("--output-dir", OutputDir, "输出目录")->required();
          App.add_option("--bind9-tree", Bind9Tree, "bind9 AFL 构建树")
              ->required();
          App.add_option("--named-conf-template", NamedConfTemplate,
                         "named.conf 模板路径")
              ->required();
          App.add_option("--dst1-input", Dst1Input, "DST1 transcript 路径")
              ->required();
          App.add_option("--query-only-input", QueryOnlyInput,
                         "query-only 输入路径")
              ->required();
          App.add_option("--random-input", RandomInput, "random packet 输入路径")
              ->required();
          App.add_option("--legacy-input", LegacyInput,
                         "legacy-response-tail query 输入路径")
              ->required();
          App.add_option("--legacy-response-dir", LegacyResponseDir,
                         "legacy-response-tail response 目录")
              ->required();
          App.add_option("--seed-timeout-sec", Opts.SeedTimeoutSec,
                         "单样本超时秒数");
          App.add_option("--reply-timeout-ms", Opts.ReplyTimeoutMs,
                         "reply 超时毫秒数");
        },
        [&]() {
          Opts.OutputDir = OutputDir;
          Opts.Bind9Tree = Bind9Tree;
          Opts.NamedConfTemplate = NamedConfTemplate;
          Opts.Dst1Input = Dst1Input;
          Opts.QueryOnlyInput = QueryOnlyInput;
          Opts.RandomInput = RandomInput;
          Opts.LegacyInput = LegacyInput;
          Opts.LegacyResponseDir = LegacyResponseDir;
          return dnslab::runInputModelEval(Opts);
        });
  }

  if (Command == "campaign-matrix") {
    std::string MatrixFile;
    double BudgetSec = 0.0;
    int Repeat = 0;
    std::string WorkRoot;
    return parseCliSubcommand(
        "campaign-matrix", "运行固定 3 变体 poison-stateful ablation 矩阵",
        Args,
        [&](CLI::App &App) {
          App.add_option("--matrix-file", MatrixFile, "矩阵配置 JSON")
              ->required();
          App.add_option("--budget-sec", BudgetSec, "单 run 预算秒数")
              ->required();
          App.add_option("--repeat", Repeat, "重复次数")->required();
          App.add_option("--work-root", WorkRoot, "输出工作根目录")->required();
        },
        [&]() {
          return dnslab::runCampaignMatrix(MatrixFile, BudgetSec, Repeat,
                                           WorkRoot);
        });
  }

  if (Command == "queue-snapshot-digest") {
    bool PrepareSharedQueue = false;
    bool PrepareWorkRoot = false;
    std::string SourceDir;
    std::string QueueDir;
    std::string WorkRoot;
    int Limit = 0;
    std::string Mode = "rq3";
    return parseCliSubcommand(
        "queue-snapshot-digest",
        "计算 v2 队列内容摘要或准备共享队列/工作目录", Args,
        [&](CLI::App &App) {
          App.add_option("--queue-dir", QueueDir, "队列目录");
          App.add_flag("--prepare-shared-queue", PrepareSharedQueue,
                       "准备共享种子队列及 seed provenance");
          App.add_option("--source-dir", SourceDir, "源队列目录");
          App.add_option("--limit", Limit, "最多拷贝种子数（0=不限制）");
          App.add_option("--mode", Mode, "模式: rq3 或 full-stack");
          App.add_flag("--prepare-work-root", PrepareWorkRoot,
                       "准备 matrix work root（从环境变量读取源目录）");
          App.add_option("--work-root", WorkRoot, "matrix 工作根目录");
        },
        [&]() {
          if (PrepareSharedQueue && PrepareWorkRoot) {
            throw dnslab::MatrixRunnerError(
                "--prepare-shared-queue 与 --prepare-work-root 不能同时指定");
          }
          if (PrepareSharedQueue) {
            if (SourceDir.empty() || QueueDir.empty()) {
              throw dnslab::MatrixRunnerError(
                  "--prepare-shared-queue 需要 --source-dir 与 --queue-dir");
            }
            const std::optional<std::filesystem::path> WorkRootOverride =
                WorkRoot.empty()
                    ? std::nullopt
                    : std::optional<std::filesystem::path>(WorkRoot);
            return dnslab::runPrepareSharedQueue(SourceDir, QueueDir, Limit,
                                                 Mode, WorkRootOverride);
          }
          if (PrepareWorkRoot) {
            if (WorkRoot.empty()) {
              throw dnslab::MatrixRunnerError(
                  "--prepare-work-root 需要 --work-root");
            }
            return dnslab::runPrepareWorkRoot(WorkRoot);
          }
          if (QueueDir.empty()) {
            throw dnslab::MatrixRunnerError("缺少 --queue-dir");
          }
          return dnslab::runQueueSnapshotDigestCommand(QueueDir);
        });
  }

  if (Command == "producer-manifest") {
    std::string ValidateSeedStr;
    const CLI::Option *ValidateSeedOpt = nullptr;
    bool InitIdentity = false;
    std::string SeedStr;
    bool WriteFlag = false;
    bool CheckRunning = false;
    std::string ManifestPath;
    bool SeedProvWrite = false;
    bool SeedProvShow = false;
    std::string SeedProvFile;
    return parseCliSubcommand(
        "producer-manifest",
        "管理 producer seed 校验、运行身份、execution manifest 与 seed "
        "provenance",
        Args,
        [&](CLI::App &App) {
          ValidateSeedOpt = App.add_option("--validate-seed", ValidateSeedStr,
                                           "校验十进制 PRODUCER_RANDOM_SEED")
                                ->expected(0, 1);
          App.add_flag("--init-identity", InitIdentity,
                       "初始化 UUIDv4 run_id 与随机 seed");
          App.add_option("--seed", SeedStr, "配合 --init-identity 的指定 seed")
              ->expected(0, 1);
          App.add_flag("--write", WriteFlag,
                       "从 EXECUTION_MANIFEST_* 环境变量写出 manifest");
          App.add_flag("--check-running", CheckRunning,
                       "检查 manifest 是否处于 independent running 状态");
          App.add_option("--manifest", ManifestPath, "manifest 文件路径");
          App.add_flag("--seed-provenance-write", SeedProvWrite,
                       "从 SEED_PROVENANCE_* 环境变量写出 seed provenance");
          App.add_flag("--seed-provenance-show", SeedProvShow,
                       "打印 seed provenance 摘要");
          App.add_option("--file", SeedProvFile, "seed provenance 文件路径");
        },
        [&]() {
          const int ModeCount =
              (ValidateSeedOpt != nullptr && ValidateSeedOpt->count() > 0U ? 1
                                                                           : 0) +
              (InitIdentity ? 1 : 0) + (WriteFlag ? 1 : 0) +
              (CheckRunning ? 1 : 0) + (SeedProvWrite ? 1 : 0) +
              (SeedProvShow ? 1 : 0);
          if (ModeCount != 1) {
            throw dnslab::MatrixRunnerError(
                "producer-manifest 必须精确指定一种操作模式");
          }
          if (ValidateSeedOpt != nullptr && ValidateSeedOpt->count() > 0U) {
            return dnslab::runProducerManifestValidateSeed(ValidateSeedStr);
          }
          if (InitIdentity) {
            return dnslab::runProducerManifestInitIdentity(SeedStr);
          }
          if (WriteFlag) {
            return dnslab::runProducerManifestWriteFromEnv();
          }
          if (CheckRunning) {
            if (ManifestPath.empty()) {
              throw dnslab::MatrixRunnerError(
                  "--check-running 需要 --manifest");
            }
            return dnslab::runProducerManifestCheckRunning(ManifestPath);
          }
          if (SeedProvWrite) {
            return dnslab::runProducerManifestSeedProvenanceWriteFromEnv();
          }
          if (SeedProvFile.empty()) {
            throw dnslab::MatrixRunnerError("--seed-provenance-show 需要 --file");
          }
          return dnslab::runProducerManifestSeedProvenanceShow(SeedProvFile);
        });
  }

  if (Command == "live-seed-sync") {
    std::string ManifestPath;
    std::string SourceQueue;
    std::string SourceProv;
    std::string TargetQueue;
    std::string TargetProv;
    return parseCliSubcommand(
        "live-seed-sync", "原子同步 producer live queue 到下游重放队列", Args,
        [&](CLI::App &App) {
          App.add_option("--manifest", ManifestPath, "live_seed_manifest.json")
              ->required();
          App.add_option("--source-queue", SourceQueue, "源队列目录")
              ->required();
          App.add_option("--source-provenance", SourceProv, "源 provenance 文件")
              ->required();
          App.add_option("--target-queue", TargetQueue, "目标队列目录")
              ->required();
          App.add_option("--target-provenance", TargetProv, "目标 provenance 文件")
              ->required();
        },
        [&]() {
          return dnslab::runLiveSeedSync(ManifestPath, SourceQueue, SourceProv,
                                         TargetQueue, TargetProv);
        });
  }

  if (Command == "frontier-sync") {
    std::string FeedbackRoot;
    std::string TextManifest;
    std::string JsonManifest;
    std::string ProducerRoot;
    bool InitOnly = false;
    return parseCliSubcommand(
        "frontier-sync",
        "初始化或聚合下游 semantic_frontier_manifest 反馈到 producer", Args,
        [&](CLI::App &App) {
          App.add_option("--feedback-root", FeedbackRoot, "反馈根目录");
          App.add_option("--text-manifest", TextManifest,
                         "高价值样本文本清单路径");
          App.add_option("--json-manifest", JsonManifest,
                         "semantic frontier JSON 清单路径")
              ->required();
          App.add_option("--producer-root", ProducerRoot, "producer 工作根目录")
              ->required();
          App.add_flag("--init-only", InitOnly, "仅初始化空 frontier manifest");
        },
        [&]() {
          if (!InitOnly && (FeedbackRoot.empty() || TextManifest.empty())) {
            throw dnslab::MatrixRunnerError(
                "frontier-sync 非 --init-only 模式需要 --feedback-root 与 "
                "--text-manifest");
          }
          return dnslab::runFrontierSync(FeedbackRoot, TextManifest, JsonManifest,
                                         ProducerRoot, InitOnly);
        });
  }

  if (Command == "publication-audit") {
    std::vector<std::string> MatrixRoots;
    std::string OutputDir;
    std::string MinimumRunsText = "5";
    std::string MinimumCaseStudiesText = "2";
    return parseCliSubcommand(
        "publication-audit",
        "严格审计 matrix 论文发表证据就绪度（3 canonical 变体 / >=5 runs / >=2 单审人 case studies）",
        Args,
        [&](CLI::App &App) {
          App.add_option("--matrix-root", MatrixRoots,
                         "campaign matrix 根目录（可重复指定）");
          App.add_option("--output-dir", OutputDir, "审计输出目录（可选）");
          App.add_option("--minimum-runs", MinimumRunsText,
                         "每变体最小独立 run 数（不得低于 5）");
          App.add_option("--minimum-case-studies", MinimumCaseStudiesText,
                         "最小唯一有效案例研究数（不得低于 2）");
        },
        [&]() {
          if (MatrixRoots.empty()) {
            throw dnslab::PublicationAuditError("至少提供一个 --matrix-root");
          }
          auto parseThreshold = [](const std::string &Text,
                                   const char *ErrMsg) -> int {
            if (Text.empty()) {
              throw dnslab::PublicationAuditError(ErrMsg);
            }
            for (const unsigned char Ch : Text) {
              if (Ch < '0' || Ch > '9') {
                throw dnslab::PublicationAuditError(ErrMsg);
              }
            }
            char *EndPtr = nullptr;
            const long long Val = std::strtoll(Text.c_str(), &EndPtr, 10);
            if (EndPtr == nullptr || *EndPtr != '\0' || Val > 2147483647LL) {
              throw dnslab::PublicationAuditError(ErrMsg);
            }
            return static_cast<int>(Val);
          };
          const int MinRuns = parseThreshold(
              MinimumRunsText, "--minimum-runs 不得低于论文硬门槛 5");
          if (MinRuns < 5) {
            throw dnslab::PublicationAuditError(
                "--minimum-runs 不得低于论文硬门槛 5");
          }
          const int MinCaseStudies = parseThreshold(
              MinimumCaseStudiesText,
              "--minimum-case-studies 不得低于论文硬门槛 2");
          if (MinCaseStudies < 2) {
            throw dnslab::PublicationAuditError(
                "--minimum-case-studies 不得低于论文硬门槛 2");
          }

          std::vector<std::filesystem::path> RootPaths;
          RootPaths.reserve(MatrixRoots.size());
          for (const auto &Raw : MatrixRoots) {
            RootPaths.emplace_back(Raw);
          }
          std::optional<std::filesystem::path> OutOpt;
          if (!OutputDir.empty()) {
            OutOpt = std::filesystem::path(OutputDir);
          }
          return dnslab::runPublicationAudit(RootPaths, OutOpt, MinRuns,
                                             MinCaseStudies);
        });
  }

  if (Command == "backfill-helper-metrics") {
    std::string RunDir;
    std::string OutputPath;
    return parseCliSubcommand(
        "backfill-helper-metrics",
        "从归档的 symcc_sync/stats 与 helper.log 无损回填已完成求解器指标（不修改源归档）",
        Args,
        [&](CLI::App &App) {
          App.add_option("--run-dir", RunDir, "实验 run 目录路径")->required();
          App.add_option("--output", OutputPath, "可选 sidecar JSON 输出路径");
        },
        [&]() {
          std::optional<std::filesystem::path> OutOpt;
          if (!OutputPath.empty()) {
            OutOpt = std::filesystem::path(OutputPath);
          }
          return dnslab::runBackfillHelperMetrics(RunDir, OutOpt);
        });
  }

  if (Command == "rq4-attribute") {
    dnslab::Rq4AttributeOptions Opts;
    std::string EdgesFile;
    std::string CorpusDir;
    std::string AflBin;
    std::string CovBin;
    std::string CovLdLibraryPath;
    std::vector<std::string> CovObjects;
    std::string GreyboxProfdata;
    std::string OutputDir;
    std::string TargetArgsCsv;
    std::string LdLibraryPath;
    std::vector<std::string> ExtraEnv;
    return parseCliSubcommand(
        "rq4-attribute",
        "将 Selective 独有边归因到最小触发样本、LLVM 源码函数/行/分支与 DNS 语义桶",
        Args,
        [&](CLI::App &App) {
          App.add_option("--edges", EdgesFile, "独有边列表文件")->required();
          App.add_option("--corpus-dir", CorpusDir, "语料目录")->required();
          App.add_option("--afl-bin", AflBin, "AFL 目标二进制")->required();
          App.add_option("--cov-bin", CovBin, "可选 LLVM 覆盖率插桩二进制");
          App.add_option("--cov-ld-library-path", CovLdLibraryPath,
                         "可选覆盖率二进制专用 LD_LIBRARY_PATH（与 AFL 隔离）");
          App.add_option("--cov-object", CovObjects,
                         "可选附加覆盖率共享库/对象文件（可重复，传给 llvm-cov -object）");
          App.add_option("--greybox-profdata", GreyboxProfdata,
                         "可选灰盒并集 .profdata（用于计算 cov(case) \\ cov(greybox) 差异化归因）");
          App.add_flag("--cov-continuous-profile", Opts.CovContinuousProfile,
                       "强制覆盖率运行使用 LLVM 连续刷盘模式 (%p_%m_%c.profraw)");
          App.add_option("--output-dir", OutputDir, "输出目录")->required();
          App.add_option("--afl-showmap", Opts.AflShowmapBin,
                         "afl-showmap 可执行文件路径");
          App.add_option("--llvm-profdata", Opts.LlvmProfdataBin,
                         "llvm-profdata 可执行文件路径");
          App.add_option("--llvm-cov", Opts.LlvmCovBin,
                         "llvm-cov 可执行文件路径");
          App.add_option("--target-args", TargetArgsCsv,
                         "逗号分隔的目标附加参数");
          App.add_option("--ld-library-path", LdLibraryPath,
                         "可选 LD_LIBRARY_PATH");
          App.add_option("--env", ExtraEnv, "附加环境变量 K=V（可重复）");
          App.add_option("--timeout-ms", Opts.TimeoutMs,
                         "afl-showmap 单样本超时毫秒");
        },
        [&]() {
          Opts.EdgesFile = EdgesFile;
          Opts.CorpusDir = CorpusDir;
          Opts.AflBin = AflBin;
          if (!CovBin.empty()) {
            Opts.CovBin = std::filesystem::path(CovBin);
          }
          if (!CovLdLibraryPath.empty()) {
            Opts.CovLdLibraryPath = CovLdLibraryPath;
          }
          for (const auto &Obj : CovObjects) {
            if (!Obj.empty()) {
              Opts.CovObjects.emplace_back(Obj);
            }
          }
          if (!GreyboxProfdata.empty()) {
            Opts.GreyboxProfdata = std::filesystem::path(GreyboxProfdata);
          }
          Opts.OutputDir = OutputDir;
          if (!TargetArgsCsv.empty()) {
            std::stringstream SS(TargetArgsCsv);
            std::string Token;
            while (std::getline(SS, Token, ',')) {
              if (!Token.empty()) {
                Opts.TargetArgs.push_back(Token);
              }
            }
          }
          if (!LdLibraryPath.empty()) {
            Opts.Environment["LD_LIBRARY_PATH"] = LdLibraryPath;
          }
          for (const auto &KV : ExtraEnv) {
            const size_t Eq = KV.find('=');
            if (Eq != std::string::npos && Eq > 0) {
              Opts.Environment[KV.substr(0, Eq)] = KV.substr(Eq + 1);
            }
          }
          return dnslab::runRq4Attribute(Opts);
        });
  }

  printUsage();
  return 2;
}

void printUsage() {
  std::cerr
      << "用法:\n"
      << "  dnslabctl transcript-summary --input <path>\n"
      << "  dnslabctl transcript-validate <path> | --input <path>\n"
      << "  dnslabctl sample-id --input <path> --queue-event-id <id>\n"
      << "  dnslabctl lock-generate --manifest <path> --output <path>\n"
      << "  dnslabctl lock-resolved-tag --resolver <name> [--lock-file <path>]"
         " [--fallback <tag>]\n"
      << "  dnslabctl prepare-subject --resolver <name> [--tag <tag>]"
         " [--lock-file <path>] [--workspace-root <path>]\n"
      << "  dnslabctl prepare-subjects [--lock-file <path>]"
         " [--workspace-root <path>] [--resolvers <csv>]\n"
      << "  dnslabctl export-patch --resolver <name> --purpose <name>"
         " [--tag <tag>] [--source-root <path>] [--output <path>]"
         " [--lock-file <path>] [--workspace-root <path>]\n"
      << "  dnslabctl fetch [--target <name>]\n"
      << "  dnslabctl dump-cache [--target <name>] [sample] [output_file]\n"
      << "  dnslabctl parse-cache <resolver> <dump_file> [output_file]\n"
      << "  dnslabctl replay-diff-cache <sample> [output_dir]\n"
      << "  dnslabctl adapter-list\n"
      << "  dnslabctl adapter-build --resolver <name> --build-root <path>"
         " [--source-root <path>]\n"
      << "  dnslabctl adapter-dump-cache --resolver <name> --build-root <path>"
         " --run-root <path> [--source-root <path>] [--sample <path>]"
         " [--output-file <path>]\n"
      << "  dnslabctl adapter-replay --resolver <name> --sample <path>"
         " --build-root <path> --run-root <path> [--source-root <path>]\n"
      << "  dnslabctl sync-replay --sample <path> --run-root <path>"
         " --bind9-build-root <path> --unbound-build-root <path>"
         " [--bind9-source-root <path>] [--unbound-source-root <path>]"
         " [--secondary-resolver <name>] [--secondary-build-root <path>]"
         " [--secondary-source-root <path>] [--resolvers <csv>]"
         " [--queue-event-id <id>]\n"
      << "  dnslabctl batch-sync-replay --sample-dir <path> --run-root <path>"
         " --bind9-build-root <path>"
         " [--unbound-build-root <path>] [--secondary-resolver <name>]"
         " [--secondary-build-root <path>]"
         " [--bind9-source-root <path>] [--unbound-source-root <path>]"
         " [--secondary-source-root <path>] [--resolvers <csv>]"
         " [--limit <n>]\n"
      << "  dnslabctl follow-diff\n"
      << "  dnslabctl follow-diff-once\n"
      << "  dnslabctl follow-diff-window --budget-sec <sec>"
         " [--retry-failed] [--queue-tail-id <id>]\n"
      << "  dnslabctl triage --root <path> --rewrite\n"
      << "  dnslabctl triage-report [--root <path>] [--high-value-manifest <path>]\n"
      << "  dnslabctl campaign-close --budget-sec <sec>\n"
      << "  dnslabctl campaign-report --root <path> [--output-dir <path>]\n"
      << "  dnslabctl case-study-export --root <path>"
         " --campaign-report-dir <path> [--top-n <n>]\n"
      << "  dnslabctl report --root <path> [--high-value-manifest <path>]\n"
      << "  dnslabctl oracle-parse --resolver <name> --stderr-file <path>\n"
      << "  dnslabctl evidence-bundle --output <path> --summary <path>"
         " --oracle-audit <path> --failure-taxonomy <path> --cluster <path>"
         " --case-index <path> [--summary-cmd <cmd>] [--oracle-audit-cmd <cmd>]"
         " [--failure-taxonomy-cmd <cmd>] [--cluster-cmd <cmd>]"
         " [--case-index-cmd <cmd>] [--run-id <id>]\n"
      << "  dnslabctl campaign-aggregate --reports-root <path>"
         " [--output-dir <path>]\n"
      << "  dnslabctl equal-wall-aggregate --input <manifest.json>"
         " --output-dir <path> [--baseline-arm <name>]\n"
      << "  dnslabctl resolver-matrix-aggregate --matrix-root <path>..."
         " [--output-dir <path>]\n"
      << "  dnslabctl rq3-snapshot --resolver-variant-summary-tsv <path>"
         " --output-dir <path>\n"
      << "  dnslabctl resolver-capability-report --replay-matrix-dir <path>"
         " --matrix-batch-dir <path> [--output-dir <path>]\n"
      << "  dnslabctl replay-matrix-manifest --matrix-tsv <path>"
         " --output-json <path> --output-dir <path>\n"
      << "  dnslabctl batch-summary-rollup --mode <full-stack|rq3-ablation>"
         " --base-dir <path> --queue-limit <n> --budget-sec <sec>\n"
      << "  dnslabctl input-model-eval --output-dir <path> --bind9-tree <path>"
         " --named-conf-template <path> --dst1-input <path>"
         " --query-only-input <path> --random-input <path>"
         " --legacy-input <path> --legacy-response-dir <path>"
         " [--seed-timeout-sec <sec>] [--reply-timeout-ms <ms>]\n"
      << "  dnslabctl campaign-matrix --matrix-file <path> --budget-sec <sec>"
         " --repeat <n> --work-root <path>\n"
      << "  dnslabctl queue-snapshot-digest (--queue-dir <path> |"
         " --prepare-shared-queue --source-dir <path> --queue-dir <path>"
         " [--work-root <path>] [--limit <n>] [--mode rq3|full-stack] |"
         " --prepare-work-root --work-root <path>)\n"
      << "  dnslabctl producer-manifest (--validate-seed <seed> |"
         " --init-identity [--seed <seed>] | --write |"
         " --check-running --manifest <path> | --seed-provenance-write |"
         " --seed-provenance-show --file <path>)\n"
      << "  dnslabctl live-seed-sync --manifest <path> --source-queue <dir>"
         " --source-provenance <path> --target-queue <dir>"
         " --target-provenance <path>\n"
      << "  dnslabctl frontier-sync --json-manifest <path> --producer-root <dir>"
         " [--init-only | --feedback-root <dir> --text-manifest <path>]\n"
      << "  dnslabctl publication-audit --matrix-root <path>..."
         " [--output-dir <path>] [--minimum-runs <n>]"
         " [--minimum-case-studies <n>]\n"
      << "  dnslabctl backfill-helper-metrics --run-dir <path>"
         " [--output <json>]\n"
      << "  dnslabctl rq4-attribute --edges <file> --corpus-dir <dir>"
         " --afl-bin <bin> --output-dir <dir> [--cov-bin <bin>]"
         " [--afl-showmap <bin>] [--target-args <csv>]\n";
}

} // namespace

int main(int argc, char **argv) {
  try {
    if (argc < 2) {
      printUsage();
      return 2;
    }

    const std::string Command = argv[1];
    const std::vector<std::string> Args(argv + 2, argv + argc);
    if (Command == "--help" || Command == "-h" || Command == "help") {
      printUsage();
      return 0;
    }
    const auto Context = buildMainCommandContext(argv[0]);
    return dispatchCommand(Context, Command, Args);
  } catch (const dnslab::TriageError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::TargetOpsError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::AggregationError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::InputModelEvalError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::MatrixRunnerError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::PublicationAuditError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const dnslab::ReleaseAnalysisError &Error) {
    std::cerr << Error.what() << '\n';
    return Error.exitCode();
  } catch (const std::exception &Error) {
    std::cerr << Error.what() << '\n';
    return 1;
  }
}
