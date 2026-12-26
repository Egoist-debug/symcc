#include "dnslab_core/aggregation.hpp"

#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/statistics.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <vector>

namespace dnslab {

namespace {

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

std::string compactLocalTimestampNow() {
  const std::time_t Now = std::time(nullptr);
  std::tm LocalTm{};
  ::localtime_r(&Now, &LocalTm);
  char Buffer[32] = {};
  std::snprintf(Buffer, sizeof(Buffer), "%04d%02d%02d_%02d%02d%02d",
                LocalTm.tm_year + 1900, LocalTm.tm_mon + 1, LocalTm.tm_mday,
                LocalTm.tm_hour, LocalTm.tm_min, LocalTm.tm_sec);
  return std::string(Buffer);
}

std::string isoLocalTimestampNowSeconds() {
  const std::time_t Now = std::time(nullptr);
  std::tm LocalTm{};
  ::localtime_r(&Now, &LocalTm);
  char Buffer[32] = {};
  std::snprintf(Buffer, sizeof(Buffer), "%04d-%02d-%02dT%02d:%02d:%02d",
                LocalTm.tm_year + 1900, LocalTm.tm_mon + 1, LocalTm.tm_mday,
                LocalTm.tm_hour, LocalTm.tm_min, LocalTm.tm_sec);
  return std::string(Buffer);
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

std::string toLowerCopy(std::string_view Input) {
  std::string Out(Input);
  for (char &Ch : Out) {
    Ch = static_cast<char>(std::tolower(static_cast<unsigned char>(Ch)));
  }
  return Out;
}

std::string canonicalResolverName(std::string_view Value) {
  const std::string Lower = toLowerCopy(trimCopy(Value));
  if (Lower == "kresd" || Lower == "knot" || Lower == "knot-resolver") {
    return "knot-resolver";
  }
  if (Lower == "named" || Lower == "bind9") {
    return "bind9";
  }
  return Lower;
}

std::string coerceNonEmptyText(const json::Value *Item,
                                 const std::string &Fallback) {
  if (const auto Str = json::getNonEmptyString(Item); Str.has_value()) {
    return *Str;
  }
  return Fallback;
}

std::string jsonScalarToString(const json::Value &Item) {
  if (std::holds_alternative<std::nullptr_t>(Item.storage())) {
    return "None";
  }
  if (const auto *BoolVal = std::get_if<bool>(&Item.storage())) {
    return *BoolVal ? "True" : "False";
  }
  if (const auto *IntVal = std::get_if<std::int64_t>(&Item.storage())) {
    return std::to_string(*IntVal);
  }
  if (const auto *DoubleVal = std::get_if<double>(&Item.storage())) {
    std::ostringstream Stream;
    Stream << *DoubleVal;
    return Stream.str();
  }
  if (const auto *StrVal = std::get_if<std::string>(&Item.storage())) {
    return *StrVal;
  }
  return Item.dump(0);
}

std::string stableKeyFingerprint(const json::Value::Object *Obj) {
  if (Obj == nullptr) {
    return "<null>";
  }
  return json::Value(*Obj).dump(0);
}

void writeTsvRows(const std::filesystem::path &OutputPath,
                  const std::vector<std::string> &Headers,
                  const std::vector<std::map<std::string, std::string>> &Rows) {
  std::ostringstream Stream;
  for (size_t Col = 0; Col < Headers.size(); ++Col) {
    if (Col != 0) {
      Stream << '\t';
    }
    Stream << sanitizeTsvCell(Headers[Col]);
  }
  Stream << '\n';
  for (const auto &Row : Rows) {
    for (size_t Col = 0; Col < Headers.size(); ++Col) {
      if (Col != 0) {
        Stream << '\t';
      }
      const auto It = Row.find(Headers[Col]);
      Stream << (It == Row.end() ? "" : sanitizeTsvCell(It->second));
    }
    Stream << '\n';
  }
  json::atomicWriteText(OutputPath, Stream.str());
}

bool endsWith(std::string_view Haystack, std::string_view Suffix) {
  return Haystack.size() >= Suffix.size() &&
         Haystack.compare(Haystack.size() - Suffix.size(), Suffix.size(),
                          Suffix) == 0;
}

double round6(double Value) { return std::round(Value * 1000000.0) / 1000000.0; }

std::optional<int> parseStrictIntCell(const std::string &Raw) {
  const std::string Trimmed = trimCopy(Raw);
  if (Trimmed.empty()) {
    return std::nullopt;
  }
  char *EndPtr = nullptr;
  const long long Val = std::strtoll(Trimmed.c_str(), &EndPtr, 10);
  if (EndPtr == Trimmed.c_str() || *EndPtr != '\0') {
    return std::nullopt;
  }
  return static_cast<int>(Val);
}

std::optional<double> parseStrictFiniteFloatCell(const std::string &Raw) {
  const std::string Trimmed = trimCopy(Raw);
  if (Trimmed.empty()) {
    return std::nullopt;
  }
  char *EndPtr = nullptr;
  const double Val = std::strtod(Trimmed.c_str(), &EndPtr);
  if (EndPtr == Trimmed.c_str() || *EndPtr != '\0' || !std::isfinite(Val)) {
    return std::nullopt;
  }
  return Val;
}

struct RunSummaryRecord {
  std::string RunId;
  std::filesystem::path RunDir;
  std::filesystem::path SummaryPath;
  json::Value::Object Summary;
  std::map<std::string, std::optional<double>> Metrics;
};

std::vector<RunSummaryRecord>
collectCampaignRunRecords(const std::filesystem::path &ReportsRoot) {
  const auto Resolved = normalizePath(ReportsRoot);
  if (!std::filesystem::exists(Resolved) ||
      !std::filesystem::is_directory(Resolved)) {
    throw AggregationError("reports-root 不存在或不是目录: " +
                           Resolved.string());
  }

  std::vector<std::filesystem::path> CandidateDirs;
  for (const auto &Entry : std::filesystem::directory_iterator(Resolved)) {
    if (Entry.is_directory()) {
      CandidateDirs.push_back(Entry.path());
    }
  }
  std::sort(CandidateDirs.begin(), CandidateDirs.end());

  std::vector<RunSummaryRecord> Records;
  for (const auto &RunDir : CandidateDirs) {
    const auto SummaryPath = RunDir / "summary.json";
    if (!std::filesystem::is_regular_file(SummaryPath)) {
      continue;
    }
    json::Value::Object Payload;
    try {
      Payload = json::loadRequiredJsonObject(SummaryPath);
    } catch (const std::exception &Err) {
      throw AggregationError("读取 summary.json 失败 " + SummaryPath.string() +
                             ": " + Err.what());
    }
    RunSummaryRecord Record;
    Record.RunId = RunDir.filename().string();
    Record.RunDir = RunDir;
    Record.SummaryPath = SummaryPath;
    Record.Summary = std::move(Payload);
    Record.Metrics = extractCampaignMetrics(Record.Summary);
    Records.push_back(std::move(Record));
  }

  if (Records.empty()) {
    throw AggregationError("未在 " + Resolved.string() +
                           " 下发现任何 campaign_reports/*/summary.json");
  }
  return Records;
}

const json::Value::Object *
extractObjectField(const json::Value::Object &Parent, std::string_view Key) {
  const auto *Item = json::findField(Parent, Key);
  if (Item == nullptr) {
    return nullptr;
  }
  return std::get_if<json::Value::Object>(&Item->storage());
}

void writeRunMatrixTsv(const std::filesystem::path &OutputDir,
                       const std::vector<RunSummaryRecord> &Records) {
  std::vector<std::string> Headers = {"run_id", "summary_path"};
  for (const char *Name : kMetricNames) {
    Headers.emplace_back(Name);
  }
  std::vector<std::map<std::string, std::string>> Rows;
  Rows.reserve(Records.size());
  for (const auto &Record : Records) {
    std::map<std::string, std::string> Row;
    Row["run_id"] = Record.RunId;
    Row["summary_path"] = Record.SummaryPath.string();
    for (const char *Name : kMetricNames) {
      const auto It = Record.Metrics.find(Name);
      Row[Name] = formatCountMetricCell(
          Name, It == Record.Metrics.end() ? std::nullopt : It->second);
    }
    Rows.push_back(std::move(Row));
  }
  writeTsvRows(OutputDir / "run_matrix.tsv", Headers, Rows);
}

void writeComparabilityTsv(const std::filesystem::path &OutputDir,
                           const std::vector<RunSummaryRecord> &Records) {
  const std::vector<std::string> Headers = {
      "run_id",
      "comparability_status",
      "comparability_reason",
      "aggregation_key",
      "baseline_compare_key",
      "aggregation_key_conflict_fields",
      "baseline_compare_key_conflict_fields",
  };
  const auto joinConflicts = [](const json::Value::Object *Comp,
                                std::string_view Key) -> std::string {
    if (Comp == nullptr) {
      return "-";
    }
    const auto *Item = json::findField(*Comp, Key);
    if (Item == nullptr) {
      return "-";
    }
    const auto *Arr = std::get_if<json::Value::Array>(&Item->storage());
    if (Arr == nullptr) {
      return "-";
    }
    std::string Out;
    for (size_t I = 0; I < Arr->size(); ++I) {
      if (I != 0) {
        Out.push_back(',');
      }
      Out += jsonScalarToString((*Arr)[I]);
    }
    return Out;
  };

  std::vector<std::map<std::string, std::string>> Rows;
  Rows.reserve(Records.size());
  for (const auto &Record : Records) {
    const auto *Comp = extractObjectField(Record.Summary, "comparability");
    const auto *AggKey =
        Comp ? extractObjectField(*Comp, "aggregation_key") : nullptr;
    const auto *BaseKey =
        Comp ? extractObjectField(*Comp, "baseline_compare_key") : nullptr;

    std::string Status = "non_comparable";
    std::string Reason = "missing_comparability";
    if (Comp != nullptr) {
      if (const auto *StItem = json::findField(*Comp, "status")) {
        Status = jsonScalarToString(*StItem);
      }
      if (const auto *RsItem = json::findField(*Comp, "reason")) {
        Reason = jsonScalarToString(*RsItem);
      }
    }

    std::map<std::string, std::string> Row;
    Row["run_id"] = Record.RunId;
    Row["comparability_status"] = Status;
    Row["comparability_reason"] = Reason;
    Row["aggregation_key"] = stableKeyFingerprint(AggKey);
    Row["baseline_compare_key"] = stableKeyFingerprint(BaseKey);
    Row["aggregation_key_conflict_fields"] =
        joinConflicts(Comp, "aggregation_key_conflict_fields");
    Row["baseline_compare_key_conflict_fields"] =
        joinConflicts(Comp, "baseline_compare_key_conflict_fields");
    Rows.push_back(std::move(Row));
  }
  writeTsvRows(OutputDir / "comparability.tsv", Headers, Rows);
}

std::map<std::string, std::string>
extractRuntimeEnvMap(const json::Value::Object &Manifest) {
  std::map<std::string, std::string> Output;
  const auto *EnvObj = extractObjectField(Manifest, "runtime_env");
  if (EnvObj == nullptr) {
    return Output;
  }
  for (const auto &[Key, Val] : *EnvObj) {
    if (trimCopy(Key).empty()) {
      continue;
    }
    const auto *Str = std::get_if<std::string>(&Val.storage());
    if (Str == nullptr || trimCopy(*Str).empty()) {
      continue;
    }
    Output[Key] = *Str;
  }
  return Output;
}

struct VariantExecutionProvenance {
  std::string ExecutionMode = "unknown";
  bool GenerationEvidence = false;
  std::string SourceQueueDir = "_";
};

VariantExecutionProvenance resolveVariantExecutionProvenance(
    const std::filesystem::path &MatrixRoot, const std::string &VariantName,
    const json::Value::Object &MatrixManifest) {
  VariantExecutionProvenance Output;
  Output.SourceQueueDir = coerceNonEmptyText(
      json::findField(MatrixManifest, "source_queue_dir"), "_");
  const auto ManifestExecMode =
      coerceNonEmptyText(json::findField(MatrixManifest, "execution_mode"), "");

  std::vector<std::filesystem::path> RunManifestPaths;
  const auto VariantRunsDir = MatrixRoot / "matrix_runs" / VariantName;
  if (std::filesystem::is_directory(VariantRunsDir)) {
    for (const auto &Entry :
         std::filesystem::directory_iterator(VariantRunsDir)) {
      if (!Entry.is_directory()) {
        continue;
      }
      const auto Candidate =
          Entry.path() / "producer_execution_manifest.json";
      if (std::filesystem::is_regular_file(Candidate)) {
        RunManifestPaths.push_back(Candidate);
      }
    }
    std::sort(RunManifestPaths.begin(), RunManifestPaths.end());
  }

  std::set<std::string> Modes;
  std::set<std::string> QueueDirs;
  for (const auto &Path : RunManifestPaths) {
    try {
      const auto Obj = json::loadRequiredJsonObject(Path);
      if (const auto Mode = json::getNonEmptyString(
              json::findField(Obj, "execution_mode"));
          Mode.has_value()) {
        Modes.insert(*Mode);
      }
      if (const auto *Qs = extractObjectField(Obj, "queue_snapshot")) {
        if (const auto Qp =
                json::getNonEmptyString(json::findField(*Qs, "path"));
            Qp.has_value()) {
          QueueDirs.insert(*Qp);
        }
      }
    } catch (const std::exception &) {
      Modes.insert("invalid");
    }
  }

  if (Output.SourceQueueDir == "_" && QueueDirs.size() == 1U) {
    Output.SourceQueueDir = *QueueDirs.begin();
  }

  if (!RunManifestPaths.empty()) {
    if (Modes.size() == 1U) {
      Output.ExecutionMode = *Modes.begin();
    } else if (Modes.size() > 1U) {
      Output.ExecutionMode = "mixed";
    }
  } else if (!ManifestExecMode.empty()) {
    Output.ExecutionMode = ManifestExecMode;
  }

  Output.GenerationEvidence =
      (Output.ExecutionMode == "independent_producer_generation");
  return Output;
}

std::string resolverCapabilityIntegrationMode(const std::string &Resolver) {
  if (Resolver == "unbound") {
    return "native_orchestrator";
  }
  if (Resolver == "dnsmasq" || Resolver == "smartdns") {
    return "native_cpp_harness";
  }
  if (Resolver == "maradns") {
    return "native_cpp_harness_with_preload_shim";
  }
  if (Resolver == "knot-resolver") {
    return "native_cpp_harness_with_selfcontained_runtime";
  }
  return "unknown";
}

std::string resolverCapabilityCostProxy(const std::string &Mode) {
  if (Mode == "native_orchestrator") {
    return "high";
  }
  if (Mode == "native_cpp_harness") {
    return "low";
  }
  if (Mode == "native_cpp_harness_with_preload_shim" ||
      Mode == "native_cpp_harness_with_selfcontained_runtime") {
    return "medium";
  }
  return "unknown";
}

std::string computeDurationSecText(const std::string &StartedAt,
                                   const std::string &FinishedAt) {
  if (StartedAt.empty() || FinishedAt.empty()) {
    return "";
  }
  const auto StartUs = parseIso8601UtcMicros(StartedAt, false);
  const auto FinishUs = parseIso8601UtcMicros(FinishedAt, false);
  if (!StartUs.has_value() || !FinishUs.has_value()) {
    return "";
  }
  const double Seconds = static_cast<double>(*FinishUs - *StartUs) / 1000000.0;
  return formatFloat6(Seconds);
}

std::optional<std::filesystem::path>
findLatestSubdir(const std::filesystem::path &ParentDir) {
  if (!std::filesystem::is_directory(ParentDir)) {
    return std::nullopt;
  }
  std::vector<std::filesystem::path> Subdirs;
  for (const auto &Entry : std::filesystem::directory_iterator(ParentDir)) {
    if (Entry.is_directory()) {
      Subdirs.push_back(Entry.path());
    }
  }
  if (Subdirs.empty()) {
    return std::nullopt;
  }
  std::sort(Subdirs.begin(), Subdirs.end());
  return Subdirs.back();
}

std::optional<json::Value::Object>
computeSemanticCountsMean(const std::filesystem::path &AggInputDir) {
  if (!std::filesystem::is_directory(AggInputDir)) {
    return std::nullopt;
  }
  std::vector<std::filesystem::path> ReportLinks;
  for (const auto &Entry : std::filesystem::directory_iterator(AggInputDir)) {
    ReportLinks.push_back(Entry.path());
  }
  std::sort(ReportLinks.begin(), ReportLinks.end());
  if (ReportLinks.empty()) {
    return std::nullopt;
  }

  std::map<std::string, double> Totals;
  for (const auto &ReportLink : ReportLinks) {
    const auto SummaryPath = normalizePath(ReportLink) / "summary.json";
    if (!std::filesystem::is_regular_file(SummaryPath)) {
      continue;
    }
    const auto Payload = json::loadRequiredJsonObject(SummaryPath);
    const auto *SemanticCounts = extractObjectField(Payload, "semantic_counts");
    if (SemanticCounts == nullptr) {
      continue;
    }
    for (const auto &[Key, Value] : *SemanticCounts) {
      if (const auto Num = json::getStrictDouble(&Value); Num.has_value()) {
        Totals[Key] += *Num;
      }
    }
  }

  json::Value::Object Means;
  const double Count = static_cast<double>(ReportLinks.size());
  for (const auto &[Key, Total] : Totals) {
    Means[Key] = round6(Total / Count);
  }
  return Means;
}

std::string stripBind9Prefix(const std::string &ResolverPair) {
  constexpr std::string_view kPrefix = "bind9_vs_";
  if (ResolverPair.rfind(kPrefix, 0) == 0) {
    return ResolverPair.substr(kPrefix.size());
  }
  return ResolverPair;
}

std::string formatAggMeanOrNa(const json::Value::Object &Aggregates,
                              bool ValidStats, const std::string &MetricName) {
  if (!ValidStats) {
    return "NA";
  }
  const auto *MetricObj = extractObjectField(Aggregates, MetricName);
  if (MetricObj == nullptr) {
    return "NA";
  }
  const auto Mean = json::getStrictDouble(json::findField(*MetricObj, "mean"));
  if (!Mean.has_value()) {
    return "NA";
  }
  return formatFloat6(*Mean);
}

std::string formatAggStddevOrNa(const json::Value::Object &Aggregates,
                                bool ValidStats,
                                const std::string &MetricName) {
  if (!ValidStats) {
    return "NA";
  }
  const auto *MetricObj = extractObjectField(Aggregates, MetricName);
  if (MetricObj == nullptr) {
    return "NA";
  }
  const auto Stddev =
      json::getStrictDouble(json::findField(*MetricObj, "stddev"));
  if (!Stddev.has_value()) {
    return "NA";
  }
  return formatFloat6(*Stddev);
}

} // namespace

int runCampaignAggregate(const std::filesystem::path &ReportsRoot,
                         const std::optional<std::filesystem::path> &OutputDir) {
  const auto Records = collectCampaignRunRecords(ReportsRoot);
  const auto ResolvedRoot = normalizePath(ReportsRoot);
  const auto OutputBase =
      OutputDir.has_value() ? normalizePath(*OutputDir) : ResolvedRoot;
  const auto AggregateDir =
      OutputBase / "campaign_aggregates" / compactLocalTimestampNow();
  std::filesystem::create_directories(AggregateDir);

  writeRunMatrixTsv(AggregateDir, Records);
  writeComparabilityTsv(AggregateDir, Records);

  std::set<std::string> Signatures;
  bool MissingComparability = false;
  std::vector<std::pair<std::string, std::vector<std::string>>> MissingCanonical;
  std::map<std::string, std::vector<std::string>> MissingMetrics;

  for (const auto &Record : Records) {
    const auto *Comp = extractObjectField(Record.Summary, "comparability");
    const auto *AggKey =
        Comp ? extractObjectField(*Comp, "aggregation_key") : nullptr;
    Signatures.insert(stableKeyFingerprint(AggKey));
    if (Comp == nullptr || AggKey == nullptr || AggKey->empty()) {
      MissingComparability = true;
    }

    std::vector<std::string> MissingCanonForRun;
    for (const char *Name : kRequiredCanonicalMetrics) {
      const auto It = Record.Metrics.find(Name);
      if (It == Record.Metrics.end() || !It->second.has_value()) {
        MissingCanonForRun.emplace_back(Name);
      }
    }
    if (!MissingCanonForRun.empty()) {
      MissingCanonical.emplace_back(Record.RunId, std::move(MissingCanonForRun));
    }

    std::vector<std::string> MissingForRun;
    for (const char *Name : kMetricNames) {
      const auto It = Record.Metrics.find(Name);
      if (It == Record.Metrics.end() || !It->second.has_value()) {
        MissingForRun.emplace_back(Name);
      }
    }
    if (!MissingForRun.empty()) {
      MissingMetrics[Record.RunId] = std::move(MissingForRun);
    }
  }

  const bool MixedAggregationKey = Signatures.size() > 1U;
  std::string VarianceStatus;
  std::map<std::string, MetricStatistics> Aggregates;

  if (MixedAggregationKey) {
    VarianceStatus = "incompatible_aggregation_key";
  } else if (MissingComparability) {
    VarianceStatus = "missing_comparability_metadata";
  } else if (!MissingCanonical.empty()) {
    VarianceStatus = "missing_canonical_metrics";
  } else if (!MissingMetrics.empty()) {
    VarianceStatus = "missing_metrics";
  } else if (Records.size() < 2U) {
    VarianceStatus = "insufficient_runs";
  } else {
    VarianceStatus = "ok";
    for (const char *NamePtr : kMetricNames) {
      const std::string Name = NamePtr;
      std::vector<double> Values;
      Values.reserve(Records.size());
      for (const auto &Record : Records) {
        Values.push_back(*Record.Metrics.at(Name));
      }
      try {
        Aggregates[Name] = computeMetricStatistics(Values);
      } catch (const StatisticsError &Err) {
        throw AggregationError(Err.what());
      }
    }
  }

  writeVarianceTsv(AggregateDir, VarianceStatus, Aggregates);

  const auto *FirstComp = extractObjectField(Records[0].Summary, "comparability");
  const auto *SharedAggKey =
      FirstComp ? extractObjectField(*FirstComp, "aggregation_key") : nullptr;

  json::Value::Object SummaryPayload;
  SummaryPayload["run_count"] = static_cast<std::int64_t>(Records.size());
  SummaryPayload["variance_status"] = VarianceStatus;
  json::Value::Array MetricList;
  for (const char *Name : kMetricNames) {
    MetricList.emplace_back(std::string(Name));
  }
  SummaryPayload["aggregate_metrics"] = std::move(MetricList);
  SummaryPayload["statistics"] = json::Value(statisticsContract());
  SummaryPayload["reports_root"] = ResolvedRoot.string();
  SummaryPayload["output_dir"] = AggregateDir.string();
  SummaryPayload["generated_at"] = isoLocalTimestampNowSeconds();
  SummaryPayload["mixed_aggregation_key"] = MixedAggregationKey;
  if (SharedAggKey != nullptr && !SharedAggKey->empty()) {
    SummaryPayload["aggregation_key"] = json::Value(*SharedAggKey);
  } else {
    SummaryPayload["aggregation_key"] = json::Value(nullptr);
  }

  json::Value::Object AggregatesJson;
  for (const auto &[Name, Stats] : Aggregates) {
    AggregatesJson[Name] = toJson(Stats);
  }
  SummaryPayload["aggregates"] = std::move(AggregatesJson);

  json::Value::Object MissingMetricsJson;
  for (const auto &[RunId, Fields] : MissingMetrics) {
    json::Value::Array FieldArr;
    for (const auto &Field : Fields) {
      FieldArr.emplace_back(Field);
    }
    MissingMetricsJson[RunId] = std::move(FieldArr);
  }
  SummaryPayload["missing_metrics"] = std::move(MissingMetricsJson);

  json::atomicWriteJson(AggregateDir / "summary.json",
                        json::Value(SummaryPayload), 2);

  if (MixedAggregationKey) {
    throw AggregationError(
        "检测到多个不同 comparability.aggregation_key，已写入 comparability.tsv "
        "并拒绝聚合");
  }
  if (MissingComparability) {
    throw AggregationError(
        "检测到 run summary 缺失 comparability 元数据，已写入 comparability.tsv "
        "并拒绝聚合");
  }
  if (!MissingCanonical.empty()) {
    std::ostringstream Detail;
    for (size_t I = 0; I < MissingCanonical.size(); ++I) {
      if (I != 0) {
        Detail << "; ";
      }
      Detail << MissingCanonical[I].first << ": ";
      for (size_t J = 0; J < MissingCanonical[I].second.size(); ++J) {
        if (J != 0) {
          Detail << ",";
        }
        Detail << MissingCanonical[I].second[J];
      }
    }
    throw AggregationError(
        "检测到 run summary 缺失 canonical 指标字段，已写入 run_matrix.tsv "
        "并拒绝聚合: " +
        Detail.str());
  }
  if (!MissingMetrics.empty()) {
    throw AggregationError(
        "检测到 run summary 缺失或非法统计指标，已写入 run_matrix.tsv "
        "并拒绝聚合");
  }

  return 0;
}

int runResolverMatrixAggregate(
    const std::vector<std::filesystem::path> &MatrixRoots,
    const std::optional<std::filesystem::path> &OutputDir) {
  if (MatrixRoots.empty()) {
    throw AggregationError("至少提供一个 --matrix-root");
  }

  std::vector<std::string> ResolvedRootStrings;
  std::vector<std::map<std::string, std::string>> Collected;
  std::vector<std::string> ExtraMetricColumns;
  std::set<std::string> SeenExtraMetrics;

  const std::vector<std::string> PreferredColumns = {
      "matrix_name",
      "matrix_root",
      "resolver_pair",
      "secondary_resolver",
      "producer_profile",
      "input_model",
      "variant_name",
      "run_count",
      "variance_status",
      "mutator",
      "cache-delta",
      "triage",
      "symcc",
      "aggregation_key",
      "baseline_compare_key",
      "runtime_env_json",
      "execution_mode",
      "generation_evidence",
      "source_queue_dir",
  };
  const std::set<std::string> PreferredSet(PreferredColumns.begin(),
                                           PreferredColumns.end());

  for (const auto &MatrixRootArg : MatrixRoots) {
    const auto Root = normalizePath(MatrixRootArg);
    ResolvedRootStrings.push_back(Root.string());
    const auto SummaryDir = Root / "_summary";
    const auto ManifestPath = SummaryDir / "matrix_manifest.json";
    const auto VariantSummaryPath = SummaryDir / "variant_summary.tsv";
    if (!std::filesystem::is_regular_file(ManifestPath)) {
      throw AggregationError("缺少 matrix manifest: " + ManifestPath.string());
    }
    if (!std::filesystem::is_regular_file(VariantSummaryPath)) {
      throw AggregationError("缺少 variant summary: " +
                             VariantSummaryPath.string());
    }

    json::Value::Object Manifest;
    try {
      Manifest = json::loadRequiredJsonObject(ManifestPath);
    } catch (const std::exception &Err) {
      throw AggregationError("读取 JSON 失败 " + ManifestPath.string() + ": " +
                             Err.what());
    }

    const auto RuntimeEnv = extractRuntimeEnvMap(Manifest);
    std::string Secondary = "unbound";
    if (const auto It = RuntimeEnv.find("DNS_DIFF_SECONDARY_RESOLVER");
        It != RuntimeEnv.end()) {
      const auto Normalized = canonicalResolverName(It->second);
      if (!Normalized.empty()) {
        Secondary = Normalized;
      }
    }

    const std::string MatrixName = coerceNonEmptyText(
        json::findField(Manifest, "matrix_name"), Root.filename().string());
    const std::string ResolverPair = coerceNonEmptyText(
        json::findField(Manifest, "resolver_pair"), "bind9_vs_" + Secondary);
    const std::string ProducerProfile =
        coerceNonEmptyText(json::findField(Manifest, "producer_profile"), "_");
    const std::string InputModel =
        coerceNonEmptyText(json::findField(Manifest, "input_model"), "_");

    json::Value::Object RuntimeEnvJson;
    for (const auto &[Key, Value] : RuntimeEnv) {
      RuntimeEnvJson[Key] = Value;
    }
    const std::string RuntimeEnvSerialized = json::Value(RuntimeEnvJson).dump(0);

    TsvTable Table;
    try {
      Table = parseTsvFile(VariantSummaryPath);
    } catch (const std::exception &Err) {
      throw AggregationError("读取 TSV 失败 " + VariantSummaryPath.string() +
                             ": " + Err.what());
    }

    for (const auto &Col : Table.Headers) {
      if (PreferredSet.count(Col) != 0U || SeenExtraMetrics.count(Col) != 0U) {
        continue;
      }
      if (endsWith(Col, "_mean") || endsWith(Col, "_stddev") ||
          endsWith(Col, "_sample_stddev") ||
          endsWith(Col, "_standard_error") || endsWith(Col, "_ci95_lower") ||
          endsWith(Col, "_ci95_upper")) {
        ExtraMetricColumns.push_back(Col);
        SeenExtraMetrics.insert(Col);
      }
    }

    for (const auto &SrcRow : Table.Rows) {
      auto Row = SrcRow;
      const auto VariantIt = Row.find("variant_name");
      const std::string VariantName =
          VariantIt == Row.end() ? "" : VariantIt->second;
      const auto Prov =
          resolveVariantExecutionProvenance(Root, VariantName, Manifest);
      Row["matrix_root"] = Root.string();
      Row["matrix_name"] = MatrixName;
      Row["resolver_pair"] = ResolverPair;
      Row["secondary_resolver"] = Secondary;
      Row["producer_profile"] = ProducerProfile;
      Row["input_model"] = InputModel;
      Row["runtime_env_json"] = RuntimeEnvSerialized;
      Row["execution_mode"] = Prov.ExecutionMode;
      Row["generation_evidence"] = Prov.GenerationEvidence ? "true" : "false";
      Row["source_queue_dir"] = Prov.SourceQueueDir;
      Collected.push_back(std::move(Row));
    }
  }

  const auto TargetDir =
      OutputDir.has_value()
          ? normalizePath(*OutputDir)
          : (normalizePath(MatrixRoots[0]).parent_path() /
             "resolver_matrix_aggregates" / compactLocalTimestampNow());
  std::filesystem::create_directories(TargetDir);

  json::Value::Object ManifestPayload;
  ManifestPayload["generated_at"] = utcTimestampNow();
  json::Value::Array RootsArr;
  for (const auto &R : ResolvedRootStrings) {
    RootsArr.emplace_back(R);
  }
  ManifestPayload["matrix_roots"] = std::move(RootsArr);
  ManifestPayload["record_count"] =
      static_cast<std::int64_t>(Collected.size());
  json::Value::Object OutputsObj;
  OutputsObj["resolver_variant_summary_tsv"] =
      (TargetDir / "resolver_variant_summary.tsv").string();
  OutputsObj["resolver_full_stack_tsv"] =
      (TargetDir / "resolver_full_stack.tsv").string();
  ManifestPayload["outputs"] = std::move(OutputsObj);

  json::atomicWriteJson(TargetDir / "resolver_matrix_manifest.json",
                        json::Value(ManifestPayload), 2);

  if (Collected.empty()) {
    throw AggregationError("未从任何 matrix root 读取到 variant 记录");
  }

  std::vector<std::string> Header = PreferredColumns;
  Header.insert(Header.end(), ExtraMetricColumns.begin(),
                ExtraMetricColumns.end());

  writeTsvRows(TargetDir / "resolver_variant_summary.tsv", Header, Collected);

  std::vector<std::map<std::string, std::string>> FullStackRows;
  for (const auto &Row : Collected) {
    const auto It = Row.find("variant_name");
    if (It != Row.end() && It->second == "full_stack") {
      FullStackRows.push_back(Row);
    }
  }
  writeTsvRows(TargetDir / "resolver_full_stack.tsv", Header, FullStackRows);
  return 0;
}

int runRq3Snapshot(const std::filesystem::path &ResolverVariantSummaryTsv,
                   const std::filesystem::path &OutputDir) {
  const auto SourcePath = normalizePath(ResolverVariantSummaryTsv);
  if (!std::filesystem::is_regular_file(SourcePath)) {
    throw AggregationError("缺少 resolver_variant_summary.tsv: " +
                           SourcePath.string());
  }

  TsvTable Table;
  try {
    Table = parseTsvFile(SourcePath);
  } catch (const std::exception &Err) {
    throw AggregationError("读取 TSV 失败 " + SourcePath.string() + ": " +
                           Err.what());
  }

  const std::vector<std::string> ExpectedVariants = {
      "full_stack",
      "afl_only",
      "no_mutator",
  };
  const std::set<std::string> ExpectedSet(ExpectedVariants.begin(),
                                          ExpectedVariants.end());

  std::vector<std::map<std::string, std::string>> Filtered;
  for (const auto &Row : Table.Rows) {
    const auto It = Row.find("variant_name");
    if (It != Row.end() && ExpectedSet.count(It->second) != 0U) {
      Filtered.push_back(Row);
    }
  }
  if (Filtered.empty()) {
    throw AggregationError("未找到任何 RQ3 variant 行");
  }

  const auto OutputRoot = normalizePath(OutputDir);
  if (SourcePath == normalizePath(OutputRoot / "rq3_hybrid_snapshot.tsv")) {
    throw AggregationError("输出路径不能覆盖输入 TSV，请使用新的报告目录");
  }
  std::filesystem::create_directories(OutputRoot);

  const std::vector<std::string> Header = {
      "resolver_pair",
      "secondary_resolver",
      "variant_name",
      "run_count",
      "variance_status",
      "mutator",
      "cache-delta",
      "triage",
      "symcc",
      "total_samples_mean",
      "total_samples_sample_stddev",
      "total_samples_ci95_lower",
      "total_samples_ci95_upper",
      "needs_review_count_mean",
      "needs_review_count_sample_stddev",
      "needs_review_count_ci95_lower",
      "needs_review_count_ci95_upper",
      "cluster_count_mean",
      "cluster_count_sample_stddev",
      "cluster_count_ci95_lower",
      "cluster_count_ci95_upper",
      "oracle_audit_candidate_count_mean",
      "oracle_audit_candidate_count_sample_stddev",
      "oracle_audit_candidate_count_ci95_lower",
      "oracle_audit_candidate_count_ci95_upper",
      "semantic_diff_count_mean",
      "semantic_diff_count_sample_stddev",
      "semantic_diff_count_ci95_lower",
      "semantic_diff_count_ci95_upper",
  };

  std::vector<std::map<std::string, std::string>> RowsOut;
  RowsOut.reserve(Filtered.size());
  for (const auto &SrcRow : Filtered) {
    std::map<std::string, std::string> Normalized;
    for (const auto &Col : Header) {
      const auto It = SrcRow.find(Col);
      Normalized[Col] = It == SrcRow.end() ? "" : It->second;
    }

    const auto RunCountOpt = parseStrictIntCell(Normalized["run_count"]);
    bool Sufficient = false;
    if (!RunCountOpt.has_value()) {
      Normalized["run_count"] = "NA";
      Normalized["variance_status"] = "unknown";
    } else {
      Sufficient = (*RunCountOpt >= 2 && Normalized["variance_status"] == "ok");
      if (*RunCountOpt < 2) {
        Normalized["variance_status"] = "insufficient_runs";
      }
    }
    if (Normalized["variance_status"].empty()) {
      Normalized["variance_status"] = "unknown";
    }

    for (size_t I = 9; I < Header.size(); ++I) {
      const auto &Col = Header[I];
      const auto It = SrcRow.find(Col);
      const std::string RawVal = It == SrcRow.end() ? "" : It->second;
      const auto ParsedFloat = parseStrictFiniteFloatCell(RawVal);
      Normalized[Col] = (Sufficient && ParsedFloat.has_value()) ? RawVal : "NA";
    }
    RowsOut.push_back(std::move(Normalized));
  }

  writeTsvRows(OutputRoot / "rq3_hybrid_snapshot.tsv", Header, RowsOut);

  json::Value::Object Payload;
  Payload["source"] = SourcePath.string();
  Payload["row_count"] = static_cast<std::int64_t>(RowsOut.size());
  json::Value::Array VariantsJson;
  for (const auto &V : ExpectedVariants) {
    VariantsJson.emplace_back(V);
  }
  Payload["variants"] = std::move(VariantsJson);
  json::Value::Array RowsJson;
  for (const auto &Row : RowsOut) {
    json::Value::Object Obj;
    for (const auto &Col : Header) {
      Obj[Col] = Row.at(Col);
    }
    RowsJson.emplace_back(std::move(Obj));
  }
  Payload["rows"] = std::move(RowsJson);
  json::atomicWriteJson(OutputRoot / "rq3_hybrid_snapshot.json",
                        json::Value(Payload), 2);
  return 0;
}

int runResolverCapabilityReport(
    const std::filesystem::path &ReplayMatrixDir,
    const std::filesystem::path &MatrixBatchDir,
    const std::optional<std::filesystem::path> &OutputDir) {
  const auto ReplayRoot = normalizePath(ReplayMatrixDir);
  const auto BatchRoot = normalizePath(MatrixBatchDir);
  if (!std::filesystem::is_directory(ReplayRoot)) {
    throw AggregationError("replay-matrix-dir 不存在或不是目录: " +
                           ReplayRoot.string());
  }
  if (!std::filesystem::is_directory(BatchRoot)) {
    throw AggregationError("matrix-batch-dir 不存在或不是目录: " +
                           BatchRoot.string());
  }

  const auto MatrixPath = ReplayRoot / "matrix.tsv";
  if (!std::filesystem::is_regular_file(MatrixPath)) {
    throw AggregationError("缺少 replay matrix: " + MatrixPath.string());
  }
  std::map<std::string, std::map<std::string, std::string>> ReplayRows;
  try {
    const auto ReplayTable = parseTsvFile(MatrixPath);
    for (const auto &Row : ReplayTable.Rows) {
      const auto ResIt = Row.find("resolver");
      const auto CapIt = Row.find("capability");
      const std::string Resolver =
          ResIt == Row.end() ? "" : canonicalResolverName(ResIt->second);
      const std::string Capability = CapIt == Row.end() ? "" : CapIt->second;
      if (Resolver.empty() || Capability.empty()) {
        continue;
      }
      auto &Bucket = ReplayRows[Resolver];
      const auto StatusIt = Row.find("status");
      const auto ScriptIt = Row.find("script");
      const auto StartIt = Row.find("started_at");
      const auto FinIt = Row.find("finished_at");
      Bucket[Capability + "_status"] =
          StatusIt == Row.end() ? "" : StatusIt->second;
      Bucket[Capability + "_script"] =
          ScriptIt == Row.end() ? "" : ScriptIt->second;
      Bucket[Capability + "_duration_sec"] = computeDurationSecText(
          StartIt == Row.end() ? "" : StartIt->second,
          FinIt == Row.end() ? "" : FinIt->second);
    }
  } catch (const std::exception &Err) {
    throw AggregationError("读取 TSV 失败 " + MatrixPath.string() + ": " +
                           Err.what());
  }

  const auto StatusPath = BatchRoot / "matrix_run_status.tsv";
  if (!std::filesystem::is_regular_file(StatusPath)) {
    throw AggregationError("缺少 matrix status: " + StatusPath.string());
  }
  std::map<std::string, std::map<std::string, std::string>> MatrixStatus;
  try {
    const auto StatusTable = parseTsvFile(StatusPath);
    for (const auto &Row : StatusTable.Rows) {
      const auto ResIt = Row.find("resolver");
      const std::string Resolver =
          ResIt == Row.end() ? "" : canonicalResolverName(ResIt->second);
      if (Resolver.empty()) {
        continue;
      }
      auto &Bucket = MatrixStatus[Resolver];
      const auto StIt = Row.find("status");
      const auto WrIt = Row.find("work_root");
      const auto MfIt = Row.find("matrix_file");
      Bucket["matrix_status"] = StIt == Row.end() ? "" : StIt->second;
      Bucket["matrix_work_root"] = WrIt == Row.end() ? "" : WrIt->second;
      Bucket["matrix_file"] = MfIt == Row.end() ? "" : MfIt->second;
    }
  } catch (const std::exception &Err) {
    throw AggregationError("读取 TSV 失败 " + StatusPath.string() + ": " +
                           Err.what());
  }

  const auto FullStackPath =
      BatchRoot / "_resolver_summary" / "resolver_full_stack.tsv";
  if (!std::filesystem::is_regular_file(FullStackPath)) {
    throw AggregationError("缺少 resolver_full_stack.tsv: " +
                           FullStackPath.string());
  }
  std::map<std::string, std::map<std::string, std::string>> FullStackRows;
  try {
    const auto FsTable = parseTsvFile(FullStackPath);
    for (const auto &Row : FsTable.Rows) {
      const auto ResIt = Row.find("secondary_resolver");
      const std::string Resolver =
          ResIt == Row.end() ? "" : canonicalResolverName(ResIt->second);
      if (Resolver.empty()) {
        continue;
      }
      FullStackRows[Resolver] = Row;
    }
  } catch (const std::exception &Err) {
    throw AggregationError("读取 TSV 失败 " + FullStackPath.string() + ": " +
                           Err.what());
  }

  // 汇总 <batch>/<resolver>/matrix_runs/full_stack/run-*/campaign_reports/*/summary.json
  struct SemAccum {
    double RunCount = 0.0;
    std::map<std::string, double> Sums;
  };
  std::map<std::string, SemAccum> SemByResolver;
  for (const auto &ResEntry : std::filesystem::directory_iterator(BatchRoot)) {
    if (!ResEntry.is_directory()) {
      continue;
    }
    const std::string CanonicalRes =
        canonicalResolverName(ResEntry.path().filename().string());
    const auto FullStackDir = ResEntry.path() / "matrix_runs" / "full_stack";
    if (!std::filesystem::is_directory(FullStackDir)) {
      continue;
    }
    for (const auto &RunEntry :
         std::filesystem::directory_iterator(FullStackDir)) {
      if (!RunEntry.is_directory()) {
        continue;
      }
      const auto RunName = RunEntry.path().filename().string();
      if (RunName.rfind("run-", 0) != 0) {
        continue;
      }
      const auto ReportsDir = RunEntry.path() / "campaign_reports";
      if (!std::filesystem::is_directory(ReportsDir)) {
        continue;
      }
      for (const auto &RepEntry :
           std::filesystem::directory_iterator(ReportsDir)) {
        if (!RepEntry.is_directory()) {
          continue;
        }
        const auto SumPath = RepEntry.path() / "summary.json";
        if (!std::filesystem::is_regular_file(SumPath)) {
          continue;
        }
        try {
          const auto Payload = json::loadRequiredJsonObject(SumPath);
          const auto *SemObj = extractObjectField(Payload, "semantic_counts");
          if (SemObj == nullptr) {
            continue;
          }
          auto &Bucket = SemByResolver[CanonicalRes];
          Bucket.RunCount += 1.0;
          for (const auto &[Key, Val] : *SemObj) {
            if (const auto Num = json::getStrictDouble(&Val); Num.has_value()) {
              Bucket.Sums[Key] += *Num;
            }
          }
        } catch (const std::exception &) {
          continue;
        }
      }
    }
  }

  std::map<std::string, std::string> SemanticCountsJsonByResolver;
  for (const auto &[Resolver, Acc] : SemByResolver) {
    if (Acc.RunCount <= 0.0) {
      continue;
    }
    json::Value::Object MeanObj;
    for (const auto &[Key, Total] : Acc.Sums) {
      MeanObj[Key] = round6(Total / Acc.RunCount);
    }
    SemanticCountsJsonByResolver[Resolver] = json::Value(MeanObj).dump(0);
  }

  std::set<std::string> ResolverSet;
  for (const auto &[Res, _] : ReplayRows) {
    (void)_;
    ResolverSet.insert(Res);
  }
  for (const auto &[Res, _] : MatrixStatus) {
    (void)_;
    ResolverSet.insert(Res);
  }
  for (const auto &[Res, _] : FullStackRows) {
    (void)_;
    ResolverSet.insert(Res);
  }
  if (ResolverSet.empty()) {
    throw AggregationError("未找到任何 resolver 记录");
  }

  const auto TargetDir = OutputDir.has_value()
                             ? normalizePath(*OutputDir)
                             : (BatchRoot / "_resolver_capability");
  std::filesystem::create_directories(TargetDir);

  const std::vector<std::string> Header = {
      "resolver",
      "resolver_pair",
      "integration_mode",
      "adapter_cost_proxy",
      "cache_observable_status",
      "matrix_status",
      "build_real_status",
      "build_real_duration_sec",
      "replay_real_status",
      "replay_real_duration_sec",
      "sync_secondary_real_status",
      "sync_secondary_real_duration_sec",
      "full_stack_run_count",
      "full_stack_variance_status",
      "full_stack_total_samples_mean",
      "full_stack_cluster_count_mean",
      "full_stack_needs_review_count_mean",
      "full_stack_oracle_audit_candidate_count_mean",
      "full_stack_semantic_diff_count_mean",
      "full_stack_semantic_counts_json",
      "matrix_work_root",
      "matrix_file",
  };

  const auto getField = [](const std::map<std::string, std::string> *MapPtr,
                           const std::string &Key) -> std::string {
    if (MapPtr == nullptr) {
      return "";
    }
    const auto It = MapPtr->find(Key);
    return It == MapPtr->end() ? "" : It->second;
  };

  std::vector<std::map<std::string, std::string>> Rows;
  Rows.reserve(ResolverSet.size());
  for (const auto &Resolver : ResolverSet) {
    const auto *Replay =
        ReplayRows.count(Resolver) ? &ReplayRows.at(Resolver) : nullptr;
    const auto *Matrix =
        MatrixStatus.count(Resolver) ? &MatrixStatus.at(Resolver) : nullptr;
    const auto *FullStack =
        FullStackRows.count(Resolver) ? &FullStackRows.at(Resolver) : nullptr;
    const std::string Mode = resolverCapabilityIntegrationMode(Resolver);

    std::map<std::string, std::string> Row;
    Row["resolver"] = Resolver;
    Row["resolver_pair"] = getField(FullStack, "resolver_pair");
    Row["integration_mode"] = Mode;
    Row["adapter_cost_proxy"] = resolverCapabilityCostProxy(Mode);
    Row["cache_observable_status"] =
        getField(Replay, "replay_real_status") == "pass" ? "observable" : "";
    Row["matrix_status"] = getField(Matrix, "matrix_status");
    Row["build_real_status"] = getField(Replay, "build_real_status");
    Row["build_real_duration_sec"] =
        getField(Replay, "build_real_duration_sec");
    Row["replay_real_status"] = getField(Replay, "replay_real_status");
    Row["replay_real_duration_sec"] =
        getField(Replay, "replay_real_duration_sec");
    Row["sync_secondary_real_status"] =
        getField(Replay, "sync_secondary_real_status");
    Row["sync_secondary_real_duration_sec"] =
        getField(Replay, "sync_secondary_real_duration_sec");
    Row["full_stack_run_count"] = getField(FullStack, "run_count");
    Row["full_stack_variance_status"] = getField(FullStack, "variance_status");
    Row["full_stack_total_samples_mean"] =
        getField(FullStack, "total_samples_mean");
    Row["full_stack_cluster_count_mean"] =
        getField(FullStack, "cluster_count_mean");
    Row["full_stack_needs_review_count_mean"] =
        getField(FullStack, "needs_review_count_mean");
    Row["full_stack_oracle_audit_candidate_count_mean"] =
        getField(FullStack, "oracle_audit_candidate_count_mean");
    Row["full_stack_semantic_diff_count_mean"] =
        getField(FullStack, "semantic_diff_count_mean");
    const auto SemIt = SemanticCountsJsonByResolver.find(Resolver);
    Row["full_stack_semantic_counts_json"] =
        SemIt == SemanticCountsJsonByResolver.end() ? "" : SemIt->second;
    Row["matrix_work_root"] = getField(Matrix, "matrix_work_root");
    Row["matrix_file"] = getField(Matrix, "matrix_file");
    Rows.push_back(std::move(Row));
  }

  writeTsvRows(TargetDir / "resolver_capability_summary.tsv", Header, Rows);
  writeTsvRows(TargetDir / "resolver_adapter_cost.tsv",
               {"resolver", "resolver_pair", "integration_mode",
                "adapter_cost_proxy", "build_real_status",
                "build_real_duration_sec"},
               Rows);
  writeTsvRows(TargetDir / "resolver_build_replay_matrix.tsv",
               {"resolver", "resolver_pair", "build_real_status",
                "replay_real_status", "sync_secondary_real_status",
                "matrix_status", "cache_observable_status",
                "full_stack_run_count", "full_stack_variance_status"},
               Rows);
  writeTsvRows(TargetDir / "resolver_semantic_distribution.tsv",
               {"resolver", "resolver_pair",
                "full_stack_oracle_audit_candidate_count_mean",
                "full_stack_semantic_diff_count_mean",
                "full_stack_semantic_counts_json"},
               Rows);

  json::Value::Object Outputs;
  Outputs["resolver_capability_summary_tsv"] =
      (TargetDir / "resolver_capability_summary.tsv").string();
  Outputs["resolver_capability_summary_json"] =
      (TargetDir / "resolver_capability_summary.json").string();
  Outputs["resolver_adapter_cost_tsv"] =
      (TargetDir / "resolver_adapter_cost.tsv").string();
  Outputs["resolver_build_replay_matrix_tsv"] =
      (TargetDir / "resolver_build_replay_matrix.tsv").string();
  Outputs["resolver_semantic_distribution_tsv"] =
      (TargetDir / "resolver_semantic_distribution.tsv").string();

  json::Value::Array RowsJson;
  for (const auto &Row : Rows) {
    json::Value::Object Obj;
    for (const auto &Col : Header) {
      Obj[Col] = Row.at(Col);
    }
    RowsJson.emplace_back(std::move(Obj));
  }

  json::Value::Object Payload;
  Payload["replay_matrix_dir"] = ReplayRoot.string();
  Payload["matrix_batch_dir"] = BatchRoot.string();
  Payload["record_count"] = static_cast<std::int64_t>(Rows.size());
  Payload["outputs"] = std::move(Outputs);
  Payload["rows"] = std::move(RowsJson);
  json::atomicWriteJson(TargetDir / "resolver_capability_summary.json",
                        json::Value(Payload), 2);
  return 0;
}

int runReplayMatrixManifest(const std::filesystem::path &MatrixTsvPath,
                            const std::filesystem::path &OutputJsonPath,
                            const std::filesystem::path &OutputDir) {
  const auto ResolvedTsv = normalizePath(MatrixTsvPath);
  const auto Table = parseTsvFile(ResolvedTsv);

  bool AllPassed = true;
  json::Value::Array RowsJson;
  for (const auto &Row : Table.Rows) {
    const auto StatusIt = Row.find("status");
    if (StatusIt == Row.end() || StatusIt->second != "pass") {
      AllPassed = false;
    }
    json::Value::Object Obj;
    for (const auto &Col : Table.Headers) {
      const auto It = Row.find(Col);
      Obj[Col] = It == Row.end() ? "" : It->second;
    }
    RowsJson.emplace_back(std::move(Obj));
  }

  json::Value::Object Payload;
  if (!Table.Rows.empty() && Table.Rows[0].count("started_at") &&
      !Table.Rows[0].at("started_at").empty()) {
    Payload["generated_at"] = Table.Rows[0].at("started_at");
  } else {
    Payload["generated_at"] = json::Value(nullptr);
  }
  Payload["output_dir"] = OutputDir.string();
  Payload["record_count"] = static_cast<std::int64_t>(Table.Rows.size());
  Payload["all_passed"] = AllPassed;
  Payload["rows"] = std::move(RowsJson);
  json::atomicWriteJson(normalizePath(OutputJsonPath), json::Value(Payload), 2);
  return 0;
}

int runBatchSummaryRollup(const std::string &Mode,
                          const std::filesystem::path &BaseDir,
                          const std::string &QueueLimit,
                          const std::string &BudgetSec) {
  const auto Base = normalizePath(BaseDir);
  if (!std::filesystem::is_directory(Base)) {
    throw AggregationError("base dir 不存在或不是目录: " + Base.string());
  }

  std::vector<std::filesystem::path> ResolverDirs;
  for (const auto &Entry : std::filesystem::directory_iterator(Base)) {
    if (!Entry.is_directory()) {
      continue;
    }
    const std::string Name = Entry.path().filename().string();
    if (Name == "manual_case_studies" || Name == "status.tsv") {
      continue;
    }
    ResolverDirs.push_back(Entry.path());
  }
  std::sort(ResolverDirs.begin(), ResolverDirs.end());

  if (Mode == "full-stack") {
    const std::vector<std::string> Header = {
        "resolver",
        "resolver_pair",
        "run_count",
        "variance_status",
        "queue_limit",
        "budget_sec",
        "total_samples_mean",
        "total_samples_stddev",
        "unknown_samples_mean",
        "unknown_samples_stddev",
        "needs_review_count_mean",
        "needs_review_count_stddev",
        "cluster_count_mean",
        "cluster_count_stddev",
        "oracle_audit_candidate_count_mean",
        "semantic_diff_count_mean",
        "semantic_counts_mean_json",
        "aggregate_dir",
    };

    std::vector<std::map<std::string, std::string>> Rows;
    for (const auto &ResolverDir : ResolverDirs) {
      const auto AggDirOpt =
          findLatestSubdir(ResolverDir / "campaign_aggregates");
      if (!AggDirOpt.has_value()) {
        continue;
      }
      const auto AggSummary =
          json::loadRequiredJsonObject(*AggDirOpt / "summary.json");
      const auto SemMeans =
          computeSemanticCountsMean(ResolverDir / "aggregate_input");
      const auto *Aggregates = extractObjectField(AggSummary, "aggregates");
      const auto *AggKey = extractObjectField(AggSummary, "aggregation_key");
      const std::string ResolverPair =
          AggKey ? coerceNonEmptyText(json::findField(*AggKey, "resolver_pair"),
                                      "")
                 : "";
      const auto RunCount =
          json::getStrictInt64(json::findField(AggSummary, "run_count"))
              .value_or(0);
      const std::string VarianceStatus = coerceNonEmptyText(
          json::findField(AggSummary, "variance_status"), "");
      const bool HasAgg = Aggregates != nullptr;

      const auto fmtMean = [&](const std::string &Name) {
        if (!HasAgg) {
          return formatFloat6(0.0);
        }
        const auto *MObj = extractObjectField(*Aggregates, Name);
        const double Val =
            MObj ? json::getStrictDouble(json::findField(*MObj, "mean"))
                       .value_or(0.0)
                 : 0.0;
        return formatFloat6(Val);
      };
      const auto fmtStd = [&](const std::string &Name) {
        if (!HasAgg) {
          return formatFloat6(0.0);
        }
        const auto *MObj = extractObjectField(*Aggregates, Name);
        const double Val =
            MObj ? json::getStrictDouble(json::findField(*MObj, "stddev"))
                       .value_or(0.0)
                 : 0.0;
        return formatFloat6(Val);
      };

      std::map<std::string, std::string> Row;
      Row["resolver"] = stripBind9Prefix(ResolverPair);
      Row["resolver_pair"] = ResolverPair;
      Row["run_count"] = std::to_string(RunCount);
      Row["variance_status"] = VarianceStatus;
      Row["queue_limit"] = QueueLimit;
      Row["budget_sec"] = BudgetSec;
      Row["total_samples_mean"] = fmtMean("total_samples");
      Row["total_samples_stddev"] = fmtStd("total_samples");
      Row["unknown_samples_mean"] = fmtMean("unknown_samples");
      Row["unknown_samples_stddev"] = fmtStd("unknown_samples");
      Row["needs_review_count_mean"] = fmtMean("needs_review_count");
      Row["needs_review_count_stddev"] = fmtStd("needs_review_count");
      Row["cluster_count_mean"] = fmtMean("cluster_count");
      Row["cluster_count_stddev"] = fmtStd("cluster_count");
      Row["oracle_audit_candidate_count_mean"] =
          fmtMean("oracle_audit_candidate_count");
      Row["semantic_diff_count_mean"] = fmtMean("semantic_diff_count");
      Row["semantic_counts_mean_json"] =
          SemMeans.has_value() ? json::Value(*SemMeans).dump(0) : "{}";
      Row["aggregate_dir"] = AggDirOpt->string();
      Rows.push_back(std::move(Row));
    }

    if (Rows.empty()) {
      throw AggregationError("未找到任何 resolver campaign_aggregates 结果: " +
                             Base.string());
    }

    const auto SummaryTsv = Base / "resolver_summary.tsv";
    writeTsvRows(SummaryTsv, Header, Rows);

    json::Value::Array RowsJson;
    for (const auto &Row : Rows) {
      json::Value::Object Obj;
      for (const auto &Col : Header) {
        Obj[Col] = Row.at(Col);
      }
      RowsJson.emplace_back(std::move(Obj));
    }
    json::Value::Object Payload;
    Payload["rows"] = std::move(RowsJson);
    json::atomicWriteJson(Base / "resolver_summary.json", json::Value(Payload),
                          2);
    std::cout << SummaryTsv.string() << '\n';
    return 0;
  }

  if (Mode == "rq3-ablation") {
    const std::vector<std::string> Header = {
        "resolver",
        "resolver_pair",
        "variant_name",
        "run_count",
        "variance_status",
        "queue_limit",
        "budget_sec",
        "total_samples_mean",
        "total_samples_stddev",
        "unknown_samples_mean",
        "unknown_samples_stddev",
        "needs_review_count_mean",
        "needs_review_count_stddev",
        "cluster_count_mean",
        "cluster_count_stddev",
        "oracle_audit_candidate_count_mean",
        "semantic_diff_count_mean",
        "semantic_counts_mean_json",
        "aggregate_dir",
        "execution_mode",
        "generation_evidence",
        "source_queue_dir",
    };

    const std::vector<std::string> CanonicalVariants = {
        "full_stack",
        "afl_only",
        "no_mutator",
    };

    std::vector<std::map<std::string, std::string>> TsvRows;
    json::Value::Array JsonRows;
    for (const auto &ResolverDir : ResolverDirs) {
      for (const auto &Variant : CanonicalVariants) {
        const auto AggDirOpt =
            findLatestSubdir(ResolverDir / Variant / "campaign_aggregates");
        if (!AggDirOpt.has_value()) {
          continue;
        }
        const auto AggSummary =
            json::loadRequiredJsonObject(*AggDirOpt / "summary.json");
        const auto SemMeans = computeSemanticCountsMean(ResolverDir / Variant /
                                                        "aggregate_input");
        const std::string VarianceStatus = coerceNonEmptyText(
            json::findField(AggSummary, "variance_status"), "");
        const auto *Aggregates = extractObjectField(AggSummary, "aggregates");
        const bool ValidStats = (VarianceStatus == "ok" && Aggregates != nullptr &&
                                 !Aggregates->empty());
        const json::Value::Object EmptyObj;
        const json::Value::Object &AggRef =
            Aggregates != nullptr ? *Aggregates : EmptyObj;

        const auto *AggKey = extractObjectField(AggSummary, "aggregation_key");
        const std::string ResolverPair =
            AggKey
                ? coerceNonEmptyText(json::findField(*AggKey, "resolver_pair"),
                                     "")
                : "";
        const auto RunCount =
            json::getStrictInt64(json::findField(AggSummary, "run_count"))
                .value_or(0);

        std::map<std::string, std::string> Row;
        Row["resolver"] = stripBind9Prefix(ResolverPair);
        Row["resolver_pair"] = ResolverPair;
        Row["variant_name"] = Variant;
        Row["run_count"] = std::to_string(RunCount);
        Row["variance_status"] = VarianceStatus;
        Row["queue_limit"] = QueueLimit;
        Row["budget_sec"] = BudgetSec;
        Row["total_samples_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "total_samples");
        Row["total_samples_stddev"] =
            formatAggStddevOrNa(AggRef, ValidStats, "total_samples");
        Row["unknown_samples_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "unknown_samples");
        Row["unknown_samples_stddev"] =
            formatAggStddevOrNa(AggRef, ValidStats, "unknown_samples");
        Row["needs_review_count_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "needs_review_count");
        Row["needs_review_count_stddev"] =
            formatAggStddevOrNa(AggRef, ValidStats, "needs_review_count");
        Row["cluster_count_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "cluster_count");
        Row["cluster_count_stddev"] =
            formatAggStddevOrNa(AggRef, ValidStats, "cluster_count");
        Row["oracle_audit_candidate_count_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "oracle_audit_candidate_count");
        Row["semantic_diff_count_mean"] =
            formatAggMeanOrNa(AggRef, ValidStats, "semantic_diff_count");
        Row["semantic_counts_mean_json"] =
            (ValidStats && SemMeans.has_value())
                ? json::Value(*SemMeans).dump(0)
                : (ValidStats ? "{}" : "NA");
        Row["aggregate_dir"] = AggDirOpt->string();
        Row["execution_mode"] = "shared_queue_replay";
        Row["generation_evidence"] = "false";
        Row["source_queue_dir"] =
            normalizePath(ResolverDir / "afl_out" / "master" / "queue")
                .string();

        json::Value::Object JsonObj;
        for (const auto &Col : Header) {
          if (Col == "generation_evidence") {
            JsonObj[Col] = false;
          } else {
            JsonObj[Col] = Row[Col];
          }
        }
        JsonRows.emplace_back(std::move(JsonObj));
        TsvRows.push_back(std::move(Row));
      }
    }

    const auto SummaryTsv = Base / "resolver_variant_summary.tsv";
    writeTsvRows(SummaryTsv, Header, TsvRows);

    json::Value::Object Payload;
    Payload["execution_mode"] = "shared_queue_replay";
    Payload["generation_evidence"] = false;
    Payload["rows"] = std::move(JsonRows);
    json::atomicWriteJson(Base / "resolver_variant_summary.json",
                          json::Value(Payload), 2);
    std::cout << SummaryTsv.string() << '\n';
    return 0;
  }

  throw AggregationError("未知 batch-summary-rollup mode: " + Mode);
}

void writeTimeseriesTsv(const std::filesystem::path &OutputPath,
                        const std::vector<TimeseriesPoint> &InputPoints) {
  const std::vector<std::string> Headers = {
      "row_type",
      "target",
      "arm",
      "repeat_index",
      "elapsed_sec",
      "run_count",
      "stable_unique_edges",
      "stable_unique_edges_ci95_lower",
      "stable_unique_edges_ci95_upper",
      "corpus_imported",
      "corpus_imported_ci95_lower",
      "corpus_imported_ci95_upper",
      "valid_corpus_size",
      "valid_corpus_size_ci95_lower",
      "valid_corpus_size_ci95_upper",
  };

  std::vector<TimeseriesPoint> Sorted = InputPoints;
  for (const auto &Pt : Sorted) {
    if (!std::isfinite(Pt.ElapsedSec) || Pt.ElapsedSec < 0.0) {
      throw AggregationError("timeseries elapsed_sec 必须为非负有限数值");
    }
  }
  std::sort(Sorted.begin(), Sorted.end(),
            [](const TimeseriesPoint &A, const TimeseriesPoint &B) {
              if (A.Target != B.Target) return A.Target < B.Target;
              if (A.Arm != B.Arm) return A.Arm < B.Arm;
              if (A.RepeatIndex != B.RepeatIndex) {
                return A.RepeatIndex < B.RepeatIndex;
              }
              return A.ElapsedSec < B.ElapsedSec;
            });

  std::vector<std::map<std::string, std::string>> Rows;
  for (const auto &Pt : Sorted) {
    std::map<std::string, std::string> Row;
    Row["row_type"] = "run";
    Row["target"] = Pt.Target;
    Row["arm"] = Pt.Arm;
    Row["repeat_index"] = std::to_string(Pt.RepeatIndex);
    Row["elapsed_sec"] = formatFloat6(Pt.ElapsedSec);
    Row["run_count"] = "1";
    Row["stable_unique_edges"] = formatStatOrNa(Pt.StableUniqueEdges);
    Row["stable_unique_edges_ci95_lower"] = "NA";
    Row["stable_unique_edges_ci95_upper"] = "NA";
    Row["corpus_imported"] = formatStatOrNa(Pt.CorpusImported);
    Row["corpus_imported_ci95_lower"] = "NA";
    Row["corpus_imported_ci95_upper"] = "NA";
    Row["valid_corpus_size"] = formatStatOrNa(Pt.ValidCorpusSize);
    Row["valid_corpus_size_ci95_lower"] = "NA";
    Row["valid_corpus_size_ci95_upper"] = "NA";
    Rows.push_back(std::move(Row));
  }

  struct BucketKey {
    std::string Target;
    std::string Arm;
    std::int64_t ElapsedMicros = 0;
    bool operator<(const BucketKey &Other) const {
      if (Target != Other.Target) return Target < Other.Target;
      if (Arm != Other.Arm) return Arm < Other.Arm;
      return ElapsedMicros < Other.ElapsedMicros;
    }
  };
  struct BucketAccum {
    double ElapsedSec = 0.0;
    std::set<int> RepeatIds;
    std::vector<double> Edges;
    std::vector<double> Imported;
    std::vector<double> ValidCorpus;
  };

  std::map<BucketKey, BucketAccum> Buckets;
  for (const auto &Pt : Sorted) {
    BucketKey Key{Pt.Target, Pt.Arm,
                  static_cast<std::int64_t>(std::llround(Pt.ElapsedSec * 1e6))};
    auto &Acc = Buckets[Key];
    Acc.ElapsedSec = Pt.ElapsedSec;
    Acc.RepeatIds.insert(Pt.RepeatIndex);
    if (Pt.StableUniqueEdges.has_value() &&
        std::isfinite(*Pt.StableUniqueEdges)) {
      Acc.Edges.push_back(*Pt.StableUniqueEdges);
    }
    if (Pt.CorpusImported.has_value() && std::isfinite(*Pt.CorpusImported)) {
      Acc.Imported.push_back(*Pt.CorpusImported);
    }
    if (Pt.ValidCorpusSize.has_value() && std::isfinite(*Pt.ValidCorpusSize)) {
      Acc.ValidCorpus.push_back(*Pt.ValidCorpusSize);
    }
  }

  const auto fillAggMetric = [](std::map<std::string, std::string> &Row,
                                const std::string &Prefix,
                                const std::vector<double> &Vals) {
    if (Vals.empty()) {
      Row[Prefix] = "NA";
      Row[Prefix + "_ci95_lower"] = "NA";
      Row[Prefix + "_ci95_upper"] = "NA";
      return;
    }
    const auto Stats = computeMetricStatistics(Vals);
    Row[Prefix] = formatFloat6(Stats.Mean);
    Row[Prefix + "_ci95_lower"] = formatStatOrNa(Stats.Ci95Lower);
    Row[Prefix + "_ci95_upper"] = formatStatOrNa(Stats.Ci95Upper);
  };

  for (const auto &[Key, Acc] : Buckets) {
    std::map<std::string, std::string> Row;
    Row["row_type"] = "aggregate";
    Row["target"] = Key.Target;
    Row["arm"] = Key.Arm;
    Row["repeat_index"] = "all";
    Row["elapsed_sec"] = formatFloat6(Acc.ElapsedSec);
    Row["run_count"] = std::to_string(Acc.RepeatIds.size());
    fillAggMetric(Row, "stable_unique_edges", Acc.Edges);
    fillAggMetric(Row, "corpus_imported", Acc.Imported);
    fillAggMetric(Row, "valid_corpus_size", Acc.ValidCorpus);
    Rows.push_back(std::move(Row));
  }

  std::filesystem::create_directories(OutputPath.parent_path());
  writeTsvRows(OutputPath, Headers, Rows);
}

int runEqualWallAggregate(const std::filesystem::path &ManifestJsonPath,
                          const std::filesystem::path &OutputDir,
                          const std::string &BaselineArmOverride) {
  const auto ResolvedManifest = normalizePath(ManifestJsonPath);
  if (!std::filesystem::is_regular_file(ResolvedManifest)) {
    throw AggregationError("equal-wall manifest 不存在: " +
                           ResolvedManifest.string());
  }

  json::Value::Object Manifest;
  try {
    Manifest = json::loadRequiredJsonObject(ResolvedManifest);
  } catch (const std::exception &Err) {
    throw AggregationError("读取 equal-wall manifest 失败: " +
                           std::string(Err.what()));
  }

  const std::string CampaignName = coerceNonEmptyText(
      json::findField(Manifest, "campaign_name"), "equal_wall_campaign");
  const double WallBudgetSec =
      json::getStrictDouble(json::findField(Manifest, "wall_budget_sec"))
          .value_or(0.0);
  const std::int64_t CoresPerArm =
      json::getStrictInt64(json::findField(Manifest, "cores_per_arm"))
          .value_or(2);
  std::string BaselineArm = BaselineArmOverride;
  if (BaselineArm.empty()) {
    BaselineArm = coerceNonEmptyText(
        json::findField(Manifest, "baseline_arm"), "afl_pp");
  }

  const auto *RunsVal = json::findField(Manifest, "runs");
  const auto *RunsArr =
      RunsVal == nullptr ? nullptr
                         : std::get_if<json::Value::Array>(&RunsVal->storage());
  if (RunsArr == nullptr || RunsArr->empty()) {
    throw AggregationError("equal-wall manifest 缺少非空 runs 数组");
  }

  static constexpr const char *kEqualWallMetrics[] = {
      "stable_unique_edges",
      "exclusive_edges",
      "valid_corpus_size",
      "corpus_imported",
      "execs_done",
      "wall_sec",
      "total_cpu_sec",
      "worker_cpu_sec",
      "sampling_cpu_sec",
      "total_measured_cpu_sec",
      "solver_time_sec",
      "solver_query_count",
  };

  struct RunBlock {
    std::optional<std::int64_t> RandomSeed;
    bool IsComplete = false;
    std::map<std::string, std::optional<double>> Metrics;
  };

  struct ArmGroup {
    std::string Target;
    std::string Arm;
    size_t TotalRuns = 0;
    size_t OkRuns = 0;
    std::string Status = "ok";
    std::string Diagnostic;
    std::map<std::string, std::vector<std::optional<double>>> MetricSamples;
    std::map<int, RunBlock> RunsByRepeat;
  };

  std::map<std::pair<std::string, std::string>, ArmGroup> Groups;
  std::set<std::string> Targets;
  std::vector<TimeseriesPoint> AllPoints;

  for (const auto &RunItem : *RunsArr) {
    const auto *RunObj = std::get_if<json::Value::Object>(&RunItem.storage());
    if (RunObj == nullptr) {
      throw AggregationError("equal-wall runs 元素必须为 JSON 对象");
    }
    const std::string Target =
        coerceNonEmptyText(json::findField(*RunObj, "target"), "");
    std::string Arm = coerceNonEmptyText(json::findField(*RunObj, "arm"), "");
    if (Arm.empty()) {
      Arm = coerceNonEmptyText(json::findField(*RunObj, "variant_name"), "");
    }
    if (Target.empty() || Arm.empty()) {
      throw AggregationError("equal-wall run 缺少 target 或 arm 字段");
    }
    const int RepeatIndex = static_cast<int>(
        json::getStrictInt64(json::findField(*RunObj, "repeat_index"))
            .value_or(1));
    const std::string RunStatus =
        coerceNonEmptyText(json::findField(*RunObj, "status"), "ok");
    const std::string Diag =
        coerceNonEmptyText(json::findField(*RunObj, "diagnostic"), "");

    Targets.insert(Target);
    auto &Grp = Groups[{Target, Arm}];
    Grp.Target = Target;
    Grp.Arm = Arm;
    Grp.TotalRuns += 1U;
    RunBlock Block;
    Block.RandomSeed =
        json::getStrictInt64(json::findField(*RunObj, "random_seed"));
    Block.IsComplete = RunStatus == "ok";
    if (!Grp.RunsByRepeat.emplace(RepeatIndex, std::move(Block)).second) {
      throw AggregationError("equal-wall manifest 中 target/arm/repeat 重复: " +
                             Target + "/" + Arm + "/" +
                             std::to_string(RepeatIndex));
    }
    if (RunStatus != "ok") {
      if (Grp.OkRuns == 0U) {
        Grp.Status = RunStatus;
      }
      if (!Diag.empty() && Grp.Diagnostic.empty()) {
        Grp.Diagnostic = Diag;
      }
      for (const char *M : kEqualWallMetrics) {
        Grp.MetricSamples[M].push_back(std::nullopt);
        Grp.RunsByRepeat.at(RepeatIndex).Metrics[M] = std::nullopt;
      }
      continue;
    }

    Grp.OkRuns += 1U;
    Grp.Status = "ok";
    const auto *MetricsObj = extractObjectField(*RunObj, "metrics");
    for (const char *M : kEqualWallMetrics) {
      std::optional<double> Val = std::nullopt;
      if (MetricsObj != nullptr) {
        Val = json::getStrictDouble(json::findField(*MetricsObj, M));
      }
      Grp.MetricSamples[M].push_back(Val);
      Grp.RunsByRepeat.at(RepeatIndex).Metrics[M] = Val;
    }

    // Inline timeseries array
    if (const auto *TsVal = json::findField(*RunObj, "timeseries")) {
      if (const auto *TsArr =
              std::get_if<json::Value::Array>(&TsVal->storage())) {
        for (const auto &PtVal : *TsArr) {
          const auto *PtObj =
              std::get_if<json::Value::Object>(&PtVal.storage());
          if (PtObj == nullptr) {
            continue;
          }
          const auto Elapsed =
              json::getStrictDouble(json::findField(*PtObj, "elapsed_sec"));
          if (!Elapsed.has_value()) {
            continue;
          }
          TimeseriesPoint Pt;
          Pt.Target = Target;
          Pt.Arm = Arm;
          Pt.RepeatIndex = RepeatIndex;
          Pt.ElapsedSec = *Elapsed;
          Pt.StableUniqueEdges = json::getStrictDouble(
              json::findField(*PtObj, "stable_unique_edges"));
          Pt.CorpusImported =
              json::getStrictDouble(json::findField(*PtObj, "corpus_imported"));
          Pt.ValidCorpusSize = json::getStrictDouble(
              json::findField(*PtObj, "valid_corpus_size"));
          AllPoints.push_back(std::move(Pt));
        }
      }
    }

    // Optional per-run timeseries TSV file
    if (const auto TsFileStr =
            json::getNonEmptyString(json::findField(*RunObj, "timeseries_file"));
        TsFileStr.has_value()) {
      std::filesystem::path TsPath(*TsFileStr);
      if (TsPath.is_relative()) {
        TsPath = ResolvedManifest.parent_path() / TsPath;
      }
      if (std::filesystem::is_regular_file(TsPath)) {
        const auto Table = parseTsvFile(TsPath);
        for (const auto &Row : Table.Rows) {
          const auto ElIt = Row.find("elapsed_sec");
          if (ElIt == Row.end()) continue;
          const auto Elapsed = parseStrictFiniteFloatCell(ElIt->second);
          if (!Elapsed.has_value()) continue;
          TimeseriesPoint Pt;
          Pt.Target = Target;
          Pt.Arm = Arm;
          Pt.RepeatIndex = RepeatIndex;
          Pt.ElapsedSec = *Elapsed;
          if (const auto It = Row.find("stable_unique_edges"); It != Row.end()) {
            Pt.StableUniqueEdges = parseStrictFiniteFloatCell(It->second);
          }
          if (const auto It = Row.find("corpus_imported"); It != Row.end()) {
            Pt.CorpusImported = parseStrictFiniteFloatCell(It->second);
          }
          if (const auto It = Row.find("valid_corpus_size"); It != Row.end()) {
            Pt.ValidCorpusSize = parseStrictFiniteFloatCell(It->second);
          }
          AllPoints.push_back(std::move(Pt));
        }
      }
    }
  }

  const auto OutDir = normalizePath(OutputDir);
  std::filesystem::create_directories(OutDir);

  // 1. summary.json & summary.tsv
  std::vector<std::string> SummaryHeaders = {
      "target",
      "arm",
      "status",
      "run_count",
      "ok_run_count",
      "wall_budget_sec",
      "cores_per_arm",
  };
  for (const char *M : kEqualWallMetrics) {
    const std::string Name(M);
    SummaryHeaders.push_back(Name + "_mean");
    SummaryHeaders.push_back(Name + "_sample_stddev");
    SummaryHeaders.push_back(Name + "_ci95_lower");
    SummaryHeaders.push_back(Name + "_ci95_upper");
  }

  std::vector<std::map<std::string, std::string>> SummaryTsvRows;
  json::Value::Array SummaryJsonGroups;
  std::map<std::pair<std::string, std::string>,
           std::map<std::string, std::optional<MetricStatistics>>>
      ComputedStats;

  for (const auto &[Key, Grp] : Groups) {
    std::map<std::string, std::string> Row;
    Row["target"] = Grp.Target;
    Row["arm"] = Grp.Arm;
    Row["status"] = Grp.Status;
    Row["run_count"] = std::to_string(Grp.TotalRuns);
    Row["ok_run_count"] = std::to_string(Grp.OkRuns);
    Row["wall_budget_sec"] = formatFloat6(WallBudgetSec);
    Row["cores_per_arm"] = std::to_string(CoresPerArm);

    json::Value::Object MetricsJson;
    for (const char *M : kEqualWallMetrics) {
      const std::string Name(M);
      std::vector<double> CleanVals;
      bool AnyMissing = false;
      const auto It = Grp.MetricSamples.find(Name);
      if (It != Grp.MetricSamples.end()) {
        for (const auto &Opt : It->second) {
          if (Opt.has_value() && std::isfinite(*Opt)) {
            CleanVals.push_back(*Opt);
          } else {
            AnyMissing = true;
          }
        }
      }
      if (Grp.Status == "ok" && !AnyMissing && !CleanVals.empty()) {
        const auto S = computeMetricStatistics(CleanVals);
        ComputedStats[Key][Name] = S;
        MetricsJson[Name] = toJson(S);
        Row[Name + "_mean"] = formatFloat6(S.Mean);
        Row[Name + "_sample_stddev"] = formatStatOrNa(S.SampleStddev);
        Row[Name + "_ci95_lower"] = formatStatOrNa(S.Ci95Lower);
        Row[Name + "_ci95_upper"] = formatStatOrNa(S.Ci95Upper);
      } else {
        ComputedStats[Key][Name] = std::nullopt;
        MetricsJson[Name] = json::Value(nullptr);
        Row[Name + "_mean"] = "NA";
        Row[Name + "_sample_stddev"] = "NA";
        Row[Name + "_ci95_lower"] = "NA";
        Row[Name + "_ci95_upper"] = "NA";
      }
    }

    json::Value::Object GrpObj;
    GrpObj["target"] = Grp.Target;
    GrpObj["arm"] = Grp.Arm;
    GrpObj["status"] = Grp.Status;
    GrpObj["diagnostic"] =
        Grp.Diagnostic.empty() ? json::Value(nullptr) : json::Value(Grp.Diagnostic);
    GrpObj["run_count"] = static_cast<std::int64_t>(Grp.TotalRuns);
    GrpObj["ok_run_count"] = static_cast<std::int64_t>(Grp.OkRuns);
    GrpObj["metrics"] = std::move(MetricsJson);
    SummaryJsonGroups.emplace_back(std::move(GrpObj));
    SummaryTsvRows.push_back(std::move(Row));
  }

  writeTsvRows(OutDir / "summary.tsv", SummaryHeaders, SummaryTsvRows);
  {
    json::Value::Object SummaryPayload;
    SummaryPayload["contract_name"] = "equal_wall_multi_target_summary";
    SummaryPayload["contract_version"] = static_cast<std::int64_t>(1);
    SummaryPayload["generated_at"] = isoLocalTimestampNowSeconds();
    SummaryPayload["campaign_name"] = CampaignName;
    SummaryPayload["wall_budget_sec"] = WallBudgetSec;
    SummaryPayload["cores_per_arm"] = CoresPerArm;
    SummaryPayload["baseline_arm"] = BaselineArm;
    SummaryPayload["statistics"] = json::Value(statisticsContract());
    SummaryPayload["nonparametric_statistics"] =
        json::Value(nonParametricStatisticsContract());
    SummaryPayload["groups"] = std::move(SummaryJsonGroups);
    json::atomicWriteJson(OutDir / "summary.json", json::Value(SummaryPayload),
                          2);
  }

  // 2. statistical_tests.json & delta_vs_baseline.tsv
  auto computeBinomDouble = [](size_t N, size_t K) -> double {
    if (K > N) {
      return 0.0;
    }
    if (K > N - K) {
      K = N - K;
    }
    double Result = 1.0;
    for (size_t I = 1; I <= K; ++I) {
      Result = Result * static_cast<double>(N - K + I) / static_cast<double>(I);
    }
    return Result;
  };
  auto minMannWhitneyTwoSidedP =
      [&](size_t N1, size_t N2) -> std::optional<double> {
    if (N1 == 0U || N2 == 0U) {
      return std::nullopt;
    }
    const double Comb = computeBinomDouble(N1 + N2, N1);
    if (!std::isfinite(Comb) || Comb <= 0.0) {
      return std::nullopt;
    }
    return std::min(1.0, 2.0 / Comb);
  };
  auto minPairedSignFlipTwoSidedP = [](size_t PairN) -> std::optional<double> {
    if (PairN == 0U) {
      return std::nullopt;
    }
    const double Denom = std::ldexp(1.0, static_cast<int>(std::min<size_t>(PairN, 1000U)));
    if (!std::isfinite(Denom) || Denom <= 0.0) {
      return std::nullopt;
    }
    return std::min(1.0, 2.0 / Denom);
  };

  const std::vector<std::string> DeltaHeaders = {
      "target",
      "baseline_arm",
      "candidate_arm",
      "metric",
      "status",
      "baseline_mean",
      "candidate_mean",
      "delta",
      "stat_test_status",
      "stat_test_method",
      "mann_whitney_u",
      "mann_whitney_p_two_sided",
      "mann_whitney_min_p_two_sided",
      "vargha_delaney_a12",
      "a12_magnitude",
      "paired_n",
      "paired_mean_difference",
      "paired_randomization_p_two_sided",
      "paired_min_p_two_sided",
      "paired_test_status",
      "paired_test_method",
  };
  std::vector<std::map<std::string, std::string>> DeltaRows;
  json::Value::Array StatComparisons;

  for (const auto &Target : Targets) {
    std::vector<std::string> ArmsForTarget;
    for (const auto &[Key, Grp] : Groups) {
      if (Key.first == Target) {
        ArmsForTarget.push_back(Key.second);
      }
    }
    std::set<std::pair<std::string, std::string>> Pairs;
    if (Groups.count({Target, BaselineArm}) != 0U) {
      for (const auto &Arm : ArmsForTarget) {
        if (Arm != BaselineArm) {
          Pairs.insert({BaselineArm, Arm});
        }
      }
    }
    for (const std::string &SelectiveArm :
         {std::string("selective_symcc_afl"), std::string("selective_symcc"),
          std::string("selective_symcc_afl_mutator")}) {
      if (Groups.count({Target, SelectiveArm}) != 0U) {
        for (const auto &Arm : ArmsForTarget) {
          if (Arm != SelectiveArm) {
            Pairs.insert({Arm, SelectiveArm});
          }
        }
      }
    }
    for (const auto &[LegacyArm, OptimizedArm] :
         {std::pair<std::string, std::string>{"full_symcc_afl_legacy",
                                              "full_symcc_afl"},
          {"selective_symcc_afl_legacy", "selective_symcc_afl"},
          {"full_symcc_afl_legacy", "selective_symcc_afl_legacy"}}) {
      if (Groups.count({Target, LegacyArm}) != 0U &&
          Groups.count({Target, OptimizedArm}) != 0U) {
        Pairs.insert({LegacyArm, OptimizedArm});
      }
    }

    for (const auto &[BaseArm, CandArm] : Pairs) {
      const auto &BaseGrp = Groups.at({Target, BaseArm});
      const auto &CandGrp = Groups.at({Target, CandArm});
      const bool BothOk = (BaseGrp.Status == "ok" && CandGrp.Status == "ok");
      const std::string PairStatus =
          BothOk ? "ok"
                 : (CandGrp.Status != "ok" ? CandGrp.Status : BaseGrp.Status);

      for (const char *M : kEqualWallMetrics) {
        const std::string MetricName(M);
        TwoSampleTestResult TestRes;
        std::string BaseMeanStr = "NA";
        std::string CandMeanStr = "NA";
        std::string DeltaStr = "NA";
        const auto &BaseStatsOpt = ComputedStats[{Target, BaseArm}][MetricName];
        const auto &CandStatsOpt = ComputedStats[{Target, CandArm}][MetricName];
        if (BothOk && BaseStatsOpt.has_value() && CandStatsOpt.has_value()) {
          BaseMeanStr = formatFloat6(BaseStatsOpt->Mean);
          CandMeanStr = formatFloat6(CandStatsOpt->Mean);
          DeltaStr = formatFloat6(CandStatsOpt->Mean - BaseStatsOpt->Mean);
          TestRes = computeMannWhitneyUAndA12Optional(
              CandGrp.MetricSamples.at(MetricName),
              BaseGrp.MetricSamples.at(MetricName));
        } else {
          TestRes.Status = BothOk ? "missing_values" : PairStatus;
          TestRes.Method = "none";
          TestRes.N1 = CandGrp.OkRuns;
          TestRes.N2 = BaseGrp.OkRuns;
          TestRes.A12Magnitude = "NA";
        }

        bool HasPairingMetadata = true;
        for (const auto &[Repeat, Run] : BaseGrp.RunsByRepeat) {
          (void)Repeat;
          HasPairingMetadata = HasPairingMetadata && Run.RandomSeed.has_value();
        }
        for (const auto &[Repeat, Run] : CandGrp.RunsByRepeat) {
          (void)Repeat;
          HasPairingMetadata = HasPairingMetadata && Run.RandomSeed.has_value();
        }

        std::vector<double> PairedDifferences;
        json::Value::Array PairedBlocks;
        for (const auto &[Repeat, BaseRun] : BaseGrp.RunsByRepeat) {
          const auto CandRunIt = CandGrp.RunsByRepeat.find(Repeat);
          if (CandRunIt == CandGrp.RunsByRepeat.end() ||
              !BaseRun.IsComplete || !CandRunIt->second.IsComplete ||
              BaseRun.RandomSeed != CandRunIt->second.RandomSeed) {
            continue;
          }
          const auto BaseMetricIt = BaseRun.Metrics.find(MetricName);
          const auto CandMetricIt = CandRunIt->second.Metrics.find(MetricName);
          if (BaseMetricIt == BaseRun.Metrics.end() ||
              CandMetricIt == CandRunIt->second.Metrics.end() ||
              !BaseMetricIt->second.has_value() ||
              !CandMetricIt->second.has_value() ||
              !std::isfinite(*BaseMetricIt->second) ||
              !std::isfinite(*CandMetricIt->second)) {
            continue;
          }

          const double Difference =
              *CandMetricIt->second - *BaseMetricIt->second;
          PairedDifferences.push_back(Difference);
          json::Value::Object BlockJson;
          BlockJson["repeat_index"] = Repeat;
          BlockJson["random_seed"] = *BaseRun.RandomSeed;
          BlockJson["baseline_value"] = *BaseMetricIt->second;
          BlockJson["candidate_value"] = *CandMetricIt->second;
          BlockJson["difference"] = Difference;
          PairedBlocks.emplace_back(std::move(BlockJson));
        }

        PairedRandomizationTestResult PairedTest;
        if (HasPairingMetadata) {
          PairedTest = computePairedRandomizationTest(PairedDifferences);
        } else {
          PairedTest.Status = "missing_pairing_metadata";
          PairedTest.Method = "none";
          PairedTest.PairCount = PairedDifferences.size();
        }

        const auto MinMwP = minMannWhitneyTwoSidedP(TestRes.N1, TestRes.N2);
        const auto MinPairedP = minPairedSignFlipTwoSidedP(PairedTest.PairCount);
        const bool LowRepeatPower =
            (std::min(TestRes.N1, TestRes.N2) < 5U) ||
            (PairedTest.PairCount < 5U);

        std::map<std::string, std::string> Row;
        Row["target"] = Target;
        Row["baseline_arm"] = BaseArm;
        Row["candidate_arm"] = CandArm;
        Row["metric"] = MetricName;
        Row["status"] = PairStatus;
        Row["baseline_mean"] = BaseMeanStr;
        Row["candidate_mean"] = CandMeanStr;
        Row["delta"] = DeltaStr;
        Row["stat_test_status"] = TestRes.Status;
        Row["stat_test_method"] = TestRes.Method;
        Row["mann_whitney_u"] = formatStatOrNa(TestRes.U1);
        Row["mann_whitney_p_two_sided"] =
            formatStatOrNa(TestRes.PValueTwoSided);
        Row["mann_whitney_min_p_two_sided"] = formatStatOrNa(MinMwP);
        Row["vargha_delaney_a12"] = formatStatOrNa(TestRes.VarghaDelaneyA12);
        Row["a12_magnitude"] = TestRes.VarghaDelaneyA12.has_value()
                                   ? TestRes.A12Magnitude
                                   : "NA";
        Row["paired_n"] = std::to_string(PairedTest.PairCount);
        Row["paired_mean_difference"] =
            formatStatOrNa(PairedTest.MeanDifference);
        Row["paired_randomization_p_two_sided"] =
            formatStatOrNa(PairedTest.PValueTwoSided);
        Row["paired_min_p_two_sided"] = formatStatOrNa(MinPairedP);
        Row["paired_test_status"] = PairedTest.Status;
        Row["paired_test_method"] = PairedTest.Method;
        DeltaRows.push_back(std::move(Row));

        json::Value::Object Comp;
        Comp["target"] = Target;
        Comp["baseline_arm"] = BaseArm;
        Comp["candidate_arm"] = CandArm;
        Comp["metric"] = MetricName;
        Comp["status"] = PairStatus;
        Comp["baseline_stats"] =
            BaseStatsOpt.has_value() ? toJson(*BaseStatsOpt) : json::Value(nullptr);
        Comp["candidate_stats"] =
            CandStatsOpt.has_value() ? toJson(*CandStatsOpt) : json::Value(nullptr);
        Comp["test"] = toJson(TestRes);
        Comp["paired_test"] = toJson(PairedTest);
        Comp["mann_whitney_min_achievable_p_two_sided"] =
            MinMwP.has_value() ? json::Value(round6(*MinMwP))
                               : json::Value(nullptr);
        Comp["paired_min_achievable_p_two_sided"] =
            MinPairedP.has_value() ? json::Value(round6(*MinPairedP))
                                   : json::Value(nullptr);
        Comp["low_repeat_power_warning"] = LowRepeatPower;
        if (LowRepeatPower) {
          std::ostringstream Note;
          Note << "n<5: min achievable two-sided exact Mann-Whitney p="
               << formatStatOrNa(MinMwP)
               << ", paired sign-flip p=" << formatStatOrNa(MinPairedP);
          Comp["power_note"] = Note.str();
        } else {
          Comp["power_note"] = json::Value(nullptr);
        }
        Comp["paired_blocks"] = std::move(PairedBlocks);
        StatComparisons.emplace_back(std::move(Comp));
      }
    }
  }

  writeTsvRows(OutDir / "delta_vs_baseline.tsv", DeltaHeaders, DeltaRows);
  {
    json::Value::Object StatPayload;
    StatPayload["contract_name"] = "nonparametric_statistical_tests";
    StatPayload["contract_version"] = static_cast<std::int64_t>(1);
    StatPayload["generated_at"] = isoLocalTimestampNowSeconds();
    StatPayload["campaign_name"] = CampaignName;
    StatPayload["baseline_arm"] = BaselineArm;
    StatPayload["statistics_contract"] =
        json::Value(nonParametricStatisticsContract());
    StatPayload["comparisons"] = std::move(StatComparisons);
    json::atomicWriteJson(OutDir / "statistical_tests.json",
                          json::Value(StatPayload), 2);
  }

  // 3. timeseries.tsv
  writeTimeseriesTsv(OutDir / "timeseries.tsv", AllPoints);
  return 0;
}

} // namespace dnslab
