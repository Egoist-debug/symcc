#include "dnslab_core/evidence_contract.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <set>
#include <sstream>

namespace dnslab {

namespace {

template <typename T>
std::optional<T> normalizeOptional(const std::optional<T> &Input) {
  if (!Input.has_value()) {
    return std::nullopt;
  }
  if constexpr (std::is_same_v<T, std::string>) {
    if (Input->empty()) {
      return std::nullopt;
    }
  }
  return Input;
}

bool isIsoTimestamp(const std::string &Input) {
  return parseIso8601UtcMicros(Input, true).has_value();
}

std::optional<int> parseFixedDigits(std::string_view Input, size_t Start,
                                    size_t Count) {
  if (Start + Count > Input.size()) {
    return std::nullopt;
  }
  int Value = 0;
  for (size_t Index = 0; Index < Count; ++Index) {
    const unsigned char Ch = static_cast<unsigned char>(Input[Start + Index]);
    if (Ch < '0' || Ch > '9') {
      return std::nullopt;
    }
    Value = Value * 10 + static_cast<int>(Ch - '0');
  }
  return Value;
}

int daysInMonth(int Year, int Month) {
  static constexpr int kDays[] = {31, 28, 31, 30, 31, 30,
                                  31, 31, 30, 31, 30, 31};
  if (Month < 1 || Month > 12) {
    return 0;
  }
  if (Month == 2) {
    const bool Leap =
        (Year % 4 == 0 && Year % 100 != 0) || (Year % 400 == 0);
    return Leap ? 29 : 28;
  }
  return kDays[Month - 1];
}

// Howard Hinnant civil-from/to-days formula (UTC epoch 1970-01-01).
std::int64_t daysFromCivil(int Year, int Month, int Day) {
  Year -= Month <= 2 ? 1 : 0;
  const std::int64_t Era = (Year >= 0 ? Year : Year - 399) / 400;
  const unsigned Yoe = static_cast<unsigned>(Year - Era * 400);
  const unsigned Doy =
      (153U * static_cast<unsigned>(Month + (Month > 2 ? -3 : 9)) + 2U) / 5U +
      static_cast<unsigned>(Day - 1);
  const unsigned Doe = Yoe * 365U + Yoe / 4U - Yoe / 100U + Doy;
  return Era * 146097LL + static_cast<std::int64_t>(Doe) - 719468LL;
}

bool isBlankText(std::string_view Input) {
  for (const unsigned char Ch : Input) {
    if (Ch != ' ' && Ch != '\t' && Ch != '\r' && Ch != '\n') {
      return false;
    }
  }
  return true;
}

const json::Value *findJsonField(const json::Value::Object &Object,
                                 const std::string &Key) {
  const auto It = Object.find(Key);
  return It == Object.end() ? nullptr : &It->second;
}

bool isJsonNonEmptyString(const json::Value *Val) {
  if (Val == nullptr) {
    return false;
  }
  if (const auto *Str = std::get_if<std::string>(&Val->storage())) {
    return !isBlankText(*Str);
  }
  return false;
}

std::optional<std::int64_t> getStrictJsonInt(const json::Value *Val) {
  if (Val == nullptr) {
    return std::nullopt;
  }
  if (const auto *IntVal = std::get_if<std::int64_t>(&Val->storage())) {
    return *IntVal;
  }
  return std::nullopt;
}

bool isJsonBool(const json::Value *Val) {
  return Val != nullptr && std::holds_alternative<bool>(Val->storage());
}

bool isJsonNull(const json::Value *Val) {
  return Val == nullptr ||
         std::holds_alternative<std::nullptr_t>(Val->storage());
}

std::vector<std::string> validateSharedJsonFields(
    const json::Value::Object &Data, bool RequireSampleId,
    const std::vector<std::string> &RequiredFields) {
  std::vector<std::string> Errors;
  const auto *SchemaVer = findJsonField(Data, "schema_version");
  const auto SchemaInt = getStrictJsonInt(SchemaVer);
  if (!SchemaInt.has_value() || *SchemaInt < 1) {
    Errors.push_back("schema_version 必须是 >=1 的整数");
  }
  const auto *GenAt = findJsonField(Data, "generated_at");
  if (!isJsonNonEmptyString(GenAt)) {
    Errors.push_back("generated_at 必须是非空字符串");
  } else {
    const auto &Str = std::get<std::string>(GenAt->storage());
    if (!parseIso8601UtcMicros(Str, false).has_value()) {
      Errors.push_back("generated_at 必须是 ISO-8601 时间戳");
    }
  }
  const auto *SampleIdVal = findJsonField(Data, "sample_id");
  if (RequireSampleId && !isJsonNonEmptyString(SampleIdVal)) {
    Errors.push_back("sample_id 为必填且必须是非空字符串");
  } else if (!isJsonNull(SampleIdVal) && !isJsonNonEmptyString(SampleIdVal)) {
    Errors.push_back("sample_id 若提供则必须是非空字符串");
  }
  for (const auto &Field : RequiredFields) {
    if (Data.find(Field) == Data.end()) {
      Errors.push_back("缺少必填字段: " + Field);
    }
  }
  return Errors;
}

AggregationKey normalizeAggregationKey(const AggregationKey &Input,
                                       int ContractVersion) {
  AggregationKey Output = Input;
  Output.ContractVersion = ContractVersion;
  return Output;
}

BaselineCompareKey normalizeBaselineKey(const BaselineCompareKey &Input,
                                        int ContractVersion) {
  BaselineCompareKey Output = Input;
  Output.ContractVersion = ContractVersion;
  return Output;
}

bool sameAggregationKey(const AggregationKey &Left, const AggregationKey &Right,
                        std::vector<std::string> *ConflictFields) {
  const auto check = [&](const auto &FieldLeft, const auto &FieldRight,
                         const char *FieldName) {
    if (FieldLeft != FieldRight) {
      ConflictFields->push_back(FieldName);
    }
  };

  check(Left.ResolverPair, Right.ResolverPair, "resolver_pair");
  check(Left.ProducerProfile, Right.ProducerProfile, "producer_profile");
  check(Left.InputModel, Right.InputModel, "input_model");
  check(Left.SourceQueueDir, Right.SourceQueueDir, "source_queue_dir");
  check(Left.BudgetSec, Right.BudgetSec, "budget_sec");
  check(Left.SeedTimeoutSec, Right.SeedTimeoutSec, "seed_timeout_sec");
  check(Left.VariantName, Right.VariantName, "variant_name");
  check(Left.AblationStatus, Right.AblationStatus, "ablation_status");
  if (Left.ContractVersion != Right.ContractVersion) {
    ConflictFields->push_back("contract_version");
  }

  return ConflictFields->empty();
}

bool sameBaselineKey(const BaselineCompareKey &Left,
                     const BaselineCompareKey &Right,
                     std::vector<std::string> *ConflictFields) {
  const auto check = [&](const auto &FieldLeft, const auto &FieldRight,
                         const char *FieldName) {
    if (FieldLeft != FieldRight) {
      ConflictFields->push_back(FieldName);
    }
  };

  check(Left.ResolverPair, Right.ResolverPair, "resolver_pair");
  check(Left.ProducerProfile, Right.ProducerProfile, "producer_profile");
  check(Left.InputModel, Right.InputModel, "input_model");
  check(Left.SourceQueueDir, Right.SourceQueueDir, "source_queue_dir");
  check(Left.BudgetSec, Right.BudgetSec, "budget_sec");
  check(Left.SeedTimeoutSec, Right.SeedTimeoutSec, "seed_timeout_sec");
  check(Left.RepeatCount, Right.RepeatCount, "repeat_count");
  if (Left.ContractVersion != Right.ContractVersion) {
    ConflictFields->push_back("contract_version");
  }

  return ConflictFields->empty();
}

std::vector<std::string> missingAggregationFields(const AggregationKey &Input) {
  std::vector<std::string> Output;
  if (!Input.ResolverPair.has_value()) {
    Output.push_back("resolver_pair");
  }
  if (!Input.ProducerProfile.has_value()) {
    Output.push_back("producer_profile");
  }
  if (!Input.InputModel.has_value()) {
    Output.push_back("input_model");
  }
  if (!Input.SourceQueueDir.has_value()) {
    Output.push_back("source_queue_dir");
  }
  if (!Input.BudgetSec.has_value()) {
    Output.push_back("budget_sec");
  }
  if (!Input.SeedTimeoutSec.has_value()) {
    Output.push_back("seed_timeout_sec");
  }
  if (!Input.VariantName.has_value()) {
    Output.push_back("variant_name");
  }
  if (!Input.AblationStatus.has_value()) {
    Output.push_back("ablation_status");
  }
  if (Input.ContractVersion < 1) {
    Output.push_back("contract_version");
  }
  return Output;
}

std::vector<std::string> missingBaselineFields(const BaselineCompareKey &Input) {
  std::vector<std::string> Output;
  if (!Input.ResolverPair.has_value()) {
    Output.push_back("resolver_pair");
  }
  if (!Input.ProducerProfile.has_value()) {
    Output.push_back("producer_profile");
  }
  if (!Input.InputModel.has_value()) {
    Output.push_back("input_model");
  }
  if (!Input.SourceQueueDir.has_value()) {
    Output.push_back("source_queue_dir");
  }
  if (!Input.BudgetSec.has_value()) {
    Output.push_back("budget_sec");
  }
  if (!Input.SeedTimeoutSec.has_value()) {
    Output.push_back("seed_timeout_sec");
  }
  if (!Input.RepeatCount.has_value()) {
    Output.push_back("repeat_count");
  }
  if (Input.ContractVersion < 1) {
    Output.push_back("contract_version");
  }
  return Output;
}

void sortUnique(std::vector<std::string> &Values) {
  std::sort(Values.begin(), Values.end());
  Values.erase(std::unique(Values.begin(), Values.end()), Values.end());
}

} // namespace

std::optional<std::int64_t> parseIso8601UtcMicros(std::string_view Input,
                                                  bool RequireTimezone) {
  if (Input.size() < 19U) {
    return std::nullopt;
  }
  if (Input[4] != '-' || Input[7] != '-' ||
      (Input[10] != 'T' && Input[10] != ' ') || Input[13] != ':' ||
      Input[16] != ':') {
    return std::nullopt;
  }
  const auto Year = parseFixedDigits(Input, 0, 4);
  const auto Month = parseFixedDigits(Input, 5, 2);
  const auto Day = parseFixedDigits(Input, 8, 2);
  const auto Hour = parseFixedDigits(Input, 11, 2);
  const auto Minute = parseFixedDigits(Input, 14, 2);
  const auto Second = parseFixedDigits(Input, 17, 2);
  if (!Year.has_value() || !Month.has_value() || !Day.has_value() ||
      !Hour.has_value() || !Minute.has_value() || !Second.has_value()) {
    return std::nullopt;
  }
  if (*Year < 1 || *Month < 1 || *Month > 12 ||
      *Day < 1 || *Day > daysInMonth(*Year, *Month) ||
      *Hour < 0 || *Hour > 23 || *Minute < 0 || *Minute > 59 ||
      *Second < 0 || *Second > 59) {
    return std::nullopt;
  }

  size_t Cursor = 19;
  std::int64_t Micros = 0;
  if (Cursor < Input.size() && Input[Cursor] == '.') {
    ++Cursor;
    size_t FracDigits = 0;
    std::int64_t Scale = 100000LL;
    while (Cursor < Input.size() && Input[Cursor] >= '0' &&
           Input[Cursor] <= '9') {
      if (FracDigits < 6) {
        Micros += static_cast<std::int64_t>(Input[Cursor] - '0') * Scale;
        Scale /= 10;
      }
      ++FracDigits;
      ++Cursor;
    }
    if (FracDigits == 0) {
      return std::nullopt;
    }
  }

  std::int64_t TzOffsetSec = 0;
  if (Cursor == Input.size()) {
    if (RequireTimezone) {
      return std::nullopt;
    }
  } else if (Input[Cursor] == 'Z') {
    if (Cursor + 1 != Input.size()) {
      return std::nullopt;
    }
  } else if (Input[Cursor] == '+' || Input[Cursor] == '-') {
    if (Cursor + 6 != Input.size() || Input[Cursor + 3] != ':') {
      return std::nullopt;
    }
    const auto TzHour = parseFixedDigits(Input, Cursor + 1, 2);
    const auto TzMinute = parseFixedDigits(Input, Cursor + 4, 2);
    if (!TzHour.has_value() || !TzMinute.has_value() ||
        *TzHour > 23 || *TzMinute > 59) {
      return std::nullopt;
    }
    const std::int64_t Sign = Input[Cursor] == '+' ? 1 : -1;
    TzOffsetSec = Sign * (static_cast<std::int64_t>(*TzHour) * 3600LL +
                          static_cast<std::int64_t>(*TzMinute) * 60LL);
  } else {
    return std::nullopt;
  }

  const std::int64_t TotalSeconds =
      daysFromCivil(*Year, *Month, *Day) * 86400LL +
      static_cast<std::int64_t>(*Hour) * 3600LL +
      static_cast<std::int64_t>(*Minute) * 60LL +
      static_cast<std::int64_t>(*Second) - TzOffsetSec;
  return TotalSeconds * 1000000LL + Micros;
}

std::string utcTimestampNow() {
  const auto Now = std::chrono::system_clock::now();
  const std::time_t Seconds = std::chrono::system_clock::to_time_t(Now);
  std::tm Utc {};
  gmtime_r(&Seconds, &Utc);
  char Buffer[32] = {0};
  std::strftime(Buffer, sizeof(Buffer), "%Y-%m-%dT%H:%M:%SZ", &Utc);
  return Buffer;
}

std::string toString(AnalysisState Input) {
  switch (Input) {
  case AnalysisState::Included:
    return "included";
  case AnalysisState::Excluded:
    return "excluded";
  case AnalysisState::Unknown:
    return "unknown";
  }
  return "unknown";
}

AnalysisState analysisStateFromString(const std::optional<std::string> &Input) {
  if (!Input.has_value()) {
    return AnalysisState::Unknown;
  }
  if (*Input == "included") {
    return AnalysisState::Included;
  }
  if (*Input == "excluded") {
    return AnalysisState::Excluded;
  }
  return AnalysisState::Unknown;
}

SampleMeta buildSampleMeta(const std::string &SampleId) {
  SampleMeta Output;
  Output.SampleId = SampleId;
  Output.GeneratedAt = utcTimestampNow();
  Output.FirstSeenTs = Output.GeneratedAt;
  return Output;
}

SampleMeta applySampleMetaContractDefaults(const SampleMeta &Input) {
  SampleMeta Output = Input;
  if (Output.SchemaVersion < 1) {
    Output.SchemaVersion = kSchemaVersion;
  }
  if (Output.ContractVersion < 1) {
    Output.ContractVersion = Output.SchemaVersion;
  }
  if (Output.GeneratedAt.empty()) {
    Output.GeneratedAt = utcTimestampNow();
  }
  if (Output.FirstSeenTs.empty()) {
    Output.FirstSeenTs = Output.GeneratedAt;
  }
  Output.ExcludeReason = normalizeOptional(Output.ExcludeReason);
  Output.Aggregation =
      normalizeAggregationKey(Output.Aggregation, Output.ContractVersion);
  Output.BaselineCompare =
      normalizeBaselineKey(Output.BaselineCompare, Output.ContractVersion);
  if (Output.Provenance.has_value()) {
    Output.Provenance->SeedSourceDir =
        normalizeOptional(Output.Provenance->SeedSourceDir);
    Output.Provenance->SeedMaterializationMethod =
        normalizeOptional(Output.Provenance->SeedMaterializationMethod);
    Output.Provenance->SeedSnapshotId =
        normalizeOptional(Output.Provenance->SeedSnapshotId);
    Output.Provenance->StableInputDir =
        normalizeOptional(Output.Provenance->StableInputDir);
    Output.Provenance->RecordedAt =
        normalizeOptional(Output.Provenance->RecordedAt);
  }
  return Output;
}

std::vector<std::string> validateSeedProvenance(const SeedProvenance &Input) {
  std::vector<std::string> Errors;
  if (!Input.SeedSourceDir.has_value()) {
    Errors.push_back("seed_source_dir 缺失");
  }
  if (!Input.SeedMaterializationMethod.has_value()) {
    Errors.push_back("seed_materialization_method 缺失");
  }
  if (!Input.SeedSnapshotId.has_value()) {
    Errors.push_back("seed_snapshot_id 缺失");
  }
  if (!Input.StableInputDir.has_value()) {
    Errors.push_back("stable_input_dir 缺失");
  }
  if (!Input.RecordedAt.has_value()) {
    Errors.push_back("recorded_at 缺失");
  } else if (!isIsoTimestamp(*Input.RecordedAt)) {
    Errors.push_back("recorded_at 必须是 ISO-8601 UTC 时间戳");
  }
  if (Input.TranscriptFormatVersion.has_value() &&
      *Input.TranscriptFormatVersion < 1) {
    Errors.push_back("transcript_format_version 必须 >= 1");
  }
  if (Input.TranscriptMaxResponses.has_value() &&
      *Input.TranscriptMaxResponses < 1) {
    Errors.push_back("transcript_max_responses 必须 >= 1");
  }
  if (Input.ResponsePreserve.has_value() && *Input.ResponsePreserve < 0) {
    Errors.push_back("response_preserve 必须 >= 0");
  }
  return Errors;
}

std::vector<std::string> validateSampleMeta(const SampleMeta &Input) {
  const SampleMeta Normalized = applySampleMetaContractDefaults(Input);
  std::vector<std::string> Errors;
  if (Normalized.SampleId.empty()) {
    Errors.push_back("sample_id 缺失");
  }
  if (!isIsoTimestamp(Normalized.GeneratedAt)) {
    Errors.push_back("generated_at 必须是 ISO-8601 UTC 时间戳");
  }
  if (!isIsoTimestamp(Normalized.FirstSeenTs)) {
    Errors.push_back("first_seen_ts 必须是 ISO-8601 UTC 时间戳");
  }
  if (Normalized.ContractVersion < 1) {
    Errors.push_back("contract_version 必须 >= 1");
  }
  if (Normalized.SchemaVersion < 1) {
    Errors.push_back("schema_version 必须 >= 1");
  }
  if (Normalized.State == AnalysisState::Excluded &&
      !Normalized.ExcludeReason.has_value()) {
    Errors.push_back("analysis_state=excluded 时必须提供 exclude_reason");
  }

  const auto MissingAggregation = missingAggregationFields(Normalized.Aggregation);
  for (const auto &Field : MissingAggregation) {
    Errors.push_back("aggregation_key 缺少字段: " + Field);
  }
  const auto MissingBaseline = missingBaselineFields(Normalized.BaselineCompare);
  for (const auto &Field : MissingBaseline) {
    Errors.push_back("baseline_compare_key 缺少字段: " + Field);
  }

  if (Normalized.Provenance.has_value()) {
    const auto NestedErrors = validateSeedProvenance(*Normalized.Provenance);
    Errors.insert(Errors.end(), NestedErrors.begin(), NestedErrors.end());
  }
  return Errors;
}

std::vector<std::string>
validateSeedProvenanceJson(const json::Value::Object &Data) {
  static const std::vector<std::string> kSeedFields = {
      "cold_start",     "seed_source_dir", "seed_materialization_method",
      "seed_snapshot_id", "regen_seeds",   "refilter_queries",
      "stable_input_dir", "recorded_at",
  };
  static const std::vector<std::string> kBoolFields = {
      "cold_start",
      "regen_seeds",
      "refilter_queries",
  };
  static const std::vector<std::string> kStrFields = {
      "seed_source_dir", "seed_materialization_method", "seed_snapshot_id",
      "stable_input_dir", "recorded_at",
  };

  std::vector<std::string> Errors;
  for (const auto &Field : kSeedFields) {
    if (Data.find(Field) == Data.end()) {
      Errors.push_back("缺少字段: " + Field);
    }
  }
  for (const auto &Field : kBoolFields) {
    if (!isJsonBool(findJsonField(Data, Field))) {
      Errors.push_back(Field + " 必须是布尔值");
    }
  }
  for (const auto &Field : kStrFields) {
    const auto *Val = findJsonField(Data, Field);
    if (!isJsonNull(Val) && !isJsonNonEmptyString(Val)) {
      Errors.push_back(Field + " 若提供则必须是非空字符串");
    }
  }
  if (const auto *RecordedAt = findJsonField(Data, "recorded_at");
      isJsonNonEmptyString(RecordedAt)) {
    const auto &Str = std::get<std::string>(RecordedAt->storage());
    if (!parseIso8601UtcMicros(Str, false).has_value()) {
      Errors.push_back("recorded_at 必须是 ISO-8601 时间戳");
    }
  }
  if (Data.count("transcript_format_version")) {
    const auto *Val = findJsonField(Data, "transcript_format_version");
    if (!isJsonNull(Val)) {
      const auto Parsed = getStrictJsonInt(Val);
      if (!Parsed.has_value() || *Parsed < 1) {
        Errors.push_back("transcript_format_version 若提供则必须是 >=1 的整数");
      }
    }
  }
  if (Data.count("transcript_max_responses")) {
    const auto *Val = findJsonField(Data, "transcript_max_responses");
    if (!isJsonNull(Val)) {
      const auto Parsed = getStrictJsonInt(Val);
      if (!Parsed.has_value() || *Parsed < 1) {
        Errors.push_back("transcript_max_responses 若提供则必须是 >=1 的整数");
      }
    }
  }
  if (Data.count("response_preserve")) {
    const auto *Val = findJsonField(Data, "response_preserve");
    if (!isJsonNull(Val)) {
      const auto Parsed = getStrictJsonInt(Val);
      if (!Parsed.has_value() || *Parsed < 0) {
        Errors.push_back("response_preserve 若提供则必须是 >=0 的整数");
      }
    }
  }
  return Errors;
}

std::vector<std::string>
validateSampleMetaJson(const json::Value::Object &Data) {
  static const std::vector<std::string> kSampleMetaRequired = {
      "schema_version",     "contract_version",  "generated_at",
      "sample_id",          "queue_event_id",    "source_queue_file",
      "source_resolver",    "sample_sha1",       "sample_size",
      "is_stateful",        "afl_tags",          "first_seen_ts",
      "status",             "analysis_state",    "exclude_reason",
      "aggregation_key",    "baseline_compare_key",
  };
  static const std::vector<std::string> kAggFields = {
      "resolver_pair",     "producer_profile", "input_model",
      "source_queue_dir",  "budget_sec",       "seed_timeout_sec",
      "variant_name",      "ablation_status",  "contract_version",
  };
  static const std::vector<std::string> kBaseFields = {
      "resolver_pair",    "producer_profile", "input_model",
      "source_queue_dir", "budget_sec",       "seed_timeout_sec",
      "repeat_count",     "contract_version",
  };

  json::Value::Object Normalized = Data;
  auto SchemaInt = getStrictJsonInt(findJsonField(Normalized, "schema_version"));
  auto ContractInt =
      getStrictJsonInt(findJsonField(Normalized, "contract_version"));
  const int EffectiveContract =
      (ContractInt.has_value() && *ContractInt >= 1)
          ? static_cast<int>(*ContractInt)
          : ((SchemaInt.has_value() && *SchemaInt >= 1)
                 ? static_cast<int>(*SchemaInt)
                 : kContractVersion);
  Normalized["contract_version"] = static_cast<std::int64_t>(EffectiveContract);
  const auto *StateVal = findJsonField(Normalized, "analysis_state");
  std::string EffectiveState = "unknown";
  if (StateVal != nullptr) {
    if (const auto *StateStr = std::get_if<std::string>(&StateVal->storage())) {
      if (*StateStr == "included" || *StateStr == "excluded" ||
          *StateStr == "unknown") {
        EffectiveState = *StateStr;
      }
    }
  }
  Normalized["analysis_state"] = EffectiveState;
  if (const auto *Exc = findJsonField(Normalized, "exclude_reason");
      !isJsonNonEmptyString(Exc)) {
    Normalized["exclude_reason"] = json::Value();
  }
  const auto NormalizeKeyObj = [&](const std::string &KeyName,
                                   const std::vector<std::string> &Fields) {
    json::Value::Object KeyObj;
    if (const auto *Existing = findJsonField(Normalized, KeyName);
        Existing != nullptr) {
      if (const auto *ExistingObj =
              std::get_if<json::Value::Object>(&Existing->storage())) {
        KeyObj = *ExistingObj;
      }
    }
    for (const auto &F : Fields) {
      if (F == "contract_version") {
        KeyObj[F] = static_cast<std::int64_t>(EffectiveContract);
      } else if (KeyObj.find(F) == KeyObj.end()) {
        KeyObj[F] = json::Value();
      }
    }
    Normalized[KeyName] = std::move(KeyObj);
  };
  NormalizeKeyObj("aggregation_key", kAggFields);
  NormalizeKeyObj("baseline_compare_key", kBaseFields);

  auto Errors =
      validateSharedJsonFields(Normalized, true, kSampleMetaRequired);
  const auto *StatusVal = findJsonField(Normalized, "status");
  if (!isJsonNull(StatusVal)) {
    bool OkStatus = false;
    if (const auto *S = std::get_if<std::string>(&StatusVal->storage())) {
      OkStatus = (*S == "pending" || *S == "running" || *S == "completed" ||
                  *S == "failed" || *S == "skipped");
    }
    if (!OkStatus) {
      Errors.push_back(
          "status 必须是 pending/running/completed/failed/skipped 之一");
    }
  }
  const auto *ExcludeReason = findJsonField(Normalized, "exclude_reason");
  if (!isJsonNull(ExcludeReason) && !isJsonNonEmptyString(ExcludeReason)) {
    Errors.push_back("exclude_reason 若提供则必须是非空字符串");
  }
  if (EffectiveState == "excluded" && isJsonNull(ExcludeReason)) {
    Errors.push_back("analysis_state=excluded 时必须提供 exclude_reason");
  }
  const auto CheckKey = [&](const std::string &KeyName,
                            const std::vector<std::string> &Fields) {
    const auto *Val = findJsonField(Normalized, KeyName);
    const auto *Obj =
        Val ? std::get_if<json::Value::Object>(&Val->storage()) : nullptr;
    if (Obj == nullptr) {
      Errors.push_back(KeyName + " 必须是对象");
      return;
    }
    for (const auto &F : Fields) {
      if (Obj->find(F) == Obj->end()) {
        Errors.push_back(KeyName + " 缺少字段: " + F);
      }
    }
    const auto Ver = getStrictJsonInt(findJsonField(*Obj, "contract_version"));
    if (!Ver.has_value() || *Ver < 1) {
      Errors.push_back(KeyName + ".contract_version 必须是 >=1 的整数");
    } else if (*Ver != EffectiveContract) {
      Errors.push_back(KeyName + ".contract_version 必须与 contract_version 一致");
    }
  };
  CheckKey("aggregation_key", kAggFields);
  CheckKey("baseline_compare_key", kBaseFields);

  if (const auto *SpVal = findJsonField(Data, "seed_provenance");
      !isJsonNull(SpVal)) {
    const auto *SpObj = std::get_if<json::Value::Object>(&SpVal->storage());
    if (SpObj == nullptr) {
      Errors.push_back("seed_provenance 必须是对象");
    } else {
      for (const auto &Err : validateSeedProvenanceJson(*SpObj)) {
        Errors.push_back("seed_provenance." + Err);
      }
    }
  }
  return Errors;
}

std::vector<std::string>
validateStateFingerprintJson(const json::Value::Object &Data) {
  static const std::vector<std::string> kFpRequired = {
      "bind9.forwarding_path",    "bind9.retry_seen",
      "bind9.msg_cache_seen",     "bind9.rrset_cache_seen",
      "bind9.negative_cache_seen","unbound.forwarding_path",
      "unbound.retry_seen",       "unbound.msg_cache_seen",
      "unbound.rrset_cache_seen", "unbound.negative_cache_seen",
  };
  return validateSharedJsonFields(Data, false, kFpRequired);
}

std::vector<std::string>
validateStateFingerprint(const StateFingerprint &Input) {
  std::vector<std::string> Errors;
  if (Input.SchemaVersion < 1) {
    Errors.push_back("schema_version 必须 >= 1");
  }
  if (!isIsoTimestamp(Input.GeneratedAt)) {
    Errors.push_back("generated_at 必须是 ISO-8601 UTC 时间戳");
  }
  return Errors;
}

RunComparabilityPayload
buildRunComparabilityPayload(const std::vector<SampleMeta> &Records) {
  RunComparabilityPayload Output;
  Output.SampleCount = Records.size();
  Output.Status = "non_comparable";
  Output.Reason = Records.empty() ? "no_samples" : "ok";

  std::optional<AggregationKey> ReferenceAggregation;
  std::optional<BaselineCompareKey> ReferenceBaseline;

  for (size_t Index = 0; Index < Records.size(); ++Index) {
    const SampleMeta Normalized = applySampleMetaContractDefaults(Records[Index]);
    const auto MissingAggregation = missingAggregationFields(Normalized.Aggregation);
    const auto MissingBaseline = missingBaselineFields(Normalized.BaselineCompare);
    if (!MissingAggregation.empty() || !MissingBaseline.empty()) {
      ComparabilityIssue Issue;
      Issue.SampleId = Normalized.SampleId.empty()
                           ? ("sample-" + std::to_string(Index + 1))
                           : Normalized.SampleId;
      Issue.Reason = "missing_comparability_fields";
      Issue.MissingAggregationKeyFields = MissingAggregation;
      Issue.MissingBaselineCompareKeyFields = MissingBaseline;
      Output.NonComparableSampleIds.push_back(Issue.SampleId);
      Output.Issues.push_back(Issue);
      Output.Reason = "missing_comparability_fields";
      continue;
    }

    ++Output.FullKeySampleCount;
    if (!ReferenceAggregation.has_value()) {
      ReferenceAggregation = Normalized.Aggregation;
    } else {
      std::vector<std::string> Conflicts;
      if (!sameAggregationKey(*ReferenceAggregation, Normalized.Aggregation,
                              &Conflicts)) {
        ComparabilityIssue Issue;
        Issue.SampleId = Normalized.SampleId;
        Issue.Reason = "aggregation_key_conflict";
        Issue.AggregationKeyConflictFields = Conflicts;
        Output.NonComparableSampleIds.push_back(Issue.SampleId);
        Output.Issues.push_back(Issue);
        Output.AggregationKeyConflictFields.insert(
            Output.AggregationKeyConflictFields.end(), Conflicts.begin(),
            Conflicts.end());
        if (Output.Reason == "ok") {
          Output.Reason = "aggregation_key_conflict";
        }
      }
    }

    if (!ReferenceBaseline.has_value()) {
      ReferenceBaseline = Normalized.BaselineCompare;
    } else {
      std::vector<std::string> Conflicts;
      if (!sameBaselineKey(*ReferenceBaseline, Normalized.BaselineCompare,
                           &Conflicts)) {
        ComparabilityIssue Issue;
        Issue.SampleId = Normalized.SampleId;
        Issue.Reason = "baseline_compare_key_conflict";
        Issue.BaselineCompareKeyConflictFields = Conflicts;
        Output.NonComparableSampleIds.push_back(Issue.SampleId);
        Output.Issues.push_back(Issue);
        Output.BaselineCompareKeyConflictFields.insert(
            Output.BaselineCompareKeyConflictFields.end(), Conflicts.begin(),
            Conflicts.end());
        if (Output.Reason == "ok") {
          Output.Reason = "baseline_compare_key_conflict";
        }
      }
    }
  }

  sortUnique(Output.NonComparableSampleIds);
  sortUnique(Output.AggregationKeyConflictFields);
  sortUnique(Output.BaselineCompareKeyConflictFields);

  Output.AggregationComparable =
      !Records.empty() && Output.FullKeySampleCount == Records.size() &&
      Output.AggregationKeyConflictFields.empty();
  Output.BaselineComparable =
      !Records.empty() && Output.FullKeySampleCount == Records.size() &&
      Output.BaselineCompareKeyConflictFields.empty();
  Output.Comparable =
      Output.AggregationComparable && Output.BaselineComparable;
  Output.Status = Output.Comparable ? "comparable" : "non_comparable";
  Output.ComparableSampleCount = Output.Comparable ? Records.size() : 0;
  Output.NonComparableSampleCount =
      Output.SampleCount - Output.ComparableSampleCount;

  if (Output.AggregationComparable && ReferenceAggregation.has_value()) {
    Output.Aggregation = ReferenceAggregation;
  }
  if (Output.BaselineComparable && ReferenceBaseline.has_value()) {
    Output.BaselineCompare = ReferenceBaseline;
  }
  return Output;
}

json::Value toJson(const AggregationKey &Input) {
  json::Value::Object Output;
  json::setOptional(Output, "resolver_pair", Input.ResolverPair);
  json::setOptional(Output, "producer_profile", Input.ProducerProfile);
  json::setOptional(Output, "input_model", Input.InputModel);
  json::setOptional(Output, "source_queue_dir", Input.SourceQueueDir);
  json::setOptional(Output, "budget_sec", Input.BudgetSec);
  json::setOptional(Output, "seed_timeout_sec", Input.SeedTimeoutSec);
  json::setOptional(Output, "variant_name", Input.VariantName);
  if (Input.AblationStatus.has_value()) {
    json::Value::Object AblationStatus;
    for (const auto &[Name, Status] : *Input.AblationStatus) {
      AblationStatus[Name] = Status;
    }
    Output["ablation_status"] = std::move(AblationStatus);
  }
  Output["contract_version"] = Input.ContractVersion;
  return Output;
}

json::Value toJson(const BaselineCompareKey &Input) {
  json::Value::Object Output;
  json::setOptional(Output, "resolver_pair", Input.ResolverPair);
  json::setOptional(Output, "producer_profile", Input.ProducerProfile);
  json::setOptional(Output, "input_model", Input.InputModel);
  json::setOptional(Output, "source_queue_dir", Input.SourceQueueDir);
  json::setOptional(Output, "budget_sec", Input.BudgetSec);
  json::setOptional(Output, "seed_timeout_sec", Input.SeedTimeoutSec);
  json::setOptional(Output, "repeat_count", Input.RepeatCount);
  Output["contract_version"] = Input.ContractVersion;
  return Output;
}

json::Value toJson(const SeedProvenance &Input) {
  json::Value::Object Output;
  Output["cold_start"] = Input.ColdStart;
  json::setOptional(Output, "seed_source_dir", Input.SeedSourceDir);
  json::setOptional(Output, "seed_materialization_method",
                    Input.SeedMaterializationMethod);
  json::setOptional(Output, "seed_snapshot_id", Input.SeedSnapshotId);
  Output["regen_seeds"] = Input.RegenSeeds;
  Output["refilter_queries"] = Input.RefilterQueries;
  json::setOptional(Output, "stable_input_dir", Input.StableInputDir);
  if (Input.TranscriptFormatVersion.has_value()) {
    Output["transcript_format_version"] = *Input.TranscriptFormatVersion;
  }
  if (Input.TranscriptMaxResponses.has_value()) {
    Output["transcript_max_responses"] = *Input.TranscriptMaxResponses;
  }
  if (Input.ResponsePreserve.has_value()) {
    Output["response_preserve"] = *Input.ResponsePreserve;
  }
  json::setOptional(Output, "recorded_at", Input.RecordedAt);
  return Output;
}

json::Value toJson(const FailureEvidence &Input) {
  json::Value::Object Output;
  json::setOptional(Output, "kind", Input.Kind);
  json::setOptional(Output, "reason", Input.Reason);
  json::setOptional(Output, "message", Input.Message);
  json::setOptional(Output, "exit_code", Input.ExitCode);
  json::setOptional(Output, "returncode", Input.ReturnCode);
  json::setOptional(Output, "timeout_sec", Input.TimeoutSec);
  json::setOptional(Output, "stage", Input.Stage);
  json::setOptional(Output, "resolver", Input.Resolver);
  json::setOptional(Output, "process_started", Input.ProcessStarted);
  json::setOptional(Output, "artifact_path", Input.ArtifactPath);
  json::setOptional(Output, "stderr_path", Input.StderrPath);
  json::setOptional(Output, "executable_path", Input.ExecutablePath);
  return Output;
}

json::Value toJson(const SampleMeta &Input) {
  const SampleMeta Normalized = applySampleMetaContractDefaults(Input);
  json::Value::Object Output;
  Output["schema_version"] = Normalized.SchemaVersion;
  Output["contract_version"] = Normalized.ContractVersion;
  Output["generated_at"] = Normalized.GeneratedAt;
  Output["sample_id"] = Normalized.SampleId;
  json::setOptional(Output, "queue_event_id", Normalized.QueueEventId);
  json::setOptional(Output, "source_queue_file", Normalized.SourceQueueFile);
  json::setOptional(Output, "source_resolver", Normalized.SourceResolver);
  json::setOptional(Output, "sample_sha1", Normalized.SampleSha1);
  json::setOptional(Output, "sample_size", Normalized.SampleSize);
  json::setOptional(Output, "is_stateful", Normalized.IsStateful);
  json::Value::Array Tags;
  for (const auto &Tag : Normalized.AflTags) {
    Tags.emplace_back(Tag);
  }
  Output["afl_tags"] = Tags;
  Output["first_seen_ts"] = Normalized.FirstSeenTs;
  json::setOptional(Output, "status", Normalized.Status);
  Output["analysis_state"] = toString(Normalized.State);
  json::setOptional(Output, "exclude_reason", Normalized.ExcludeReason);
  Output["aggregation_key"] = toJson(Normalized.Aggregation);
  Output["baseline_compare_key"] = toJson(Normalized.BaselineCompare);
  if (Normalized.Provenance.has_value()) {
    Output["seed_provenance"] = toJson(*Normalized.Provenance);
  }
  if (Normalized.Failure.has_value()) {
    Output["failure"] = toJson(*Normalized.Failure);
  }
  return Output;
}

json::Value toJson(const StateFingerprint &Input) {
  json::Value::Object Output;
  Output["schema_version"] = Input.SchemaVersion;
  Output["generated_at"] = Input.GeneratedAt;
  json::setOptional(Output, "sample_id", Input.SampleId);
  json::setOptional(Output, "bind9.forwarding_path", Input.Bind9ForwardingPath);
  json::setOptional(Output, "bind9.retry_seen", Input.Bind9RetrySeen);
  json::setOptional(Output, "bind9.msg_cache_seen", Input.Bind9MsgCacheSeen);
  json::setOptional(Output, "bind9.rrset_cache_seen", Input.Bind9RrsetCacheSeen);
  json::setOptional(Output, "bind9.negative_cache_seen",
                    Input.Bind9NegativeCacheSeen);
  json::setOptional(Output, "unbound.forwarding_path",
                    Input.UnboundForwardingPath);
  json::setOptional(Output, "unbound.retry_seen", Input.UnboundRetrySeen);
  json::setOptional(Output, "unbound.msg_cache_seen", Input.UnboundMsgCacheSeen);
  json::setOptional(Output, "unbound.rrset_cache_seen",
                    Input.UnboundRrsetCacheSeen);
  json::setOptional(Output, "unbound.negative_cache_seen",
                    Input.UnboundNegativeCacheSeen);
  return Output;
}

json::Value toJson(const FollowDiffWindowSummary &Input) {
  json::Value::Object Output;
  Output["budget_sec"] = Input.BudgetSec;
  Output["deadline_ts"] = Input.DeadlineTs;
  json::setOptional(Output, "queue_tail_id", Input.QueueTailId);
  Output["exit_reason"] = Input.ExitReason;
  Output["exit_code"] = Input.ExitCode;
  Output["completed_count"] = Input.CompletedCount;
  Output["failed_count"] = Input.FailedCount;
  json::setOptional(Output, "last_queue_event_id", Input.LastQueueEventId);
  Output["aggregation_key"] = toJson(Input.Aggregation);
  Output["baseline_compare_key"] = toJson(Input.BaselineCompare);
  if (Input.Provenance.has_value()) {
    Output["seed_provenance"] = toJson(*Input.Provenance);
  }
  return Output;
}

json::Value toJson(const ComparabilityIssue &Input) {
  json::Value::Object Output;
  Output["sample_id"] = Input.SampleId;
  Output["reason"] = Input.Reason;
  json::Value::Array MissingAggregation;
  for (const auto &Field : Input.MissingAggregationKeyFields) {
    MissingAggregation.emplace_back(Field);
  }
  Output["missing_aggregation_key_fields"] = MissingAggregation;
  json::Value::Array MissingBaseline;
  for (const auto &Field : Input.MissingBaselineCompareKeyFields) {
    MissingBaseline.emplace_back(Field);
  }
  Output["missing_baseline_compare_key_fields"] = MissingBaseline;
  json::Value::Array AggregationConflicts;
  for (const auto &Field : Input.AggregationKeyConflictFields) {
    AggregationConflicts.emplace_back(Field);
  }
  Output["aggregation_key_conflict_fields"] = AggregationConflicts;
  json::Value::Array BaselineConflicts;
  for (const auto &Field : Input.BaselineCompareKeyConflictFields) {
    BaselineConflicts.emplace_back(Field);
  }
  Output["baseline_compare_key_conflict_fields"] = BaselineConflicts;
  return Output;
}

json::Value toJson(const RunComparabilityPayload &Input) {
  json::Value::Object Output;
  Output["status"] = Input.Status;
  Output["comparable"] = Input.Comparable;
  Output["aggregation_comparable"] = Input.AggregationComparable;
  Output["baseline_comparable"] = Input.BaselineComparable;
  Output["reason"] = Input.Reason;
  Output["sample_count"] = static_cast<std::int64_t>(Input.SampleCount);
  Output["full_key_sample_count"] =
      static_cast<std::int64_t>(Input.FullKeySampleCount);
  Output["comparable_sample_count"] =
      static_cast<std::int64_t>(Input.ComparableSampleCount);
  Output["non_comparable_sample_count"] =
      static_cast<std::int64_t>(Input.NonComparableSampleCount);

  json::Value::Array SampleIds;
  for (const auto &SampleId : Input.NonComparableSampleIds) {
    SampleIds.emplace_back(SampleId);
  }
  Output["non_comparable_sample_ids"] = SampleIds;

  json::Value::Array AggregationConflicts;
  for (const auto &Field : Input.AggregationKeyConflictFields) {
    AggregationConflicts.emplace_back(Field);
  }
  Output["aggregation_key_conflict_fields"] = AggregationConflicts;

  json::Value::Array BaselineConflicts;
  for (const auto &Field : Input.BaselineCompareKeyConflictFields) {
    BaselineConflicts.emplace_back(Field);
  }
  Output["baseline_compare_key_conflict_fields"] = BaselineConflicts;

  if (Input.Aggregation.has_value()) {
    Output["aggregation_key"] = toJson(*Input.Aggregation);
  } else {
    Output["aggregation_key"] = json::Value();
  }
  if (Input.BaselineCompare.has_value()) {
    Output["baseline_compare_key"] = toJson(*Input.BaselineCompare);
  } else {
    Output["baseline_compare_key"] = json::Value();
  }

  json::Value::Array Issues;
  for (const auto &Issue : Input.Issues) {
    Issues.emplace_back(toJson(Issue));
  }
  Output["issues"] = Issues;
  return Output;
}

} // namespace dnslab
