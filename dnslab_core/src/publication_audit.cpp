#include "dnslab_core/publication_audit.hpp"

#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/matrix_runner.hpp"
#include "dnslab_core/statistics.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dnslab {

namespace {

constexpr int kHardMinimumRuns = 5;
constexpr int kHardMinimumCaseStudies = 2;

const std::vector<std::string> kCanonicalVariantOrder = {
    "full_stack",
    "afl_only",
    "no_mutator",
};

const std::vector<std::string> kLegacyVariantOrder = {
    "full_stack",
    "afl_only",
    "no_mutator",
    "no_cache_delta",
};

const std::array<const char *, 8> kRequiredSeedProvenanceKeys = {
    "cold_start",
    "seed_source_dir",
    "seed_materialization_method",
    "seed_snapshot_id",
    "regen_seeds",
    "refilter_queries",
    "stable_input_dir",
    "recorded_at",
};

const std::array<std::pair<const char *, const char *>, 6> kRequiredArtifacts = {{
    {"campaign_summary", "summary.json"},
    {"oracle_audit", "oracle_audit.tsv"},
    {"oracle_reliability", "oracle_reliability.json"},
    {"failure_taxonomy", "failure_taxonomy.tsv"},
    {"exclusion_summary", "exclusion_summary.tsv"},
    {"cluster", "cluster.tsv"},
}};

const std::array<const char *, 4> kRequiredRegenerationCommands = {
    "triage_rewrite",
    "triage_report",
    "campaign_report",
    "case_study_export",
};

const std::array<const char *, 6> kRequiredClaims = {
    "semantic_diff_count",
    "included_samples",
    "excluded_samples",
    "unknown_samples",
    "repro_rate",
    "cluster_count",
};

const std::array<const char *, 6> kMetricStatSuffixes = {
    "mean",
    "stddev",
    "sample_stddev",
    "standard_error",
    "ci95_lower",
    "ci95_upper",
};

const std::set<std::string> kAggregationKeyFields = {
    "resolver_pair",
    "producer_profile",
    "input_model",
    "source_queue_dir",
    "budget_sec",
    "seed_timeout_sec",
    "variant_name",
    "ablation_status",
    "contract_version",
};

const std::set<std::string> kBaselineCompareKeyFieldsSet = {
    "resolver_pair",
    "producer_profile",
    "input_model",
    "source_queue_dir",
    "budget_sec",
    "seed_timeout_sec",
    "repeat_count",
    "contract_version",
};

const std::array<const char *, 7> kSharedComparabilityFields = {
    "resolver_pair",
    "producer_profile",
    "input_model",
    "source_queue_dir",
    "budget_sec",
    "seed_timeout_sec",
    "contract_version",
};

const std::set<std::string> kAllowedManualTruthStatuses = {
    "confirmed_relevant",
    "false_positive",
    "inconclusive",
};

const std::array<const char *, 3> kRequiredManualTruthFields = {
    "reviewer_primary",
    "judgment",
    "decided_at",
};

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

std::string toLowerAscii(std::string_view Input) {
  std::string Out;
  Out.reserve(Input.size());
  for (const unsigned char Ch : Input) {
    Out.push_back(static_cast<char>(std::tolower(Ch)));
  }
  return Out;
}

std::filesystem::path expandUserHome(const std::filesystem::path &Input) {
  const std::string Raw = Input.string();
  if (Raw == "~" || Raw.rfind("~/", 0) == 0) {
    if (const char *Home = std::getenv("HOME");
        Home != nullptr && *Home != '\0') {
      if (Raw.size() == 1U) {
        return std::filesystem::path(Home);
      }
      return std::filesystem::path(Home) / Raw.substr(2);
    }
  }
  return Input;
}

std::filesystem::path normalizePath(const std::filesystem::path &Input) {
  const auto Expanded = expandUserHome(Input);
  std::error_code Error;
  if (std::filesystem::exists(Expanded, Error)) {
    const auto Canonical = std::filesystem::weakly_canonical(Expanded, Error);
    if (!Error) {
      return Canonical;
    }
  }
  const auto Abs = std::filesystem::absolute(Expanded, Error);
  if (Error) {
    return Expanded.lexically_normal();
  }
  return Abs.lexically_normal();
}

std::filesystem::path resolveAgainst(const std::filesystem::path &Base,
                                     const std::string &RawPath) {
  const std::filesystem::path Candidate = expandUserHome(RawPath);
  if (Candidate.is_absolute()) {
    return normalizePath(Candidate);
  }
  return normalizePath(Base / Candidate);
}

bool isPathWithin(const std::filesystem::path &BaseDir,
                  const std::filesystem::path &Candidate,
                  bool AllowEqual = true) {
  std::error_code BaseErr;
  std::error_code CandErr;
  auto CanonBase = std::filesystem::weakly_canonical(BaseDir, BaseErr);
  auto CanonCand = std::filesystem::weakly_canonical(Candidate, CandErr);
  if (BaseErr) {
    CanonBase = normalizePath(BaseDir);
  }
  if (CandErr) {
    CanonCand = normalizePath(Candidate);
  }
  if (!AllowEqual && CanonBase == CanonCand) {
    return false;
  }
  auto BaseIt = CanonBase.begin();
  auto CandIt = CanonCand.begin();
  for (; BaseIt != CanonBase.end(); ++BaseIt, ++CandIt) {
    if (CandIt == CanonCand.end() || *BaseIt != *CandIt) {
      return false;
    }
  }
  return true;
}

std::string timestampSlugUtcNow() {
  const auto Now = std::chrono::system_clock::now();
  const std::time_t Seconds = std::chrono::system_clock::to_time_t(Now);
  std::tm Utc{};
  gmtime_r(&Seconds, &Utc);
  char Buffer[32] = {};
  std::strftime(Buffer, sizeof(Buffer), "%Y%m%d_%H%M%S", &Utc);
  return std::string(Buffer);
}

std::string formatTwoDigitIndex(int Index) {
  std::ostringstream Stream;
  Stream << "run-" << std::setw(2) << std::setfill('0') << Index;
  return Stream.str();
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
  if (Name == "no_cache_delta") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "0"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  return {};
}

std::map<std::string, std::string>
expectedAblationStatus(const std::map<std::string, std::string> &Env) {
  auto flag = [&](const char *Key) -> std::string {
    const auto It = Env.find(Key);
    return (It != Env.end() && It->second == "1") ? "on" : "off";
  };
  return {
      {"mutator", flag("ENABLE_DST1_MUTATOR")},
      {"cache-delta", flag("ENABLE_CACHE_DELTA")},
      {"triage", flag("ENABLE_TRIAGE")},
      {"symcc", flag("ENABLE_SYMCC")},
  };
}

bool isNumericClose(double A, double B, double RelTol = 1e-9,
                    double AbsTol = 1e-6) {
  if (!std::isfinite(A) || !std::isfinite(B)) {
    return false;
  }
  const double Diff = std::fabs(A - B);
  const double Scale = std::max(std::fabs(A), std::fabs(B));
  return Diff <= std::max(RelTol * Scale, AbsTol);
}

bool jsonEqualStrict(const json::Value &A, const json::Value &B) {
  if (std::holds_alternative<std::nullptr_t>(A.storage()) ||
      std::holds_alternative<std::nullptr_t>(B.storage())) {
    return std::holds_alternative<std::nullptr_t>(A.storage()) &&
           std::holds_alternative<std::nullptr_t>(B.storage());
  }
  if (std::holds_alternative<bool>(A.storage()) ||
      std::holds_alternative<bool>(B.storage())) {
    if (!std::holds_alternative<bool>(A.storage()) ||
        !std::holds_alternative<bool>(B.storage())) {
      return false;
    }
    return std::get<bool>(A.storage()) == std::get<bool>(B.storage());
  }
  const auto IntA = json::getStrictInt64(&A);
  const auto IntB = json::getStrictInt64(&B);
  const auto DblA = json::getStrictDouble(&A);
  const auto DblB = json::getStrictDouble(&B);
  if (DblA.has_value() || DblB.has_value()) {
    if (!DblA.has_value() || !DblB.has_value()) {
      return false;
    }
    if (IntA.has_value() && IntB.has_value()) {
      return *IntA == *IntB;
    }
    return isNumericClose(*DblA, *DblB, 1e-12, 1e-12);
  }
  if (A.storage().index() != B.storage().index()) {
    return false;
  }
  if (const auto *StrA = std::get_if<std::string>(&A.storage())) {
    return *StrA == std::get<std::string>(B.storage());
  }
  if (const auto *ArrA = std::get_if<json::Value::Array>(&A.storage())) {
    const auto &ArrB = std::get<json::Value::Array>(B.storage());
    if (ArrA->size() != ArrB.size()) {
      return false;
    }
    for (size_t Idx = 0; Idx < ArrA->size(); ++Idx) {
      if (!jsonEqualStrict((*ArrA)[Idx], ArrB[Idx])) {
        return false;
      }
    }
    return true;
  }
  if (const auto *ObjA = std::get_if<json::Value::Object>(&A.storage())) {
    const auto &ObjB = std::get<json::Value::Object>(B.storage());
    if (ObjA->size() != ObjB.size()) {
      return false;
    }
    for (const auto &[Key, ValA] : *ObjA) {
      const auto It = ObjB.find(Key);
      if (It == ObjB.end() || !jsonEqualStrict(ValA, It->second)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

const json::Value *lookupDottedField(const json::Value::Object &Root,
                                     std::string_view FieldPath) {
  if (FieldPath.empty()) {
    return nullptr;
  }
  const json::Value::Object *Current = &Root;
  size_t Start = 0;
  while (Start <= FieldPath.size()) {
    const size_t Dot = FieldPath.find('.', Start);
    const std::string_view Part =
        Dot == std::string_view::npos ? FieldPath.substr(Start)
                                      : FieldPath.substr(Start, Dot - Start);
    if (Part.empty()) {
      return nullptr;
    }
    const auto *Found = json::findField(*Current, Part);
    if (Found == nullptr) {
      return nullptr;
    }
    if (Dot == std::string_view::npos) {
      return Found;
    }
    Current = std::get_if<json::Value::Object>(&Found->storage());
    if (Current == nullptr) {
      return nullptr;
    }
    Start = Dot + 1U;
  }
  return nullptr;
}

std::optional<double> parseStrictTsvFloat(std::string_view Raw) {
  if (Raw.empty()) {
    return std::nullopt;
  }
  for (const unsigned char Ch : Raw) {
    if (std::isspace(Ch)) {
      return std::nullopt;
    }
  }
  const std::string Lower = toLowerAscii(Raw);
  if (Lower == "na" || Lower == "nan" || Lower == "+nan" || Lower == "-nan" ||
      Lower == "inf" || Lower == "+inf" || Lower == "-inf" ||
      Lower == "infinity" || Lower == "+infinity" || Lower == "-infinity") {
    return std::nullopt;
  }
  const std::string Text(Raw);
  char *EndPtr = nullptr;
  const double Value = std::strtod(Text.c_str(), &EndPtr);
  if (EndPtr != Text.c_str() + Text.size() || !std::isfinite(Value)) {
    return std::nullopt;
  }
  return Value;
}

std::optional<int> parseStrictPositiveIntText(std::string_view Raw) {
  if (Raw.empty()) {
    return std::nullopt;
  }
  for (const unsigned char Ch : Raw) {
    if (Ch < '0' || Ch > '9') {
      return std::nullopt;
    }
  }
  char *EndPtr = nullptr;
  const long long Parsed = std::strtoll(std::string(Raw).c_str(), &EndPtr, 10);
  if (EndPtr == nullptr || *EndPtr != '\0' || Parsed <= 0 ||
      Parsed > 2147483647LL) {
    return std::nullopt;
  }
  return static_cast<int>(Parsed);
}

void pushIssue(std::vector<PublicationAuditIssue> &Issues,
               const std::filesystem::path &MatrixRoot, std::string Code,
               std::string Scope, const std::filesystem::path &Path,
               std::string Detail) {
  PublicationAuditIssue Issue;
  Issue.Severity = "error";
  Issue.Code = std::move(Code);
  Issue.MatrixRoot = MatrixRoot.string();
  Issue.Scope = std::move(Scope);
  Issue.Path = Path.string();
  Issue.Detail = std::move(Detail);
  Issues.push_back(std::move(Issue));
}

bool envMatchesExpected(const json::Value::Object &Obj,
                        const std::map<std::string, std::string> &Expected) {
  if (Obj.size() != Expected.size()) {
    return false;
  }
  for (const auto &[Key, ExpectedVal] : Expected) {
    const auto It = Obj.find(Key);
    if (It == Obj.end()) {
      return false;
    }
    const auto *Text = std::get_if<std::string>(&It->second.storage());
    if (Text == nullptr || *Text != ExpectedVal) {
      return false;
    }
  }
  return true;
}

bool jsonKeysMatchSet(const json::Value::Object &Obj,
                      const std::set<std::string> &ExpectedKeys) {
  if (Obj.size() != ExpectedKeys.size()) {
    return false;
  }
  for (const auto &Key : ExpectedKeys) {
    if (Obj.find(Key) == Obj.end()) {
      return false;
    }
  }
  return true;
}

std::optional<std::int64_t> parseManifestRandomSeed(const json::Value *Val,
                                                    bool &OutMissingOrNull) {
  OutMissingOrNull = false;
  if (Val == nullptr || std::holds_alternative<std::nullptr_t>(Val->storage())) {
    OutMissingOrNull = true;
    return std::nullopt;
  }
  if (const auto *Str = std::get_if<std::string>(&Val->storage())) {
    if (Str->empty()) {
      OutMissingOrNull = true;
      return std::nullopt;
    }
    return parseStrictProducerRandomSeed(*Str);
  }
  if (const auto IntVal = json::getStrictInt64(Val); IntVal.has_value()) {
    if (*IntVal >= 0) {
      return *IntVal;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

void auditQueueSnapshotEvidence(const json::Value::Object &ManifestObj,
                                const std::filesystem::path &ExpectedRunDir,
                                const std::filesystem::path &ManifestPath,
                                const std::filesystem::path &MatrixRoot,
                                const std::string &Scope,
                                std::vector<PublicationAuditIssue> &Issues) {
  const auto *SnapshotVal = json::findField(ManifestObj, "queue_snapshot");
  const auto *SnapshotObj =
      SnapshotVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&SnapshotVal->storage());
  if (SnapshotObj == nullptr) {
    pushIssue(Issues, MatrixRoot, "missing_queue_snapshot_evidence", Scope,
              ManifestPath, "producer_execution_manifest 缺少 queue_snapshot");
    return;
  }

  if (!json::getNonEmptyString(json::findField(*SnapshotObj, "snapshot_id"))
           .has_value()) {
    pushIssue(Issues, MatrixRoot, "missing_queue_snapshot_id", Scope,
              ManifestPath, "queue_snapshot 缺少 snapshot_id");
  }

  const auto SnapshotPathOpt =
      json::getNonEmptyString(json::findField(*SnapshotObj, "path"));
  if (!SnapshotPathOpt.has_value()) {
    pushIssue(Issues, MatrixRoot, "missing_queue_snapshot_directory", Scope,
              ExpectedRunDir, "queue_snapshot.path 缺失");
    return;
  }
  const std::filesystem::path CandidateRaw =
      expandUserHome(*SnapshotPathOpt);
  std::filesystem::path UnresolvedSnapshot =
      CandidateRaw.is_absolute() ? CandidateRaw.lexically_normal()
                                 : (ExpectedRunDir / CandidateRaw).lexically_normal();
  if (UnresolvedSnapshot.filename().empty() &&
      UnresolvedSnapshot.has_parent_path()) {
    UnresolvedSnapshot = UnresolvedSnapshot.parent_path();
  }

  std::error_code ExistsErr;
  const auto SnapshotSym =
      std::filesystem::symlink_status(UnresolvedSnapshot, ExistsErr);
  if (ExistsErr || SnapshotSym.type() == std::filesystem::file_type::not_found) {
    pushIssue(Issues, MatrixRoot, "missing_queue_snapshot_directory", Scope,
              UnresolvedSnapshot, "queue_snapshot 目录不存在");
    return;
  }

  if (!isPathWithin(ExpectedRunDir, UnresolvedSnapshot, true)) {
    pushIssue(Issues, MatrixRoot, "queue_snapshot_path_escape", Scope,
              UnresolvedSnapshot,
              "queue_snapshot 路径超出 run 目录: " + UnresolvedSnapshot.string());
    return;
  }

  if (std::filesystem::is_symlink(SnapshotSym)) {
    pushIssue(Issues, MatrixRoot, "invalid_queue_snapshot_directory", Scope,
              UnresolvedSnapshot,
              "queue_snapshot 根目录不允许为符号链接: " +
                  UnresolvedSnapshot.string());
    return;
  }
  if (!std::filesystem::is_directory(UnresolvedSnapshot, ExistsErr)) {
    pushIssue(Issues, MatrixRoot, "missing_queue_snapshot_directory", Scope,
              UnresolvedSnapshot, "queue_snapshot 不是目录");
    return;
  }

  const auto Algorithm =
      json::getNonEmptyString(json::findField(*SnapshotObj, "algorithm"));
  if (!Algorithm.has_value() || *Algorithm != kQueueSnapshotDigestAlgorithm) {
    pushIssue(Issues, MatrixRoot, "invalid_queue_snapshot_algorithm", Scope,
              ManifestPath,
              "queue_snapshot.algorithm 必须等于 " +
                  std::string(kQueueSnapshotDigestAlgorithm));
    return;
  }

  QueueSnapshotDigestResult ActualDigest;
  try {
    ActualDigest = computeQueueSnapshotDigestV2(UnresolvedSnapshot);
  } catch (const std::exception &Err) {
    pushIssue(Issues, MatrixRoot, "invalid_queue_snapshot_directory", Scope,
              UnresolvedSnapshot, Err.what());
    return;
  }

  if (ActualDigest.FileCount < 1) {
    pushIssue(Issues, MatrixRoot, "empty_queue_snapshot", Scope,
              UnresolvedSnapshot, "queue_snapshot 不包含任何有效样本文件");
    return;
  }

  const auto DeclaredSha =
      json::getNonEmptyString(json::findField(*SnapshotObj, "sha256"));
  const auto DeclaredCount =
      json::getStrictInt64(json::findField(*SnapshotObj, "file_count"));
  const auto DeclaredSize =
      json::getStrictInt64(json::findField(*SnapshotObj, "size_bytes"));
  if (!DeclaredSha.has_value() || *DeclaredSha != ActualDigest.SnapshotId ||
      !DeclaredCount.has_value() || *DeclaredCount != ActualDigest.FileCount ||
      !DeclaredSize.has_value() || *DeclaredSize != ActualDigest.SizeBytes) {
    pushIssue(Issues, MatrixRoot, "queue_snapshot_integrity_mismatch", Scope,
              ManifestPath,
              "queue_snapshot 文件计数/字节数/SHA-256 与实际队列内容不一致");
  }
}

struct ExpectedMatrixSemantics {
  std::string ResolverPair;
  std::string ProducerProfile;
  std::string InputModel;
  std::filesystem::path SourceQueueDir;
  double BudgetSec = 0.0;
  double SeedTimeoutSec = 0.0;
  int RepeatCount = 0;
  std::int64_t ContractVersion = 1;
};

void auditComparabilityKeyPair(
    const json::Value::Object &CompContainer,
    const ExpectedMatrixSemantics &Expected, const std::string &VariantName,
    const std::map<std::string, std::string> &ExpectedEnv,
    const std::filesystem::path &MatrixRoot, const std::string &Scope,
    const std::filesystem::path &Path,
    std::vector<PublicationAuditIssue> &Issues) {
  const auto *AggVal = json::findField(CompContainer, "aggregation_key");
  const auto *BaseVal = json::findField(CompContainer, "baseline_compare_key");
  const auto *AggObj =
      AggVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&AggVal->storage());
  const auto *BaseObj =
      BaseVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&BaseVal->storage());
  if (AggObj == nullptr || BaseObj == nullptr) {
    pushIssue(Issues, MatrixRoot, "invalid_comparability_key", Scope, Path,
              "aggregation_key 或 baseline_compare_key 缺失或不是对象");
    return;
  }

  if (!jsonKeysMatchSet(*AggObj, kAggregationKeyFields) ||
      !jsonKeysMatchSet(*BaseObj, kBaselineCompareKeyFieldsSet)) {
    pushIssue(Issues, MatrixRoot, "invalid_comparability_key_fields", Scope,
              Path, "comparability key 字段集合与契约不一致");
    return;
  }

  auto validateDomain = [&](const json::Value::Object &KeyObj,
                            bool IsAgg) -> bool {
    const auto Rp =
        json::getNonEmptyString(json::findField(KeyObj, "resolver_pair"));
    const auto Pp =
        json::getNonEmptyString(json::findField(KeyObj, "producer_profile"));
    const auto Im =
        json::getNonEmptyString(json::findField(KeyObj, "input_model"));
    const auto Sqd =
        json::getNonEmptyString(json::findField(KeyObj, "source_queue_dir"));
    const auto Budget = json::getStrictDouble(json::findField(KeyObj, "budget_sec"));
    const auto Timeout =
        json::getStrictDouble(json::findField(KeyObj, "seed_timeout_sec"));
    const auto Cv =
        json::getStrictInt64(json::findField(KeyObj, "contract_version"));
    if (!Rp.has_value() || !Pp.has_value() || !Im.has_value() ||
        !Sqd.has_value() || !Budget.has_value() || *Budget <= 0.0 ||
        !Timeout.has_value() || *Timeout <= 0.0 || !Cv.has_value()) {
      return false;
    }
    if (IsAgg) {
      const auto Vn =
          json::getNonEmptyString(json::findField(KeyObj, "variant_name"));
      const auto *AbVal = json::findField(KeyObj, "ablation_status");
      const auto *AbObj =
          AbVal == nullptr
              ? nullptr
              : std::get_if<json::Value::Object>(&AbVal->storage());
      if (!Vn.has_value() || AbObj == nullptr || AbObj->size() != 4U) {
        return false;
      }
      for (const char *Key : {"mutator", "cache-delta", "triage", "symcc"}) {
        const auto Val =
            json::getNonEmptyString(json::findField(*AbObj, Key));
        if (!Val.has_value() || (*Val != "on" && *Val != "off")) {
          return false;
        }
      }
    } else {
      const auto Rc =
          json::getStrictInt64(json::findField(KeyObj, "repeat_count"));
      if (!Rc.has_value() || *Rc <= 0) {
        return false;
      }
    }
    return true;
  };

  if (!validateDomain(*AggObj, true) || !validateDomain(*BaseObj, false)) {
    pushIssue(Issues, MatrixRoot, "invalid_comparability_key_value", Scope,
              Path, "comparability key 包含空值或非法值域");
    return;
  }

  bool SharedPairMatch = true;
  for (const char *Field : kSharedComparabilityFields) {
    const auto *A = json::findField(*AggObj, Field);
    const auto *B = json::findField(*BaseObj, Field);
    if (A == nullptr || B == nullptr) {
      SharedPairMatch = false;
      break;
    }
    if (std::string_view(Field) == "source_queue_dir") {
      const auto AStr = json::getNonEmptyString(A);
      const auto BStr = json::getNonEmptyString(B);
      if (!AStr.has_value() || !BStr.has_value() ||
          resolveAgainst(MatrixRoot, *AStr) !=
              resolveAgainst(MatrixRoot, *BStr)) {
        SharedPairMatch = false;
        break;
      }
    } else if (!jsonEqualStrict(*A, *B)) {
      SharedPairMatch = false;
      break;
    }
  }
  if (!SharedPairMatch) {
    pushIssue(Issues, MatrixRoot, "comparability_key_pair_mismatch", Scope,
              Path, "aggregation_key 与 baseline_compare_key 共享字段不一致");
  }

  bool ContractMatch = true;
  if (*json::getNonEmptyString(json::findField(*AggObj, "producer_profile")) !=
          "poison-stateful" ||
      *json::getNonEmptyString(json::findField(*AggObj, "input_model")) !=
          "DST1 transcript" ||
      *json::getStrictInt64(json::findField(*AggObj, "contract_version")) != 1 ||
      *json::getNonEmptyString(json::findField(*AggObj, "variant_name")) !=
          VariantName) {
    ContractMatch = false;
  }
  if (*json::getNonEmptyString(json::findField(*BaseObj, "producer_profile")) !=
          "poison-stateful" ||
      *json::getNonEmptyString(json::findField(*BaseObj, "input_model")) !=
          "DST1 transcript" ||
      *json::getStrictInt64(json::findField(*BaseObj, "contract_version")) !=
          1) {
    ContractMatch = false;
  }
  if (!Expected.ResolverPair.empty()) {
    if (*json::getNonEmptyString(json::findField(*AggObj, "resolver_pair")) !=
            Expected.ResolverPair ||
        *json::getNonEmptyString(json::findField(*BaseObj, "resolver_pair")) !=
            Expected.ResolverPair) {
      ContractMatch = false;
    }
  }
  if (!Expected.SourceQueueDir.empty()) {
    if (resolveAgainst(MatrixRoot, *json::getNonEmptyString(json::findField(
                                       *AggObj, "source_queue_dir"))) !=
            Expected.SourceQueueDir ||
        resolveAgainst(MatrixRoot, *json::getNonEmptyString(json::findField(
                                       *BaseObj, "source_queue_dir"))) !=
            Expected.SourceQueueDir) {
      ContractMatch = false;
    }
  }
  if (Expected.BudgetSec > 0.0) {
    if (!isNumericClose(
            *json::getStrictDouble(json::findField(*AggObj, "budget_sec")),
            Expected.BudgetSec, 1e-12, 1e-12) ||
        !isNumericClose(
            *json::getStrictDouble(json::findField(*BaseObj, "budget_sec")),
            Expected.BudgetSec, 1e-12, 1e-12)) {
      ContractMatch = false;
    }
  }
  if (Expected.SeedTimeoutSec > 0.0) {
    if (!isNumericClose(
            *json::getStrictDouble(
                json::findField(*AggObj, "seed_timeout_sec")),
            Expected.SeedTimeoutSec, 1e-12, 1e-12) ||
        !isNumericClose(
            *json::getStrictDouble(
                json::findField(*BaseObj, "seed_timeout_sec")),
            Expected.SeedTimeoutSec, 1e-12, 1e-12)) {
      ContractMatch = false;
    }
  }
  if (Expected.RepeatCount > 0 &&
      *json::getStrictInt64(json::findField(*BaseObj, "repeat_count")) !=
          Expected.RepeatCount) {
    ContractMatch = false;
  }
  const auto ExpectedAb = expectedAblationStatus(ExpectedEnv);
  if (!envMatchesExpected(
          std::get<json::Value::Object>(AggObj->at("ablation_status").storage()),
          ExpectedAb)) {
    ContractMatch = false;
  }

  if (!ContractMatch) {
    pushIssue(Issues, MatrixRoot, "comparability_key_value_mismatch", Scope,
              Path, "comparability key 与 matrix 固定语义不一致");
  }
}

void auditArtifactReference(const json::Value::Object &BundleObj,
                            const char *Key, const char *ExpectedRelPath,
                            bool ExpectedOptional,
                            const std::filesystem::path &ReportDir,
                            const std::filesystem::path &BundlePath,
                            const std::filesystem::path &MatrixRoot,
                            const std::string &Scope,
                            std::vector<PublicationAuditIssue> &Issues) {
  const auto *RefVal = json::findField(BundleObj, Key);
  const auto *RefObj =
      RefVal == nullptr ? nullptr
                        : std::get_if<json::Value::Object>(&RefVal->storage());
  if (RefObj == nullptr) {
    pushIssue(Issues, MatrixRoot, "missing_artifact_reference", Scope,
              BundlePath, std::string("evidence_bundle 缺少工件引用: ") + Key);
    return;
  }

  const std::filesystem::path ExpectedPath =
      normalizePath(ReportDir / ExpectedRelPath);
  const auto PathStr =
      json::getNonEmptyString(json::findField(*RefObj, "path"));
  if (!PathStr.has_value() ||
      resolveAgainst(ReportDir, *PathStr) != ExpectedPath) {
    pushIssue(Issues, MatrixRoot, "artifact_path_mismatch", Scope, BundlePath,
              std::string("工件路径与预期不一致: ") + Key);
    return;
  }

  const bool FileExists = std::filesystem::is_regular_file(ExpectedPath);
  const auto ExistsFlag = json::getStrictBool(json::findField(*RefObj, "exists"));
  const auto OptionalFlag =
      json::getStrictBool(json::findField(*RefObj, "optional"));
  if (!OptionalFlag.has_value() || *OptionalFlag != ExpectedOptional) {
    pushIssue(Issues, MatrixRoot, "invalid_optional_artifact", Scope,
              ExpectedPath, std::string("工件 optional 标记不一致: ") + Key);
  }

  if (ExpectedOptional && !FileExists) {
    if (!ExistsFlag.has_value() || *ExistsFlag != false) {
      pushIssue(Issues, MatrixRoot, "artifact_exists_flag_mismatch", Scope,
                ExpectedPath, std::string("可选缺失工件 exists 应为 false: ") + Key);
    }
    const auto *SizeVal = json::findField(*RefObj, "size_bytes");
    const auto *ShaVal = json::findField(*RefObj, "sha256");
    if (SizeVal == nullptr ||
        !std::holds_alternative<std::nullptr_t>(SizeVal->storage()) ||
        ShaVal == nullptr ||
        !std::holds_alternative<std::nullptr_t>(ShaVal->storage())) {
      pushIssue(Issues, MatrixRoot, "invalid_missing_artifact_integrity", Scope,
                ExpectedPath,
                std::string("可选缺失工件 size_bytes/sha256 应为 null: ") + Key);
    }
    return;
  }

  if (!ExpectedOptional && !FileExists) {
    pushIssue(Issues, MatrixRoot, "missing_artifact_file", Scope, ExpectedPath,
              std::string("缺少必需工件文件: ") + Key);
    return;
  }

  if (!ExistsFlag.has_value() || *ExistsFlag != true) {
    pushIssue(Issues, MatrixRoot, "artifact_exists_flag_mismatch", Scope,
              ExpectedPath, std::string("已存在工件 exists 应为 true: ") + Key);
  }

  const auto Actual = computeFileIntegrity(ExpectedPath);
  const auto DeclaredSize =
      json::getStrictInt64(json::findField(*RefObj, "size_bytes"));
  const auto DeclaredSha =
      json::getNonEmptyString(json::findField(*RefObj, "sha256"));
  if (!DeclaredSize.has_value() || !Actual.SizeBytes.has_value() ||
      *DeclaredSize != *Actual.SizeBytes) {
    pushIssue(Issues, MatrixRoot, "artifact_size_mismatch", Scope, ExpectedPath,
              std::string("工件字节大小与摘要不一致: ") + Key);
  }
  if (!DeclaredSha.has_value() || !Actual.Sha256.has_value() ||
      *DeclaredSha != *Actual.Sha256) {
    pushIssue(Issues, MatrixRoot, "artifact_sha256_mismatch", Scope,
              ExpectedPath, std::string("工件 SHA-256 与实际内容不一致: ") + Key);
  }
}

bool auditCaseStudyPayload(const std::filesystem::path &CaseStudyPath,
                           const std::string &ExpectedSampleId,
                           const std::string &ExpectedOutcome,
                           const std::string &ExpectedReason,
                           const std::filesystem::path &MatrixRoot,
                           const std::string &Scope,
                           std::vector<PublicationAuditIssue> &Issues) {
  static const std::regex kPlaceholderReviewerRegex(
      "^(review|adjudicator|reviewer|judge|annotator)[0-9]*$",
      std::regex::ECMAScript | std::regex::icase);

  const size_t IssuesBefore = Issues.size();
  json::Value::Object CaseObj;
  try {
    CaseObj = json::loadRequiredJsonObject(CaseStudyPath);
  } catch (const std::exception &Err) {
    pushIssue(Issues, MatrixRoot, "invalid_case_study_payload", Scope,
              CaseStudyPath, Err.what());
    return false;
  }

  if (json::getNonEmptyString(json::findField(CaseObj, "sample_id")) !=
      ExpectedSampleId) {
    pushIssue(Issues, MatrixRoot, "case_study_identity_mismatch", Scope,
              CaseStudyPath, "case study sample_id 与 index.tsv 不一致");
  }
  if (json::getNonEmptyString(json::findField(CaseObj, "selection_reason")) !=
      ExpectedReason) {
    pushIssue(Issues, MatrixRoot, "case_study_selection_mismatch", Scope,
              CaseStudyPath, "case study selection_reason 与 index.tsv 不一致");
  }
  const auto *AutoVal = json::findField(CaseObj, "automated_summary");
  const auto *AutoObj =
      AutoVal == nullptr ? nullptr
                         : std::get_if<json::Value::Object>(&AutoVal->storage());
  if (AutoObj == nullptr ||
      json::getNonEmptyString(json::findField(*AutoObj, "semantic_outcome")) !=
          ExpectedOutcome) {
    pushIssue(Issues, MatrixRoot, "case_study_outcome_mismatch", Scope,
              CaseStudyPath,
              "case study automated_summary.semantic_outcome 与 index.tsv 不一致");
  }
  if (!json::getNonEmptyString(json::findField(CaseObj, "replay_command"))
           .has_value()) {
    pushIssue(Issues, MatrixRoot, "missing_case_study_replay_command", Scope,
              CaseStudyPath, "case study 缺少 replay_command");
  }

  // raw_evidence checks
  const auto *RawVal = json::findField(CaseObj, "raw_evidence");
  const auto *RawObj =
      RawVal == nullptr ? nullptr
                        : std::get_if<json::Value::Object>(&RawVal->storage());
  std::string Primary = "bind9";
  std::string Secondary = "secondary";
  const json::Value::Object *PathsObj = nullptr;
  if (RawObj == nullptr) {
    pushIssue(Issues, MatrixRoot, "incomplete_case_study_raw_evidence", Scope,
              CaseStudyPath, "case study 缺少 raw_evidence");
  } else {
    const auto *CtxVal = json::findField(*RawObj, "resolver_context");
    const auto *CtxObj =
        CtxVal == nullptr ? nullptr
                          : std::get_if<json::Value::Object>(&CtxVal->storage());
    const auto *PathsVal = json::findField(*RawObj, "paths");
    PathsObj =
        PathsVal == nullptr
            ? nullptr
            : std::get_if<json::Value::Object>(&PathsVal->storage());
    const auto P =
        CtxObj == nullptr
            ? std::nullopt
            : json::getNonEmptyString(json::findField(*CtxObj, "primary"));
    const auto S =
        CtxObj == nullptr
            ? std::nullopt
            : json::getNonEmptyString(json::findField(*CtxObj, "secondary"));
    if (!P.has_value() || !S.has_value() || *P == *S || PathsObj == nullptr) {
      pushIssue(Issues, MatrixRoot, "incomplete_case_study_raw_evidence", Scope,
                CaseStudyPath,
                "case study raw_evidence 缺少有效 resolver_context 或 paths");
      if (P.has_value()) Primary = *P;
      if (S.has_value()) Secondary = *S;
    } else {
      Primary = *P;
      Secondary = *S;
    }
  }

  const std::vector<std::string> RequiredPathKeys = {
      "sample_bin_path",
      "oracle_path",
      Primary + "_stderr_path",
      Secondary + "_stderr_path",
      Primary + "_before_cache_path",
      Primary + "_after_cache_path",
      Secondary + "_before_cache_path",
      Secondary + "_after_cache_path",
  };
  const auto BaseDir = CaseStudyPath.parent_path();
  std::map<std::string, std::filesystem::path> ResolvedArtifactPaths;
  if (PathsObj != nullptr) {
    for (const auto &Key : RequiredPathKeys) {
      const auto StrOpt =
          json::getNonEmptyString(json::findField(*PathsObj, Key));
      if (!StrOpt.has_value()) {
        pushIssue(Issues, MatrixRoot, "missing_case_study_artifact", Scope,
                  CaseStudyPath, "case study 缺少原始工件路径字段: " + Key);
        continue;
      }
      const auto Resolved = resolveAgainst(BaseDir, *StrOpt);
      if (!std::filesystem::is_regular_file(Resolved)) {
        pushIssue(Issues, MatrixRoot, "missing_case_study_artifact", Scope,
                  Resolved, "case study 原始工件文件不存在: " + Key);
        continue;
      }
      ResolvedArtifactPaths[Key] = Resolved;
    }
  }

  if (const auto ItBin = ResolvedArtifactPaths.find("sample_bin_path");
      ItBin != ResolvedArtifactPaths.end()) {
    std::error_code SizeErr;
    const auto Size = std::filesystem::file_size(ItBin->second, SizeErr);
    if (SizeErr || Size < 1U) {
      pushIssue(Issues, MatrixRoot, "empty_case_study_transcript", Scope,
                ItBin->second, "case study sample.bin 为空");
    }
    const auto RawSampleDir = normalizePath(ItBin->second.parent_path());
    for (const auto &[Key, ArtPath] : ResolvedArtifactPaths) {
      if (!isPathWithin(RawSampleDir, ArtPath, true)) {
        pushIssue(Issues, MatrixRoot, "case_study_artifact_path_escape", Scope,
                  ArtPath, "case study 工件越界到样本目录之外: " + Key);
      }
    }
  }

  if (const auto ItOracle = ResolvedArtifactPaths.find("oracle_path");
      ItOracle != ResolvedArtifactPaths.end() && RawObj != nullptr) {
    bool OracleValid = true;
    try {
      const auto DiskOracle = json::loadRequiredJsonObject(ItOracle->second);
      const auto *EmbeddedVal = json::findField(*RawObj, "oracle");
      const auto *EmbeddedObj =
          EmbeddedVal == nullptr
              ? nullptr
              : std::get_if<json::Value::Object>(&EmbeddedVal->storage());
      if (DiskOracle.empty() || EmbeddedObj == nullptr ||
          !jsonEqualStrict(json::Value(DiskOracle), json::Value(*EmbeddedObj))) {
        OracleValid = false;
      }
    } catch (const std::exception &) {
      OracleValid = false;
    }
    if (!OracleValid) {
      pushIssue(Issues, MatrixRoot, "invalid_case_study_oracle", Scope,
                ItOracle->second,
                "case study oracle.json 无效或与 raw_evidence.oracle 不一致");
    }
  }

  if (RawObj != nullptr) {
    const auto *StderrVal = json::findField(*RawObj, "stderr");
    const auto *StderrObj =
        StderrVal == nullptr
            ? nullptr
            : std::get_if<json::Value::Object>(&StderrVal->storage());
    for (const auto &ResName : {Primary, Secondary}) {
      const auto PathIt = ResolvedArtifactPaths.find(ResName + "_stderr_path");
      const auto *ResStderrVal =
          StderrObj == nullptr ? nullptr
                               : json::findField(*StderrObj, ResName);
      const auto *ResStderrObj =
          ResStderrVal == nullptr
              ? nullptr
              : std::get_if<json::Value::Object>(&ResStderrVal->storage());
      bool LogOk = (ResStderrObj != nullptr);
      if (LogOk) {
        const auto Exists =
            json::getStrictBool(json::findField(*ResStderrObj, "exists"));
        const auto PathStr =
            json::getNonEmptyString(json::findField(*ResStderrObj, "path"));
        if (!Exists.has_value() || !*Exists || !PathStr.has_value() ||
            PathIt == ResolvedArtifactPaths.end() ||
            resolveAgainst(BaseDir, *PathStr) != PathIt->second) {
          LogOk = false;
        }
      }
      if (!LogOk) {
        pushIssue(Issues, MatrixRoot, "invalid_case_study_log_evidence", Scope,
                  CaseStudyPath,
                  "case study stderr 日志证据缺失或路径不一致: " + ResName);
      }
    }
  }

  if (ResolvedArtifactPaths.size() == RequiredPathKeys.size()) {
    std::set<std::filesystem::path> UniquePaths;
    for (const auto &[Key, P] : ResolvedArtifactPaths) {
      UniquePaths.insert(P);
    }
    if (UniquePaths.size() != RequiredPathKeys.size()) {
      pushIssue(Issues, MatrixRoot, "duplicate_case_study_artifact_path", Scope,
                CaseStudyPath, "case study 存在重复指向同一文件的工件路径");
    }
  }

  // Single-reviewer manual_truth adjudication
  const auto *TruthVal = json::findField(CaseObj, "manual_truth");
  const auto *TruthObj =
      TruthVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&TruthVal->storage());
  bool TruthFieldsOk = (TruthObj != nullptr);
  if (TruthObj != nullptr) {
    const auto Status =
        json::getNonEmptyString(json::findField(*TruthObj, "status"));
    if (!Status.has_value() ||
        kAllowedManualTruthStatuses.find(trimCopy(*Status)) ==
            kAllowedManualTruthStatuses.end()) {
      TruthFieldsOk = false;
    }
    for (const char *ReqField : kRequiredManualTruthFields) {
      if (!json::getNonEmptyString(json::findField(*TruthObj, ReqField))
               .has_value()) {
        TruthFieldsOk = false;
      }
    }
  }
  if (!TruthFieldsOk) {
    pushIssue(Issues, MatrixRoot, "unadjudicated_case_study", Scope,
              CaseStudyPath,
              "case study manual_truth 未完成单审人裁定（status/reviewer_primary/judgment/decided_at）");
  } else {
    for (const char *ReviewerField :
         {"reviewer_primary", "reviewer_secondary", "adjudicator"}) {
      const auto Reviewer =
          json::getNonEmptyString(json::findField(*TruthObj, ReviewerField));
      if (Reviewer.has_value() &&
          std::regex_match(trimCopy(*Reviewer), kPlaceholderReviewerRegex)) {
        pushIssue(Issues, MatrixRoot, "placeholder_case_study_reviewer", Scope,
                  CaseStudyPath,
                  std::string("case study 包含占位评审人标识 (") +
                      ReviewerField + "=" + trimCopy(*Reviewer) + ")");
      }
    }
  }

  return Issues.size() == IssuesBefore;
}

void writeAuditMarkdown(const std::filesystem::path &OutputPath,
                        const PublicationAuditReport &Report) {
  std::ostringstream Md;
  Md << "# 论文发表证据就绪审计报告\n\n";
  Md << "- generated_at: `" << Report.GeneratedAt << "`\n";
  Md << "- status: `" << Report.Status << "`\n";
  Md << "- minimum_runs: `" << Report.MinimumRuns << "`\n";
  Md << "- minimum_case_studies: `" << Report.MinimumCaseStudies << "`\n";
  Md << "- matrix_count: `" << Report.MatrixCount << "`\n";
  Md << "- ready_matrix_count: `" << Report.ReadyMatrixCount << "`\n";
  Md << "- issue_count: `" << Report.IssueCount << "`\n\n";
  Md << "## 矩阵摘要\n\n";
  Md << "| matrix_root | status | variant_count | run_count | case_study_count | issue_count |\n";
  Md << "| --- | --- | ---: | ---: | ---: | ---: |\n";
  for (const auto &M : Report.Matrices) {
    Md << "| `" << M.MatrixRoot << "` | `" << M.Status << "` | "
       << M.VariantCount << " | " << M.RunCount << " | " << M.CaseStudyCount
       << " | " << M.Issues.size() << " |\n";
  }
  Md << "\n## 问题明细\n\n";
  bool AnyIssues = false;
  for (const auto &M : Report.Matrices) {
    for (const auto &Issue : M.Issues) {
      if (!AnyIssues) {
        Md << "| severity | code | scope | path | detail |\n";
        Md << "| --- | --- | --- | --- | --- |\n";
        AnyIssues = true;
      }
      Md << "| " << Issue.Severity << " | `" << Issue.Code << "` | `"
         << Issue.Scope << "` | `" << Issue.Path << "` | " << Issue.Detail
         << " |\n";
    }
  }
  if (!AnyIssues) {
    Md << "无问题。\n";
  }
  json::atomicWriteText(OutputPath, Md.str());
}

void writeAuditIssuesTsv(const std::filesystem::path &OutputPath,
                         const PublicationAuditReport &Report) {
  std::ostringstream Tsv;
  Tsv << "severity\tcode\tmatrix_root\tscope\tpath\tdetail\n";
  for (const auto &M : Report.Matrices) {
    for (const auto &Issue : M.Issues) {
      Tsv << sanitizeTsvCell(Issue.Severity) << '\t'
          << sanitizeTsvCell(Issue.Code) << '\t'
          << sanitizeTsvCell(Issue.MatrixRoot) << '\t'
          << sanitizeTsvCell(Issue.Scope) << '\t'
          << sanitizeTsvCell(Issue.Path) << '\t'
          << sanitizeTsvCell(Issue.Detail) << '\n';
    }
  }
  json::atomicWriteText(OutputPath, Tsv.str());
}

} // namespace

json::Value toJson(const PublicationAuditIssue &Input) {
  json::Value::Object Obj;
  Obj["severity"] = Input.Severity;
  Obj["code"] = Input.Code;
  Obj["matrix_root"] = Input.MatrixRoot;
  Obj["scope"] = Input.Scope;
  Obj["path"] = Input.Path;
  Obj["detail"] = Input.Detail;
  return json::Value(std::move(Obj));
}

json::Value toJson(const MatrixAuditResult &Input) {
  json::Value::Object Obj;
  Obj["matrix_root"] = Input.MatrixRoot;
  Obj["status"] = Input.Status;
  Obj["variant_count"] = static_cast<std::int64_t>(Input.VariantCount);
  Obj["run_count"] = static_cast<std::int64_t>(Input.RunCount);
  Obj["case_study_count"] = static_cast<std::int64_t>(Input.CaseStudyCount);
  Obj["generative_variant_count"] =
      static_cast<std::int64_t>(Input.GenerativeVariantCount);
  json::Value::Array LegacyArr;
  for (const auto &V : Input.LegacyNonGenerativeVariants) {
    LegacyArr.emplace_back(V);
  }
  Obj["legacy_non_generative_variants"] = std::move(LegacyArr);
  json::Value::Array IssuesArr;
  for (const auto &Issue : Input.Issues) {
    IssuesArr.push_back(toJson(Issue));
  }
  Obj["issues"] = std::move(IssuesArr);
  return json::Value(std::move(Obj));
}

json::Value toJson(const PublicationAuditReport &Input) {
  json::Value::Object Obj;
  Obj["contract_name"] = Input.ContractName;
  Obj["contract_version"] = static_cast<std::int64_t>(Input.ContractVersion);
  Obj["generated_at"] = Input.GeneratedAt;
  Obj["status"] = Input.Status;
  Obj["minimum_runs"] = static_cast<std::int64_t>(Input.MinimumRuns);
  Obj["minimum_case_studies"] =
      static_cast<std::int64_t>(Input.MinimumCaseStudies);
  Obj["matrix_count"] = static_cast<std::int64_t>(Input.MatrixCount);
  Obj["ready_matrix_count"] = static_cast<std::int64_t>(Input.ReadyMatrixCount);
  Obj["issue_count"] = static_cast<std::int64_t>(Input.IssueCount);
  json::Value::Array MatricesArr;
  for (const auto &M : Input.Matrices) {
    MatricesArr.push_back(toJson(M));
  }
  Obj["matrices"] = std::move(MatricesArr);
  return json::Value(std::move(Obj));
}

void auditProducerExecutionManifest(
    const json::Value::Object *RunObj,
    const std::filesystem::path &ExpectedRunDir,
    const std::string &VariantName, int RepeatIndex,
    const std::map<std::string, std::string> &ExpectedEnv,
    const std::filesystem::path &MatrixRoot, const std::string &Scope,
    bool AllowLegacyNonGenerativeReplay,
    std::set<std::string> &SeenProducerRunIds,
    std::set<std::int64_t> &SeenRandomSeeds,
    std::vector<PublicationAuditIssue> &Issues) {
  const auto ExpectedManifestPath =
      normalizePath(ExpectedRunDir / "producer_execution_manifest.json");
  if (RunObj != nullptr) {
    const auto *DeclVal =
        json::findField(*RunObj, "producer_execution_manifest_path");
    if (DeclVal != nullptr &&
        !std::holds_alternative<std::nullptr_t>(DeclVal->storage())) {
      const auto DeclStr = json::getNonEmptyString(DeclVal);
      if (!DeclStr.has_value() ||
          resolveAgainst(MatrixRoot, *DeclStr) != ExpectedManifestPath) {
        pushIssue(Issues, MatrixRoot, "producer_manifest_path_mismatch", Scope,
                  ExpectedManifestPath,
                  "run.producer_execution_manifest_path 与预期路径不一致");
      }
    }
  }

  if (!std::filesystem::is_regular_file(ExpectedManifestPath)) {
    pushIssue(Issues, MatrixRoot, "missing_producer_execution_manifest", Scope,
              ExpectedManifestPath, "缺少 producer_execution_manifest.json");
    return;
  }

  json::Value::Object ManifestObj;
  try {
    ManifestObj = json::loadRequiredJsonObject(ExpectedManifestPath);
  } catch (const std::exception &Err) {
    pushIssue(Issues, MatrixRoot, "invalid_producer_execution_manifest", Scope,
              ExpectedManifestPath, Err.what());
    return;
  }

  const auto ExecModeOpt =
      json::getNonEmptyString(json::findField(ManifestObj, "execution_mode"));
  bool IsReplay = false;
  if (!ExecModeOpt.has_value()) {
    pushIssue(Issues, MatrixRoot, "invalid_producer_execution_mode", Scope,
              ExpectedManifestPath, "producer_execution_manifest 缺少 execution_mode");
  } else if (*ExecModeOpt == "independent_producer_generation") {
    IsReplay = false;
  } else if (AllowLegacyNonGenerativeReplay &&
             *ExecModeOpt == "shared_queue_replay") {
    IsReplay = true;
  } else {
    pushIssue(Issues, MatrixRoot, "invalid_producer_execution_mode", Scope,
              ExpectedManifestPath,
              "execution_mode 不允许为: " + *ExecModeOpt);
  }

  // State and identity checks
  const auto ContractName =
      json::getNonEmptyString(json::findField(ManifestObj, "contract_name"));
  const auto ContractVersion =
      json::getStrictInt64(json::findField(ManifestObj, "contract_version"));
  const auto Status =
      json::getNonEmptyString(json::findField(ManifestObj, "status"));
  const auto ExitCode =
      json::getStrictInt64(json::findField(ManifestObj, "exit_code"));
  const auto ManifestVariant =
      json::getNonEmptyString(json::findField(ManifestObj, "variant_name"));
  const auto ManifestRepeat =
      json::getStrictInt64(json::findField(ManifestObj, "repeat_index"));
  if (!ContractName.has_value() ||
      *ContractName != "rq3_producer_execution_manifest" ||
      !ContractVersion.has_value() || *ContractVersion != 1 ||
      !Status.has_value() || *Status != "success" || !ExitCode.has_value() ||
      *ExitCode != 0 || !ManifestVariant.has_value() ||
      *ManifestVariant != VariantName || !ManifestRepeat.has_value() ||
      *ManifestRepeat != RepeatIndex) {
    pushIssue(Issues, MatrixRoot, "invalid_producer_execution_state", Scope,
              ExpectedManifestPath,
              "producer_execution_manifest 状态或身份字段无效");
  }

  // Timestamps (strict timezone required)
  const auto StartedAt =
      json::getNonEmptyString(json::findField(ManifestObj, "started_at"));
  const auto FinishedAt =
      json::getNonEmptyString(json::findField(ManifestObj, "finished_at"));
  if (!StartedAt.has_value() || !FinishedAt.has_value()) {
    pushIssue(Issues, MatrixRoot, "incomplete_producer_execution_manifest",
              Scope, ExpectedManifestPath, "缺少 started_at 或 finished_at");
  } else {
    const auto StartUs = parseIso8601UtcMicros(*StartedAt, true);
    const auto FinishUs = parseIso8601UtcMicros(*FinishedAt, true);
    if (!StartUs.has_value() || !FinishUs.has_value() ||
        *StartUs > *FinishUs) {
      pushIssue(Issues, MatrixRoot, "invalid_producer_execution_time", Scope,
                ExpectedManifestPath,
                "started_at/finished_at 时间格式无效（需带时区）或时间倒挂");
    }
  }

  // run_dir containment/equality
  const auto DeclRunDir =
      json::getNonEmptyString(json::findField(ManifestObj, "run_dir"));
  if (!DeclRunDir.has_value() ||
      resolveAgainst(MatrixRoot, *DeclRunDir) != normalizePath(ExpectedRunDir)) {
    pushIssue(Issues, MatrixRoot, "producer_run_directory_mismatch", Scope,
              ExpectedManifestPath, "producer manifest run_dir 与预期不一致");
  }

  // producer_run_id
  const auto ProducerRunId =
      json::getNonEmptyString(json::findField(ManifestObj, "producer_run_id"));
  if (!ProducerRunId.has_value()) {
    pushIssue(Issues, MatrixRoot, "missing_producer_run_id", Scope,
              ExpectedManifestPath, "缺少 producer_run_id");
  } else if (!SeenProducerRunIds.insert(*ProducerRunId).second) {
    pushIssue(Issues, MatrixRoot, "duplicate_producer_run_id", Scope,
              ExpectedManifestPath,
              "producer_run_id 在矩阵内重复: " + *ProducerRunId);
  }

  // Strict random_seed (for independent generation runs)
  if (!IsReplay) {
    bool MissingOrNull = false;
    const auto ParsedSeed = parseManifestRandomSeed(
        json::findField(ManifestObj, "random_seed"), MissingOrNull);
    if (MissingOrNull) {
      pushIssue(Issues, MatrixRoot, "missing_producer_random_seed", Scope,
                ExpectedManifestPath, "缺少 random_seed");
    } else if (!ParsedSeed.has_value()) {
      pushIssue(Issues, MatrixRoot, "invalid_producer_random_seed", Scope,
                ExpectedManifestPath,
                "random_seed 必须是 0..9223372036854775807 的合法整数或 ASCII 十进制串");
    } else if (!SeenRandomSeeds.insert(*ParsedSeed).second) {
      pushIssue(Issues, MatrixRoot, "duplicate_producer_random_seed", Scope,
                ExpectedManifestPath,
                "random_seed 规范整数在矩阵内重复: " +
                    std::to_string(*ParsedSeed));
    }
  }

  // Toggles
  const auto *TogglesVal = json::findField(ManifestObj, "toggles");
  const auto *TogglesObj =
      TogglesVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&TogglesVal->storage());
  if (TogglesObj == nullptr || !envMatchesExpected(*TogglesObj, ExpectedEnv)) {
    pushIssue(Issues, MatrixRoot, "producer_toggle_mismatch", Scope,
              ExpectedManifestPath, "producer toggles 与 variant.env 不一致");
  }

  // Components
  const bool ExpectedSymccEnabled =
      ExpectedEnv.count("ENABLE_SYMCC") > 0U &&
      ExpectedEnv.at("ENABLE_SYMCC") == "1";
  const bool ExpectedSymccStarted = IsReplay ? false : ExpectedSymccEnabled;

  const auto *ComponentsVal = json::findField(ManifestObj, "components");
  const auto *ComponentsObj =
      ComponentsVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&ComponentsVal->storage());
  const auto *SymccVal =
      ComponentsObj == nullptr ? nullptr
                               : json::findField(*ComponentsObj, "symcc");
  const auto *SymccObj =
      SymccVal == nullptr
          ? nullptr
          : std::get_if<json::Value::Object>(&SymccVal->storage());
  bool SymccMatch = (SymccObj != nullptr);
  if (SymccObj != nullptr) {
    const auto Enabled =
        json::getStrictBool(json::findField(*SymccObj, "enabled"));
    const auto Started =
        json::getStrictBool(json::findField(*SymccObj, "started"));
    if (!Enabled.has_value() || *Enabled != ExpectedSymccEnabled ||
        !Started.has_value() || *Started != ExpectedSymccStarted) {
      SymccMatch = false;
    }
  }
  if (!SymccMatch) {
    pushIssue(Issues, MatrixRoot, "producer_symcc_state_mismatch", Scope,
              ExpectedManifestPath, "components.symcc enabled/started 状态不一致");
  }

  if (!IsReplay) {
    for (const char *CompName : {"afl_master", "afl_secondary", "symcc"}) {
      const auto *CompVal =
          ComponentsObj == nullptr ? nullptr
                                   : json::findField(*ComponentsObj, CompName);
      const auto *CompObj =
          CompVal == nullptr
              ? nullptr
              : std::get_if<json::Value::Object>(&CompVal->storage());
      if (CompObj == nullptr) {
        pushIssue(Issues, MatrixRoot, "producer_component_state_mismatch", Scope,
                  ExpectedManifestPath,
                  std::string("components 缺少或非对象: ") + CompName);
        continue;
      }
      const auto Enabled =
          json::getStrictBool(json::findField(*CompObj, "enabled"));
      const auto Started =
          json::getStrictBool(json::findField(*CompObj, "started"));
      const auto *PidVal = json::findField(*CompObj, "pid");
      const bool PidAbsentOrNull =
          PidVal == nullptr ||
          std::holds_alternative<std::nullptr_t>(PidVal->storage());
      if (!Enabled.has_value() || !Started.has_value() ||
          (std::string_view(CompName) == "afl_master" && !*Enabled) ||
          (*Started != *Enabled) || (!*Enabled && !PidAbsentOrNull)) {
        pushIssue(Issues, MatrixRoot, "producer_component_state_mismatch", Scope,
                  ExpectedManifestPath,
                  std::string("组件状态不一致: ") + CompName);
        continue;
      }
      if (*Enabled) {
        const auto Pid = json::getStrictInt64(PidVal);
        const auto Cmd =
            json::getNonEmptyString(json::findField(*CompObj, "command_summary"));
        if (!Pid.has_value() || *Pid < 1 || !Cmd.has_value()) {
          pushIssue(Issues, MatrixRoot, "incomplete_producer_component_evidence",
                    Scope, ExpectedManifestPath,
                    std::string("已启用组件缺少有效 pid 或 command_summary: ") +
                        CompName);
        }
      }
    }
  }

  // v2 queue_snapshot verification
  auditQueueSnapshotEvidence(ManifestObj, ExpectedRunDir, ExpectedManifestPath,
                             MatrixRoot, Scope, Issues);
}

PublicationAuditReport auditPublicationMatrices(
    const std::vector<std::filesystem::path> &MatrixRoots, int MinimumRuns,
    int MinimumCaseStudies) {
  if (MatrixRoots.empty()) {
    throw PublicationAuditError("至少提供一个 --matrix-root");
  }
  if (MinimumRuns < kHardMinimumRuns) {
    throw PublicationAuditError("--minimum-runs 不得低于论文硬门槛 5");
  }
  if (MinimumCaseStudies < kHardMinimumCaseStudies) {
    throw PublicationAuditError("--minimum-case-studies 不得低于论文硬门槛 2");
  }

  PublicationAuditReport Report;
  Report.GeneratedAt = utcTimestampNow();
  Report.MinimumRuns = MinimumRuns;
  Report.MinimumCaseStudies = MinimumCaseStudies;
  Report.MatrixCount = static_cast<int>(MatrixRoots.size());

  const auto ExpectedStatsContract = json::Value(statisticsContract());

  for (const auto &RawRoot : MatrixRoots) {
    const auto MatrixRoot = normalizePath(RawRoot);
    MatrixAuditResult MatResult;
    MatResult.MatrixRoot = MatrixRoot.string();

    const auto SummaryDir = MatrixRoot / "_summary";
    const auto ManifestPath = SummaryDir / "matrix_manifest.json";
    const auto VariantSummaryPath = SummaryDir / "variant_summary.tsv";

    if (!std::filesystem::is_regular_file(ManifestPath)) {
      pushIssue(MatResult.Issues, MatrixRoot, "missing_matrix_summary", "matrix",
                ManifestPath, "缺少 matrix_manifest.json");
      MatResult.Status = "not_ready";
      Report.IssueCount += static_cast<int>(MatResult.Issues.size());
      Report.Matrices.push_back(std::move(MatResult));
      continue;
    }
    if (!std::filesystem::is_regular_file(VariantSummaryPath)) {
      pushIssue(MatResult.Issues, MatrixRoot, "missing_matrix_summary", "matrix",
                VariantSummaryPath, "缺少 variant_summary.tsv");
      MatResult.Status = "not_ready";
      Report.IssueCount += static_cast<int>(MatResult.Issues.size());
      Report.Matrices.push_back(std::move(MatResult));
      continue;
    }

    json::Value::Object ManifestObj;
    TsvTable VariantTable;
    try {
      ManifestObj = json::loadRequiredJsonObject(ManifestPath);
      VariantTable = parseTsvFile(VariantSummaryPath);
      if (std::find(VariantTable.Headers.begin(), VariantTable.Headers.end(),
                    "variant_name") == VariantTable.Headers.end()) {
        throw std::runtime_error("variant_summary.tsv 缺少 variant_name 列");
      }
    } catch (const std::exception &Err) {
      pushIssue(MatResult.Issues, MatrixRoot, "invalid_matrix_summary", "matrix",
                SummaryDir, Err.what());
      MatResult.Status = "not_ready";
      Report.IssueCount += static_cast<int>(MatResult.Issues.size());
      Report.Matrices.push_back(std::move(MatResult));
      continue;
    }

    // Top-level matrix checks
    const auto RepeatCountOpt =
        json::getStrictInt64(json::findField(ManifestObj, "repeat_count"));
    if (!RepeatCountOpt.has_value() || *RepeatCountOpt < MinimumRuns) {
      pushIssue(MatResult.Issues, MatrixRoot, "insufficient_matrix_repetitions",
                "matrix", ManifestPath,
                "matrix repeat_count 低于最小重复门槛");
    }
    const auto MatrixContractVer =
        json::getStrictInt64(json::findField(ManifestObj, "contract_version"));
    if (!MatrixContractVer.has_value() || *MatrixContractVer != 1) {
      pushIssue(MatResult.Issues, MatrixRoot, "stale_matrix_contract", "matrix",
                ManifestPath, "matrix contract_version 不是 1");
    }

    const auto MatrixProfile =
        json::getNonEmptyString(json::findField(ManifestObj, "producer_profile"));
    const auto MatrixInputModel =
        json::getNonEmptyString(json::findField(ManifestObj, "input_model"));
    if (!MatrixProfile.has_value() || *MatrixProfile != "poison-stateful") {
      pushIssue(MatResult.Issues, MatrixRoot,
                "invalid_publication_matrix_semantics", "matrix", ManifestPath,
                "matrix producer_profile 必须为 poison-stateful");
    }
    if (!MatrixInputModel.has_value() ||
        *MatrixInputModel != "DST1 transcript") {
      pushIssue(MatResult.Issues, MatrixRoot,
                "invalid_publication_matrix_semantics", "matrix", ManifestPath,
                "matrix input_model 必须为 DST1 transcript");
    }

    const auto *StatsVal = json::findField(ManifestObj, "statistics");
    if (StatsVal == nullptr ||
        !jsonEqualStrict(*StatsVal, ExpectedStatsContract)) {
      pushIssue(MatResult.Issues, MatrixRoot, "invalid_statistical_method",
                "matrix", ManifestPath,
                "matrix statistics 统计契约不匹配");
    }

    ExpectedMatrixSemantics ExpectedSem;
    ExpectedSem.ResolverPair =
        json::getNonEmptyString(json::findField(ManifestObj, "resolver_pair"))
            .value_or("");
    ExpectedSem.ProducerProfile = MatrixProfile.value_or("");
    ExpectedSem.InputModel = MatrixInputModel.value_or("");
    if (const auto Sqd = json::getNonEmptyString(
            json::findField(ManifestObj, "source_queue_dir"));
        Sqd.has_value()) {
      ExpectedSem.SourceQueueDir = resolveAgainst(MatrixRoot, *Sqd);
    }
    if (const auto Budget =
            json::getStrictDouble(json::findField(ManifestObj, "budget_sec"));
        Budget.has_value() && *Budget > 0.0) {
      ExpectedSem.BudgetSec = *Budget;
    }
    if (const auto Timeout = json::getStrictDouble(
            json::findField(ManifestObj, "seed_timeout_sec"));
        Timeout.has_value() && *Timeout > 0.0) {
      ExpectedSem.SeedTimeoutSec = *Timeout;
    }
    if (RepeatCountOpt.has_value() && *RepeatCountOpt > 0) {
      ExpectedSem.RepeatCount = static_cast<int>(*RepeatCountOpt);
    }

    // Variant sequence checks
    const auto *VariantsVal = json::findField(ManifestObj, "variants");
    const auto *VariantsArr =
        VariantsVal == nullptr
            ? nullptr
            : std::get_if<json::Value::Array>(&VariantsVal->storage());
    std::vector<const json::Value::Object *> VariantObjects;
    std::vector<std::string> VariantOrder;
    if (VariantsArr != nullptr) {
      for (const auto &Item : *VariantsArr) {
        if (const auto *VObj = std::get_if<json::Value::Object>(&Item.storage())) {
          VariantObjects.push_back(VObj);
          const auto VName =
              json::getNonEmptyString(json::findField(*VObj, "variant_name"));
          VariantOrder.push_back(VName.value_or(""));
        } else {
          VariantObjects.push_back(nullptr);
          VariantOrder.push_back("");
        }
      }
    }
    MatResult.VariantCount = static_cast<int>(VariantObjects.size());

    const bool IsCanonical3 = (VariantOrder == kCanonicalVariantOrder);
    const bool IsLegacy4 = (VariantOrder == kLegacyVariantOrder);
    if (!IsCanonical3 && !IsLegacy4) {
      pushIssue(MatResult.Issues, MatrixRoot, "incomplete_ablation_matrix",
                "matrix", ManifestPath,
                "ablation variants 必须严格为 canonical 3-variant 或 legacy 4-variant");
    }

    std::set<std::string> AllowedVariantSet(kCanonicalVariantOrder.begin(),
                                            kCanonicalVariantOrder.end());
    if (IsLegacy4) {
      AllowedVariantSet.insert("no_cache_delta");
    }

    // Variant summary TSV row validation
    std::map<std::string, std::map<std::string, std::string>> SummaryRowsByVariant;
    bool InvalidSummaryRows = false;
    std::set<std::string> UnexpectedSummaryVariants;
    for (const auto &Row : VariantTable.Rows) {
      const auto ItName = Row.find("variant_name");
      const std::string VName =
          ItName == Row.end() ? "" : trimCopy(ItName->second);
      if (VName.empty()) {
        InvalidSummaryRows = true;
        continue;
      }
      if (!SummaryRowsByVariant.emplace(VName, Row).second) {
        InvalidSummaryRows = true;
      }
      if (AllowedVariantSet.find(VName) == AllowedVariantSet.end()) {
        UnexpectedSummaryVariants.insert(VName);
      }
    }
    if (InvalidSummaryRows) {
      pushIssue(MatResult.Issues, MatrixRoot, "invalid_variant_statistics_rows",
                "matrix", VariantSummaryPath,
                "variant_summary.tsv 存在空或重复的 variant_name");
    }
    for (const auto &UnexpectedName : UnexpectedSummaryVariants) {
      pushIssue(MatResult.Issues, MatrixRoot, "unexpected_variant_statistics",
                "variant:" + UnexpectedName, VariantSummaryPath,
                "variant_summary.tsv 包含未授权变体: " + UnexpectedName);
    }

    std::set<std::string> SeenProducerRunIds;
    std::set<std::int64_t> SeenRandomSeeds;
    std::map<std::string, bool> AuditedCaseStudyPayloads;
    std::set<std::string> ValidMatrixCaseStudyIds;

    for (size_t VarIdx = 0; VarIdx < VariantObjects.size(); ++VarIdx) {
      const auto *VObj = VariantObjects[VarIdx];
      const std::string RawVName = VariantOrder[VarIdx];
      const std::string VariantLabel =
          RawVName.empty() ? "<unknown>" : RawVName;
      const std::string VariantScope = "variant:" + VariantLabel;
      if (VObj == nullptr) {
        pushIssue(MatResult.Issues, MatrixRoot, "incomplete_ablation_matrix",
                  VariantScope, ManifestPath, "variant 条目非对象");
        continue;
      }

      const bool IsLegacyNoCacheDelta = (VariantLabel == "no_cache_delta");
      if (IsLegacyNoCacheDelta) {
        MatResult.LegacyNonGenerativeVariants.push_back(VariantLabel);
      } else if (AllowedVariantSet.find(VariantLabel) !=
                 AllowedVariantSet.end()) {
        MatResult.GenerativeVariantCount += 1;
      }

      const auto ExpectedEnv = expectedVariantEnv(VariantLabel);
      const auto *EnvVal = json::findField(*VObj, "env");
      const auto *EnvObj =
          EnvVal == nullptr ? nullptr
                            : std::get_if<json::Value::Object>(&EnvVal->storage());
      if (ExpectedEnv.empty() || EnvObj == nullptr ||
          !envMatchesExpected(*EnvObj, ExpectedEnv)) {
        pushIssue(MatResult.Issues, MatrixRoot, "invalid_variant_execution_env",
                  VariantScope, ManifestPath,
                  "variant.env 与预期开关配置不匹配");
      }

      const auto SummaryRowIt = SummaryRowsByVariant.find(VariantLabel);
      const auto *SummaryRow =
          SummaryRowIt == SummaryRowsByVariant.end() ? nullptr
                                                     : &SummaryRowIt->second;
      if (SummaryRow == nullptr) {
        pushIssue(MatResult.Issues, MatrixRoot, "missing_variant_statistics",
                  VariantScope, VariantSummaryPath,
                  "variant_summary.tsv 缺少对应变体行: " + VariantLabel);
      }

      const auto *RunsVal = json::findField(*VObj, "runs");
      const auto *RunsArr =
          RunsVal == nullptr
              ? nullptr
              : std::get_if<json::Value::Array>(&RunsVal->storage());
      const int RunsCount =
          RunsArr == nullptr ? 0 : static_cast<int>(RunsArr->size());
      MatResult.RunCount += RunsCount;

      if (RunsCount < MinimumRuns) {
        pushIssue(MatResult.Issues, MatrixRoot, "missing_run_evidence",
                  VariantScope, ManifestPath,
                  "variant run 数量不足 minimum_runs");
      }

      const auto VariantRepeatCount =
          json::getStrictInt64(json::findField(*VObj, "repeat_count"));
      if (!VariantRepeatCount.has_value() ||
          !RepeatCountOpt.has_value() ||
          *VariantRepeatCount != *RepeatCountOpt ||
          RunsCount != *VariantRepeatCount) {
        pushIssue(MatResult.Issues, MatrixRoot, "run_count_mismatch",
                  VariantScope, ManifestPath,
                  "variant repeat_count / runs.size() 与 matrix repeat_count 不一致");
      }

      if (SummaryRow != nullptr) {
        const auto RowRunCount = parseStrictPositiveIntText(
            SummaryRow->count("run_count") ? SummaryRow->at("run_count") : "");
        if (!RowRunCount.has_value() || *RowRunCount != RunsCount) {
          pushIssue(MatResult.Issues, MatrixRoot, "summary_run_count_mismatch",
                    VariantScope, VariantSummaryPath,
                    "variant_summary.tsv run_count 与 runs 数量不一致");
        }
        if (!RowRunCount.has_value() || *RowRunCount < MinimumRuns) {
          pushIssue(MatResult.Issues, MatrixRoot, "insufficient_repetitions",
                    VariantScope, VariantSummaryPath,
                    "variant_summary.tsv run_count 低于 minimum_runs");
        }
        const std::string VarianceStatus =
            SummaryRow->count("variance_status")
                ? trimCopy(SummaryRow->at("variance_status"))
                : "";
        if (VarianceStatus != "ok") {
          pushIssue(MatResult.Issues, MatrixRoot, "unavailable_statistics",
                    VariantScope, VariantSummaryPath,
                    "variant_summary.tsv variance_status 非 ok: " +
                        VarianceStatus);
        }

        auto parseRowKey = [&](const char *Col)
            -> std::optional<json::Value::Object> {
          const std::string Cell =
              SummaryRow->count(Col) ? trimCopy(SummaryRow->at(Col)) : "";
          if (Cell.empty() || Cell == "<missing>" || Cell == "<mixed>" ||
              Cell == "<null>") {
            return std::nullopt;
          }
          try {
            const auto Parsed = json::parse(Cell);
            if (const auto *Obj =
                    std::get_if<json::Value::Object>(&Parsed.storage())) {
              return *Obj;
            }
          } catch (const std::exception &) {
          }
          return std::nullopt;
        };

        const auto RowAggKey = parseRowKey("aggregation_key");
        const auto RowBaseKey = parseRowKey("baseline_compare_key");
        if (!RowAggKey.has_value() || !RowBaseKey.has_value()) {
          pushIssue(MatResult.Issues, MatrixRoot, "invalid_comparability_key",
                    VariantScope, VariantSummaryPath,
                    "variant_summary.tsv 比较键缺失或无效 JSON");
        } else {
          json::Value::Object RowContainer;
          RowContainer["aggregation_key"] = json::Value(*RowAggKey);
          RowContainer["baseline_compare_key"] = json::Value(*RowBaseKey);
          auditComparabilityKeyPair(RowContainer, ExpectedSem, VariantLabel,
                                    ExpectedEnv, MatrixRoot, VariantScope,
                                    VariantSummaryPath, MatResult.Issues);
        }
      }

      // Repeat index sequence check
      bool RepeatIndexSeqOk = (RunsArr != nullptr);
      if (RunsArr != nullptr) {
        for (int RIdx = 0; RIdx < RunsCount; ++RIdx) {
          const auto *RunObj =
              std::get_if<json::Value::Object>(&(*RunsArr)[RIdx].storage());
          const auto RNum =
              RunObj == nullptr
                  ? std::nullopt
                  : json::getStrictInt64(json::findField(*RunObj, "repeat_index"));
          if (!RNum.has_value() || *RNum != static_cast<std::int64_t>(RIdx + 1)) {
            RepeatIndexSeqOk = false;
            break;
          }
        }
      }
      if (!RepeatIndexSeqOk) {
        pushIssue(MatResult.Issues, MatrixRoot, "invalid_repeat_index_sequence",
                  VariantScope, ManifestPath,
                  "variant.runs repeat_index 必须为连续 1..N 正整数");
      }

      // Per-run audits
      std::map<std::string, std::vector<double>> RunMetrics;
      for (const char *M : kMetricNames) {
        RunMetrics[M] = {};
      }
      int AuditedRunMetricCount = 0;

      if (RunsArr != nullptr) {
        for (int RIdx = 0; RIdx < RunsCount; ++RIdx) {
          const int Index1Based = RIdx + 1;
          const std::string RunScope =
              VariantScope + "/run:" + std::to_string(Index1Based);
          const auto *RunObj =
              std::get_if<json::Value::Object>(&(*RunsArr)[RIdx].storage());
          if (RunObj == nullptr) {
            pushIssue(MatResult.Issues, MatrixRoot, "run_directory_mismatch",
                      RunScope, ManifestPath, "run 条目非 JSON 对象");
            continue;
          }

          const auto ExpectedRunDir = normalizePath(
              MatrixRoot / "matrix_runs" / VariantLabel /
              formatTwoDigitIndex(Index1Based));
          const auto DeclRunDir =
              json::getNonEmptyString(json::findField(*RunObj, "run_dir"));
          if (!DeclRunDir.has_value() ||
              resolveAgainst(MatrixRoot, *DeclRunDir) != ExpectedRunDir ||
              !std::filesystem::is_directory(ExpectedRunDir)) {
            pushIssue(MatResult.Issues, MatrixRoot, "run_directory_mismatch",
                      RunScope, ExpectedRunDir,
                      "run.run_dir 与预期目录不匹配或目录不存在");
          }

          // Producer execution manifest check
          auditProducerExecutionManifest(
              RunObj, ExpectedRunDir, VariantLabel, Index1Based, ExpectedEnv,
              MatrixRoot, RunScope, IsLegacyNoCacheDelta, SeenProducerRunIds,
              SeenRandomSeeds, MatResult.Issues);

          // Report directory
          const auto DeclReportDir =
              json::getNonEmptyString(json::findField(*RunObj, "report_dir"));
          if (!DeclReportDir.has_value()) {
            pushIssue(MatResult.Issues, MatrixRoot,
                      "missing_run_report_directory", RunScope, ExpectedRunDir,
                      "缺少 report_dir");
            continue;
          }
          const auto ReportDir = resolveAgainst(MatrixRoot, *DeclReportDir);
          if (!std::filesystem::is_directory(ReportDir)) {
            pushIssue(MatResult.Issues, MatrixRoot,
                      "missing_run_report_directory", RunScope, ReportDir,
                      "run report_dir 目录不存在");
            continue;
          }
          const auto ExpectedCampaignReportsDir =
              normalizePath(ExpectedRunDir / "campaign_reports");
          if (!isPathWithin(ExpectedCampaignReportsDir, ReportDir, false)) {
            pushIssue(MatResult.Issues, MatrixRoot, "report_directory_mismatch",
                      RunScope, ReportDir,
                      "report_dir 不在 <run_dir>/campaign_reports 下");
          }

          // run.summary_path
          const auto ExpectedSummaryPath =
              normalizePath(ReportDir / "summary.json");
          const auto DeclSummaryPath =
              json::getNonEmptyString(json::findField(*RunObj, "summary_path"));
          if (!DeclSummaryPath.has_value() ||
              resolveAgainst(MatrixRoot, *DeclSummaryPath) !=
                  ExpectedSummaryPath) {
            pushIssue(MatResult.Issues, MatrixRoot, "run_summary_path_mismatch",
                      RunScope, ExpectedSummaryPath,
                      "run.summary_path 与 <report_dir>/summary.json 不一致");
          }
          std::optional<json::Value::Object> RunSummaryOpt;
          if (!std::filesystem::is_regular_file(ExpectedSummaryPath)) {
            pushIssue(MatResult.Issues, MatrixRoot, "missing_run_summary",
                      RunScope, ExpectedSummaryPath, "缺少 run summary.json");
          } else {
            try {
              RunSummaryOpt = json::loadRequiredJsonObject(ExpectedSummaryPath);
            } catch (const std::exception &Err) {
              pushIssue(MatResult.Issues, MatrixRoot, "invalid_run_summary",
                        RunScope, ExpectedSummaryPath, Err.what());
            }
          }

          // run.close_summary_path
          const auto ExpectedClosePath =
              normalizePath(ExpectedRunDir / "campaign_close.summary.json");
          const auto DeclClosePath = json::getNonEmptyString(
              json::findField(*RunObj, "close_summary_path"));
          if (!DeclClosePath.has_value() ||
              resolveAgainst(MatrixRoot, *DeclClosePath) != ExpectedClosePath) {
            pushIssue(MatResult.Issues, MatrixRoot, "close_summary_path_mismatch",
                      RunScope, ExpectedClosePath,
                      "run.close_summary_path 与 <run_dir>/campaign_close.summary.json 不一致");
          }
          if (!std::filesystem::is_regular_file(ExpectedClosePath)) {
            pushIssue(MatResult.Issues, MatrixRoot, "missing_close_summary",
                      RunScope, ExpectedClosePath,
                      "缺少 campaign_close.summary.json");
          } else {
            try {
              const auto CloseObj =
                  json::loadRequiredJsonObject(ExpectedClosePath);
              const auto CloseStatus =
                  json::getNonEmptyString(json::findField(CloseObj, "status"));
              const auto CloseExit =
                  json::getStrictInt64(json::findField(CloseObj, "exit_code"));
              if (!CloseStatus.has_value() || *CloseStatus != "success" ||
                  !CloseExit.has_value() || *CloseExit != 0) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "unsuccessful_close_summary", RunScope,
                          ExpectedClosePath,
                          "campaign_close.summary.json 状态非 success 或 exit_code 非 0");
              }
            } catch (const std::exception &Err) {
              pushIssue(MatResult.Issues, MatrixRoot, "invalid_close_summary",
                        RunScope, ExpectedClosePath, Err.what());
            }
          }

          // evidence_bundle_path & integrity
          const auto ExpectedBundlePath =
              normalizePath(ReportDir / "evidence_bundle.json");
          const auto DeclBundlePath = json::getNonEmptyString(
              json::findField(*RunObj, "evidence_bundle_path"));
          if (!DeclBundlePath.has_value() ||
              resolveAgainst(MatrixRoot, *DeclBundlePath) !=
                  ExpectedBundlePath) {
            pushIssue(MatResult.Issues, MatrixRoot,
                      "evidence_bundle_path_mismatch", RunScope,
                      ExpectedBundlePath,
                      "run.evidence_bundle_path 与 <report_dir>/evidence_bundle.json 不一致");
          }
          const auto *BundleIntegVal =
              json::findField(*RunObj, "evidence_bundle_integrity");
          const auto *BundleIntegObj =
              BundleIntegVal == nullptr
                  ? nullptr
                  : std::get_if<json::Value::Object>(&BundleIntegVal->storage());
          if (BundleIntegObj == nullptr) {
            pushIssue(MatResult.Issues, MatrixRoot,
                      "missing_evidence_bundle_integrity", RunScope,
                      ExpectedBundlePath,
                      "run 缺少 evidence_bundle_integrity");
          }

          std::optional<json::Value::Object> BundleOpt;
          if (!std::filesystem::is_regular_file(ExpectedBundlePath)) {
            pushIssue(MatResult.Issues, MatrixRoot, "missing_evidence_bundle",
                      RunScope, ExpectedBundlePath, "缺少 evidence_bundle.json");
          } else {
            if (BundleIntegObj != nullptr) {
              const auto ActualBundle = computeFileIntegrity(ExpectedBundlePath);
              const auto DeclSize = json::getStrictInt64(
                  json::findField(*BundleIntegObj, "size_bytes"));
              const auto DeclSha = json::getNonEmptyString(
                  json::findField(*BundleIntegObj, "sha256"));
              if (!DeclSize.has_value() || !ActualBundle.SizeBytes.has_value() ||
                  *DeclSize != *ActualBundle.SizeBytes) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "evidence_bundle_size_mismatch", RunScope,
                          ExpectedBundlePath,
                          "evidence_bundle 字节大小与登记值不一致");
              }
              if (!DeclSha.has_value() || !ActualBundle.Sha256.has_value() ||
                  *DeclSha != *ActualBundle.Sha256) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "evidence_bundle_sha256_mismatch", RunScope,
                          ExpectedBundlePath,
                          "evidence_bundle SHA-256 与登记值不一致");
              }
            }
            try {
              BundleOpt = json::loadRequiredJsonObject(ExpectedBundlePath);
            } catch (const std::exception &Err) {
              pushIssue(MatResult.Issues, MatrixRoot, "invalid_evidence_bundle",
                        RunScope, ExpectedBundlePath, Err.what());
            }
          }

          // Evidence bundle internal verification
          if (BundleOpt.has_value()) {
            const auto &BundleObj = *BundleOpt;
            const auto BundleContract = json::getNonEmptyString(
                json::findField(BundleObj, "contract_name"));
            if (!BundleContract.has_value() ||
                *BundleContract != "publication_evidence_bundle") {
              pushIssue(MatResult.Issues, MatrixRoot, "invalid_evidence_contract",
                        RunScope, ExpectedBundlePath,
                        "evidence_bundle contract_name 无效");
            }
            const auto BundleVer = json::getStrictInt64(
                json::findField(BundleObj, "contract_version"));
            if (!BundleVer.has_value() || *BundleVer != 1) {
              pushIssue(MatResult.Issues, MatrixRoot, "stale_evidence_contract",
                        RunScope, ExpectedBundlePath,
                        "evidence_bundle contract_version 不是 1");
            }

            const auto *SeedProvVal =
                json::findField(BundleObj, "seed_provenance");
            const auto *SeedProvObj =
                SeedProvVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Object>(&SeedProvVal->storage());
            if (SeedProvObj == nullptr) {
              pushIssue(MatResult.Issues, MatrixRoot, "missing_seed_provenance",
                        RunScope, ExpectedBundlePath,
                        "evidence_bundle 缺少 seed_provenance");
            } else {
              bool CompleteSeedProv = true;
              for (const char *ReqKey : kRequiredSeedProvenanceKeys) {
                if (SeedProvObj->find(ReqKey) == SeedProvObj->end()) {
                  CompleteSeedProv = false;
                  break;
                }
              }
              if (!CompleteSeedProv) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "incomplete_seed_provenance", RunScope,
                          ExpectedBundlePath,
                          "evidence_bundle.seed_provenance 缺少必需字段");
              }
              if (RunSummaryOpt.has_value()) {
                const auto *SumProvVal =
                    json::findField(*RunSummaryOpt, "seed_provenance");
                if (SumProvVal == nullptr ||
                    !jsonEqualStrict(*SeedProvVal, *SumProvVal)) {
                  pushIssue(MatResult.Issues, MatrixRoot,
                            "seed_provenance_mismatch", RunScope,
                            ExpectedBundlePath,
                            "evidence_bundle.seed_provenance 与 summary.json 不一致");
                }
              }
            }

            for (const auto &[ArtKey, RelPath] : kRequiredArtifacts) {
              auditArtifactReference(BundleObj, ArtKey, RelPath, false,
                                     ReportDir, ExpectedBundlePath, MatrixRoot,
                                     RunScope, MatResult.Issues);
            }
            auditArtifactReference(BundleObj, "case_study_index",
                                   "case_studies/index.tsv", true, ReportDir,
                                   ExpectedBundlePath, MatrixRoot, RunScope,
                                   MatResult.Issues);

            // raw_sample_root checks
            const auto *RawRootVal =
                json::findField(BundleObj, "raw_sample_root");
            const auto *RawRootObj =
                RawRootVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Object>(&RawRootVal->storage());
            if (RawRootObj == nullptr) {
              pushIssue(MatResult.Issues, MatrixRoot, "missing_raw_sample_root",
                        RunScope, ExpectedBundlePath,
                        "evidence_bundle 缺少 raw_sample_root");
            } else {
              const auto RawDirStr =
                  json::getNonEmptyString(json::findField(*RawRootObj, "path"));
              const auto RawExists =
                  json::getStrictBool(json::findField(*RawRootObj, "exists"));
              const auto Pattern = json::getNonEmptyString(
                  json::findField(*RawRootObj, "sample_dir_pattern"));
              const auto *ReviewArrVal =
                  json::findField(*RawRootObj, "claim_review_artifacts");
              const auto *ReviewArr =
                  ReviewArrVal == nullptr
                      ? nullptr
                      : std::get_if<json::Value::Array>(
                            &ReviewArrVal->storage());

              if (!Pattern.has_value() ||
                  *Pattern != "<raw_sample_root>/<sample_id>/") {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "invalid_raw_sample_pattern", RunScope,
                          ExpectedBundlePath, "sample_dir_pattern 无效");
              }

              bool ReviewListOk = (ReviewArr != nullptr && !ReviewArr->empty());
              if (ReviewArr != nullptr) {
                for (const auto &Item : *ReviewArr) {
                  if (!json::getNonEmptyString(&Item).has_value()) {
                    ReviewListOk = false;
                    break;
                  }
                }
              }
              if (!ReviewListOk) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "invalid_claim_review_artifacts", RunScope,
                          ExpectedBundlePath, "claim_review_artifacts 无效或为空");
              }

              if (!RawDirStr.has_value()) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "missing_raw_sample_directory", RunScope, ReportDir,
                          "raw_sample_root.path 缺失");
              } else {
                const auto RawDirPath = resolveAgainst(ReportDir, *RawDirStr);
                if (!std::filesystem::is_directory(RawDirPath)) {
                  pushIssue(MatResult.Issues, MatrixRoot,
                            "missing_raw_sample_directory", RunScope,
                            RawDirPath, "raw_sample_root 目录不存在");
                } else {
                  if (!RawExists.has_value() || !*RawExists) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "raw_sample_exists_flag_mismatch", RunScope,
                              RawDirPath, "raw_sample_root.exists 应为 true");
                  }
                  bool HasRawSample = false;
                  std::error_code DirErr;
                  for (const auto &Entry :
                       std::filesystem::directory_iterator(RawDirPath, DirErr)) {
                    if (Entry.is_directory() &&
                        std::filesystem::is_regular_file(
                            Entry.path() / "sample.meta.json") &&
                        std::filesystem::is_regular_file(
                            Entry.path() / "sample.bin")) {
                      HasRawSample = true;
                      break;
                    }
                  }
                  if (!HasRawSample) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "missing_raw_samples", RunScope, RawDirPath,
                              "raw_sample_root 下缺少含 sample.meta.json 与 sample.bin 的样本目录");
                  }
                }
              }
            }

            // regeneration_commands
            const auto *RegenVal =
                json::findField(BundleObj, "regeneration_commands");
            const auto *RegenObj =
                RegenVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Object>(&RegenVal->storage());
            for (const char *CmdKey : kRequiredRegenerationCommands) {
              if (RegenObj == nullptr ||
                  !json::getNonEmptyString(json::findField(*RegenObj, CmdKey))
                       .has_value()) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "missing_regeneration_command", RunScope,
                          ExpectedBundlePath,
                          std::string("缺少 regeneration_command: ") + CmdKey);
              }
            }

            // claims verification
            const auto *ClaimsVal = json::findField(BundleObj, "claims");
            const auto *ClaimsArr =
                ClaimsVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Array>(&ClaimsVal->storage());
            std::map<std::string, const json::Value::Object *> ClaimsByName;
            if (ClaimsArr != nullptr) {
              for (const auto &Item : *ClaimsArr) {
                if (const auto *CObj =
                        std::get_if<json::Value::Object>(&Item.storage())) {
                  if (const auto Name = json::getNonEmptyString(
                          json::findField(*CObj, "claim"));
                      Name.has_value()) {
                    ClaimsByName[*Name] = CObj;
                  }
                }
              }
            }
            for (const char *ReqClaim : kRequiredClaims) {
              const auto It = ClaimsByName.find(ReqClaim);
              if (It == ClaimsByName.end()) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "missing_publication_claim", RunScope,
                          ExpectedBundlePath,
                          std::string("evidence_bundle 缺少声明 claim: ") +
                              ReqClaim);
                continue;
              }
              const auto *CObj = It->second;
              const auto SrcStr = json::getNonEmptyString(
                  json::findField(*CObj, "source_file_path"));
              const auto FieldPath = json::getNonEmptyString(
                  json::findField(*CObj, "field_path"));
              const auto RegenCmd = json::getNonEmptyString(
                  json::findField(*CObj, "regeneration_command"));
              const auto Guardrail = json::getNonEmptyString(
                  json::findField(*CObj, "guardrail"));
              const auto Artifact = json::getNonEmptyString(
                  json::findField(*CObj, "artifact"));
              if (!SrcStr.has_value() || !FieldPath.has_value() ||
                  !RegenCmd.has_value() || !Guardrail.has_value()) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "invalid_publication_claim", RunScope,
                          ExpectedBundlePath,
                          std::string("claim 字段不完整: ") + ReqClaim);
                continue;
              }
              const auto SrcResolved = resolveAgainst(ReportDir, *SrcStr);
              if (!std::filesystem::is_regular_file(SrcResolved)) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "invalid_publication_claim", RunScope, SrcResolved,
                          std::string("claim source_file_path 不存在: ") +
                              ReqClaim);
                continue;
              }
              if (!Artifact.has_value() || *Artifact != "campaign_summary" ||
                  SrcResolved != ExpectedSummaryPath) {
                pushIssue(MatResult.Issues, MatrixRoot, "invalid_claim_source",
                          RunScope, ExpectedBundlePath,
                          std::string("claim 来源与 summary.json 不一致: ") +
                              ReqClaim);
                continue;
              }
              if (RunSummaryOpt.has_value()) {
                const auto *DeclClaimVal = json::findField(*CObj, "value");
                const auto *ActualSumVal =
                    lookupDottedField(*RunSummaryOpt, *FieldPath);
                if (DeclClaimVal == nullptr || ActualSumVal == nullptr ||
                    !jsonEqualStrict(*DeclClaimVal, *ActualSumVal)) {
                  pushIssue(MatResult.Issues, MatrixRoot, "claim_value_mismatch",
                            RunScope, ExpectedBundlePath,
                            std::string("claim 值与 summary.json 不一致: ") +
                                ReqClaim);
                }
              }
            }

            // Case study index
            const auto CaseIndexPath =
                normalizePath(ReportDir / "case_studies/index.tsv");
            const auto *CaseIdxRefVal =
                json::findField(BundleObj, "case_study_index");
            const auto *CaseIdxRefObj =
                CaseIdxRefVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Object>(&CaseIdxRefVal->storage());
            const auto CaseIdxPathStr =
                CaseIdxRefObj == nullptr
                    ? std::nullopt
                    : json::getNonEmptyString(
                          json::findField(*CaseIdxRefObj, "path"));
            if (CaseIdxPathStr.has_value() &&
                resolveAgainst(ReportDir, *CaseIdxPathStr) == CaseIndexPath &&
                std::filesystem::is_regular_file(CaseIndexPath)) {
              const auto CaseStudiesDir = normalizePath(ReportDir / "case_studies");
              try {
                const auto CaseTable = parseTsvFile(CaseIndexPath);
                for (const char *Col : {"sample_id", "semantic_outcome",
                                        "selection_reason", "case_study_path"}) {
                  if (std::find(CaseTable.Headers.begin(),
                                CaseTable.Headers.end(),
                                Col) == CaseTable.Headers.end()) {
                    throw std::runtime_error(
                        std::string("case_studies/index.tsv 缺少列: ") + Col);
                  }
                }
                std::set<std::string> SeenInRun;
                for (const auto &Row : CaseTable.Rows) {
                  const std::string SId =
                      Row.count("sample_id") ? trimCopy(Row.at("sample_id")) : "";
                  const std::string Outcome =
                      Row.count("semantic_outcome")
                          ? trimCopy(Row.at("semantic_outcome"))
                          : "";
                  const std::string Reason =
                      Row.count("selection_reason")
                          ? trimCopy(Row.at("selection_reason"))
                          : "";
                  const std::string CPathStr =
                      Row.count("case_study_path")
                          ? trimCopy(Row.at("case_study_path"))
                          : "";
                  if (SId.empty() || Outcome.empty() || Reason.empty() ||
                      CPathStr.empty()) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "invalid_case_study_entry", RunScope,
                              CaseIndexPath, "case_studies/index.tsv 存在空字段");
                    continue;
                  }
                  const auto ResolvedCasePath =
                      resolveAgainst(CaseStudiesDir, CPathStr);
                  if (!isPathWithin(CaseStudiesDir, ResolvedCasePath, false)) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "case_study_path_escape", RunScope,
                              ResolvedCasePath,
                              "case_study_path 越界出 case_studies 目录");
                    continue;
                  }
                  if (!std::filesystem::is_regular_file(ResolvedCasePath)) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "invalid_case_study_entry", RunScope,
                              ResolvedCasePath, "case_study_path 文件不存在");
                    continue;
                  }
                  if (!SeenInRun.insert(SId).second) {
                    pushIssue(MatResult.Issues, MatrixRoot,
                              "duplicate_case_study", RunScope, CaseIndexPath,
                              "同一 index.tsv 中 sample_id 重复: " + SId);
                    continue;
                  }

                  const auto ExistingIt = AuditedCaseStudyPayloads.find(SId);
                  if (ExistingIt == AuditedCaseStudyPayloads.end()) {
                    const bool Passed = auditCaseStudyPayload(
                        ResolvedCasePath, SId, Outcome, Reason, MatrixRoot,
                        RunScope, MatResult.Issues);
                    AuditedCaseStudyPayloads[SId] = Passed;
                    if (Passed) {
                      ValidMatrixCaseStudyIds.insert(SId);
                    }
                  } else if (ExistingIt->second) {
                    ValidMatrixCaseStudyIds.insert(SId);
                  }
                }
              } catch (const std::exception &Err) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "invalid_case_study_index", RunScope, CaseIndexPath,
                          Err.what());
              }
            }
          }

          // Run summary comparability & strict metrics
          if (RunSummaryOpt.has_value()) {
            const auto &SumObj = *RunSummaryOpt;
            const auto *CompVal = json::findField(SumObj, "comparability");
            const auto *CompObj =
                CompVal == nullptr
                    ? nullptr
                    : std::get_if<json::Value::Object>(&CompVal->storage());
            const auto CompStatus =
                CompObj == nullptr
                    ? std::nullopt
                    : json::getNonEmptyString(json::findField(*CompObj, "status"));
            if (CompObj == nullptr || !CompStatus.has_value() ||
                *CompStatus != "comparable") {
              pushIssue(MatResult.Issues, MatrixRoot, "non_comparable_run",
                        RunScope, ExpectedSummaryPath,
                        "run summary comparability.status 不是 comparable");
            } else {
              auditComparabilityKeyPair(*CompObj, ExpectedSem, VariantLabel,
                                        ExpectedEnv, MatrixRoot, RunScope,
                                        ExpectedSummaryPath, MatResult.Issues);
              if (SummaryRow != nullptr) {
                auto parseRowCellObj = [&](const char *Col)
                    -> std::optional<json::Value::Object> {
                  const std::string Cell =
                      SummaryRow->count(Col) ? trimCopy(SummaryRow->at(Col)) : "";
                  if (Cell.empty() || Cell == "<missing>" ||
                      Cell == "<mixed>" || Cell == "<null>") {
                    return std::nullopt;
                  }
                  try {
                    const auto P = json::parse(Cell);
                    if (const auto *O =
                            std::get_if<json::Value::Object>(&P.storage())) {
                      return *O;
                    }
                  } catch (const std::exception &) {
                  }
                  return std::nullopt;
                };
                const auto RowAgg = parseRowCellObj("aggregation_key");
                const auto RowBase = parseRowCellObj("baseline_compare_key");
                const auto *RunAgg = json::findField(*CompObj, "aggregation_key");
                const auto *RunBase =
                    json::findField(*CompObj, "baseline_compare_key");
                if (RowAgg.has_value() && RunAgg != nullptr &&
                    !jsonEqualStrict(*RunAgg, json::Value(*RowAgg))) {
                  pushIssue(MatResult.Issues, MatrixRoot,
                            "aggregation_key_summary_mismatch", RunScope,
                            ExpectedSummaryPath,
                            "run aggregation_key 与 variant_summary.tsv 不一致");
                }
                if (RowBase.has_value() && RunBase != nullptr &&
                    !jsonEqualStrict(*RunBase, json::Value(*RowBase))) {
                  pushIssue(MatResult.Issues, MatrixRoot,
                            "baseline_key_summary_mismatch", RunScope,
                            ExpectedSummaryPath,
                            "run baseline_compare_key 与 variant_summary.tsv 不一致");
                }
              }
            }

            // Strict numeric extraction of all 9 metrics
            const auto Extracted = extractCampaignMetrics(SumObj);
            bool All9Valid = true;
            for (const char *M : kMetricNames) {
              const auto It = Extracted.find(M);
              if (It == Extracted.end() || !It->second.has_value()) {
                All9Valid = false;
                pushIssue(MatResult.Issues, MatrixRoot, "invalid_run_metric",
                          RunScope, ExpectedSummaryPath,
                          std::string("run 指标缺失、非严格数值或越界: ") + M);
              }
            }
            if (All9Valid) {
              for (const char *M : kMetricNames) {
                RunMetrics[M].push_back(*Extracted.at(M));
              }
              AuditedRunMetricCount += 1;
            }
          }
        }
      }

      // Statistical validation & recomputation on variant_summary.tsv
      if (SummaryRow != nullptr) {
        const bool CanRecompute =
            (AuditedRunMetricCount == RunsCount && RunsCount >= 2);
        for (const char *M : kMetricNames) {
          const std::string MetricName(M);
          std::map<std::string, std::optional<double>> ParsedStats;
          bool AnyMissingStat = false;
          for (const char *Suffix : kMetricStatSuffixes) {
            const std::string Col = MetricName + "_" + Suffix;
            const auto Val =
                SummaryRow->count(Col)
                    ? parseStrictTsvFloat(SummaryRow->at(Col))
                    : std::nullopt;
            if (!Val.has_value()) {
              AnyMissingStat = true;
              pushIssue(MatResult.Issues, MatrixRoot, "missing_statistical_field",
                        VariantScope, VariantSummaryPath,
                        "缺少或非法统计字段: " + Col);
            }
            ParsedStats[Suffix] = Val;
          }
          if (!AnyMissingStat) {
            const double Mean = *ParsedStats["mean"];
            const double CiLo = *ParsedStats["ci95_lower"];
            const double CiHi = *ParsedStats["ci95_upper"];
            if (!(CiLo <= Mean && Mean <= CiHi)) {
              pushIssue(MatResult.Issues, MatrixRoot,
                        "invalid_confidence_interval", VariantScope,
                        VariantSummaryPath,
                        "置信区间未包含均值 (ci95_lower <= mean <= ci95_upper): " +
                            MetricName);
            }
          }
          if (CanRecompute && !AnyMissingStat) {
            const auto Expected =
                computeMetricStatistics(RunMetrics.at(MetricName));
            const std::array<std::pair<const char *, double>, 6> Checks = {{
                {"mean", Expected.Mean},
                {"stddev", Expected.Stddev},
                {"sample_stddev", *Expected.SampleStddev},
                {"standard_error", *Expected.StandardError},
                {"ci95_lower", *Expected.Ci95Lower},
                {"ci95_upper", *Expected.Ci95Upper},
            }};
            for (const auto &[Suffix, ExpectedVal] : Checks) {
              const double ActualVal = *ParsedStats.at(Suffix);
              if (!isNumericClose(ActualVal, ExpectedVal, 1e-9, 1e-6)) {
                pushIssue(MatResult.Issues, MatrixRoot,
                          "statistic_value_mismatch", VariantScope,
                          VariantSummaryPath,
                          "统计重算值不匹配: " + MetricName + "_" + Suffix);
              }
            }
          }
        }
      }
    }

    MatResult.CaseStudyCount = static_cast<int>(ValidMatrixCaseStudyIds.size());
    if (MatResult.CaseStudyCount < MinimumCaseStudies) {
      pushIssue(MatResult.Issues, MatrixRoot, "insufficient_case_studies",
                "matrix", SummaryDir,
                "唯一有效且已裁定案例研究数量不足 minimum_case_studies");
    }

    if (MatResult.Issues.empty()) {
      MatResult.Status = "ready";
      Report.ReadyMatrixCount += 1;
    } else {
      MatResult.Status = "not_ready";
      Report.IssueCount += static_cast<int>(MatResult.Issues.size());
    }
    Report.Matrices.push_back(std::move(MatResult));
  }

  Report.Status = Report.IssueCount == 0 ? "ready" : "not_ready";
  return Report;
}

int runPublicationAudit(
    const std::vector<std::filesystem::path> &MatrixRoots,
    const std::optional<std::filesystem::path> &OutputDir, int MinimumRuns,
    int MinimumCaseStudies) {
  if (MatrixRoots.empty()) {
    throw PublicationAuditError("至少提供一个 --matrix-root");
  }
  if (MinimumRuns < kHardMinimumRuns) {
    throw PublicationAuditError("--minimum-runs 不得低于论文硬门槛 5");
  }
  if (MinimumCaseStudies < kHardMinimumCaseStudies) {
    throw PublicationAuditError("--minimum-case-studies 不得低于论文硬门槛 2");
  }

  std::vector<std::filesystem::path> ResolvedRoots;
  ResolvedRoots.reserve(MatrixRoots.size());
  for (const auto &Root : MatrixRoots) {
    ResolvedRoots.push_back(normalizePath(Root));
  }

  const auto TargetDir =
      OutputDir.has_value()
          ? normalizePath(*OutputDir)
          : normalizePath(ResolvedRoots[0].parent_path() /
                          "publication_audits" / timestampSlugUtcNow());

  const auto Report =
      auditPublicationMatrices(ResolvedRoots, MinimumRuns, MinimumCaseStudies);
  const auto JsonPayload = toJson(Report);

  const auto JsonPath = TargetDir / "publication_readiness.json";
  const auto TsvPath = TargetDir / "publication_readiness_issues.tsv";
  const auto MdPath = TargetDir / "publication_readiness.md";

  try {
    std::filesystem::create_directories(TargetDir);
    json::atomicWriteJson(JsonPath, JsonPayload, 2);
    writeAuditIssuesTsv(TsvPath, Report);
    writeAuditMarkdown(MdPath, Report);
  } catch (const std::exception &Err) {
    std::cerr << "写入论文证据审计报告失败: " << Err.what() << '\n';
    return 1;
  }

  std::cout << JsonPayload.dump(2) << '\n';
  if (Report.IssueCount > 0) {
    std::cerr << "论文证据审计未通过，共 " << Report.IssueCount
              << " 个问题；结果已写入 " << JsonPath.string() << '\n';
    return 2;
  }
  return 0;
}

} // namespace dnslab
