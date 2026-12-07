#ifdef NDEBUG
#undef NDEBUG
#endif

#include "dnslab_core/aggregation.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/statistics.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct ScopedTempDir {
  fs::path Path;
  explicit ScopedTempDir(const std::string &Name) {
    Path = fs::temp_directory_path() / Name;
    fs::remove_all(Path);
    fs::create_directories(Path);
  }
  ~ScopedTempDir() {
    std::error_code Error;
    fs::remove_all(Path, Error);
  }
};

std::string readText(const fs::path &Path) {
  std::ifstream In(Path);
  assert(In.good());
  std::ostringstream Ss;
  Ss << In.rdbuf();
  return Ss.str();
}

void writeText(const fs::path &Path, const std::string &Content) {
  fs::create_directories(Path.parent_path());
  std::ofstream Out(Path);
  assert(Out.good());
  Out << Content;
}

fs::path findSingleSubdir(const fs::path &Parent) {
  std::vector<fs::path> Dirs;
  for (const auto &Entry : fs::directory_iterator(Parent)) {
    if (Entry.is_directory()) {
      Dirs.push_back(Entry.path());
    }
  }
  assert(Dirs.size() == 1U);
  return Dirs[0];
}

std::string makeRunSummaryJson(const std::string &ResolverPair, int Total,
                               int Included, int Excluded, int Unknown,
                               int NeedsReview, int Clusters, double ReproRate,
                               int OracleCand, int SemDiff,
                               bool WithComparability = true,
                               bool OmitCanonical = false,
                               bool InvalidMetric = false) {
  dnslab::json::Value::Object Obj;
  Obj["total_samples"] = Total;
  dnslab::json::Value::Object AnalysisState;
  AnalysisState["included"] = Included;
  AnalysisState["excluded"] = Excluded;
  AnalysisState["unknown"] = Unknown;
  dnslab::json::Value::Object Denoms;
  Denoms["analysis_state"] = AnalysisState;
  Obj["metric_denominators"] = Denoms;
  Obj["needs_review_count"] = InvalidMetric ? dnslab::json::Value(true)
                                            : dnslab::json::Value(NeedsReview);
  Obj["cluster_count"] = Clusters;
  Obj["repro_rate"] = ReproRate;
  if (!OmitCanonical) {
    Obj["oracle_audit_candidate_count"] = OracleCand;
    Obj["semantic_diff_count"] = SemDiff;
  }
  if (WithComparability) {
    dnslab::json::Value::Object AggKey;
    AggKey["resolver_pair"] = ResolverPair;
    AggKey["budget_sec"] = 60;
    dnslab::json::Value::Object Comp;
    Comp["status"] = "comparable";
    Comp["reason"] = "ok";
    Comp["aggregation_key"] = AggKey;
    Comp["baseline_compare_key"] = AggKey;
    Obj["comparability"] = Comp;
  }
  return dnslab::json::Value(Obj).dump(2) + "\n";
}

void testCampaignAggregateAllStatusesAndWriteBeforeFail() {
  // 1. OK status (>=2 comparable runs)
  {
    ScopedTempDir Tmp("dnslab_agg_ok");
    const auto Reports = Tmp.Path / "reports";
    const auto Out = Tmp.Path / "out";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2));
    writeText(Reports / "run-02" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 14, 12, 1, 1, 4, 5, 0.7, 6,
                                 4));
    assert(dnslab::runCampaignAggregate(Reports, Out) == 0);
    const auto AggDir = findSingleSubdir(Out / "campaign_aggregates");
    assert(fs::is_regular_file(AggDir / "run_matrix.tsv"));
    assert(fs::is_regular_file(AggDir / "comparability.tsv"));
    assert(fs::is_regular_file(AggDir / "variance.tsv"));
    assert(fs::is_regular_file(AggDir / "summary.json"));
    const auto Sum = dnslab::json::loadRequiredJsonObject(AggDir / "summary.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Sum, "variance_status")) == "ok");
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(Sum, "run_count")) == 2);
  }

  // 2. insufficient_runs (1 run -> exit 0, empty aggregates)
  {
    ScopedTempDir Tmp("dnslab_agg_insuff");
    const auto Reports = Tmp.Path / "reports";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2));
    assert(dnslab::runCampaignAggregate(Reports) == 0);
    const auto AggDir = findSingleSubdir(Reports / "campaign_aggregates");
    const auto VarTsv = readText(AggDir / "variance.tsv");
    assert(VarTsv.find("__status__\tinsufficient_runs\t-\t-\t-") !=
           std::string::npos);
  }

  // 3. incompatible_aggregation_key -> writes 4 files then throws exit 2
  {
    ScopedTempDir Tmp("dnslab_agg_mixed");
    const auto Reports = Tmp.Path / "reports";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2));
    writeText(Reports / "run-02" / "summary.json",
              makeRunSummaryJson("bind9_vs_dnsmasq", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2));
    bool Threw = false;
    try {
      dnslab::runCampaignAggregate(Reports);
    } catch (const dnslab::AggregationError &Err) {
      Threw = (Err.exitCode() == 2);
    }
    assert(Threw);
    const auto AggDir = findSingleSubdir(Reports / "campaign_aggregates");
    assert(fs::is_regular_file(AggDir / "run_matrix.tsv"));
    assert(fs::is_regular_file(AggDir / "comparability.tsv"));
    assert(fs::is_regular_file(AggDir / "variance.tsv"));
    assert(fs::is_regular_file(AggDir / "summary.json"));
    const auto Sum = dnslab::json::loadRequiredJsonObject(AggDir / "summary.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Sum, "variance_status")) ==
           "incompatible_aggregation_key");
  }

  // 4. missing_comparability_metadata
  {
    ScopedTempDir Tmp("dnslab_agg_nocomp");
    const auto Reports = Tmp.Path / "reports";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2, false));
    bool Threw = false;
    try {
      dnslab::runCampaignAggregate(Reports);
    } catch (const dnslab::AggregationError &Err) {
      Threw = (Err.exitCode() == 2);
    }
    assert(Threw);
    const auto AggDir = findSingleSubdir(Reports / "campaign_aggregates");
    const auto Sum = dnslab::json::loadRequiredJsonObject(AggDir / "summary.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Sum, "variance_status")) ==
           "missing_comparability_metadata");
  }

  // 5. missing_canonical_metrics
  {
    ScopedTempDir Tmp("dnslab_agg_nocanon");
    const auto Reports = Tmp.Path / "reports";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2, true, true));
    bool Threw = false;
    try {
      dnslab::runCampaignAggregate(Reports);
    } catch (const dnslab::AggregationError &Err) {
      Threw = (Err.exitCode() == 2);
    }
    assert(Threw);
    const auto AggDir = findSingleSubdir(Reports / "campaign_aggregates");
    const auto Sum = dnslab::json::loadRequiredJsonObject(AggDir / "summary.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Sum, "variance_status")) ==
           "missing_canonical_metrics");
  }

  // 6. missing_metrics (boolean value rejected strictly -> NaN)
  {
    ScopedTempDir Tmp("dnslab_agg_badmetric");
    const auto Reports = Tmp.Path / "reports";
    writeText(Reports / "run-01" / "summary.json",
              makeRunSummaryJson("bind9_vs_unbound", 10, 8, 1, 1, 2, 3, 0.5, 4,
                                 2, true, false, true));
    bool Threw = false;
    try {
      dnslab::runCampaignAggregate(Reports);
    } catch (const dnslab::AggregationError &Err) {
      Threw = (Err.exitCode() == 2);
    }
    assert(Threw);
    const auto AggDir = findSingleSubdir(Reports / "campaign_aggregates");
    const auto MatrixText = readText(AggDir / "run_matrix.tsv");
    assert(MatrixText.find("\tNA\t") != std::string::npos);
    const auto Sum = dnslab::json::loadRequiredJsonObject(AggDir / "summary.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Sum, "variance_status")) ==
           "missing_metrics");
  }
}

void testRq3SnapshotLegacyNormalizationAndCollisionGuard() {
  ScopedTempDir Tmp("dnslab_rq3_snap");
  const auto Source = Tmp.Path / "legacy.tsv";
  const std::string Original =
      "variant_name\trun_count\tvariance_status\ttotal_samples_mean\t"
      "total_samples_sample_stddev\ttotal_samples_ci95_lower\t"
      "total_samples_ci95_upper\n"
      "full_stack\t1\tinsufficient_runs\t0\t0\t0\t0\n"
      "afl_only\t1\tok\t8\t0\t8\t8\n"
      "no_mutator\t2\tok\t8\t2\t1\t15\n"
      "no_cache_delta\t2\tok\t\tnan\tbad\tinf\n"
      "full_stack\t\t\t0\t0\t0\t0\n"
      "afl_only\t2\tinsufficient_runs\t0\t0\t0\t0\n";
  writeText(Source, Original);

  const auto Out = Tmp.Path / "out";
  assert(dnslab::runRq3Snapshot(Source, Out) == 0);
  assert(readText(Source) == Original);

  const auto Table = dnslab::parseTsvFile(Out / "rq3_hybrid_snapshot.tsv");
  assert(Table.Headers.size() == 29U);
  // no_cache_delta is dropped under canonical 3 variants => 5 rows kept
  assert(Table.Rows.size() == 5U);
  for (const size_t Idx : {size_t(0), size_t(1), size_t(3), size_t(4)}) {
    assert(Table.Rows[Idx].at("total_samples_mean") == "NA");
    assert(Table.Rows[Idx].at("total_samples_sample_stddev") == "NA");
    assert(Table.Rows[Idx].at("total_samples_ci95_lower") == "NA");
    assert(Table.Rows[Idx].at("total_samples_ci95_upper") == "NA");
  }
  assert(Table.Rows[2].at("variant_name") == "no_mutator");
  assert(Table.Rows[2].at("total_samples_mean") == "8");
  assert(Table.Rows[2].at("total_samples_sample_stddev") == "2");
  assert(Table.Rows[2].at("total_samples_ci95_lower") == "1");
  assert(Table.Rows[2].at("total_samples_ci95_upper") == "15");
  assert(Table.Rows[2].at("cluster_count_mean") == "NA");
  assert(Table.Rows[1].at("variance_status") == "insufficient_runs");
  assert(Table.Rows[3].at("variance_status") == "unknown");
  assert(Table.Rows[3].at("run_count") == "NA");

  const auto JsonPayload =
      dnslab::json::loadRequiredJsonObject(Out / "rq3_hybrid_snapshot.json");
  assert(*dnslab::json::getStrictInt64(
             dnslab::json::findField(JsonPayload, "row_count")) == 5);

  // Short row + collision guard
  const auto CollisionSource = Tmp.Path / "rq3_hybrid_snapshot.tsv";
  const std::string ShortContent =
      "variant_name\trun_count\tvariance_status\nfull_stack\n";
  writeText(CollisionSource, ShortContent);
  assert(dnslab::runRq3Snapshot(CollisionSource, Tmp.Path / "out2") == 0);
  bool CollisionThrew = false;
  try {
    dnslab::runRq3Snapshot(CollisionSource, Tmp.Path);
  } catch (const dnslab::AggregationError &Err) {
    CollisionThrew = (Err.exitCode() == 2);
  }
  assert(CollisionThrew);
  assert(readText(CollisionSource) == ShortContent);
}

void testResolverMatrixAggregateAndCapabilityReportAndRollups() {
  ScopedTempDir Tmp("dnslab_matrix_cap");
  const auto MatrixKresd = Tmp.Path / "matrix_kresd";
  writeText(
      MatrixKresd / "_summary" / "matrix_manifest.json",
      R"({"matrix_name":"m_kresd","source_queue_dir":"/tmp/q_gen","runtime_env":{"DNS_DIFF_SECONDARY_RESOLVER":"kresd"}})"
      "\n");
  writeText(
      MatrixKresd / "_summary" / "variant_summary.tsv",
      "variant_name\trun_count\tvariance_status\tmutator\tcache-delta\ttriage\tsymcc\taggregation_key\tbaseline_compare_key\ttotal_samples_mean\ttotal_samples_stddev\n"
      "full_stack\t5\tok\ton\ton\ton\ton\t{}\t{}\t10.000000\t1.000000\n"
      "afl_only\t5\tok\ton\ton\ton\toff\t{}\t{}\t8.000000\t1.000000\n");
  writeText(
      MatrixKresd / "matrix_runs" / "full_stack" / "run-01" /
          "producer_execution_manifest.json",
      R"({"execution_mode":"independent_producer_generation","queue_snapshot":{"path":"/tmp/q_gen"}})"
      "\n");
  writeText(
      MatrixKresd / "matrix_runs" / "afl_only" / "run-01" /
          "producer_execution_manifest.json",
      R"({"execution_mode":"shared_queue_replay","queue_snapshot":{"path":"/tmp/q_replay"}})"
      "\n");

  const auto AggOut = Tmp.Path / "agg_out";
  assert(dnslab::runResolverMatrixAggregate({MatrixKresd}, AggOut) == 0);
  const auto VarTable =
      dnslab::parseTsvFile(AggOut / "resolver_variant_summary.tsv");
  assert(VarTable.Rows.size() == 2U);
  assert(VarTable.Rows[0].at("secondary_resolver") == "knot-resolver");
  assert(VarTable.Rows[0].at("execution_mode") ==
         "independent_producer_generation");
  assert(VarTable.Rows[0].at("generation_evidence") == "true");
  assert(VarTable.Rows[0].at("source_queue_dir") == "/tmp/q_gen");
  assert(VarTable.Rows[1].at("execution_mode") == "shared_queue_replay");
  assert(VarTable.Rows[1].at("generation_evidence") == "false");

  const auto FullTable =
      dnslab::parseTsvFile(AggOut / "resolver_full_stack.tsv");
  assert(FullTable.Rows.size() == 1U);
  assert(FullTable.Rows[0].at("secondary_resolver") == "knot-resolver");

  // Capability report with post-migration integration_mode
  const auto ReplayDir = Tmp.Path / "replay_matrix";
  const auto BatchDir = Tmp.Path / "batch";
  const auto CapOut = Tmp.Path / "cap_out";
  writeText(
      ReplayDir / "matrix.tsv",
      "resolver\tcapability\tstatus\tstarted_at\tfinished_at\tscript\n"
      "unbound\treplay_real\tpass\t2026-05-14T07:03:00Z\t2026-05-14T07:03:01Z\tu.sh\n"
      "smartdns\tbuild_real\tpass\t2026-05-14T07:03:02Z\t2026-05-14T07:03:04Z\tsb.sh\n"
      "smartdns\treplay_real\tpass\t2026-05-14T07:03:04Z\t2026-05-14T07:03:07Z\tsr.sh\n"
      "maradns\tbuild_real\tpass\t2026-05-14T07:03:00Z\t2026-05-14T07:03:02Z\tmb.sh\n"
      "kresd\treplay_real\tpass\t2026-05-14T07:03:00Z\t2026-05-14T07:03:02Z\tkr.sh\n");
  writeText(BatchDir / "matrix_run_status.tsv",
            "resolver\tstatus\twork_root\tmatrix_file\n"
            "unbound\tpass\t/tmp/u\tu.json\n"
            "smartdns\tpass\t/tmp/s\ts.json\n");
  writeText(
      BatchDir / "_resolver_summary" / "resolver_full_stack.tsv",
      "resolver_pair\tsecondary_resolver\trun_count\tvariance_status\ttotal_samples_mean\tcluster_count_mean\tneeds_review_count_mean\toracle_audit_candidate_count_mean\tsemantic_diff_count_mean\n"
      "bind9_vs_unbound\tunbound\t2\tok\t1.000000\t1.000000\t1.000000\t1.000000\t1.000000\n"
      "bind9_vs_smartdns\tsmartdns\t2\tok\t1.000000\t1.000000\t1.000000\t0.000000\t0.000000\n");
  writeText(BatchDir / "unbound" / "matrix_runs" / "full_stack" / "run-01" /
                "campaign_reports" / "rep-01" / "summary.json",
            R"({"semantic_counts":{"oracle_and_cache_diff":1}})"
            "\n");

  assert(dnslab::runResolverCapabilityReport(ReplayDir, BatchDir, CapOut) == 0);
  const auto CapTsv =
      dnslab::parseTsvFile(CapOut / "resolver_capability_summary.tsv");
  assert(CapTsv.Headers.size() == 22U);
  assert(CapTsv.Rows.size() == 4U);
  std::map<std::string, std::string> Modes;
  for (const auto &Row : CapTsv.Rows) {
    Modes[Row.at("resolver")] = Row.at("integration_mode");
  }
  assert(Modes.at("unbound") == "native_orchestrator");
  assert(Modes.at("smartdns") == "native_cpp_harness");
  assert(Modes.at("maradns") == "native_cpp_harness_with_preload_shim");
  assert(Modes.at("knot-resolver") ==
         "native_cpp_harness_with_selfcontained_runtime");
  assert(fs::is_regular_file(CapOut / "resolver_adapter_cost.tsv"));
  assert(fs::is_regular_file(CapOut / "resolver_build_replay_matrix.tsv"));
  assert(fs::is_regular_file(CapOut / "resolver_semantic_distribution.tsv"));

  // Replay matrix manifest helper
  const auto ManifestJson = Tmp.Path / "manifest.json";
  assert(dnslab::runReplayMatrixManifest(ReplayDir / "matrix.tsv", ManifestJson,
                                         ReplayDir) == 0);
  const auto ManifestObj = dnslab::json::loadRequiredJsonObject(ManifestJson);
  assert(*dnslab::json::getStrictInt64(
             dnslab::json::findField(ManifestObj, "record_count")) == 5);
  assert(*dnslab::json::getStrictBool(
             dnslab::json::findField(ManifestObj, "all_passed")) == true);

  // Batch summary rollup (rq3-ablation canonical 3 variants + NA on non-ok)
  const auto RollupBase = Tmp.Path / "rollup";
  writeText(
      RollupBase / "unbound" / "full_stack" / "campaign_aggregates" /
          "20260525_000001" / "summary.json",
      R"({"run_count":1,"variance_status":"insufficient_runs","aggregation_key":{"resolver_pair":"bind9_vs_unbound"},"aggregates":{}})"
      "\n");
  writeText(
      RollupBase / "unbound" / "full_stack" / "aggregate_input" / "run-01" /
          "summary.json",
      R"({"semantic_counts":{"valid_negative":3}})"
      "\n");
  assert(dnslab::runBatchSummaryRollup("rq3-ablation", RollupBase, "10", "60") ==
         0);
  const auto RollupTable =
      dnslab::parseTsvFile(RollupBase / "resolver_variant_summary.tsv");
  assert(RollupTable.Headers.size() == 22U);
  assert(RollupTable.Rows.size() == 1U);
  assert(RollupTable.Rows[0].at("total_samples_mean") == "NA");
  assert(RollupTable.Rows[0].at("execution_mode") == "shared_queue_replay");
  assert(RollupTable.Rows[0].at("generation_evidence") == "false");
}

} // namespace

int main() {
  testCampaignAggregateAllStatusesAndWriteBeforeFail();
  testRq3SnapshotLegacyNormalizationAndCollisionGuard();
  testResolverMatrixAggregateAndCapabilityReportAndRollups();
  std::cout << "ALL_AGGREGATION_TESTS_PASS\n";
  return 0;
}
