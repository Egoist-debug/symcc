#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/statistics.hpp"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cmath>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <string>

namespace {

dnslab::json::Value::Object validSummary() {
  return std::get<dnslab::json::Value::Object>(
      dnslab::json::parse(
          R"({
            "total_samples": 2,
            "needs_review_count": 0,
            "cluster_count": 0,
            "repro_rate": 0.5,
            "oracle_audit_candidate_count": 0,
            "semantic_diff_count": 0,
            "metric_denominators": {
              "analysis_state": {"included": 2, "excluded": 0, "unknown": 0}
            },
            "comparability": {
              "aggregation_key": {"variant_name": "test"}
            }
          })")
          .storage());
}

} // namespace

int main() {
  // 1. Single-run statistics preserve std::nullopt and TSV uses "NA"
  {
    const auto Stats = dnslab::computeMetricStatistics({7.0});
    assert(Stats.Count == 1U);
    assert(Stats.Mean == 7.0);
    assert(Stats.Stddev == 0.0);
    assert(!Stats.SampleStddev.has_value());
    assert(!Stats.StandardError.has_value());
    assert(!Stats.Ci95Lower.has_value());
    assert(!Stats.Ci95Upper.has_value());

    const auto JsonStats = dnslab::toJson(Stats).dump(0);
    assert(JsonStats.find("\"sample_stddev\":null") != std::string::npos);
    assert(JsonStats.find("\"ci95_lower\":null") != std::string::npos);

    const auto Root =
        std::filesystem::temp_directory_path() / "dnslab_statistics_test";
    std::filesystem::remove_all(Root);
    std::filesystem::create_directories(Root);
    dnslab::writeVarianceTsv(Root, "ok", {{"total_samples", Stats}});
    const auto Table = dnslab::parseTsvFile(Root / "variance.tsv");
    assert(Table.Rows.size() == 1U);
    assert(Table.Rows[0].at("metric") == "total_samples");
    assert(Table.Rows[0].at("ci95_lower") == "NA");
    assert(Table.Rows[0].at("sample_stddev") == "NA");
    std::filesystem::remove_all(Root);
  }

  // 2. Multi-run Student-t CI and invalid stat inputs
  {
    const auto Stats = dnslab::computeMetricStatistics({10.0, 20.0});
    assert(Stats.Mean == 15.0);
    assert(Stats.SampleStddev.has_value());
    assert(std::fabs(*Stats.SampleStddev - std::sqrt(50.0)) < 1e-9);
    assert(Stats.Ci95Lower.has_value());
    assert(std::fabs(*Stats.Ci95Lower - (-48.53)) < 1e-6);

    assert(dnslab::tCritical95(30) == 2.042);
    assert(dnslab::tCritical95(31) == 1.96);
    assert(dnslab::statisticsContract().at("confidence_interval_method").dump(0) ==
           "\"student_t_df_le_30_normal_asymptotic\"");

    auto expectStatError = [](const std::vector<double> &Vals) {
      bool Threw = false;
      try {
        (void)dnslab::computeMetricStatistics(Vals);
      } catch (const dnslab::StatisticsError &) {
        Threw = true;
      }
      assert(Threw);
    };
    expectStatError({});
    expectStatError({std::numeric_limits<double>::quiet_NaN()});
    expectStatError({std::numeric_limits<double>::infinity()});
    expectStatError({-std::numeric_limits<double>::infinity()});

    bool ZeroDfThrew = false;
    try {
      (void)dnslab::tCritical95(0);
    } catch (const dnslab::StatisticsError &) {
      ZeroDfThrew = true;
    }
    assert(ZeroDfThrew);
  }

  // 3. Missing/invalid metrics & strict rejection of bool / quoted strings
  {
    const auto EmptyMetrics = dnslab::extractCampaignMetrics({});
    for (const char *Name : dnslab::kMetricNames) {
      assert(!EmptyMetrics.at(Name).has_value());
    }

    for (const auto &BadJson :
         {"null", "true", "false", "-1", "\"0\"", "\"bad\"", "0.5"}) {
      auto Payload = validSummary();
      Payload["cluster_count"] = dnslab::json::parse(BadJson);
      const auto Extracted = dnslab::extractCampaignMetrics(Payload);
      assert(!Extracted.at("cluster_count").has_value());
    }

    for (const auto &BadRate :
         {"null", "true", "false", "-0.1", "1.1", "\"0.5\"", "\"bad\""}) {
      auto Payload = validSummary();
      Payload["repro_rate"] = dnslab::json::parse(BadRate);
      const auto Extracted = dnslab::extractCampaignMetrics(Payload);
      assert(!Extracted.at("repro_rate").has_value());
    }

    const auto ValidMetrics = dnslab::extractCampaignMetrics(validSummary());
    assert(ValidMetrics.at("cluster_count").has_value() &&
           *ValidMetrics.at("cluster_count") == 0.0);
    assert(ValidMetrics.at("repro_rate").has_value() &&
           *ValidMetrics.at("repro_rate") == 0.5);
  }

  return 0;
}
