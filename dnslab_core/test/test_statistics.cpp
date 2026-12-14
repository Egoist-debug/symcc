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

  // 4. Mann-Whitney U (exact DP + tie/large continuity-corrected normal) & Vargha-Delaney A12
  {
    // 4a. Exact DP: 3 vs 3 completely separated -> U1=9, U2=0, p=2/20=0.1, A12=1.0 (large)
    {
      const auto R = dnslab::computeMannWhitneyUAndA12({10.0, 11.0, 12.0},
                                                       {1.0, 2.0, 3.0});
      assert(R.Status == "ok");
      assert(R.Method == "exact_dp");
      assert(R.N1 == 3U && R.N2 == 3U);
      assert(std::fabs(*R.U1 - 9.0) < 1e-12);
      assert(std::fabs(*R.U2 - 0.0) < 1e-12);
      assert(std::fabs(*R.UMin - 0.0) < 1e-12);
      assert(std::fabs(*R.PValueTwoSided - 0.1) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 1.0) < 1e-12);
      assert(R.A12Magnitude == "large");
    }

    // 4b. Exact DP: 5 vs 5 completely separated -> p=2/252=1/126, A12=1.0
    {
      const auto R = dnslab::computeMannWhitneyUAndA12(
          {10.0, 11.0, 12.0, 13.0, 14.0}, {1.0, 2.0, 3.0, 4.0, 5.0});
      assert(R.Status == "ok");
      assert(R.Method == "exact_dp");
      assert(std::fabs(*R.U1 - 25.0) < 1e-12);
      assert(std::fabs(*R.PValueTwoSided - (1.0 / 126.0)) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 1.0) < 1e-12);
      assert(R.A12Magnitude == "large");

      // Symmetry under swap: same p-value, A12 -> 1 - A12 = 0.0
      const auto Swapped = dnslab::computeMannWhitneyUAndA12(
          {1.0, 2.0, 3.0, 4.0, 5.0}, {10.0, 11.0, 12.0, 13.0, 14.0});
      assert(std::fabs(*Swapped.PValueTwoSided - *R.PValueTwoSided) < 1e-12);
      assert(std::fabs(*Swapped.VarghaDelaneyA12 - 0.0) < 1e-12);
      assert(Swapped.A12Magnitude == "large");
    }

    // 4c. Exact DP: 4 vs 4 interleaved -> U1=10, U2=6, p=24/35, A12=0.625 (small)
    {
      const auto R = dnslab::computeMannWhitneyUAndA12({1.0, 5.0, 6.0, 9.0},
                                                       {2.0, 3.0, 4.0, 8.0});
      assert(R.Status == "ok");
      assert(R.Method == "exact_dp");
      assert(std::fabs(*R.U1 - 10.0) < 1e-12);
      assert(std::fabs(*R.U2 - 6.0) < 1e-12);
      assert(std::fabs(*R.PValueTwoSided - (24.0 / 35.0)) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 0.625) < 1e-12);
      assert(R.A12Magnitude == "small");
    }

    // 4d. Ties 5 vs 5 -> tie-corrected continuity-corrected normal approximation
    // X={10,10,12,14,15}, Y={8,10,10,11,12}: U1=18.5, A12=0.74, VarU=385/18, z=5.5/sqrt(385/18)
    {
      const auto R = dnslab::computeMannWhitneyUAndA12(
          {10.0, 10.0, 12.0, 14.0, 15.0}, {8.0, 10.0, 10.0, 11.0, 12.0});
      assert(R.Status == "ok");
      assert(R.Method == "asymptotic_tie_continuity_corrected");
      assert(std::fabs(*R.U1 - 18.5) < 1e-12);
      assert(std::fabs(*R.U2 - 6.5) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 0.74) < 1e-12);
      assert(R.A12Magnitude == "large");
      const double ExpectedZ = 5.5 / std::sqrt(385.0 / 18.0);
      const double ExpectedP = std::erfc(ExpectedZ / std::sqrt(2.0));
      assert(std::fabs(*R.PValueTwoSided - ExpectedP) < 1e-12);
    }

    // 4e. All tied -> p=1.0, A12=0.5 (negligible)
    {
      const auto R = dnslab::computeMannWhitneyUAndA12({5.0, 5.0, 5.0, 5.0},
                                                       {5.0, 5.0, 5.0, 5.0});
      assert(R.Status == "ok");
      assert(std::fabs(*R.PValueTwoSided - 1.0) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 0.5) < 1e-12);
      assert(R.A12Magnitude == "negligible");
    }

    // 4f. Large sample (n1=25, n2=25) -> asymptotic branch
    {
      std::vector<double> X, Y;
      for (int I = 1; I <= 25; ++I) {
        Y.push_back(static_cast<double>(I));
        X.push_back(static_cast<double>(100 + I));
      }
      const auto R = dnslab::computeMannWhitneyUAndA12(X, Y);
      assert(R.Status == "ok");
      assert(R.Method == "asymptotic_tie_continuity_corrected");
      assert(std::fabs(*R.U1 - 625.0) < 1e-12);
      assert(std::fabs(*R.VarghaDelaneyA12 - 1.0) < 1e-12);
      const double ExpectedZ = 312.0 / std::sqrt(2656.25);
      const double ExpectedP = std::erfc(ExpectedZ / std::sqrt(2.0));
      assert(std::fabs(*R.PValueTwoSided - ExpectedP) < 1e-12);
    }

    // 4g. Insufficient runs (n < 3) and missing values -> strict null / NA
    {
      const auto Insuff = dnslab::computeMannWhitneyUAndA12({1.0, 2.0},
                                                            {3.0, 4.0, 5.0});
      assert(Insuff.Status == "insufficient_runs");
      assert(!Insuff.PValueTwoSided.has_value());
      assert(!Insuff.VarghaDelaneyA12.has_value());
      assert(dnslab::formatStatOrNa(Insuff.PValueTwoSided) == "NA");
      const auto JsonOut = dnslab::toJson(Insuff).dump(0);
      assert(JsonOut.find("\"status\":\"insufficient_runs\"") != std::string::npos);
      assert(JsonOut.find("\"p_value_two_sided\":null") != std::string::npos);
      assert(JsonOut.find("\"vargha_delaney_a12\":null") != std::string::npos);

      const auto Missing = dnslab::computeMannWhitneyUAndA12Optional(
          {1.0, std::nullopt, 3.0}, {4.0, 5.0, 6.0});
      assert(Missing.Status == "missing_values");
      assert(!Missing.PValueTwoSided.has_value());
      assert(!Missing.VarghaDelaneyA12.has_value());
    }

    // 4h. Non-finite rejection
    {
      bool Threw = false;
      try {
        (void)dnslab::computeMannWhitneyUAndA12(
            {1.0, std::numeric_limits<double>::quiet_NaN(), 3.0},
            {4.0, 5.0, 6.0});
      } catch (const dnslab::StatisticsError &) {
        Threw = true;
      }
      assert(Threw);
    }
  }

  // 5. Paired sign-flip randomization test for runs sharing repeat seeds.
  {
    const auto Separated =
        dnslab::computePairedRandomizationTest({1.0, 2.0, 3.0});
    assert(Separated.Status == "ok");
    assert(Separated.Method == "exact_sign_flip");
    assert(Separated.PairCount == 3U);
    assert(std::fabs(*Separated.MeanDifference - 2.0) < 1e-12);
    assert(std::fabs(*Separated.PValueTwoSided - 0.25) < 1e-12);

    const auto Balanced =
        dnslab::computePairedRandomizationTest({1.0, -1.0, 1.0, -1.0});
    assert(Balanced.Status == "ok");
    assert(std::fabs(*Balanced.PValueTwoSided - 1.0) < 1e-12);

    const auto Insufficient =
        dnslab::computePairedRandomizationTest({2.0, 1.0});
    assert(Insufficient.Status == "insufficient_pairs");
    assert(!Insufficient.PValueTwoSided.has_value());
    assert(!Insufficient.MeanDifference.has_value());

    const auto JsonOut = dnslab::toJson(Separated).dump(0);
    assert(JsonOut.find("\"method\":\"exact_sign_flip\"") != std::string::npos);
    assert(JsonOut.find("\"p_value_two_sided\":0.25") != std::string::npos);
  }

  return 0;
}
