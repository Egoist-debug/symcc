#pragma once

#include "dnslab_core/json_value.hpp"

#include <filesystem>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace dnslab {

class StatisticsError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct MetricStatistics {
  size_t Count = 0;
  double Mean = 0.0;
  double Min = 0.0;
  double Max = 0.0;
  double Stddev = 0.0;
  std::optional<double> SampleStddev;
  std::optional<double> StandardError;
  std::optional<double> Ci95Lower;
  std::optional<double> Ci95Upper;
};

struct TwoSampleTestResult {
  std::string Status = "insufficient_runs";
  std::string Method = "none";
  size_t N1 = 0;
  size_t N2 = 0;
  std::optional<double> U1;
  std::optional<double> U2;
  std::optional<double> UMin;
  std::optional<double> PValueTwoSided;
  std::optional<double> VarghaDelaneyA12;
  std::string A12Magnitude = "NA";
};

struct PairedRandomizationTestResult {
  std::string Status = "insufficient_pairs";
  std::string Method = "none";
  size_t PairCount = 0;
  std::optional<double> MeanDifference;
  std::optional<double> PValueTwoSided;
};

inline constexpr const char *kMetricNames[] = {
    "total_samples",
    "included_samples",
    "excluded_samples",
    "unknown_samples",
    "needs_review_count",
    "cluster_count",
    "repro_rate",
    "oracle_audit_candidate_count",
    "semantic_diff_count",
};

inline constexpr const char *kRequiredCanonicalMetrics[] = {
    "oracle_audit_candidate_count",
    "semantic_diff_count",
};

json::Value::Object statisticsContract();
json::Value::Object nonParametricStatisticsContract();
double tCritical95(size_t DegreesOfFreedom);
MetricStatistics computeMetricStatistics(const std::vector<double> &Values);
json::Value toJson(const MetricStatistics &Input);

std::string classifyA12Magnitude(double A12);
TwoSampleTestResult
computeMannWhitneyUAndA12(const std::vector<double> &Sample1,
                          const std::vector<double> &Sample2);
TwoSampleTestResult computeMannWhitneyUAndA12Optional(
    const std::vector<std::optional<double>> &Sample1,
    const std::vector<std::optional<double>> &Sample2);
PairedRandomizationTestResult
computePairedRandomizationTest(const std::vector<double> &Differences);
json::Value toJson(const TwoSampleTestResult &Input);
json::Value toJson(const PairedRandomizationTestResult &Input);

std::optional<double> parseStrictCountMetric(const json::Value *Item);
std::optional<double> parseStrictRateMetric(const json::Value *Item);
std::map<std::string, std::optional<double>>
extractCampaignMetrics(const json::Value::Object &SummaryPayload);

std::string formatFloat6(double Value);
std::string formatStatOrNa(const std::optional<double> &Value);
std::string formatCountMetricCell(const std::string &MetricName,
                                  const std::optional<double> &Value);

std::string sanitizeTsvCell(std::string_view Input);
void writeVarianceTsv(
    const std::filesystem::path &OutputDir, const std::string &VarianceStatus,
    const std::map<std::string, MetricStatistics> &Aggregates);

struct TsvTable {
  std::vector<std::string> Headers;
  std::vector<std::map<std::string, std::string>> Rows;
};

TsvTable parseTsvFile(const std::filesystem::path &InputPath);

} // namespace dnslab
