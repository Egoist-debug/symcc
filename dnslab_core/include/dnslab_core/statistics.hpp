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
double tCritical95(size_t DegreesOfFreedom);
MetricStatistics computeMetricStatistics(const std::vector<double> &Values);
json::Value toJson(const MetricStatistics &Input);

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
