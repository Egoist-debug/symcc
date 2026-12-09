#pragma once

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnslab {

class AggregationError : public std::runtime_error {
public:
  AggregationError(const std::string &Message, int ExitCode = 2)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 2;
};

int runCampaignAggregate(
    const std::filesystem::path &ReportsRoot,
    const std::optional<std::filesystem::path> &OutputDir = std::nullopt);

int runResolverMatrixAggregate(
    const std::vector<std::filesystem::path> &MatrixRoots,
    const std::optional<std::filesystem::path> &OutputDir = std::nullopt);

int runRq3Snapshot(const std::filesystem::path &ResolverVariantSummaryTsv,
                   const std::filesystem::path &OutputDir);

int runResolverCapabilityReport(
    const std::filesystem::path &ReplayMatrixDir,
    const std::filesystem::path &MatrixBatchDir,
    const std::optional<std::filesystem::path> &OutputDir = std::nullopt);

int runReplayMatrixManifest(const std::filesystem::path &MatrixTsvPath,
                            const std::filesystem::path &OutputJsonPath,
                            const std::filesystem::path &OutputDir);

int runBatchSummaryRollup(const std::string &Mode,
                          const std::filesystem::path &BaseDir,
                          const std::string &QueueLimit,
                          const std::string &BudgetSec);

struct TimeseriesPoint {
  std::string Target;
  std::string Arm;
  int RepeatIndex = 1;
  double ElapsedSec = 0.0;
  std::optional<double> StableUniqueEdges;
  std::optional<double> CorpusImported;
  std::optional<double> ValidCorpusSize;
};

void writeTimeseriesTsv(const std::filesystem::path &OutputPath,
                        const std::vector<TimeseriesPoint> &Points);

int runEqualWallAggregate(const std::filesystem::path &ManifestJsonPath,
                          const std::filesystem::path &OutputDir,
                          const std::string &BaselineArmOverride = "");

} // namespace dnslab
