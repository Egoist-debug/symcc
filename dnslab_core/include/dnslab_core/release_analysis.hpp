#pragma once

#include "dnslab_core/json_value.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnslab {

class ReleaseAnalysisError : public std::runtime_error {
public:
  explicit ReleaseAnalysisError(const std::string &Message, int ExitCode = 1)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 1;
};

struct HelperMetricsBackfill {
  std::filesystem::path RunDir;
  std::filesystem::path StatsFile;
  std::int64_t SuccessfulExecutions = 0;
  std::int64_t FailedExecutions = 0;
  std::int64_t OkTimeMs = 0;
  std::int64_t FailTimeMs = 0;
  std::optional<std::int64_t> SolverTimeMs;
  std::optional<double> SolverTimeSec;
  std::int64_t SymccQueueExpansions = 0;
  std::int64_t DedupSkippedOutputs = 0;
  std::int64_t Dst1WireIneligibleInputs = 0;
  std::int64_t PoisonIneligibleInputs = 0;
  std::int64_t PoisonIneligibleOutputs = 0;
  std::int64_t HighValueCandidates = 0;
  std::int64_t HighValueProcessed = 0;
  std::int64_t HighValueNewCoverage = 0;
  std::int64_t HighValueNewInteresting = 0;
  bool HelperLogPresent = false;
  std::int64_t GeneratedCandidatesTotal = 0;
  std::int64_t StagedCandidatesTotal = 0;
  std::int64_t ZeroGenRuns = 0;
  std::int64_t LoggedRuns = 0;
  std::optional<json::Value> SourceRunResult;
};

struct Rq4AttributeOptions {
  std::filesystem::path EdgesFile;
  std::filesystem::path CorpusDir;
  std::filesystem::path AflBin;
  std::optional<std::filesystem::path> CovBin;
  std::optional<std::string> CovLdLibraryPath;
  std::vector<std::filesystem::path> CovObjects;
  std::optional<std::filesystem::path> GreyboxProfdata;
  bool CovContinuousProfile = false;
  std::filesystem::path OutputDir;
  std::string AflShowmapBin = "afl-showmap";
  std::string LlvmProfdataBin = "llvm-profdata";
  std::string LlvmCovBin = "llvm-cov";
  std::vector<std::string> TargetArgs;
  std::map<std::string, std::string> Environment;
  int TimeoutMs = 5000;
};

HelperMetricsBackfill
parseHelperMetricsBackfill(const std::filesystem::path &RunDir);

json::Value helperMetricsBackfillToJson(const HelperMetricsBackfill &Data);

int runBackfillHelperMetrics(
    const std::filesystem::path &RunDir,
    const std::optional<std::filesystem::path> &OutputPath = std::nullopt);

int runRq4Attribute(const Rq4AttributeOptions &Options);

} // namespace dnslab
