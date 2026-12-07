#pragma once

#include "dnslab_core/json_value.hpp"

#include <filesystem>
#include <optional>
#include <string>

namespace dnslab {

struct FollowDiffRunArtifacts {
  std::filesystem::path WorkDir;
  std::filesystem::path FollowRoot;
  std::filesystem::path StatePath;
  std::filesystem::path WindowSummaryPath;
  std::string RunId;
  std::string ExitReason;
  int ExitCode = 0;
  size_t CompletedCount = 0;
  size_t FailedCount = 0;
  size_t ScannedCount = 0;
  std::optional<std::string> LastQueueEventId;
};

struct CampaignCloseArtifacts {
  std::filesystem::path WorkDir;
  std::filesystem::path FollowRoot;
  std::filesystem::path SummaryPath;
  std::filesystem::path WindowSummaryPath;
  std::string ExitReason;
  int ExitCode = 0;
  std::optional<std::string> RunId;
  size_t SampleCount = 0;
  size_t SemanticFrontierEntryCount = 0;
};

struct FollowDiffStateData {
  std::optional<std::string> RunId;
  std::optional<std::string> LastExitReason;
  std::optional<std::string> LastAttemptTs;
  std::optional<std::string> LastScanTs;
  std::optional<std::string> LastQueueEventId;
  std::optional<std::string> RunningSampleId;
  std::optional<json::Value::Object> AggregationKey;
  std::optional<json::Value::Object> BaselineCompareKey;
  size_t RetryCount = 0;
  size_t CompletedCount = 0;
  size_t FailedCount = 0;
  size_t ScannedCount = 0;
};

FollowDiffStateData
loadFollowDiffStateStrict(const std::filesystem::path &StatePath);
json::Value::Object inspectSemanticFrontierSidecar(
    const std::filesystem::path &FollowRoot,
    const std::optional<std::filesystem::path> &WorkDir = std::nullopt);
std::filesystem::path writeCampaignCloseSummaryWithContext(
    const std::filesystem::path &WorkDir,
    const std::filesystem::path &FollowRoot,
    const json::Value::Object &BaseSummary,
    const std::string &SecondaryResolver = "unbound");

std::filesystem::path defaultFollowDiffRoot();
int runFollowDiffLoop();
FollowDiffRunArtifacts runFollowDiffOnce();
FollowDiffRunArtifacts
runFollowDiffWindow(double BudgetSec, bool RetryFailed = false,
                    std::optional<std::string> QueueTailId = std::nullopt);
CampaignCloseArtifacts runCampaignClose(double BudgetSec);

json::Value toJson(const FollowDiffRunArtifacts &Input);
json::Value toJson(const CampaignCloseArtifacts &Input);

} // namespace dnslab
