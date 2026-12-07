#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dnslab {

inline constexpr const char *kQueueSnapshotDigestAlgorithm =
    "sha256-relative-path-size-content-v2";

class MatrixRunnerError : public std::runtime_error {
public:
  MatrixRunnerError(const std::string &Message, int ExitCode = 2)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 2;
};

struct QueueSnapshotDigestResult {
  std::filesystem::path Path;
  std::string SnapshotId;
  std::string Algorithm = kQueueSnapshotDigestAlgorithm;
  std::int64_t FileCount = 0;
  std::int64_t SizeBytes = 0;
};

struct FileIntegrityInfo {
  std::optional<std::int64_t> SizeBytes;
  std::optional<std::string> Sha256;
};

QueueSnapshotDigestResult
computeQueueSnapshotDigestV2(const std::filesystem::path &Dir);

FileIntegrityInfo computeFileIntegrity(const std::filesystem::path &Path);

std::optional<std::int64_t>
parseStrictProducerRandomSeed(std::string_view RawSeed);

int runCampaignMatrix(const std::filesystem::path &MatrixFile, double BudgetSec,
                      int Repeat, const std::filesystem::path &WorkRoot);

int runQueueSnapshotDigestCommand(const std::filesystem::path &QueueDir);

int runPrepareSharedQueue(
    const std::filesystem::path &SourceDir,
    const std::filesystem::path &QueueDir, int Limit, const std::string &Mode,
    const std::optional<std::filesystem::path> &WorkRootOverride = std::nullopt);

int runPrepareWorkRoot(const std::filesystem::path &WorkRoot);

int runProducerManifestValidateSeed(const std::string &Seed);
int runProducerManifestInitIdentity(const std::string &Seed);
int runProducerManifestWriteFromEnv();
int runProducerManifestCheckRunning(const std::filesystem::path &ManifestPath);
int runProducerManifestSeedProvenanceWriteFromEnv();
int runProducerManifestSeedProvenanceShow(
    const std::filesystem::path &FilePath);

int runLiveSeedSync(const std::filesystem::path &ManifestPath,
                    const std::filesystem::path &SourceQueue,
                    const std::filesystem::path &SourceProvenance,
                    const std::filesystem::path &TargetQueue,
                    const std::filesystem::path &TargetProvenance);

int runFrontierSync(const std::filesystem::path &FeedbackRoot,
                    const std::filesystem::path &TextManifest,
                    const std::filesystem::path &JsonManifest,
                    const std::filesystem::path &ProducerRoot, bool InitOnly);

} // namespace dnslab
