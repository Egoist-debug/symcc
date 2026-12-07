#pragma once

#include "dnslab_core/cache_analysis.hpp"
#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/json_value.hpp"
#include "dnslab_core/oracle.hpp"
#include "dnslab_core/resolver_adapter.hpp"
#include "dnslab_core/resolver_lock.hpp"
#include "dnslab_core/transcript.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace dnslab {

class TargetOpsError : public std::runtime_error {
public:
  TargetOpsError(const std::string &Message, int ExitCode = 2)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 2;
};

struct ResolverRunResult {
  CommandResult DumpResult;
  CommandResult RunResult;
  OracleArtifact Oracle;
  std::filesystem::path BeforeCache;
  std::filesystem::path AfterCache;
  std::filesystem::path StderrPath;
  std::vector<std::filesystem::path> Logs;
  std::optional<FailureEvidence> Failure;
};

struct SyncReplayResult {
  SampleIdentity Identity;
  SampleMeta Meta;
  StateFingerprint Fingerprint;
  CacheDiffResult CacheDiff;
  TriageRecord Triage;
  json::Value::Object OraclePayload;
  std::map<std::string, json::Value::Object> OracleByResolver;
  std::map<std::string, ResolverRunResult> ResolverRuns;
  std::map<std::string, std::string> SkippedResolvers;
  std::map<std::string, std::filesystem::path> ResolverBuildRoots;
  std::map<std::string, std::filesystem::path> ResolverSourceRoots;
  std::vector<std::string> ExecutedResolvers;
  ResolverRunResult Bind9;
  ResolverRunResult Secondary;
  std::string SecondaryResolver = "unbound";
  std::filesystem::path ArtifactDir;
  std::optional<FailureEvidence> Failure;
  int ExitCode = 0;
  bool Failed = false;
};

struct SyncReplayCommandContext {
  std::filesystem::path Bind9BuildRoot;
  std::string SecondaryResolverName = "unbound";
  std::filesystem::path SecondaryBuildRoot;
  std::filesystem::path Bind9SourceRoot;
  std::filesystem::path SecondarySourceRoot;
  std::optional<std::string> RequestedResolversCsv;
};

struct TranscriptValidationResult {
  bool Valid = false;
  int ResponseCount = 0;
  int HeaderVersion = 0;
  std::uint16_t QueryLength = 0;
  std::uint16_t PostCheckLength = 0;
  size_t TotalBytes = 0;
  std::string ErrorMessage;
};

std::filesystem::path normalizeFsPath(const std::filesystem::path &InputPath);

std::vector<std::string> registeredCacheResolvers();
std::vector<std::string> registeredTargetNames();
std::string resolveCacheResolverAlias(std::string_view Input);
std::string resolveTargetAlias(std::string_view Input);

std::filesystem::path
defaultBuildRootForResolver(const std::filesystem::path &WorkspaceRoot,
                            const std::string &ResolverName);
std::filesystem::path
defaultSourceRootForResolver(const std::filesystem::path &BuildRoot,
                             const std::string &ResolverName);
std::filesystem::path resolveDefaultSourceRootForWorkspace(
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock,
    const std::string &ResolverName,
    const std::filesystem::path &FallbackRoot);
void setResolverBuildEnvForResolver(const std::string &ResolverName,
                                    const std::filesystem::path &BuildRoot);
std::optional<std::string>
buildRootEnvNameForResolver(const std::string &ResolverName);
std::optional<std::string>
sourceRootEnvNameForResolver(const std::string &ResolverName);
std::filesystem::path resolveSourceRootOverride(
    const std::vector<std::string> &Args, const std::string &OptionName,
    const std::filesystem::path &DefaultValue);

SyncReplayCommandContext resolveSyncReplayCommandContext(
    const std::vector<std::string> &Args,
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock);

SyncReplayResult executeSyncReplay(
    const std::filesystem::path &WorkspaceRoot,
    const std::optional<ResolverLockFile> &DefaultResolverLock,
    const ResolverRegistry &RuntimeRegistry,
    const std::filesystem::path &SamplePath,
    const std::filesystem::path &RunRoot, bool NestBySampleId,
    const std::filesystem::path &Bind9BuildRoot,
    const std::filesystem::path &SecondaryBuildRoot,
    const std::filesystem::path &Bind9SourceRoot,
    const std::filesystem::path &SecondarySourceRoot,
    const std::string &SecondaryResolverName,
    const std::optional<std::string> &RequestedResolversCsv = std::nullopt,
    const std::optional<std::string> &QueueEventId = std::nullopt);

json::Value buildSkippedResolversJson(
    const std::map<std::string, std::string> &SkippedResolvers);
json::Value buildResolverDiffsJson(const TriageRecord &Triage);
json::Value::Object buildResolverRunJson(const ResolverRunResult &Result);
json::Value::Object
buildSyncReplayCliOutput(const SyncReplayResult &ReplayResult);
std::string buildSyncReplayReplayCommand(
    const std::string &SelfExecutableCommand,
    const std::string &SourceQueueFile,
    const std::filesystem::path &ArtifactDir,
    const std::filesystem::path &Bind9BuildRoot,
    const std::filesystem::path &SecondaryBuildRoot,
    const std::string &SecondaryResolver,
    const std::map<std::string, std::filesystem::path> &ResolverBuildRoots,
    const std::map<std::string, std::filesystem::path> &ResolverSourceRoots,
    const std::vector<std::string> &ExecutedResolvers);

std::filesystem::path
runParseCache(const std::string &Resolver,
              const std::filesystem::path &DumpPath,
              const std::optional<std::filesystem::path> &OutputPath =
                  std::nullopt);

int runFetchTarget(const std::filesystem::path &WorkspaceRoot,
                   const std::string &Target);

int runDumpCache(
    const std::filesystem::path &WorkspaceRoot, const std::string &Target,
    const std::optional<std::filesystem::path> &SamplePath = std::nullopt,
    const std::optional<std::filesystem::path> &OutputPath = std::nullopt);

SyncReplayResult runReplayDiffCache(
    const std::filesystem::path &WorkspaceRoot,
    const std::filesystem::path &SamplePath,
    const std::optional<std::filesystem::path> &OutputDir = std::nullopt);

TranscriptValidationResult
validateDst1TwoPartTranscript(const std::vector<std::uint8_t> &Bytes,
                              const std::string &Label = "transcript");

int runTranscriptValidate(const std::filesystem::path &SamplePath);

} // namespace dnslab
