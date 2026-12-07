#pragma once

#include "dnslab_core/json_value.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnslab {

class PublicationAuditError : public std::runtime_error {
public:
  PublicationAuditError(const std::string &Message, int ExitCode = 2)
      : std::runtime_error(Message), ExitCode_(ExitCode) {}

  int exitCode() const { return ExitCode_; }

private:
  int ExitCode_ = 2;
};

struct PublicationAuditIssue {
  std::string Severity = "error";
  std::string Code;
  std::string MatrixRoot;
  std::string Scope;
  std::string Path;
  std::string Detail;
};

struct MatrixAuditResult {
  std::string MatrixRoot;
  std::string Status = "ready";
  int VariantCount = 0;
  int RunCount = 0;
  int CaseStudyCount = 0;
  int GenerativeVariantCount = 0;
  std::vector<std::string> LegacyNonGenerativeVariants;
  std::vector<PublicationAuditIssue> Issues;
};

struct PublicationAuditReport {
  std::string ContractName = "publication_readiness_audit";
  int ContractVersion = 1;
  std::string GeneratedAt;
  std::string Status = "ready";
  int MinimumRuns = 5;
  int MinimumCaseStudies = 2;
  int MatrixCount = 0;
  int ReadyMatrixCount = 0;
  int IssueCount = 0;
  std::vector<MatrixAuditResult> Matrices;
};

json::Value toJson(const PublicationAuditIssue &Input);
json::Value toJson(const MatrixAuditResult &Input);
json::Value toJson(const PublicationAuditReport &Input);

void auditProducerExecutionManifest(
    const json::Value::Object *RunObj,
    const std::filesystem::path &ExpectedRunDir,
    const std::string &VariantName, int RepeatIndex,
    const std::map<std::string, std::string> &ExpectedEnv,
    const std::filesystem::path &MatrixRoot, const std::string &Scope,
    bool AllowLegacyNonGenerativeReplay,
    std::set<std::string> &SeenProducerRunIds,
    std::set<std::int64_t> &SeenRandomSeeds,
    std::vector<PublicationAuditIssue> &Issues);

PublicationAuditReport auditPublicationMatrices(
    const std::vector<std::filesystem::path> &MatrixRoots, int MinimumRuns = 5,
    int MinimumCaseStudies = 2);

int runPublicationAudit(
    const std::vector<std::filesystem::path> &MatrixRoots,
    const std::optional<std::filesystem::path> &OutputDir = std::nullopt,
    int MinimumRuns = 5, int MinimumCaseStudies = 2);

} // namespace dnslab
