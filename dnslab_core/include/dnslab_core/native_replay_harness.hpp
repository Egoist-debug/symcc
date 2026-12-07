#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dnslab {

struct HarnessTranscript {
  std::vector<uint8_t> ClientQuery;
  std::vector<std::vector<uint8_t>> Responses;
  std::vector<uint8_t> PostCheckQuery;
};

HarnessTranscript
parseHarnessTranscriptBytes(const std::vector<uint8_t> &Data);
HarnessTranscript
parseHarnessTranscriptFile(const std::filesystem::path &TranscriptPath);

struct ParsedWireName {
  std::vector<std::string> Labels;
  size_t WireEnd = 0;
};

struct ParsedQuestion {
  std::vector<std::string> Labels;
  std::vector<uint8_t> TypeAndClass;
  size_t NextOffset = 0;
};

class DnsWireValidator {
public:
  static ParsedWireName parseWireName(const std::vector<uint8_t> &Packet,
                                      size_t Offset);
  static ParsedQuestion parseQuestion(const std::vector<uint8_t> &Packet);
  static bool matchingQuestion(const std::vector<uint8_t> &Packet,
                               const std::vector<uint8_t> &Query);
  static bool isAcceptableDnsResponse(
      const std::vector<uint8_t> &Packet,
      const std::vector<uint8_t> &Query = {});
};

struct UpstreamSnapshot {
  size_t UpstreamQueriesSeen = 0;
  bool ResolverFetchStarted = false;
  bool FakeReplyDispatched = false;
};

class ReplayUpstream {
public:
  ReplayUpstream(std::vector<uint8_t> Query,
                 std::vector<std::vector<uint8_t>> Responses);

  using SendCallback = std::function<bool(const std::vector<uint8_t> &)>;

  bool reply(const std::vector<uint8_t> &Packet, const SendCallback &Send);
  UpstreamSnapshot snapshot() const;
  size_t matchingQueryCount() const;

private:
  std::vector<uint8_t> Query_;
  std::vector<std::vector<uint8_t>> Responses_;
  std::vector<std::vector<uint8_t>> Queries_;
  std::vector<std::vector<uint8_t>> MatchingQueries_;
  bool Dispatched_ = false;
  mutable std::mutex Mutex_;
};

struct ReplaySessionOutcome {
  bool ParseOk = false;
  bool ResolverFetchStarted = false;
  bool FakeReplyDispatched = false;
  bool ResponseAccepted = false;
  bool SecondQueryHit = false;
  bool CacheEntryCreated = false;
  bool Timeout = false;
  size_t UpstreamQueriesAfterFirst = 0;
  size_t UpstreamQueriesTotal = 0;
  std::string formatOracleSummary() const;
};

// ClientExchangeFn returns std::nullopt on socket timeout, otherwise received
// response packet bytes.
using ClientExchangeFn = std::function<std::optional<std::vector<uint8_t>>(
    const std::vector<uint8_t> &, double TimeoutSec)>;

ReplaySessionOutcome executeReplayExchange(
    const HarnessTranscript &Transcript, ReplayUpstream &Upstream,
    const ClientExchangeFn &SendFirstQuery,
    const ClientExchangeFn &SendPostCheckQuery, double TimeoutSec);

struct NativeHarnessRequest {
  std::filesystem::path BinaryPath;
  std::string Mode = "run";
  std::optional<std::filesystem::path> TranscriptPath;
  std::filesystem::path CacheDumpPath;
  std::filesystem::path NativeLogPath;
  double TimeoutSec = 3.0;
  std::optional<std::filesystem::path> KnotLibraryDir;
};

struct NativeHarnessResult {
  int ExitCode = 0;
  std::string StdoutSummary;
  bool ProcessStarted = false;
  std::string StderrError;
};

NativeHarnessResult runDnsmasqHarness(const NativeHarnessRequest &Request);
NativeHarnessResult runSmartdnsHarness(const NativeHarnessRequest &Request);
NativeHarnessResult runMaradnsHarness(const NativeHarnessRequest &Request);
NativeHarnessResult runKnotResolverHarness(const NativeHarnessRequest &Request);

// Exposed for unit testing MaraDNS/Knot formatting, shim validation, and cleanup.
bool isTrustedPrivateShimPath(const std::filesystem::path &DirPath,
                              const std::filesystem::path &FilePath);
std::string decodeDeadwoodName(const std::string &Encoded);
std::string decodeDnsWireNameWithTrailingDot(const std::vector<uint8_t> &Packet);
std::string buildMaradnsCacheDump(const std::string &RawLog);
std::pair<std::string, std::string>
parseKnotQuestionNameAndType(const std::vector<uint8_t> &Packet);
std::string buildKnotCacheDump(
    const std::vector<std::pair<std::string, std::string>> &Entries);
std::vector<uint8_t> buildSmartdnsEmptyCachePayload();
void cleanupKnotLmdbState(const std::filesystem::path &RunRoot);

} // namespace dnslab
