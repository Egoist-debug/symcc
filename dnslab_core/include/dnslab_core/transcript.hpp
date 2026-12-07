#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dnslab {

class Sha1Hasher {
public:
  Sha1Hasher();
  ~Sha1Hasher();
  Sha1Hasher(const Sha1Hasher &) = delete;
  Sha1Hasher &operator=(const Sha1Hasher &) = delete;
  Sha1Hasher(Sha1Hasher &&) noexcept;
  Sha1Hasher &operator=(Sha1Hasher &&) noexcept;

  void update(const uint8_t *Data, size_t Size);
  void update(std::string_view Text);
  std::string finalHex();

private:
  struct Impl;
  std::unique_ptr<Impl> Impl_;
};

class Sha256Hasher {
public:
  Sha256Hasher();
  ~Sha256Hasher();
  Sha256Hasher(const Sha256Hasher &) = delete;
  Sha256Hasher &operator=(const Sha256Hasher &) = delete;
  Sha256Hasher(Sha256Hasher &&) noexcept;
  Sha256Hasher &operator=(Sha256Hasher &&) noexcept;

  void update(const uint8_t *Data, size_t Size);
  void update(std::string_view Text);
  std::string finalHex();

private:
  struct Impl;
  std::unique_ptr<Impl> Impl_;
};

struct TranscriptView {
  std::vector<uint8_t> ClientQuery;
  std::vector<std::vector<uint8_t>> ForgedResponses;
  std::vector<uint8_t> PostCheckQuery;
};

struct TranscriptSummary {
  size_t ResponseCount = 0;
  size_t ClientQuerySize = 0;
  size_t PostCheckQuerySize = 0;
  size_t TotalResponseBytes = 0;
  size_t TotalTranscriptBytes = 0;
};

struct SampleIdentity {
  std::string QueueEventId;
  std::string SampleSha1;
  std::string SampleId;
  size_t SampleSize = 0;
};

std::optional<TranscriptView> parseTranscript(const std::vector<uint8_t> &Input);
std::vector<uint8_t> serializeTranscript(const TranscriptView &Input);
TranscriptSummary summarizeTranscript(const TranscriptView &Input);

std::string sha1Hex(const std::vector<uint8_t> &Input);
std::string sha256Hex(const std::vector<uint8_t> &Input);
std::string sha1FileHex(const std::filesystem::path &InputPath);
std::string sha256FileHex(const std::filesystem::path &InputPath);
SampleIdentity buildSampleIdentity(const std::string &QueueEventId,
                                   const std::vector<uint8_t> &SampleBytes);

} // namespace dnslab
