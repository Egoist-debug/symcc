#include "dnslab_core/transcript.hpp"

#include "DST1Mutator.h"

#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace dnslab {

namespace {

struct EvpCtxDeleter {
  void operator()(EVP_MD_CTX *Ctx) const {
    if (Ctx != nullptr) {
      EVP_MD_CTX_free(Ctx);
    }
  }
};

using EvpCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpCtxDeleter>;

EvpCtxPtr createDigestCtx(const EVP_MD *Algorithm, const char *Name) {
  EvpCtxPtr Ctx(EVP_MD_CTX_new());
  if (!Ctx) {
    throw std::runtime_error(std::string("创建 OpenSSL EVP_MD_CTX 失败: ") +
                             Name);
  }
  if (EVP_DigestInit_ex(Ctx.get(), Algorithm, nullptr) != 1) {
    throw std::runtime_error(std::string("初始化摘要算法失败: ") + Name);
  }
  return Ctx;
}

void updateDigestCtx(EVP_MD_CTX *Ctx, const uint8_t *Data, size_t Size) {
  if (Data == nullptr || Size == 0) {
    return;
  }
  if (Ctx == nullptr) {
    throw std::runtime_error("摘要上下文已消费或未初始化");
  }
  if (EVP_DigestUpdate(Ctx, Data, Size) != 1) {
    throw std::runtime_error("更新摘要数据失败");
  }
}

std::string finalizeDigestHex(EVP_MD_CTX *Ctx) {
  if (Ctx == nullptr) {
    throw std::runtime_error("摘要上下文已消费或未初始化");
  }
  std::array<uint8_t, EVP_MAX_MD_SIZE> Digest{};
  unsigned int DigestLen = 0;
  if (EVP_DigestFinal_ex(Ctx, Digest.data(), &DigestLen) != 1) {
    throw std::runtime_error("结束摘要计算失败");
  }
  std::ostringstream Stream;
  Stream << std::hex << std::setfill('0');
  for (unsigned int Index = 0; Index < DigestLen; ++Index) {
    Stream << std::setw(2) << static_cast<unsigned int>(Digest[Index]);
  }
  return Stream.str();
}

template <typename HasherT>
std::string hashFileWith(const std::filesystem::path &InputPath,
                         const char *Label) {
  std::ifstream Input(InputPath, std::ios::binary);
  if (!Input) {
    throw std::runtime_error(std::string("无法打开文件计算 ") + Label + ": " +
                             InputPath.string());
  }
  HasherT Hasher;
  std::vector<char> Buffer(1024U * 1024U);
  while (Input) {
    Input.read(Buffer.data(), static_cast<std::streamsize>(Buffer.size()));
    const auto Count = Input.gcount();
    if (Count > 0) {
      Hasher.update(reinterpret_cast<const uint8_t *>(Buffer.data()),
                    static_cast<size_t>(Count));
    }
  }
  if (Input.bad()) {
    throw std::runtime_error(std::string("读取文件计算 ") + Label + " 失败: " +
                             InputPath.string());
  }
  return Hasher.finalHex();
}

} // namespace

struct Sha1Hasher::Impl {
  EvpCtxPtr Ctx = createDigestCtx(EVP_sha1(), "SHA-1");
};

Sha1Hasher::Sha1Hasher() : Impl_(std::make_unique<Impl>()) {}
Sha1Hasher::~Sha1Hasher() = default;
Sha1Hasher::Sha1Hasher(Sha1Hasher &&) noexcept = default;
Sha1Hasher &Sha1Hasher::operator=(Sha1Hasher &&) noexcept = default;

void Sha1Hasher::update(const uint8_t *Data, size_t Size) {
  updateDigestCtx(Impl_ ? Impl_->Ctx.get() : nullptr, Data, Size);
}

void Sha1Hasher::update(std::string_view Text) {
  update(reinterpret_cast<const uint8_t *>(Text.data()), Text.size());
}

std::string Sha1Hasher::finalHex() {
  return finalizeDigestHex(Impl_ ? Impl_->Ctx.get() : nullptr);
}

struct Sha256Hasher::Impl {
  EvpCtxPtr Ctx = createDigestCtx(EVP_sha256(), "SHA-256");
};

Sha256Hasher::Sha256Hasher() : Impl_(std::make_unique<Impl>()) {}
Sha256Hasher::~Sha256Hasher() = default;
Sha256Hasher::Sha256Hasher(Sha256Hasher &&) noexcept = default;
Sha256Hasher &Sha256Hasher::operator=(Sha256Hasher &&) noexcept = default;

void Sha256Hasher::update(const uint8_t *Data, size_t Size) {
  updateDigestCtx(Impl_ ? Impl_->Ctx.get() : nullptr, Data, Size);
}

void Sha256Hasher::update(std::string_view Text) {
  update(reinterpret_cast<const uint8_t *>(Text.data()), Text.size());
}

std::string Sha256Hasher::finalHex() {
  return finalizeDigestHex(Impl_ ? Impl_->Ctx.get() : nullptr);
}

std::optional<TranscriptView> parseTranscript(const std::vector<uint8_t> &Input) {
  const auto Parsed = geninput::DST1Mutator::parse(Input);
  if (!Parsed.has_value()) {
    return std::nullopt;
  }

  TranscriptView Output;
  Output.ClientQuery = Parsed->ClientQuery;
  Output.ForgedResponses = Parsed->Responses;
  Output.PostCheckQuery = Parsed->PostCheckQuery;
  return Output;
}

std::vector<uint8_t> serializeTranscript(const TranscriptView &Input) {
  geninput::DST1Mutator::Transcript Native;
  Native.ClientQuery = Input.ClientQuery;
  Native.Responses = Input.ForgedResponses;
  Native.PostCheckQuery = Input.PostCheckQuery;

  const auto Serialized = geninput::DST1Mutator::serialize(Native);
  if (!Serialized.has_value()) {
    return {};
  }
  return *Serialized;
}

TranscriptSummary summarizeTranscript(const TranscriptView &Input) {
  TranscriptSummary Output;
  Output.ResponseCount = Input.ForgedResponses.size();
  Output.ClientQuerySize = Input.ClientQuery.size();
  Output.PostCheckQuerySize = Input.PostCheckQuery.size();
  for (const auto &Response : Input.ForgedResponses) {
    Output.TotalResponseBytes += Response.size();
  }
  Output.TotalTranscriptBytes = Output.ClientQuerySize + Output.PostCheckQuerySize +
                                Output.TotalResponseBytes;
  return Output;
}

std::string sha1Hex(const std::vector<uint8_t> &Input) {
  Sha1Hasher Hasher;
  Hasher.update(Input.data(), Input.size());
  return Hasher.finalHex();
}

std::string sha256Hex(const std::vector<uint8_t> &Input) {
  Sha256Hasher Hasher;
  Hasher.update(Input.data(), Input.size());
  return Hasher.finalHex();
}

std::string sha1FileHex(const std::filesystem::path &InputPath) {
  return hashFileWith<Sha1Hasher>(InputPath, "SHA1");
}

std::string sha256FileHex(const std::filesystem::path &InputPath) {
  return hashFileWith<Sha256Hasher>(InputPath, "SHA256");
}

SampleIdentity buildSampleIdentity(const std::string &QueueEventId,
                                   const std::vector<uint8_t> &SampleBytes) {
  SampleIdentity Output;
  Output.QueueEventId = QueueEventId;
  Output.SampleSha1 = sha1Hex(SampleBytes);
  Output.SampleSize = SampleBytes.size();
  Output.SampleId =
      QueueEventId + "__" + Output.SampleSha1.substr(0, 8);
  return Output;
}

} // namespace dnslab
