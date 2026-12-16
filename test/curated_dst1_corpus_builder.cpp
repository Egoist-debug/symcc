#include "BinaryFormat.h"
#include "DST1Mutator.h"
#include "DST1Transcript.h"
#include "FormatAwareGenerator.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using geninput::DNSNameCodec;
using geninput::DNSPacketBuilder;
using geninput::DST1Mutator;
namespace dst1 = geninput::dst1;

void pushU16BE(std::vector<uint8_t> &out, uint16_t v) {
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void pushU32BE(std::vector<uint8_t> &out, uint32_t v) {
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

std::vector<uint8_t> buildQueryWithId(uint16_t id, const std::string &name,
                                      uint16_t qtype) {
  auto q = DNSPacketBuilder::buildQuery(name, qtype);
  q[0] = static_cast<uint8_t>((id >> 8) & 0xFFU);
  q[1] = static_cast<uint8_t>(id & 0xFFU);
  return q;
}

std::vector<uint8_t> buildSeedAAaaa() {
  const auto q = buildQueryWithId(0x1101, "www.example.test", 1);
  const auto post = buildQueryWithId(0x1202, "www.example.test", 1);
  const auto resp =
      DNSPacketBuilder()
          .setID(0x1101)
          .asResponse()
          .setAuthoritative(true)
          .setRecursionDesired(true)
          .setRecursionAvailable(true)
          .addQuestion("www.example.test", 1, 1)
          .addAnswer("www.example.test", 1, 1, 300, {192, 0, 2, 10})
          .addAdditional("ns1.example.test", 28, 1, 300,
                         {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00,
                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10})
          .build();
  return dst1::buildTranscript(q, {resp}, post);
}

std::vector<uint8_t> buildSeedCnameDname() {
  const auto q = buildQueryWithId(0x2101, "sub.alias.example.test", 1);
  const auto post = buildQueryWithId(0x2202, "sub.alias.example.test", 1);
  const auto r0 =
      DNSPacketBuilder()
          .setID(0x2101)
          .asResponse()
          .setAuthoritative(true)
          .setRecursionDesired(true)
          .setRecursionAvailable(true)
          .addQuestion("sub.alias.example.test", 1, 1)
          .addAnswer("sub.alias.example.test", 5, 1, 300,
                     DNSNameCodec::encode("sub.target.example.test"))
          .build();
  const auto r1 =
      DNSPacketBuilder()
          .setID(0x2101)
          .asResponse()
          .setAuthoritative(true)
          .setRecursionDesired(true)
          .setRecursionAvailable(true)
          .addQuestion("sub.alias.example.test", 1, 1)
          .addAnswer("sub.target.example.test", 1, 1, 300, {198, 51, 100, 42})
          .build();
  return dst1::buildTranscript(q, {r0, r1}, post);
}

std::vector<uint8_t> buildSeedNsGlueBailiwick() {
  const auto q = buildQueryWithId(0x3101, "app.zone.example.test", 1);
  const auto post = buildQueryWithId(0x3202, "app.zone.example.test", 1);
  const auto r0 =
      DNSPacketBuilder()
          .setID(0x3101)
          .asResponse()
          .setAuthoritative(true)
          .setRecursionDesired(true)
          .setRecursionAvailable(true)
          .addQuestion("app.zone.example.test", 1, 1)
          .addAnswer("app.zone.example.test", 1, 1, 300, {203, 0, 113, 55})
          .addAuthority("zone.example.test", 2, 1, 300,
                        DNSNameCodec::encode("ns1.zone.example.test"))
          .addAuthority("zone.example.test", 2, 1, 300,
                        DNSNameCodec::encode("ns1.evil.test"))
          .addAdditional("ns1.zone.example.test", 1, 1, 300, {192, 0, 2, 55})
          .addAdditional("ns1.evil.test", 1, 1, 300, {6, 6, 6, 6})
          .build();
  return dst1::buildTranscript(q, {r0}, post);
}

std::vector<uint8_t> buildSeedCompressionPointer() {
  const std::string qname = "ptr.compress.example.test";
  const auto q = buildQueryWithId(0x4101, qname, 1);
  const auto post = buildQueryWithId(0x4202, qname, 1);

  std::vector<uint8_t> r0;
  // Header: ID=0x4101, QR=1,AA=1,RD=1,RA=1 -> 0x8580, QD=1, AN=1, NS=1, AR=1
  pushU16BE(r0, 0x4101);
  pushU16BE(r0, 0x8580);
  pushU16BE(r0, 1);
  pushU16BE(r0, 1);
  pushU16BE(r0, 1);
  pushU16BE(r0, 1);

  // Question at offset 12: "\x03ptr\x08compress\x07example\x04test\x00"
  // "compress.example.test\0" starts at offset 12 + 4 = 16 (0x10).
  const auto encodedQ = DNSNameCodec::encode(qname);
  r0.insert(r0.end(), encodedQ.begin(), encodedQ.end());
  pushU16BE(r0, 1); // QTYPE A
  pushU16BE(r0, 1); // QCLASS IN

  // Answer 1: owner = pointer 0xC00C (ptr.compress.example.test), CNAME -> cdn.compress.example.test
  r0.push_back(0xC0);
  r0.push_back(0x0C);
  pushU16BE(r0, 5); // TYPE CNAME
  pushU16BE(r0, 1); // CLASS IN
  pushU32BE(r0, 300);
  const std::vector<uint8_t> cnameRdata = {0x03, 'c', 'd', 'n', 0xC0, 0x10};
  pushU16BE(r0, static_cast<uint16_t>(cnameRdata.size()));
  r0.insert(r0.end(), cnameRdata.begin(), cnameRdata.end());

  // Authority 1: owner = 0xC010 (compress.example.test), NS -> ns1.compress.example.test
  r0.push_back(0xC0);
  r0.push_back(0x10);
  pushU16BE(r0, 2); // TYPE NS
  pushU16BE(r0, 1); // CLASS IN
  pushU32BE(r0, 300);
  const std::vector<uint8_t> nsRdata = {0x03, 'n', 's', '1', 0xC0, 0x10};
  pushU16BE(r0, static_cast<uint16_t>(nsRdata.size()));
  r0.insert(r0.end(), nsRdata.begin(), nsRdata.end());

  // Additional 1: owner = \x03ns1\xC0\x10, A 192.0.2.44
  r0.push_back(0x03);
  r0.push_back('n');
  r0.push_back('s');
  r0.push_back('1');
  r0.push_back(0xC0);
  r0.push_back(0x10);
  pushU16BE(r0, 1); // TYPE A
  pushU16BE(r0, 1); // CLASS IN
  pushU32BE(r0, 300);
  pushU16BE(r0, 4);
  r0.push_back(192);
  r0.push_back(0);
  r0.push_back(2);
  r0.push_back(44);

  const auto r1 =
      DNSPacketBuilder()
          .setID(0x4101)
          .asResponse()
          .setAuthoritative(true)
          .setRecursionDesired(true)
          .setRecursionAvailable(true)
          .addQuestion(qname, 1, 1)
          .addAnswer("cdn.compress.example.test", 1, 1, 300, {203, 0, 113, 44})
          .build();

  return dst1::buildTranscript(q, {r0, r1}, post);
}

std::vector<uint8_t> buildSeedNegativeSoa() {
  const auto q = buildQueryWithId(0x5101, "missing.neg.example.test", 1);
  const auto post = buildQueryWithId(0x5202, "missing.neg.example.test", 1);

  std::vector<uint8_t> soaRdata;
  const auto mname = DNSNameCodec::encode("ns1.neg.example.test");
  const auto rname = DNSNameCodec::encode("hostmaster.neg.example.test");
  soaRdata.insert(soaRdata.end(), mname.begin(), mname.end());
  soaRdata.insert(soaRdata.end(), rname.begin(), rname.end());
  pushU32BE(soaRdata, 2026120701U); // serial
  pushU32BE(soaRdata, 3600U);       // refresh
  pushU32BE(soaRdata, 600U);        // retry
  pushU32BE(soaRdata, 86400U);      // expire
  pushU32BE(soaRdata, 120U);        // minimum

  const auto resp = DNSPacketBuilder()
                        .setID(0x5101)
                        .asResponse()
                        .setAuthoritative(true)
                        .setRecursionDesired(true)
                        .setRecursionAvailable(true)
                        .setRCode(3) // NXDOMAIN
                        .addQuestion("missing.neg.example.test", 1, 1)
                        .addAuthority("neg.example.test", 6, 1, 120, soaRdata)
                        .build();
  return dst1::buildTranscript(q, {resp}, post);
}

int cmdGenerate(const std::filesystem::path &outDir) {
  std::error_code ec;
  std::filesystem::create_directories(outDir, ec);
  if (ec) {
    std::cerr << "Error creating directory " << outDir << ": " << ec.message()
              << "\n";
    return 1;
  }

  struct SeedSpec {
    std::string filename;
    std::string seedClass;
    std::vector<uint8_t> bytes;
  };
  const std::vector<SeedSpec> seeds = {
      {"01_a_aaaa_answer.dst1", "a_aaaa_answer", buildSeedAAaaa()},
      {"02_cname_dname_chain.dst1", "cname_dname_chain", buildSeedCnameDname()},
      {"03_ns_glue_bailiwick.dst1", "ns_glue_bailiwick",
       buildSeedNsGlueBailiwick()},
      {"04_compression_pointer.dst1", "compression_pointer",
       buildSeedCompressionPointer()},
      {"05_negative_nxdomain_nodata_soa.dst1", "negative_nxdomain_nodata_soa",
       buildSeedNegativeSoa()},
  };

  for (const auto &s : seeds) {
    const auto val = DST1Mutator::validatePoisonEligible(s.bytes);
    if (!val.ok()) {
      std::cerr << "Seed " << s.filename << " failed validatePoisonEligible: "
                << DST1Mutator::validationErrorName(val.Error)
                << " (resp_idx=" << val.ResponseIndex << ")\n";
      return 1;
    }
    const auto path = outDir / s.filename;
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char *>(s.bytes.data()),
              static_cast<std::streamsize>(s.bytes.size()));
    ofs.close();
    if (!ofs) {
      std::cerr << "Error writing " << path << "\n";
      return 1;
    }
    std::cout << s.seedClass << "\t" << path.string() << "\t" << s.bytes.size()
              << "\n";
  }
  return 0;
}

std::string sha256Hex(const std::vector<uint8_t> &data) {
  static constexpr std::array<uint32_t, 64> kK = {
      0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
      0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
      0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
      0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
      0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
      0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
      0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
      0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
      0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
      0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
      0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
      0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
      0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
  std::array<uint32_t, 8> h = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U,
                               0xa54ff53aU, 0x510e527fU, 0x9b05688cU,
                               0x1f83d9abU, 0x5be0cd19U};
  auto rotr = [](uint32_t x, uint32_t n) -> uint32_t {
    return (x >> n) | (x << (32U - n));
  };
  const uint64_t bitLen = static_cast<uint64_t>(data.size()) * 8ULL;
  std::vector<uint8_t> msg(data.begin(), data.end());
  msg.push_back(0x80U);
  while ((msg.size() % 64U) != 56U) {
    msg.push_back(0x00U);
  }
  for (int i = 7; i >= 0; --i) {
    msg.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFU));
  }
  for (size_t offset = 0; offset < msg.size(); offset += 64U) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(msg[offset + i * 4]) << 24) |
             (static_cast<uint32_t>(msg[offset + i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(msg[offset + i * 4 + 2]) << 8) |
             static_cast<uint32_t>(msg[offset + i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = hh + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint32_t word : h) {
    oss << std::setw(8) << word;
  }
  return oss.str();
}

int cmdValidateBatch(const std::filesystem::path &rawDir,
                     const std::filesystem::path &validDir,
                     const std::filesystem::path &parentSeedFile) {
  std::ifstream pifs(parentSeedFile, std::ios::binary);
  if (!pifs) {
    std::cerr << "cannot_open_parent_seed: " << parentSeedFile << "\n";
    return 1;
  }
  std::vector<uint8_t> parentBytes((std::istreambuf_iterator<char>(pifs)),
                                   std::istreambuf_iterator<char>());
  const std::string parentSha = sha256Hex(parentBytes);

  std::filesystem::create_directories(validDir);
  std::vector<std::filesystem::path> entries;
  if (std::filesystem::exists(rawDir)) {
    for (const auto &entry : std::filesystem::directory_iterator(rawDir)) {
      if (entry.is_regular_file()) {
        entries.push_back(entry.path());
      }
    }
  }
  std::sort(entries.begin(), entries.end());

  std::unordered_set<std::string> seen;
  seen.insert(parentSha);
  size_t rawCount = 0;
  size_t distinctCount = 0;
  size_t validCount = 0;

  for (const auto &path : entries) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
      continue;
    }
    ++rawCount;
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
    const std::string sha = sha256Hex(data);
    if (!seen.insert(sha).second) {
      continue;
    }
    ++distinctCount;
    const auto val = DST1Mutator::validatePoisonEligible(data);
    if (val.ok()) {
      ++validCount;
      std::ostringstream name;
      name << std::setw(5) << std::setfill('0') << validCount << "_"
           << sha.substr(0, 12) << ".dst1";
      const auto outPath = validDir / name.str();
      std::ofstream ofs(outPath, std::ios::binary | std::ios::trunc);
      ofs.write(reinterpret_cast<const char *>(data.data()),
                static_cast<std::streamsize>(data.size()));
    }
  }

  std::cout << rawCount << "\t" << distinctCount << "\t" << validCount << "\n";
  return 0;
}

int cmdValidate(const std::filesystem::path &filePath) {
  std::ifstream ifs(filePath, std::ios::binary);
  if (!ifs) {
    std::cerr << "cannot_open\n";
    return 1;
  }
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)),
                            std::istreambuf_iterator<char>());
  const auto val = DST1Mutator::validatePoisonEligible(data);
  if (!val.ok()) {
    std::cerr << DST1Mutator::validationErrorName(val.Error) << ":"
              << val.ResponseIndex << "\n";
    return 1;
  }
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc == 3 && std::strcmp(argv[1], "--generate") == 0) {
    return cmdGenerate(argv[2]);
  }
  if (argc == 3 && std::strcmp(argv[1], "--validate") == 0) {
    return cmdValidate(argv[2]);
  }
  if (argc == 5 && std::strcmp(argv[1], "--validate-batch") == 0) {
    return cmdValidateBatch(argv[2], argv[3], argv[4]);
  }
  std::cerr << "Usage: " << argv[0]
            << " --generate <out_dir> | --validate <dst1_file> | "
               "--validate-batch <raw_dir> <valid_dir> <parent_seed>\n";
  return 1;
}
