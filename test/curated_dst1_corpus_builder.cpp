#include "BinaryFormat.h"
#include "DST1Mutator.h"
#include "DST1Transcript.h"
#include "FormatAwareGenerator.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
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
  std::cerr << "Usage: " << argv[0]
            << " --generate <out_dir> | --validate <dst1_file>\n";
  return 1;
}
