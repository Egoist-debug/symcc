#ifdef NDEBUG
#undef NDEBUG
#endif

#include "dnslab_core/cache_analysis.hpp"
#include "dnslab_core/evidence_contract.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/target_ops.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

struct TempDirGuard {
  fs::path Path;
  explicit TempDirGuard(const std::string &Suffix)
      : Path(fs::temp_directory_path() / ("dnslab_test_" + Suffix)) {
    std::error_code Err;
    fs::remove_all(Path, Err);
    fs::create_directories(Path);
  }
  ~TempDirGuard() {
    std::error_code Err;
    fs::remove_all(Path, Err);
  }
};

void writeText(const fs::path &P, const std::string &Content) {
  std::ofstream Out(P, std::ios::binary);
  assert(Out.good());
  Out.write(Content.data(), static_cast<std::streamsize>(Content.size()));
  assert(Out.good());
}

void writeBytes(const fs::path &P, const std::vector<std::uint8_t> &Bytes) {
  std::ofstream Out(P, std::ios::binary);
  assert(Out.good());
  if (!Bytes.empty()) {
    Out.write(reinterpret_cast<const char *>(Bytes.data()),
              static_cast<std::streamsize>(Bytes.size()));
  }
  assert(Out.good());
}

std::string readText(const fs::path &P) {
  std::ifstream In(P, std::ios::binary);
  assert(In.good());
  return std::string((std::istreambuf_iterator<char>(In)),
                     std::istreambuf_iterator<char>());
}

std::vector<std::string> splitTab(const std::string &Line) {
  std::vector<std::string> Out;
  size_t Start = 0;
  while (true) {
    const auto Pos = Line.find('\t', Start);
    if (Pos == std::string::npos) {
      Out.push_back(Line.substr(Start));
      break;
    }
    Out.push_back(Line.substr(Start, Pos - Start));
    Start = Pos + 1;
  }
  return Out;
}

bool arrayContainsString(const dnslab::json::Value &Val,
                         const std::string &Target) {
  const auto *Arr = std::get_if<dnslab::json::Value::Array>(&Val.storage());
  if (!Arr) return false;
  for (const auto &Item : *Arr) {
    if (const auto *S = std::get_if<std::string>(&Item.storage())) {
      if (*S == Target) return true;
    }
  }
  return false;
}

bool anyErrorContains(const std::vector<std::string> &Errors,
                      const std::string &Needle) {
  return std::any_of(Errors.begin(), Errors.end(), [&](const std::string &E) {
    return E.find(Needle) != std::string::npos;
  });
}

std::vector<std::uint8_t> buildSmartdnsFixtureBytes() {
  std::vector<std::uint8_t> Packet = {
      0x56, 0x78, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
      0x00, 0x00, 0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00,
      0x00, 0x02, 0x58, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04,
  };
  std::vector<std::uint8_t> Out;
  const std::uint64_t FileMagic = 0x6548634163536E44ULL;
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&FileMagic),
             reinterpret_cast<const std::uint8_t *>(&FileMagic) + 8);
  std::uint8_t Ver[32] = {};
  std::memcpy(Ver, "cache ver 1.3", 13);
  Out.insert(Out.end(), Ver, Ver + 32);
  const std::uint32_t CacheNumber = 1;
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&CacheNumber),
             reinterpret_cast<const std::uint8_t *>(&CacheNumber) + 4);
  Out.resize(Out.size() + 4, 0);

  const std::uint32_t RecordMagic = 0x64526352U;
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&RecordMagic),
             reinterpret_cast<const std::uint8_t *>(&RecordMagic) + 4);
  Out.resize(Out.size() + 4, 0);

  std::vector<std::uint8_t> Info(344, 0);
  std::memcpy(Info.data(), "example.com", 11);
  const std::int32_t Qtype = 1, Ttl = 600, Rcode = 0, Hit = 6, Speed = -1;
  const std::uint32_t Flag = 0;
  const std::int64_t Ins = 111, Rep = 222;
  std::memcpy(Info.data() + 256, &Qtype, 4);
  std::memcpy(Info.data() + 292, &Flag, 4);
  std::memcpy(Info.data() + 296, &Ttl, 4);
  std::memcpy(Info.data() + 300, &Rcode, 4);
  std::memcpy(Info.data() + 304, &Hit, 4);
  std::memcpy(Info.data() + 308, &Speed, 4);
  std::memcpy(Info.data() + 328, &Ins, 8);
  std::memcpy(Info.data() + 336, &Rep, 8);
  Out.insert(Out.end(), Info.begin(), Info.end());

  const std::int32_t Ref = 1;
  const std::int64_t PktLen = static_cast<std::int64_t>(Packet.size());
  const std::uint32_t DataMagic = 0x61546144U;
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&Ref),
             reinterpret_cast<const std::uint8_t *>(&Ref) + 4);
  Out.resize(Out.size() + 4, 0);
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&PktLen),
             reinterpret_cast<const std::uint8_t *>(&PktLen) + 8);
  Out.insert(Out.end(), reinterpret_cast<const std::uint8_t *>(&DataMagic),
             reinterpret_cast<const std::uint8_t *>(&DataMagic) + 4);
  Out.resize(Out.size() + 4, 0);
  Out.insert(Out.end(), Packet.begin(), Packet.end());
  return Out;
}

void testCacheParserAndTsv() {
  TempDirGuard Dir("parser");

  const auto TxtDump = Dir.Path / "txt.cache.txt";
  writeText(TxtDump, "txt.example. 300 IN TXT \"Keep\tCase\"\n");
  const auto TxtRecords = dnslab::parseCacheDump("bind9", TxtDump);
  assert(TxtRecords.size() == 1U);
  assert(TxtRecords[0].RDataNorm == "\"Keep\tCase\"");
  const auto TxtFields = splitTab(TxtRecords[0].toTsv());
  assert(TxtFields.size() == 10U);
  assert(TxtFields[8] == "\"Keep\\009Case\"");

  const auto WrittenTsv = dnslab::runParseCache("named", TxtDump);
  assert(WrittenTsv == fs::path(TxtDump.string() + ".norm.tsv"));
  assert(readText(WrittenTsv) == TxtRecords[0].toTsv() + "\n");

  const auto NegDump = Dir.Path / "neg.cache.txt";
  writeText(NegDump, ";\n; Cache dump of view '_default' (cache _default)\n;\n"
                     "example.com. 300 IN \\-A ;-$NXDOMAIN\n"
                     "300 NSEC example.com. A NS SOA RRSIG NSEC DNSKEY\n");
  const auto NegRows = dnslab::parseCacheDump("bind9", NegDump);
  assert(!NegRows.empty());
  assert(NegRows[0].toTsv() ==
         "bind9\t_default\texample.com.\t\\-A\t\\-A\tRRSET\tnegative\t300\t;-"
         "$NXDOMAIN\tclass=IN");

  const auto UnboundDump = Dir.Path / "unbound.cache.txt";
  writeText(UnboundDump,
            "START_RRSET_CACHE\n;rrset 300 2 0 2 1\n"
            "example.com. 300 IN A 1.2.3.4\nEND_RRSET_CACHE\n"
            "START_MSG_CACHE\nmsg example.com. IN A 33152 1 300 0 1 0 0 -1\n"
            "END_MSG_CACHE\nEOF\n");
  const auto UnboundRows = dnslab::parseCacheDump("unbound", UnboundDump);
  assert(UnboundRows.size() == 2U);
  assert(UnboundRows[1].toTsv() ==
         "unbound\t_\texample.com.\tA\t_\tMSG\tmessage\t300\t_\t"
         "class=IN flags=33152 qd=1 sec=0 an=1 ns=0 ar=0 bogus=-1 reason=_");

  const auto DnsmasqDump = Dir.Path / "dnsmasq.cache.txt";
  writeText(
      DnsmasqDump,
      "May 10 05:49:01 dnsmasq[250875]: Host Address Flags Expires Source\n"
      "May 10 05:49:01 dnsmasq[250875]: example.com 1.2.3.4 4F Sun May 10 "
      "05:50:01 2026\n");
  const auto DnsmasqRows = dnslab::parseCacheDump("dnsmasq", DnsmasqDump);
  assert(DnsmasqRows.size() == 1U);
  assert(DnsmasqRows[0].toTsv() ==
         "dnsmasq\t_\texample.com\tA\tA\tCACHE\trrset\t_\t1.2.3.4\t"
         "flags=4F expires=Sun May 10 05:50:01 2026");

  const auto SmartdnsDump = Dir.Path / "smartdns.cache";
  writeBytes(SmartdnsDump, buildSmartdnsFixtureBytes());
  const auto SmartdnsRows = dnslab::parseCacheDump("smartdns", SmartdnsDump);
  assert(SmartdnsRows.size() == 1U);
  assert(SmartdnsRows[0].toTsv() ==
         "smartdns\t_\texample.com\tA\tA\tCACHE\tpacket\t600\t1.2.3.4\t"
         "class=1 rcode=0 hitnum=6 speed=-1 query_flag=0 insert_time=111 "
         "replace_time=222");

  const auto MaraDump = Dir.Path / "maradns.cache.txt";
  writeText(MaraDump,
            "MARADNS_CACHE_DUMP\n"
            "Fetching \\007example\\003com\\000\\000\\001 from cache\n");
  const auto MaraRows = dnslab::parseCacheDump("maradns", MaraDump);
  assert(MaraRows.size() == 1U);
  assert(MaraRows[0].toTsv() ==
         "maradns\t_\texample.com\tA\tA\tCACHE\trrset\t_\t_\tsource=deadwood-log");

  bool ThrewMissing = false;
  try {
    (void)dnslab::parseCacheDump("unbound", Dir.Path / "missing.cache");
  } catch (const std::exception &) {
    ThrewMissing = true;
  }
  assert(ThrewMissing);
  bool ThrewUnknown = false;
  try {
    (void)dnslab::resolveCacheResolverAlias("unknown-resolver");
  } catch (const dnslab::TargetOpsError &Err) {
    assert(Err.exitCode() == 2);
    ThrewUnknown = true;
  }
  assert(ThrewUnknown);
}

void testCacheDiffContractsAndMissingSnapshots() {
  TempDirGuard Dir("diff");

  assert(!dnslab::tryParseCacheDump("bind9", Dir.Path / "missing.cache")
              .has_value());
  const auto Corrupt = Dir.Path / "corrupt.cache";
  writeText(Corrupt, "truncated");
  assert(!dnslab::tryParseCacheDump("smartdns", Corrupt).has_value());
  const auto Empty = Dir.Path / "empty.cache";
  writeBytes(Empty, {});
  assert(!dnslab::tryParseCacheDump("bind9", Empty).has_value());
  writeText(Empty, "; Cache dump of view '_default'\n");
  const auto ParsedEmpty = dnslab::tryParseCacheDump("bind9", Empty);
  assert(ParsedEmpty.has_value() && ParsedEmpty->empty());

  const std::vector<dnslab::CacheRecord> Before = {
      {"bind9", "_default", "example.com.", "A", "A", "RRSET", "rrset", "300",
       "1.2.3.4", "class=IN"},
  };
  const std::vector<dnslab::CacheRecord> AfterTtl = {
      {"bind9", "_default", "example.com.", "A", "A", "RRSET", "rrset", "299",
       "1.2.3.4", "class=IN"},
  };
  const auto TtlDiff =
      dnslab::buildCacheDiff("sample-1", Before, AfterTtl, {}, {}, true);
  assert(!TtlDiff.Bind9.HasCacheDiff);
  assert(TtlDiff.Bind9.InterestingDeltaCount == 0);
  assert(TtlDiff.Bind9.DeltaItems.empty());

  const auto AddedDiff =
      dnslab::buildCacheDiff("sample-2", {}, Before, {}, {}, true);
  assert(AddedDiff.CacheDeltaTriggered);
  assert(AddedDiff.Bind9.HasCacheDiff);
  assert(AddedDiff.Bind9.InterestingDeltaCount == 1);
  assert(AddedDiff.Bind9.DeltaItems[0].Kind == "added");

  dnslab::json::Value::Object Oracle;
  Oracle["bind9.stderr_parse_status"] = "ok";
  Oracle["unbound.stderr_parse_status"] = "ok";

  dnslab::json::Value::Object LegacyCacheDiff;
  LegacyCacheDiff["bind9"] = dnslab::json::Value::Object{{"has_cache_diff", true}};
  const auto LegacyTriage =
      dnslab::buildTriageJson("legacy", Oracle, LegacyCacheDiff, {});
  assert(std::get<std::string>(LegacyTriage.at("analysis_state").storage()) ==
         "unknown");
  assert(!std::get<bool>(LegacyTriage.at("case_study_candidate").storage()));

  const auto FullCacheVal =
      dnslab::toJson(dnslab::buildCacheDiff("legacy", {}, Before, {}, {}, true));
  const auto &FullCacheObj =
      std::get<dnslab::json::Value::Object>(FullCacheVal.storage());
  for (const char *Field :
       {"cache_comparison_version", "cache_comparison_status"}) {
    auto Partial = FullCacheObj;
    Partial.erase(Field);
    const auto PartialTriage =
        dnslab::buildTriageJson("legacy", Oracle, Partial, {});
    assert(std::get<std::string>(PartialTriage.at("analysis_state").storage()) ==
           "unknown");
    assert(!std::get<bool>(PartialTriage.at("case_study_candidate").storage()));
  }
}

void testTriageAndRewrite() {
  {
    dnslab::json::Value::Object Oracle;
    Oracle["bind9.stderr_parse_status"] = nullptr;
    Oracle["unbound.stderr_parse_status"] = nullptr;
    dnslab::json::Value::Object CacheDiff;
    CacheDiff["cache_delta_triggered"] = false;
    const auto Out = dnslab::buildTriageJson("sample-1", Oracle, CacheDiff, {});
    assert(std::get<std::string>(Out.at("status").storage()) == "failed_replay");
    assert(std::get<std::string>(Out.at("diff_class").storage()) ==
           "replay_incomplete");
    assert(arrayContainsString(Out.at("filter_labels"), "oracle_missing"));
    assert(std::get<bool>(Out.at("needs_manual_review").storage()));
  }

  {
    dnslab::json::Value::Object Oracle;
    Oracle["bind9.stderr_parse_status"] = "ok";
    Oracle["unbound.stderr_parse_status"] = "ok";
    Oracle["bind9.parse_ok"] = true;
    Oracle["unbound.parse_ok"] = false;
    for (const char *Field : {"resolver_fetch_started", "response_accepted",
                              "second_query_hit", "cache_entry_created",
                              "timeout"}) {
      Oracle[std::string("bind9.") + Field] = false;
      Oracle[std::string("unbound.") + Field] = false;
    }
    dnslab::json::Value::Object CacheDiff;
    CacheDiff["cache_delta_triggered"] = false;
    const auto Out = dnslab::buildTriageJson("sample-2", Oracle, CacheDiff, {});
    assert(std::get<std::string>(Out.at("status").storage()) ==
           "completed_oracle_diff");
    assert(std::get<std::string>(Out.at("diff_class").storage()) ==
           "oracle_diff");
    assert(arrayContainsString(Out.at("filter_labels"), "oracle_diff"));
  }

  TempDirGuard Dir("triage_rw");
  const auto SampleDir = Dir.Path / "id:000001__deadbeef";
  fs::create_directories(SampleDir);
  dnslab::json::Value::Object Oracle{
      {"bind9.stderr_parse_status", "ok"},
      {"unbound.stderr_parse_status", "ok"},
      {"bind9.parse_ok", true},
      {"unbound.parse_ok", true},
  };
  dnslab::json::Value::Object CacheDiff{{"cache_delta_triggered", false}};
  dnslab::json::Value::Object Fp{
      {"bind9.forwarding_path", "iterative"},
      {"unbound.forwarding_path", nullptr},
  };
  dnslab::json::Value::Object Meta{{"sample_id", "id:000001__deadbeef"}};
  dnslab::json::Value::Object Existing{
      {"sample_id", "id:000001__deadbeef"},
      {"status", "completed_no_diff"},
      {"custom_preserved", "keep-me"},
  };
  const auto Rewritten = dnslab::rewriteTriagePayload(
      SampleDir, &Oracle, &CacheDiff, &Fp, &Meta, &Existing);
  assert(arrayContainsString(Rewritten.at("filter_labels"),
                             "partial_fingerprint"));
  assert(arrayContainsString(Rewritten.at("filter_labels"),
                             "forwarding_path_seen"));
  assert(std::get<std::string>(Rewritten.at("status").storage()) ==
         "incomplete_cache_comparison");
  assert(std::get<std::string>(Rewritten.at("analysis_state").storage()) ==
         "unknown");
  assert(std::get<std::string>(Rewritten.at("custom_preserved").storage()) ==
         "keep-me");

  const auto FollowRoot = Dir.Path / "follow_diff";
  const auto MissingTriageDir = FollowRoot / "sample-missing-triage";
  fs::create_directories(MissingTriageDir);
  writeText(MissingTriageDir / "sample.meta.json",
            "{\"sample_id\":\"sample-missing-triage\"}\n");
  writeText(MissingTriageDir / "oracle.json",
            "{\"bind9.stderr_parse_status\":\"ok\","
            "\"unbound.stderr_parse_status\":\"ok\"}\n");
  writeText(MissingTriageDir / "cache_diff.json",
            "{\"cache_delta_triggered\":false}\n");
  writeText(MissingTriageDir / "state_fingerprint.json",
            "{\"bind9.forwarding_path\":\"iterative\","
            "\"unbound.forwarding_path\":\"iterative\"}\n");
  assert(dnslab::rewriteTriageRoot(FollowRoot) == 0);
  const auto WrittenObj =
      dnslab::json::loadRequiredJsonObject(MissingTriageDir / "triage.json");
  assert(std::get<std::string>(WrittenObj.at("sample_id").storage()) ==
         "sample-missing-triage");
  assert(std::get<std::string>(WrittenObj.at("status").storage()) ==
         "incomplete_cache_comparison");

  writeText(MissingTriageDir / "oracle.json", "{broken");
  bool ThrewCorrupt = false;
  try {
    (void)dnslab::rewriteTriageRoot(FollowRoot);
  } catch (const dnslab::TriageError &Err) {
    assert(std::string(Err.what()).find("oracle.json") != std::string::npos);
    ThrewCorrupt = true;
  }
  assert(ThrewCorrupt);
}

void testSchemaAndTranscriptValidate() {
  dnslab::SeedProvenance LegacyProv;
  LegacyProv.ColdStart = false;
  LegacyProv.SeedSourceDir = "/tmp/source";
  LegacyProv.SeedMaterializationMethod = "reused_filtered_corpus";
  LegacyProv.SeedSnapshotId = std::string(40, 'a');
  LegacyProv.RegenSeeds = false;
  LegacyProv.RefilterQueries = false;
  LegacyProv.StableInputDir = "/tmp/stable";
  LegacyProv.RecordedAt = "2026-03-26T00:00:00Z";
  const auto ProvVal = dnslab::toJson(LegacyProv);
  const auto &ProvObj =
      std::get<dnslab::json::Value::Object>(ProvVal.storage());
  assert(ProvObj.count("transcript_format_version") == 0U);
  assert(ProvObj.count("transcript_max_responses") == 0U);
  assert(ProvObj.count("response_preserve") == 0U);

  auto BadBoolProv = ProvObj;
  BadBoolProv["cold_start"] = "no";
  assert(anyErrorContains(dnslab::validateSeedProvenanceJson(BadBoolProv),
                          "cold_start 必须是布尔值"));

  auto BadMetaProv = ProvObj;
  BadMetaProv["transcript_format_version"] = "2";
  BadMetaProv["transcript_max_responses"] = 0;
  BadMetaProv["response_preserve"] = -1;
  const auto MetaProvErrors = dnslab::validateSeedProvenanceJson(BadMetaProv);
  assert(anyErrorContains(MetaProvErrors,
                          "transcript_format_version 若提供则必须是 >=1 的整数"));
  assert(anyErrorContains(MetaProvErrors,
                          "transcript_max_responses 若提供则必须是 >=1 的整数"));
  assert(anyErrorContains(MetaProvErrors,
                          "response_preserve 若提供则必须是 >=0 的整数"));

  auto SampleMeta = dnslab::buildSampleMeta("id:000001__deadbeef");
  SampleMeta.Status = "not-a-valid-status";
  auto MetaObj =
      std::get<dnslab::json::Value::Object>(dnslab::toJson(SampleMeta).storage());
  assert(anyErrorContains(dnslab::validateSampleMetaJson(MetaObj), "status 必须是"));

  SampleMeta.Status = "completed";
  MetaObj =
      std::get<dnslab::json::Value::Object>(dnslab::toJson(SampleMeta).storage());
  auto BadRec = ProvObj;
  BadRec["recorded_at"] = "not-a-timestamp";
  MetaObj["seed_provenance"] = BadRec;
  assert(anyErrorContains(dnslab::validateSampleMetaJson(MetaObj),
                          "seed_provenance.recorded_at 必须是 ISO-8601"));

  assert(dnslab::resolveCacheResolverAlias("kresd") == "knot-resolver");
  assert(dnslab::resolveTargetAlias("deadwood") == "maradns");
  assert(dnslab::resolveTargetAlias("unbound-fuzzme") == "unbound");

  // 有效的 DST1 v2 两段式样本
  std::vector<std::uint8_t> ValidDst1 = {
      'D', 'S', 'T', '1', 1, 0, 2, 0, 1, 0, 3, 0,
      'q', 'q', 'r', 'r', 'r', 'p',
  };
  assert(dnslab::validateDst1TwoPartTranscript(ValidDst1, "ok.dst1").Valid);

  auto BadLenDst1 = ValidDst1;
  BadLenDst1.pop_back();
  const auto V0Err =
      dnslab::validateDst1TwoPartTranscript(BadLenDst1, "v0.dst1");
  assert(!V0Err.Valid &&
         V0Err.ErrorMessage.find("version=0") != std::string::npos);

  auto BadVerDst1 = ValidDst1;
  BadVerDst1[5] = 2;
  const auto VerErr =
      dnslab::validateDst1TwoPartTranscript(BadVerDst1, "ver.dst1");
  assert(!VerErr.Valid &&
         VerErr.ErrorMessage.find("header[5]=2") != std::string::npos);
}

} // namespace

int main() {
  testCacheParserAndTsv();
  testCacheDiffContractsAndMissingSnapshots();
  testTriageAndRewrite();
  testSchemaAndTranscriptValidate();
  std::cout << "ALL_TRIAGE_AND_CACHE_PASS\n";
  return 0;
}
