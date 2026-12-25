#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/release_analysis.hpp"

#include "DST1Transcript.h"
#include "FormatAwareGenerator.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond "\n";     \
      std::exit(1);                                                            \
    }                                                                          \
  } while (0)

namespace {

void writeExecutable(const std::filesystem::path &Path,
                     const std::string &Content) {
  std::filesystem::create_directories(Path.parent_path());
  std::ofstream Out(Path);
  Out << Content;
  Out.close();
  chmod(Path.c_str(), 0755);
}

std::vector<uint8_t> buildValidDst1() {
  auto Q = geninput::DNSPacketBuilder::buildQuery("www.example.test", 1);
  Q[0] = 0x11;
  Q[1] = 0x01;
  auto Post = geninput::DNSPacketBuilder::buildQuery("www.example.test", 1);
  Post[0] = 0x12;
  Post[1] = 0x02;
  auto Resp = geninput::DNSPacketBuilder()
                  .setID(0x1101)
                  .asResponse()
                  .setAuthoritative(true)
                  .addQuestion("www.example.test", 1, 1)
                  .addAnswer("www.example.test", 1, 1, 300, {192, 0, 2, 10})
                  .addAdditional("ns1.example.test", 1, 1, 300, {192, 0, 2, 20})
                  .build();
  return geninput::dst1::buildTranscript(Q, {Resp}, Post);
}

void testBackfillHelperMetrics() {
  const auto TmpDir = std::filesystem::temp_directory_path() /
                      "dnslab_test_backfill_helper_metrics";
  std::filesystem::remove_all(TmpDir);
  std::filesystem::create_directories(TmpDir / "symcc_sync");

  {
    std::ofstream Stats(TmpDir / "symcc_sync" / "stats");
    Stats << "Successful executions: 10\n"
          << "Time in successful executions: 1000ms\n"
          << "Solver time (successful executions): 250ms\n"
          << "Failed executions: 1\n"
          << "Time spent on failed executions: 500ms\n"
          << "symcc_queue_expansions: 2\n"
          << "--------------------------------------------------------------------------------\n"
          << "Successful executions: 1441\n"
          << "Time in successful executions: 3955589ms\n"
          << "Avg time per successful execution: 2745ms\n"
          << "Solver time (successful executions): 1294041ms\n"
          << "Failed executions: 3\n"
          << "Time spent on failed executions: 270000ms\n"
          << "dst1_wire_ineligible_inputs: 835\n"
          << "symcc_queue_expansions: 262\n"
          << "dedup_skipped_outputs: 11250\n"
          << "--------------------------------------------------------------------------------\n";
  }
  {
    std::ofstream Log(TmpDir / "helper.log");
    Log << "[INFO] Generated 11 test cases, staged 2 in foreign-sync queue\n"
        << "[INFO] Generated 0 test cases, staged 0 in foreign-sync queue\n"
        << "[INFO] Generated 5 test cases, staged 1 in foreign-sync queue\n";
  }
  {
    std::ofstream RunRes(TmpDir / "run_result.json");
    RunRes << R"({"target":"bind9","arm":"selective_symcc_afl","repeat_index":1,"metrics":{"solver_time_sec":0}})";
  }

  const auto Sidecar = TmpDir / "out" / "backfill.json";
  const int Rc = dnslab::runBackfillHelperMetrics(TmpDir, Sidecar);
  REQUIRE(Rc == 0);
  const auto Obj = dnslab::json::loadRequiredJsonObject(Sidecar);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "successful_executions")) == 1441);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "failed_executions")) == 3);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "ok_time_ms")) == 3955589);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "fail_time_ms")) == 270000);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "solver_time_ms")) == 1294041);
  REQUIRE(dnslab::json::getStrictDouble(
              dnslab::json::findField(Obj, "solver_time_sec")) == 1294.041);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "symcc_queue_expansions")) == 262);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "generated_candidates_total")) == 16);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "staged_candidates_total")) == 3);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Obj, "zero_gen_runs")) == 1);
  // Source run_result.json MUST remain untouched
  const auto Orig =
      dnslab::json::loadRequiredJsonObject(TmpDir / "run_result.json");
  const auto *OrigMetrics =
      std::get_if<dnslab::json::Value::Object>(&Orig.at("metrics").storage());
  REQUIRE(OrigMetrics != nullptr);
  REQUIRE(dnslab::json::getStrictDouble(
              dnslab::json::findField(*OrigMetrics, "solver_time_sec")) == 0.0);

  std::filesystem::remove_all(TmpDir);
}

void testRq4Attribute() {
  const auto TmpDir =
      std::filesystem::temp_directory_path() / "dnslab_test_rq4_attribute";
  std::filesystem::remove_all(TmpDir);
  const auto CorpusDir = TmpDir / "corpus";
  const auto BinDir = TmpDir / "bin";
  const auto OutDir = TmpDir / "out";
  std::filesystem::create_directories(CorpusDir);
  std::filesystem::create_directories(BinDir);

  const auto ValidDst1 = buildValidDst1();
  {
    std::ofstream Out(CorpusDir / "seed_dst1_small.bin", std::ios::binary);
    Out.write(reinterpret_cast<const char *>(ValidDst1.data()),
              static_cast<std::streamsize>(ValidDst1.size()));
  }
  {
    // Larger file covering same edge + an extra edge
    auto Larger = ValidDst1;
    Larger.insert(Larger.end(), 32, 0x00);
    std::ofstream Out(CorpusDir / "seed_dst1_large.bin", std::ios::binary);
    Out.write(reinterpret_cast<const char *>(Larger.data()),
              static_cast<std::streamsize>(Larger.size()));
  }
  {
    std::ofstream Edges(TmpDir / "exclusive_edges.txt");
    Edges << "000100\n000200:1\n000300\n";
  }

  const auto MockAfl = BinDir / "mock_afl";
  const auto MockCov = BinDir / "mock_cov";
  const auto MockShowmap = BinDir / "mock_showmap";
  const auto MockProfdata = BinDir / "mock_profdata";
  const auto MockLlvmCov = BinDir / "mock_llvm_cov";
  writeExecutable(MockAfl, "#!/usr/bin/env bash\nexit 0\n");
  writeExecutable(MockCov,
                  "#!/usr/bin/env bash\n"
                  "printf 'prof' >\"$LLVM_PROFILE_FILE\"\n");
  writeExecutable(MockShowmap,
                  "#!/usr/bin/env bash\n"
                  "in_dir=''; out_dir=''\n"
                  "while [ \"$#\" -gt 0 ]; do\n"
                  "  case \"$1\" in\n"
                  "    -i) in_dir=\"$2\"; shift 2 ;;\n"
                  "    -o) out_dir=\"$2\"; shift 2 ;;\n"
                  "    --) break ;;\n"
                  "    *) shift ;;\n"
                  "  esac\n"
                  "done\n"
                  "printf '000100:1\\n' >\"$out_dir/seed_dst1_small.bin\"\n"
                  "printf '000100:1\\n000200:1\\n' >\"$out_dir/seed_dst1_large.bin\"\n");
  writeExecutable(MockProfdata,
                  "#!/usr/bin/env bash\n"
                  "out=''\n"
                  "while [ \"$#\" -gt 0 ]; do\n"
                  "  if [ \"$1\" = '-o' ]; then out=\"$2\"; shift 2; else shift; fi\n"
                  "done\n"
                  "printf 'merged' >\"$out\"\n");
  writeExecutable(MockLlvmCov,
                  "#!/usr/bin/env bash\n"
                  "cat <<'JSON'\n"
                  "{\"data\":[{\"functions\":[{\"name\":\"dns_message_parse\",\"count\":5,\"filenames\":[\"/src/lib/dns/message.c\"]},{\"name\":\"unused_fn\",\"count\":0,\"filenames\":[\"/src/unused.c\"]}]}]}\n"
                  "JSON\n");

  dnslab::Rq4AttributeOptions Opts;
  Opts.EdgesFile = TmpDir / "exclusive_edges.txt";
  Opts.CorpusDir = CorpusDir;
  Opts.AflBin = MockAfl;
  Opts.CovBin = MockCov;
  Opts.OutputDir = OutDir;
  Opts.AflShowmapBin = MockShowmap.string();
  Opts.LlvmProfdataBin = MockProfdata.string();
  Opts.LlvmCovBin = MockLlvmCov.string();

  const int Rc = dnslab::runRq4Attribute(Opts);
  REQUIRE(Rc == 0);
  const auto Dossier =
      dnslab::json::loadRequiredJsonObject(OutDir / "rq4_dossier.json");
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Dossier, "exclusive_edge_count")) == 3);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Dossier, "attributed_edge_count")) == 2);
  REQUIRE(dnslab::json::getStrictInt64(
              dnslab::json::findField(Dossier, "minimal_set_cover_size")) == 1);
  REQUIRE(dnslab::json::getNonEmptyString(
              dnslab::json::findField(Dossier, "cov_status")) == "llvm_cov_ok");

  // Verify edge 000100 picked the smaller file seed_dst1_small.bin
  const auto &Attrs = std::get<dnslab::json::Value::Array>(
      Dossier.at("edge_attributions").storage());
  REQUIRE(Attrs.size() == 3);
  const auto &E0 = std::get<dnslab::json::Value::Object>(Attrs[0].storage());
  REQUIRE(dnslab::json::getNonEmptyString(
              dnslab::json::findField(E0, "triggering_input")) ==
          "seed_dst1_small.bin");
  REQUIRE(dnslab::json::getNonEmptyString(
              dnslab::json::findField(E0, "semantic_bucket")) ==
          "dst1_poison_multi_rr");
  REQUIRE(std::filesystem::is_regular_file(OutDir / "rq4_dossier.tsv"));

  std::filesystem::remove_all(TmpDir);
}

void testRq4AttributeDifferentialAndIsolatedCov() {
  const auto TmpDir = std::filesystem::temp_directory_path() /
                      "dnslab_test_rq4_attribute_diff";
  std::filesystem::remove_all(TmpDir);
  const auto CorpusDir = TmpDir / "corpus";
  const auto BinDir = TmpDir / "bin";
  const auto OutDir = TmpDir / "out";
  std::filesystem::create_directories(CorpusDir);
  std::filesystem::create_directories(BinDir);

  const auto ValidDst1 = buildValidDst1();
  {
    std::ofstream Out(CorpusDir / "case_excl.bin", std::ios::binary);
    Out.write(reinterpret_cast<const char *>(ValidDst1.data()),
              static_cast<std::streamsize>(ValidDst1.size()));
  }
  {
    std::ofstream Edges(TmpDir / "exclusive_edges.txt");
    Edges << "000901\n";
  }
  const auto FakeSo = BinDir / "libdns-9.20.22.so";
  writeExecutable(FakeSo, "#!/usr/bin/env bash\nexit 0\n");
  const auto GbProfdata = TmpDir / "greybox_union.profdata";
  {
    std::ofstream Out(GbProfdata);
    Out << "gb_profdata";
  }

  const auto MockAfl = BinDir / "mock_afl";
  const auto MockCov = BinDir / "mock_cov";
  const auto MockShowmap = BinDir / "mock_showmap";
  const auto MockProfdata = BinDir / "mock_profdata";
  const auto MockLlvmCov = BinDir / "mock_llvm_cov";
  writeExecutable(MockAfl, "#!/usr/bin/env bash\nexit 0\n");
  // Verify LD_LIBRARY_PATH isolation AND %c fallback (write 0-byte on non-%c, real data on %c)
  writeExecutable(MockCov,
                  "#!/usr/bin/env bash\n"
                  "if [ \"${LD_LIBRARY_PATH:-}\" != '/isolated/cov/libs' ]; then exit 42; fi\n"
                  "if [[ \"$LLVM_PROFILE_FILE\" != *'%c'* ]]; then\n"
                  "  : >\"$LLVM_PROFILE_FILE\"\n"
                  "  exit 0\n"
                  "fi\n"
                  "printf 'cov_data' >\"$LLVM_PROFILE_FILE\"\n");
  writeExecutable(MockShowmap,
                  "#!/usr/bin/env bash\n"
                  "if [ \"${LD_LIBRARY_PATH:-}\" != '/afl/only/libs' ]; then exit 43; fi\n"
                  "in_dir=''; out_dir=''\n"
                  "while [ \"$#\" -gt 0 ]; do\n"
                  "  case \"$1\" in\n"
                  "    -i) in_dir=\"$2\"; shift 2 ;;\n"
                  "    -o) out_dir=\"$2\"; shift 2 ;;\n"
                  "    --) break ;;\n"
                  "    *) shift ;;\n"
                  "  esac\n"
                  "done\n"
                  "printf '000901:1\\n' >\"$out_dir/case_excl.bin\"\n");
  writeExecutable(MockProfdata,
                  "#!/usr/bin/env bash\n"
                  "out=''\n"
                  "while [ \"$#\" -gt 0 ]; do\n"
                  "  if [ \"$1\" = '-o' ]; then out=\"$2\"; shift 2; else shift; fi\n"
                  "done\n"
                  "printf 'merged_case' >\"$out\"\n");
  // Verify --skip-branches is NOT passed and -object libdns-9.20.22.so IS passed.
  writeExecutable(
      MockLlvmCov,
      "#!/usr/bin/env bash\n"
      "has_obj=0; prof=''\n"
      "while [ \"$#\" -gt 0 ]; do\n"
      "  case \"$1\" in\n"
      "    --skip-branches) exit 44 ;;\n"
      "    -object) if [[ \"$2\" == *libdns-9.20.22.so ]]; then has_obj=1; fi; shift 2 ;;\n"
      "    -instr-profile=*) prof=\"${1#-instr-profile=}\"; shift ;;\n"
      "    *) shift ;;\n"
      "  esac\n"
      "done\n"
      "if [ \"$has_obj\" -ne 1 ]; then exit 45; fi\n"
      "if [[ \"$prof\" == *greybox_union.profdata ]]; then\n"
      "  cat <<'JSON'\n"
      "{\"data\":[{\"files\":[{\"filename\":\"/src/lib/dns/rbtdb.c\",\"segments\":[[10,1,5,true,true,false],[20,1,0,true,true,false]],\"branches\":[]}],\"functions\":[{\"branches\":[[15,5,15,20,0,5,0,0,4]],\"count\":5,\"filenames\":[\"/src/lib/dns/rbtdb.c\"],\"name\":\"shared_fn\"}]}]}\n"
      "JSON\n"
      "else\n"
      "  cat <<'JSON'\n"
      "{\"data\":[{\"files\":[{\"filename\":\"/src/lib/dns/rbtdb.c\",\"segments\":[[10,1,6,true,true,false],[20,1,1,true,true,false]],\"branches\":[]}],\"functions\":[{\"branches\":[[15,5,15,20,1,5,0,0,4]],\"count\":6,\"filenames\":[\"/src/lib/dns/rbtdb.c\"],\"name\":\"shared_fn\"},{\"branches\":[[42,3,42,18,1,0,0,0,4]],\"count\":1,\"filenames\":[\"/src/lib/dns/qpcache.c\"],\"name\":\"rare_qpcache_fn\"}]}]}\n"
      "JSON\n"
      "fi\n");

  dnslab::Rq4AttributeOptions Opts;
  Opts.EdgesFile = TmpDir / "exclusive_edges.txt";
  Opts.CorpusDir = CorpusDir;
  Opts.AflBin = MockAfl;
  Opts.CovBin = MockCov;
  Opts.CovLdLibraryPath = "/isolated/cov/libs";
  Opts.CovObjects = {FakeSo};
  Opts.GreyboxProfdata = GbProfdata;
  Opts.Environment["LD_LIBRARY_PATH"] = "/afl/only/libs";
  Opts.OutputDir = OutDir;
  Opts.AflShowmapBin = MockShowmap.string();
  Opts.LlvmProfdataBin = MockProfdata.string();
  Opts.LlvmCovBin = MockLlvmCov.string();

  const int Rc = dnslab::runRq4Attribute(Opts);
  REQUIRE(Rc == 0);
  const auto Dossier =
      dnslab::json::loadRequiredJsonObject(OutDir / "rq4_dossier.json");
  REQUIRE(dnslab::json::getNonEmptyString(
              dnslab::json::findField(Dossier, "cov_status")) == "llvm_cov_ok");
  REQUIRE(dnslab::json::getNonEmptyString(
              dnslab::json::findField(Dossier, "greybox_baseline_status")) ==
          "applied");

  const auto &DiffFuncs = std::get<dnslab::json::Value::Array>(
      Dossier.at("merged_differential_functions").storage());
  REQUIRE(DiffFuncs.size() == 1);
  REQUIRE(std::get<std::string>(DiffFuncs[0].storage()) ==
          "qpcache.c:rare_qpcache_fn");

  const auto &DiffLines = std::get<dnslab::json::Value::Array>(
      Dossier.at("merged_differential_lines").storage());
  REQUIRE(DiffLines.size() == 1);
  REQUIRE(std::get<std::string>(DiffLines[0].storage()) == "rbtdb.c:20");

  const auto &DiffBranches = std::get<dnslab::json::Value::Array>(
      Dossier.at("merged_differential_branches").storage());
  REQUIRE(DiffBranches.size() == 2);
  REQUIRE(std::get<std::string>(DiffBranches[0].storage()) ==
          "qpcache.c:42:3:T");
  REQUIRE(std::get<std::string>(DiffBranches[1].storage()) == "rbtdb.c:15:5:T");

  const auto &Cover = std::get<dnslab::json::Value::Array>(
      Dossier.at("minimal_set_cover").storage());
  REQUIRE(Cover.size() == 1);
  const auto &C0 = std::get<dnslab::json::Value::Object>(Cover[0].storage());
  const auto &C0DiffFuncs = std::get<dnslab::json::Value::Array>(
      C0.at("differential_functions").storage());
  REQUIRE(C0DiffFuncs.size() == 1);
  REQUIRE(std::get<std::string>(C0DiffFuncs[0].storage()) ==
          "qpcache.c:rare_qpcache_fn");

  std::filesystem::remove_all(TmpDir);
}

} // namespace

int main() {
  testBackfillHelperMetrics();
  testRq4Attribute();
  testRq4AttributeDifferentialAndIsolatedCov();
  std::cout << "ALL_RELEASE_ANALYSIS_PASS\n";
  return 0;
}
