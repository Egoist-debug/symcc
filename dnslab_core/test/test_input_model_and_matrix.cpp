#ifdef NDEBUG
#undef NDEBUG
#endif

#include "dnslab_core/aggregation.hpp"
#include "dnslab_core/input_model_eval.hpp"
#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/matrix_runner.hpp"
#include "dnslab_core/oracle.hpp"
#include "dnslab_core/statistics.hpp"
#include "dnslab_core/transcript.hpp"

#include <sys/stat.h>

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct ScopedTempDir {
  fs::path Path;
  explicit ScopedTempDir(const std::string &Name) {
    Path = fs::temp_directory_path() / Name;
    fs::remove_all(Path);
    fs::create_directories(Path);
  }
  ~ScopedTempDir() {
    std::error_code Error;
    fs::remove_all(Path, Error);
  }
};

struct ScopedEnv {
  std::map<std::string, std::optional<std::string>> Prev;
  void set(const std::string &K, const std::string &V) {
    if (Prev.count(K) == 0U) {
      const char *Old = std::getenv(K.c_str());
      Prev[K] = Old ? std::optional<std::string>(Old) : std::nullopt;
    }
    ::setenv(K.c_str(), V.c_str(), 1);
  }
  void unset(const std::string &K) {
    if (Prev.count(K) == 0U) {
      const char *Old = std::getenv(K.c_str());
      Prev[K] = Old ? std::optional<std::string>(Old) : std::nullopt;
    }
    ::unsetenv(K.c_str());
  }
  ~ScopedEnv() {
    for (const auto &[K, V] : Prev) {
      if (V.has_value()) {
        ::setenv(K.c_str(), V->c_str(), 1);
      } else {
        ::unsetenv(K.c_str());
      }
    }
  }
};

std::string readText(const fs::path &Path) {
  std::ifstream In(Path, std::ios::binary);
  assert(In.good());
  std::ostringstream Ss;
  Ss << In.rdbuf();
  return Ss.str();
}

std::vector<uint8_t> readBytes(const fs::path &Path) {
  std::ifstream In(Path, std::ios::binary);
  assert(In.good());
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)),
                              std::istreambuf_iterator<char>());
}

void writeText(const fs::path &Path, const std::string &Text) {
  fs::create_directories(Path.parent_path());
  std::ofstream Out(Path, std::ios::binary);
  assert(Out.good());
  Out.write(Text.data(), static_cast<std::streamsize>(Text.size()));
}

void writeBytes(const fs::path &Path, const std::vector<uint8_t> &Bytes) {
  fs::create_directories(Path.parent_path());
  std::ofstream Out(Path, std::ios::binary);
  assert(Out.good());
  Out.write(reinterpret_cast<const char *>(Bytes.data()),
            static_cast<std::streamsize>(Bytes.size()));
}

std::vector<uint8_t> sampleQueryBytes() {
  std::vector<uint8_t> Bytes = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                1,    'a',  0,    0x00, 0x01, 0x00, 0x01};
  return Bytes;
}

std::vector<uint8_t> sampleResponseBytes() {
  const auto Q = sampleQueryBytes();
  std::vector<uint8_t> Bytes = {0x12, 0x34, 0x81, 0x83, 0x00, 0x01,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  Bytes.insert(Bytes.end(), Q.begin() + 12, Q.end());
  return Bytes;
}

std::vector<uint8_t> makeTranscriptFixture(const std::vector<uint8_t> &Post) {
  const auto Q = sampleQueryBytes();
  const auto R = sampleResponseBytes();
  auto appendU16Le = [](std::vector<uint8_t> &Dst, size_t V) {
    Dst.push_back(static_cast<uint8_t>(V & 0xFFU));
    Dst.push_back(static_cast<uint8_t>((V >> 8U) & 0xFFU));
  };
  std::vector<uint8_t> Out = {'D', 'S', 'T', '1', 1, 0};
  appendU16Le(Out, Q.size());
  appendU16Le(Out, Post.size());
  appendU16Le(Out, R.size());
  Out.insert(Out.end(), Q.begin(), Q.end());
  Out.insert(Out.end(), R.begin(), R.end());
  Out.insert(Out.end(), Post.begin(), Post.end());
  return Out;
}

const std::string kOracleLine =
    "ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 "
    "second_query_hit=0 cache_entry_created=0 timeout=0\n";

struct EvalFixture {
  ScopedTempDir Tmp{"dnslab_input_model_eval"};
  fs::path Tree;
  fs::path Conf;
  fs::path RespDir;
  EvalFixture() {
    Tree = Tmp.Path / "bind9";
    const auto Bin = Tree / "bin/named/.libs/named";
    writeText(Bin, "#!/bin/sh\nexit 0\n");
    assert(::chmod(Bin.c_str(), 0755) == 0);
    Conf = Tmp.Path / "named.conf";
    writeText(Conf, "directory \"__RUNTIME_STATE_DIR__\";\n");
    RespDir = Tmp.Path / "responses";
    writeBytes(RespDir / "response.bin", sampleResponseBytes());
    writeBytes(Tmp.Path / "dst1.bin", makeTranscriptFixture(sampleQueryBytes()));
    writeBytes(Tmp.Path / "query.bin", sampleQueryBytes());
    writeBytes(Tmp.Path / "legacy.bin", sampleQueryBytes());
    writeText(Tmp.Path / "random.bin", "random");
  }
  dnslab::InputModelEvalOptions makeOpts(const std::string &OutName = "out") {
    dnslab::InputModelEvalOptions Opts;
    Opts.OutputDir = Tmp.Path / OutName;
    Opts.Bind9Tree = Tree;
    Opts.NamedConfTemplate = Conf;
    Opts.Dst1Input = Tmp.Path / "dst1.bin";
    Opts.QueryOnlyInput = Tmp.Path / "query.bin";
    Opts.RandomInput = Tmp.Path / "random.bin";
    Opts.LegacyInput = Tmp.Path / "legacy.bin";
    Opts.LegacyResponseDir = RespDir;
    Opts.SeedTimeoutSec = 1;
    Opts.ReplyTimeoutMs = 1;
    return Opts;
  }
};

void testInputModelEvalPortedSuite() {
  // 1. Freeze snapshots before subprocess & unset stale env vars
  {
    EvalFixture Fix;
    writeText(Fix.RespDir / ".ignored", "hidden");
    fs::create_directories(Fix.RespDir / "nested");
    ScopedEnv EnvGuard;
    EnvGuard.set("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL", "/stale");
    EnvGuard.set("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_SYMBOLIC_SUFFIX",
                 "/stale");

    auto Runner = [&](const std::vector<std::string> &Cmd, const fs::path &,
                      const std::map<std::string, std::string> &Env) {
      writeText(Fix.Tmp.Path / "query.bin", "changed");
      writeText(Fix.RespDir / "response.bin", "changed");
      const std::string LastArg = Cmd.back();
      const auto InputPos = LastArg.find("input=");
      assert(InputPos != std::string::npos);
      const fs::path Executed(LastArg.substr(InputPos + 6U));
      const fs::path Responses(Env.at("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_DIR"));
      assert(Executed != Fix.Tmp.Path / "query.bin");
      assert(readBytes(Executed) == sampleQueryBytes());
      assert(readBytes(Responses / "response.bin") == sampleResponseBytes());
      assert(Env.count("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL") == 0U);
      assert(Env.count(
                 "NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_SYMBOLIC_SUFFIX") ==
             0U);
      std::vector<std::string> RespChildren;
      for (const auto &Entry : fs::directory_iterator(Responses)) {
        RespChildren.push_back(Entry.path().filename().string());
      }
      assert(RespChildren == std::vector<std::string>{"response.bin"});
      return dnslab::CommandResult{0, "", kOracleLine, true};
    };

    const auto Meta = dnslab::runSingleInputModelSample(
        Fix.Tree, Fix.Conf, Fix.Tmp.Path / "sample", Fix.Tmp.Path / "query.bin",
        Fix.RespDir, 1, 1, Runner);
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(Meta, "sha256")) ==
           dnslab::sha256Hex(sampleQueryBytes()));
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(Meta, "byte_length")) ==
           static_cast<std::int64_t>(sampleQueryBytes().size()));

    bool ReusedThrew = false;
    try {
      dnslab::runSingleInputModelSample(
          Fix.Tree, Fix.Conf, Fix.Tmp.Path / "sample",
          Fix.Tmp.Path / "query.bin", Fix.RespDir, 1, 1, Runner);
    } catch (const dnslab::InputModelEvalError &) {
      ReusedThrew = true;
    }
    assert(ReusedThrew);
  }

  // 2. Summarize math: missing observation / false negative / observed-only rates
  {
    const auto EmptyOracle = dnslab::toJson(dnslab::parseOracleSummary("", "bind9"));
    dnslab::json::Value::Object ItemMissing;
    ItemMissing["returncode"] = static_cast<std::int64_t>(124);
    ItemMissing["oracle"] = EmptyOracle;
    const auto SumMissing =
        dnslab::summarizeInputModelResults("dst1_transcript", {ItemMissing});
    assert(std::holds_alternative<std::nullptr_t>(
        SumMissing.at("parse_accept_rate").storage()));
    assert(std::holds_alternative<std::nullptr_t>(
        SumMissing.at("effective_post_check_rate").storage()));
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(SumMissing, "post_check_capable_count")) ==
           0);
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(SumMissing, "parse_ok_missing_count")) ==
           1);
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(SumMissing, "failed_execution_count")) ==
           1);

    const auto PosOracle =
        dnslab::toJson(dnslab::parseOracleSummary(kOracleLine, "bind9"));
    dnslab::json::Value::Object ItemNeg;
    ItemNeg["returncode"] = static_cast<std::int64_t>(0);
    ItemNeg["post_check_present"] = true;
    ItemNeg["oracle"] = PosOracle;
    const auto SumNeg =
        dnslab::summarizeInputModelResults("not_a_model_hint", {ItemNeg});
    assert(*dnslab::json::getStrictDouble(
               dnslab::json::findField(SumNeg, "response_accept_rate")) == 1.0);
    assert(*dnslab::json::getStrictDouble(
               dnslab::json::findField(SumNeg, "effective_post_check_rate")) ==
           0.0);

    std::string NegLine = kOracleLine;
    NegLine.replace(NegLine.find("response_accepted=1"), 19,
                    "response_accepted=0");
    const auto NegRespOracle =
        dnslab::toJson(dnslab::parseOracleSummary(NegLine, "bind9"));
    dnslab::json::Value::Object Item1{{"returncode", 0},
                                      {"post_check_present", true},
                                      {"oracle", PosOracle}};
    dnslab::json::Value::Object Item2{{"returncode", 124},
                                      {"post_check_present", true},
                                      {"oracle", NegRespOracle}};
    dnslab::json::Value::Object Item3{{"returncode", 0},
                                      {"oracle", EmptyOracle}};
    const auto SumMixed =
        dnslab::summarizeInputModelResults("dst1_transcript",
                                           {Item1, Item2, Item3});
    assert(*dnslab::json::getStrictInt64(dnslab::json::findField(
               SumMixed, "response_accepted_observed_count")) == 2);
    assert(*dnslab::json::getStrictInt64(dnslab::json::findField(
               SumMixed, "response_accepted_missing_count")) == 1);
    assert(*dnslab::json::getStrictDouble(
               dnslab::json::findField(SumMixed, "response_accept_rate")) ==
           0.5);
  }

  // 3. Input relation verified vs unverified vs ambiguous + exit 4 failure
  {
    EvalFixture Fix;
    auto OkRunner = [&](const std::vector<std::string> &, const fs::path &,
                        const std::map<std::string, std::string> &) {
      return dnslab::CommandResult{0, "", kOracleLine, true};
    };
    assert(dnslab::runInputModelEval(Fix.makeOpts("out"), OkRunner) == 0);
    writeText(Fix.RespDir / "response.bin", "mismatch");
    writeText(Fix.Tmp.Path / "query.bin", "mismatch");
    assert(dnslab::runInputModelEval(Fix.makeOpts("mismatch"), OkRunner) == 0);

    for (const auto &[OutName, ExpectedStatus] :
         std::vector<std::pair<std::string, std::string>>{
             {"out", "verified"}, {"mismatch", "unverified"}}) {
      for (const auto &Model : {"query_only", "legacy_response_tail"}) {
        const auto Meta = dnslab::json::loadRequiredJsonObject(
            Fix.Tmp.Path / OutName / Model / "sample-01" / "sample.meta.json");
        const auto &Rel = std::get<dnslab::json::Value::Object>(
            Meta.at("input_relation").storage());
        assert(*dnslab::json::getNonEmptyString(
                   dnslab::json::findField(Rel, "status")) == ExpectedStatus);
        assert(*dnslab::json::getStrictBool(dnslab::json::findField(
                   Rel, "semantic_equivalence_claimed")) == false);
      }
    }
    const auto RandomMeta = dnslab::json::loadRequiredJsonObject(
        Fix.Tmp.Path / "out/random_packet/sample-01/sample.meta.json");
    const auto &RandomRel = std::get<dnslab::json::Value::Object>(
        RandomMeta.at("input_relation").storage());
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(RandomRel, "status")) ==
           "negative_control");
    assert(std::holds_alternative<std::nullptr_t>(
        RandomRel.at("dst1_snapshot").storage()));

    // Duplicate DST1 -> ambiguous_dst1_match
    const auto Dst1Bytes = readBytes(Fix.Tmp.Path / "dst1.bin");
    fs::remove(Fix.Tmp.Path / "dst1.bin");
    fs::create_directories(Fix.Tmp.Path / "dst1.bin");
    writeBytes(Fix.Tmp.Path / "dst1.bin" / "one.bin", Dst1Bytes);
    writeBytes(Fix.Tmp.Path / "dst1.bin" / "two.bin", Dst1Bytes);
    writeBytes(Fix.Tmp.Path / "query.bin", sampleQueryBytes());
    assert(dnslab::runInputModelEval(Fix.makeOpts("dup"), OkRunner) == 0);
    const auto DupMeta = dnslab::json::loadRequiredJsonObject(
        Fix.Tmp.Path / "dup/query_only/sample-01/sample.meta.json");
    const auto &DupRel = std::get<dnslab::json::Value::Object>(
        DupMeta.at("input_relation").storage());
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(DupRel, "reason")) ==
           "ambiguous_dst1_match");

    // Empty / malformed post_check -> post_check_capable_count == 0
    fs::remove_all(Fix.Tmp.Path / "dst1.bin");
    writeBytes(Fix.Tmp.Path / "dst1.bin", makeTranscriptFixture({}));
    assert(dnslab::runInputModelEval(Fix.makeOpts("emptypost"), OkRunner) == 0);
    const auto EmptyPostSum = dnslab::json::loadRequiredJsonObject(
        Fix.Tmp.Path / "emptypost/dst1_transcript/summary.json");
    assert(*dnslab::json::getStrictInt64(dnslab::json::findField(
               EmptyPostSum, "post_check_capable_count")) == 0);

    // Timeout=1 / missing observation returns exit 4 & preserves artifacts
    std::string TimedOutLine = kOracleLine;
    TimedOutLine.replace(TimedOutLine.find("timeout=0"), 9, "timeout=1");
    auto FailRunner = [&](const std::vector<std::string> &, const fs::path &,
                          const std::map<std::string, std::string> &) {
      return dnslab::CommandResult{0, "", TimedOutLine, true};
    };
    assert(dnslab::runInputModelEval(Fix.makeOpts("fail_timeout"), FailRunner) ==
           4);
    assert(fs::is_regular_file(Fix.Tmp.Path /
                               "fail_timeout/dst1_transcript/sample-01/bind9.stderr"));
    auto MissingRunner = [&](const std::vector<std::string> &, const fs::path &,
                             const std::map<std::string, std::string> &) {
      return dnslab::CommandResult{0, "", "", true};
    };
    assert(dnslab::runInputModelEval(Fix.makeOpts("fail_miss"),
                                     MissingRunner) == 4);
    const auto MissTsv =
        dnslab::parseTsvFile(Fix.Tmp.Path / "fail_miss/summary.tsv");
    assert(MissTsv.Rows[0].at("parse_accept_rate") == "NA");
  }
}

void testQueueDigestAndProducerManifestAndMatrix() {
  // 1. V2 queue digest: ignores *.meta.json, rejects symlinks BEFORE meta check
  {
    ScopedTempDir Tmp("dnslab_qdigest");
    writeBytes(Tmp.Path / "seed1.bin", {1, 2, 3, 4});
    const auto D1 = dnslab::computeQueueSnapshotDigestV2(Tmp.Path);
    assert(D1.FileCount == 1);
    assert(D1.SizeBytes == 4);
    writeText(Tmp.Path / "queue_snapshot.meta.json", R"({"run":"1"})" "\n");
    const auto D2 = dnslab::computeQueueSnapshotDigestV2(Tmp.Path);
    assert(D1.SnapshotId == D2.SnapshotId);
    assert(D2.FileCount == 1);

    fs::create_symlink(Tmp.Path / "seed1.bin", Tmp.Path / "bad.meta.json");
    bool SymlinkRejected = false;
    try {
      dnslab::computeQueueSnapshotDigestV2(Tmp.Path);
    } catch (const dnslab::MatrixRunnerError &) {
      SymlinkRejected = true;
    }
    assert(SymlinkRejected);
  }

  // 2. Paper status doc truth check (ported from test_track4_metrics_and_provenance.py)
  {
    const fs::path ArchivedDoc =
        "docs/archive/pre-cpp-migration/DNSPoisonPaperMaterialStatus.md";
    const fs::path LegacyDoc = "docs/DNSPoisonPaperMaterialStatus.md";
    const fs::path Doc =
        fs::is_regular_file(ArchivedDoc) ? ArchivedDoc : LegacyDoc;
    if (fs::is_regular_file(Doc)) {
      const auto Content = readText(Doc);
      assert(Content.find("20/20 replay 成功") == std::string::npos);
      assert(Content.find("0/20 completed") != std::string::npos);
    }
  }

  // 3. Producer seed validation + identity + manifest write/merge + checkRunning
  {
    assert(dnslab::parseStrictProducerRandomSeed("0") == 0);
    assert(dnslab::parseStrictProducerRandomSeed("0007") == 7);
    assert(dnslab::parseStrictProducerRandomSeed("9223372036854775807") ==
           9223372036854775807LL);
    assert(!dnslab::parseStrictProducerRandomSeed("9223372036854775808").has_value());
    assert(!dnslab::parseStrictProducerRandomSeed("-1").has_value());
    assert(!dnslab::parseStrictProducerRandomSeed("12ab").has_value());
    assert(dnslab::runProducerManifestValidateSeed("") == 0);
    assert(dnslab::runProducerManifestValidateSeed("9223372036854775808") == 2);

    ScopedTempDir Tmp("dnslab_prod_manifest");
    const auto Work = Tmp.Path / "run-02";
    const auto QDir = Work / "afl_out/master/queue";
    const auto ManifestOut = Work / "producer_execution_manifest.json";
    writeText(QDir / "id:000001,orig:a", "seeddata");

    ScopedEnv Env;
    Env.set("EXECUTION_MANIFEST_OUT", ManifestOut.string());
    Env.set("EXECUTION_MANIFEST_STATUS", "running");
    Env.set("EXECUTION_MANIFEST_EXIT_CODE", "");
    Env.set("EXECUTION_MANIFEST_WORK_DIR", Work.string());
    Env.set("EXECUTION_MANIFEST_QUEUE_DIR", QDir.string());
    Env.set("EXECUTION_MANIFEST_PROFILE", "poison-stateful");
    Env.set("EXECUTION_MANIFEST_VARIANT", "");
    Env.set("EXECUTION_MANIFEST_REPEAT_INDEX", "");
    Env.set("EXECUTION_MANIFEST_RUN_ID", "runabc123");
    Env.set("EXECUTION_MANIFEST_RANDOM_SEED", "0042");
    Env.set("EXECUTION_MANIFEST_ENABLE_SECONDARY", "0");
    Env.set("EXECUTION_MANIFEST_ENABLE_DST1_MUTATOR", "1");
    Env.set("EXECUTION_MANIFEST_ENABLE_CACHE_DELTA", "1");
    Env.set("EXECUTION_MANIFEST_ENABLE_TRIAGE", "1");
    Env.set("EXECUTION_MANIFEST_ENABLE_SYMCC", "1");
    Env.set("EXECUTION_MANIFEST_MASTER_STARTED", "1");
    Env.set("EXECUTION_MANIFEST_SECONDARY_STARTED", "0");
    Env.set("EXECUTION_MANIFEST_SYMCC_STARTED", "1");
    Env.set("EXECUTION_MANIFEST_MASTER_PID", "111");
    Env.set("EXECUTION_MANIFEST_SECONDARY_PID", "");
    Env.set("EXECUTION_MANIFEST_SYMCC_PID", "222");
    Env.set("EXECUTION_MANIFEST_MASTER_COMMAND", "afl-fuzz");
    Env.set("EXECUTION_MANIFEST_SECONDARY_COMMAND", "");
    Env.set("EXECUTION_MANIFEST_SYMCC_COMMAND", "symcc");
    assert(dnslab::runProducerManifestWriteFromEnv() == 0);
    assert(dnslab::runProducerManifestCheckRunning(ManifestOut) == 0);

    Env.set("EXECUTION_MANIFEST_STATUS", "success");
    Env.set("EXECUTION_MANIFEST_EXIT_CODE", "0");
    Env.set("EXECUTION_MANIFEST_RANDOM_SEED", "9999");
    assert(dnslab::runProducerManifestWriteFromEnv() == 0);
    assert(dnslab::runProducerManifestCheckRunning(ManifestOut) == 1);
    const auto FinalDoc = dnslab::json::loadRequiredJsonObject(ManifestOut);
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(FinalDoc, "random_seed")) == 42);
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(FinalDoc, "variant_name")) == "full_stack");
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(FinalDoc, "repeat_index")) == 2);
  }

  // 4. live-seed-sync & frontier-sync & prepareSharedQueue & prepareWorkRoot
  {
    ScopedTempDir Tmp("dnslab_syncs");
    const auto SrcQ = Tmp.Path / "src_q";
    const auto DstQ = Tmp.Path / "dst_q";
    const auto SrcProv = Tmp.Path / "src_prov.json";
    const auto DstProv = Tmp.Path / "dst_prov.json";
    const auto LiveManifest = Tmp.Path / "live_seed_manifest.json";
    writeText(SrcQ / "id:000001,orig:s1", "hello");
    writeText(SrcQ / "id:000002,orig:s2.tmp", "partial");
    writeText(SrcProv, R"({"cold_start":false})" "\n");
    assert(dnslab::runLiveSeedSync(LiveManifest, SrcQ, SrcProv, DstQ, DstProv) ==
           0);
    assert(fs::is_regular_file(DstQ / "id:000001,orig:s1"));
    assert(!fs::exists(DstQ / "id:000002,orig:s2.tmp"));
    const auto LM = dnslab::json::loadRequiredJsonObject(LiveManifest);
    assert(*dnslab::json::getStrictInt64(
               dnslab::json::findField(LM, "copied_count")) == 1);

    // frontier-sync remap/clamp/dedup
    const auto ProdRoot = Tmp.Path / "producer";
    const auto ProdQ = ProdRoot / "afl_out/master/queue";
    writeText(ProdQ / "orig_sample", "same_bytes");
    const auto ReplaySample = Tmp.Path / "feedback/unbound/id:000001,orig:orig_sample";
    writeText(ReplaySample, "same_bytes");
    writeText(Tmp.Path / "feedback/unbound/semantic_frontier_manifest.json",
              "{\"entries\":[{\"sample_path\":\"" + ReplaySample.string() +
                  "\",\"priority_tier\":2,\"semantic_outcome\":\"b\"}]}\n");
    writeText(Tmp.Path / "feedback/dnsmasq/semantic_frontier_manifest.json",
              "{\"entries\":[{\"sample_path\":\"" + ReplaySample.string() +
                  "\",\"priority_tier\":9,\"semantic_outcome\":\"a\"}]}\n");
    const auto TextMan = ProdRoot / "high_value.txt";
    const auto JsonMan = ProdRoot / "frontier.json";
    assert(dnslab::runFrontierSync(Tmp.Path / "feedback", TextMan, JsonMan,
                                   ProdRoot, false) == 0);
    assert(readText(TextMan) == fs::weakly_canonical(ProdQ / "orig_sample").string() + "\n");
    const auto FJ = dnslab::json::loadRequiredJsonObject(JsonMan);
    const auto &Arr =
        std::get<dnslab::json::Value::Array>(FJ.at("entries").storage());
    assert(Arr.size() == 1U);
    assert(*dnslab::json::getStrictInt64(dnslab::json::findField(
               std::get<dnslab::json::Value::Object>(Arr[0].storage()),
               "priority_tier")) == 3);

    // prepare-shared-queue (rq3) & prepare-work-root
    const auto PrepWork = Tmp.Path / "prep_rq3";
    assert(dnslab::runPrepareSharedQueue(SrcQ, PrepWork / "afl_out/master/queue",
                                         1, "rq3") == 0);
    assert(fs::is_regular_file(PrepWork / "producer_seed_provenance.json"));
    const auto PrepRoot = Tmp.Path / "prep_matrix_root";
    assert(dnslab::runPrepareWorkRoot(PrepRoot) == 0);
    assert(fs::is_regular_file(PrepRoot /
                               "afl_out/master/queue/id:000001,orig:matrix-seed"));

    // Fix #1: reject missing afl_out/master/queue suffix or root escape without side effects
    {
      const auto BadQueue = Tmp.Path / "out/queue";
      bool CaughtBadSuffix = false;
      try {
        (void)dnslab::runPrepareSharedQueue(SrcQ, BadQueue, 1, "rq3");
      } catch (const dnslab::MatrixRunnerError &) {
        CaughtBadSuffix = true;
      }
      assert(CaughtBadSuffix);
      assert(!fs::exists(BadQueue));

      bool CaughtRootEscape = false;
      try {
        (void)dnslab::runPrepareSharedQueue(SrcQ, "/afl_out/master/queue", 1,
                                            "rq3");
      } catch (const dnslab::MatrixRunnerError &) {
        CaughtRootEscape = true;
      }
      assert(CaughtRootEscape);

      const auto CustomWork = Tmp.Path / "custom_work";
      fs::create_directories(CustomWork);
      const auto CustomQueue = CustomWork / "custom_queue";
      assert(dnslab::runPrepareSharedQueue(SrcQ, CustomQueue, 1, "rq3",
                                           CustomWork) == 0);
      assert(fs::is_regular_file(CustomWork / "producer_seed_provenance.json"));
      assert(fs::exists(CustomQueue));

      const auto OutsideQueue = Tmp.Path / "outside_queue";
      bool CaughtOutside = false;
      try {
        (void)dnslab::runPrepareSharedQueue(SrcQ, OutsideQueue, 1, "rq3",
                                            CustomWork);
      } catch (const dnslab::MatrixRunnerError &) {
        CaughtOutside = true;
      }
      assert(CaughtOutside);
      assert(!fs::exists(OutsideQueue));

      bool CaughtNegLimit = false;
      try {
        (void)dnslab::runPrepareSharedQueue(SrcQ, CustomWork / "neg_q", -1,
                                            "full-stack", CustomWork);
      } catch (const dnslab::MatrixRunnerError &) {
        CaughtNegLimit = true;
      }
      assert(CaughtNegLimit);
    }

    // Fix #4: reject QUEUE_LIMIT overflow / negative values instead of silently narrowing
    {
      ScopedEnv LimitEnv;
      for (const char *BadLimit :
           {"2147483648", "99999999999999999999999", "-1"}) {
        LimitEnv.set("QUEUE_LIMIT", BadLimit);
        bool CaughtBadLimit = false;
        try {
          (void)dnslab::runPrepareWorkRoot(Tmp.Path / "prep_bad_limit");
        } catch (const dnslab::MatrixRunnerError &) {
          CaughtBadLimit = true;
        }
        assert(CaughtBadLimit);
      }
      LimitEnv.set("QUEUE_LIMIT", "0");
      assert(dnslab::runPrepareWorkRoot(Tmp.Path / "prep_zero_limit") == 0);
      LimitEnv.set("QUEUE_LIMIT", "1");
      assert(dnslab::runPrepareWorkRoot(Tmp.Path / "prep_one_limit") == 0);
    }
  }

  // 5. runCampaignMatrix end-to-end (3 canonical variants, x2 repeat -> ok)
  {
    ScopedTempDir Tmp("dnslab_campaign_matrix");
    const auto WorkRoot = Tmp.Path / "work";
    const auto QueueDir = Tmp.Path / "shared_queue";
    writeText(QueueDir / "seed_only_not_id.bin", "SEED");
    const auto MatrixCfg = Tmp.Path / "matrix.json";
    writeText(
        MatrixCfg,
        "{\n"
        "  \"matrix_name\": \"test_3var\",\n"
        "  \"comparability\": {\n"
        "    \"resolver_pair\": \"bind9_vs_unbound\",\n"
        "    \"producer_profile\": \"poison-stateful\",\n"
        "    \"input_model\": \"DST1 transcript\",\n"
        "    \"source_queue_dir\": \"" + QueueDir.string() + "\",\n"
        "    \"seed_timeout_sec\": 1,\n"
        "    \"contract_version\": 1\n"
        "  },\n"
        "  \"runtime_env\": {},\n"
        "  \"variants\": [\n"
        "    {\"variant_name\":\"full_stack\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}},\n"
        "    {\"variant_name\":\"afl_only\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"0\"}},\n"
        "    {\"variant_name\":\"no_mutator\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"0\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}}\n"
        "  ]\n"
        "}\n");

    ScopedEnv Env;
    Env.set("FOLLOW_DIFF_INTERVAL_SEC", "0.01");
    Env.set("FOLLOW_DIFF_WINDOW_IDLE_ROUNDS", "1");
    Env.unset("DNSLAB_SELF_EXECUTABLE");
    assert(dnslab::runCampaignMatrix(MatrixCfg, 0.2, 2, WorkRoot) == 0);

    const auto VarTsv =
        dnslab::parseTsvFile(WorkRoot / "_summary/variant_summary.tsv");
    assert(VarTsv.Rows.size() == 3U);
    assert(VarTsv.Rows[0].at("variant_name") == "full_stack");
    assert(VarTsv.Rows[1].at("variant_name") == "afl_only");
    assert(VarTsv.Rows[2].at("variant_name") == "no_mutator");
    assert(VarTsv.Rows[0].at("variance_status") == "missing_comparability_metadata");
    assert(VarTsv.Rows[0].at("total_samples_mean") == "NA");

    // 5b. With an actual id:* sample and mock resolvers -> variance_status == "ok"
    const auto BindBuild = Tmp.Path / "mock_bind";
    const auto BindBin = BindBuild / "bin/named/.libs/named";
    writeText(BindBin,
              "#!/bin/sh\n"
              "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 "
              "response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\\n' >&2\n"
              "printf '; Cache dump of view \"_default\"\\n' > "
              "\"$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH\"\n");
    assert(::chmod(BindBin.c_str(), 0755) == 0);
    const auto UnboundBuild = Tmp.Path / "mock_unbound";
    const auto UnboundBin = UnboundBuild / ".libs/unbound-fuzzme";
    writeText(UnboundBin,
              "#!/bin/sh\n"
              "printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 "
              "response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\\n' >&2\n"
              "printf 'START_RRSET_CACHE\\nEND_RRSET_CACHE\\nEOF\\n' > "
              "\"$UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH\"\n");
    assert(::chmod(UnboundBin.c_str(), 0755) == 0);
    const auto ConfTpl = Tmp.Path / "named.conf";
    writeText(ConfTpl, "directory \"__RUNTIME_STATE_DIR__\";\n");
    const auto RespCorp = Tmp.Path / "resp_corpus";
    fs::create_directories(RespCorp);
    const auto OkQueue = Tmp.Path / "ok_queue";
    writeBytes(OkQueue / "id:000001,orig:s1",
               makeTranscriptFixture(sampleQueryBytes()));
    const auto OkCfg = Tmp.Path / "ok_matrix.json";
    writeText(
        OkCfg,
        "{\n"
        "  \"matrix_name\": \"test_3var_ok\",\n"
        "  \"comparability\": {\n"
        "    \"resolver_pair\": \"bind9_vs_unbound\",\n"
        "    \"producer_profile\": \"poison-stateful\",\n"
        "    \"input_model\": \"DST1 transcript\",\n"
        "    \"source_queue_dir\": \"" + OkQueue.string() + "\",\n"
        "    \"seed_timeout_sec\": 1,\n"
        "    \"contract_version\": 1\n"
        "  },\n"
        "  \"runtime_env\": {\n"
        "    \"BIND9_AFL_TREE\": \"" + BindBuild.string() + "\",\n"
        "    \"BIND9_SRC_TREE\": \"" + BindBuild.string() + "\",\n"
        "    \"AFL_TREE\": \"" + UnboundBuild.string() + "\",\n"
        "    \"UNBOUND_SRC_TREE\": \"" + UnboundBuild.string() + "\",\n"
        "    \"BIND9_NAMED_CONF_TEMPLATE\": \"" + ConfTpl.string() + "\",\n"
        "    \"RESPONSE_CORPUS_DIR\": \"" + RespCorp.string() + "\",\n"
        "    \"FOLLOW_DIFF_INTERVAL_SEC\": \"0.01\",\n"
        "    \"FOLLOW_DIFF_WINDOW_IDLE_ROUNDS\": \"1\"\n"
        "  },\n"
        "  \"variants\": [\n"
        "    {\"variant_name\":\"full_stack\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}},\n"
        "    {\"variant_name\":\"afl_only\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"0\"}},\n"
        "    {\"variant_name\":\"no_mutator\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"0\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}}\n"
        "  ]\n"
        "}\n");
    const auto OkWorkRoot = Tmp.Path / "work_ok";
    Env.set("DNSLAB_SELF_EXECUTABLE",
            (fs::current_path() / "build/linux/x86_64/release/dnslabctl")
                .string());
    assert(dnslab::runCampaignMatrix(OkCfg, 5.0, 2, OkWorkRoot) == 0);
    const auto OkVarTsv =
        dnslab::parseTsvFile(OkWorkRoot / "_summary/variant_summary.tsv");
    assert(OkVarTsv.Rows.size() == 3U);
    assert(OkVarTsv.Rows[0].at("variance_status") == "ok");
    assert(OkVarTsv.Rows[0].at("total_samples_mean") == "1.000000");
    const auto OkDeltaTsv =
        dnslab::parseTsvFile(OkWorkRoot / "_summary/delta_vs_baseline.tsv");
    assert(OkDeltaTsv.Rows[0].at("status") == "ok");
    assert(OkDeltaTsv.Rows[0].at("delta") == "0.000000");
    // repeat=2 < 3 -> statistical tests strictly emit insufficient_runs / NA
    assert(OkDeltaTsv.Rows[0].at("stat_test_status") == "insufficient_runs");
    assert(OkDeltaTsv.Rows[0].at("mann_whitney_p_two_sided") == "NA");
    assert(OkDeltaTsv.Rows[0].at("vargha_delaney_a12") == "NA");

    const auto StatTestsJson = dnslab::json::loadRequiredJsonObject(
        OkWorkRoot / "_summary/statistical_tests.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(StatTestsJson, "contract_name")) ==
           "nonparametric_statistical_tests");
    const auto MatrixTs =
        dnslab::parseTsvFile(OkWorkRoot / "_summary/timeseries.tsv");
    assert(!MatrixTs.Rows.empty());

    const auto ProdExec = dnslab::json::loadRequiredJsonObject(
        WorkRoot / "matrix_runs/full_stack/run-01/producer_execution_manifest.json");
    assert(*dnslab::json::getNonEmptyString(
               dnslab::json::findField(ProdExec, "execution_mode")) ==
           "shared_queue_replay");
    assert(std::holds_alternative<std::nullptr_t>(
        ProdExec.at("random_seed").storage()));
    const auto &Comps = std::get<dnslab::json::Value::Object>(
        ProdExec.at("components").storage());
    const auto &Symcc = std::get<dnslab::json::Value::Object>(
        Comps.at("symcc").storage());
    assert(*dnslab::json::getStrictBool(dnslab::json::findField(Symcc, "started")) ==
           false);
    assert(*dnslab::json::getStrictBool(dnslab::json::findField(Symcc, "enabled")) ==
           true);

    // Reject 4-variant legacy config in campaign-matrix
    const auto LegacyCfg = Tmp.Path / "bad4.json";
    writeText(
        LegacyCfg,
        "{\n"
        "  \"matrix_name\": \"bad4\",\n"
        "  \"comparability\": {\"resolver_pair\":\"bind9_vs_unbound\",\"producer_profile\":\"poison-stateful\",\"input_model\":\"DST1 transcript\",\"source_queue_dir\":\"" +
            QueueDir.string() +
            "\",\"seed_timeout_sec\":1,\"contract_version\":1},\n"
        "  \"variants\": [\n"
        "    {\"variant_name\":\"full_stack\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}},\n"
        "    {\"variant_name\":\"afl_only\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"0\"}},\n"
        "    {\"variant_name\":\"no_mutator\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"0\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}},\n"
        "    {\"variant_name\":\"no_cache_delta\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"0\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}}\n"
        "  ]\n"
        "}\n");
    bool Rejected4Var = false;
    try {
      dnslab::runCampaignMatrix(LegacyCfg, 0.2, 1, Tmp.Path / "work_bad");
    } catch (const dnslab::MatrixRunnerError &) {
      Rejected4Var = true;
    }
    assert(Rejected4Var);
  }

  // 6. Multi-target 2-core equal-wall aggregation & periodic timeseries export
  {
    ScopedTempDir EqTmp{"dnslab_equal_wall_agg"};
    const auto EqRoot = EqTmp.Path / "equal_wall_campaign";
    fs::create_directories(EqRoot);
    // Out-of-order TSV rows to verify monotonic elapsed_sec sorting
    const auto TsFileR1 = EqRoot / "bind9_sel_r1.tsv";
    writeText(TsFileR1,
              "elapsed_sec\tstable_unique_edges\tcorpus_imported\tvalid_corpus_size\n"
              "300\t1210\t24\t160\n"
              "60\t800\t5\t45\n"
              "180\t1050\t15\t110\n");
    const auto ManifestPath = EqRoot / "runs_manifest.json";
    writeText(
        ManifestPath,
        "{\n"
        "  \"campaign_name\": \"test_rq2_rq3_equal_wall\",\n"
        "  \"wall_budget_sec\": 300,\n"
        "  \"cores_per_arm\": 2,\n"
        "  \"baseline_arm\": \"afl_pp\",\n"
        "  \"runs\": [\n"
        "    {\"target\":\"bind9\",\"arm\":\"afl_pp\",\"repeat_index\":1,\"random_seed\":1438,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":900,\"exclusive_edges\":10,\"valid_corpus_size\":100,\"corpus_imported\":0,\"execs_done\":10000,\"wall_sec\":300,\"total_cpu_sec\":590,\"solver_time_sec\":0},"
        "\"timeseries\":[{\"elapsed_sec\":60,\"stable_unique_edges\":700,\"corpus_imported\":0,\"valid_corpus_size\":40},{\"elapsed_sec\":180,\"stable_unique_edges\":820,\"corpus_imported\":0,\"valid_corpus_size\":75},{\"elapsed_sec\":300,\"stable_unique_edges\":900,\"corpus_imported\":0,\"valid_corpus_size\":100}]},"
        "    {\"target\":\"bind9\",\"arm\":\"afl_pp\",\"repeat_index\":2,\"random_seed\":1539,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":920,\"exclusive_edges\":12,\"valid_corpus_size\":110,\"corpus_imported\":0,\"execs_done\":10200,\"wall_sec\":300,\"total_cpu_sec\":592,\"solver_time_sec\":0},"
        "\"timeseries\":[{\"elapsed_sec\":60,\"stable_unique_edges\":710,\"corpus_imported\":0,\"valid_corpus_size\":42},{\"elapsed_sec\":180,\"stable_unique_edges\":830,\"corpus_imported\":0,\"valid_corpus_size\":78},{\"elapsed_sec\":300,\"stable_unique_edges\":920,\"corpus_imported\":0,\"valid_corpus_size\":110}]},"
        "    {\"target\":\"bind9\",\"arm\":\"afl_pp\",\"repeat_index\":3,\"random_seed\":1640,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":940,\"exclusive_edges\":14,\"valid_corpus_size\":120,\"corpus_imported\":0,\"execs_done\":10400,\"wall_sec\":300,\"total_cpu_sec\":594,\"solver_time_sec\":0},"
        "\"timeseries\":[{\"elapsed_sec\":60,\"stable_unique_edges\":720,\"corpus_imported\":0,\"valid_corpus_size\":44},{\"elapsed_sec\":180,\"stable_unique_edges\":840,\"corpus_imported\":0,\"valid_corpus_size\":81},{\"elapsed_sec\":300,\"stable_unique_edges\":940,\"corpus_imported\":0,\"valid_corpus_size\":120}]},"
        "    {\"target\":\"bind9\",\"arm\":\"selective_symcc\",\"repeat_index\":1,\"random_seed\":1438,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":1210,\"exclusive_edges\":200,\"valid_corpus_size\":160,\"corpus_imported\":24,\"execs_done\":5000,\"wall_sec\":300,\"total_cpu_sec\":588,\"solver_time_sec\":120},"
        "\"timeseries_file\":\"bind9_sel_r1.tsv\"},"
        "    {\"target\":\"bind9\",\"arm\":\"selective_symcc\",\"repeat_index\":2,\"random_seed\":1539,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":1230,\"exclusive_edges\":210,\"valid_corpus_size\":170,\"corpus_imported\":26,\"execs_done\":5100,\"wall_sec\":300,\"total_cpu_sec\":589,\"solver_time_sec\":122},"
        "\"timeseries\":[{\"elapsed_sec\":60,\"stable_unique_edges\":810,\"corpus_imported\":6,\"valid_corpus_size\":48},{\"elapsed_sec\":180,\"stable_unique_edges\":1060,\"corpus_imported\":16,\"valid_corpus_size\":115},{\"elapsed_sec\":300,\"stable_unique_edges\":1230,\"corpus_imported\":26,\"valid_corpus_size\":170}]},"
        "    {\"target\":\"bind9\",\"arm\":\"selective_symcc\",\"repeat_index\":3,\"random_seed\":1640,\"status\":\"ok\","
        "\"metrics\":{\"stable_unique_edges\":1250,\"exclusive_edges\":220,\"valid_corpus_size\":180,\"corpus_imported\":28,\"execs_done\":5200,\"wall_sec\":300,\"total_cpu_sec\":590,\"solver_time_sec\":124},"
        "\"timeseries\":[{\"elapsed_sec\":60,\"stable_unique_edges\":820,\"corpus_imported\":7,\"valid_corpus_size\":51},{\"elapsed_sec\":180,\"stable_unique_edges\":1070,\"corpus_imported\":17,\"valid_corpus_size\":120},{\"elapsed_sec\":300,\"stable_unique_edges\":1250,\"corpus_imported\":28,\"valid_corpus_size\":180}]},"
        "    {\"target\":\"bind9\",\"arm\":\"resolverfuzz\",\"repeat_index\":1,\"status\":\"unavailable_upstream_artifact\",\"diagnostic\":\"requires docker\"},"
        "    {\"target\":\"c-ares\",\"arm\":\"afl_pp\",\"repeat_index\":1,\"random_seed\":1438,\"status\":\"ok\",\"metrics\":{\"stable_unique_edges\":300,\"exclusive_edges\":0,\"valid_corpus_size\":50,\"corpus_imported\":0,\"execs_done\":40000,\"wall_sec\":300,\"total_cpu_sec\":595,\"solver_time_sec\":0}},"
        "    {\"target\":\"c-ares\",\"arm\":\"selective_symcc\",\"repeat_index\":1,\"random_seed\":1438,\"status\":\"ok\",\"metrics\":{\"stable_unique_edges\":360,\"exclusive_edges\":60,\"valid_corpus_size\":70,\"corpus_imported\":12,\"execs_done\":20000,\"wall_sec\":300,\"total_cpu_sec\":590,\"solver_time_sec\":90}}\n"
        "  ]\n"
        "}\n");

    const auto EqOut = EqRoot / "out";
    assert(dnslab::runEqualWallAggregate(ManifestPath, EqOut) == 0);

    const auto SumTsv = dnslab::parseTsvFile(EqOut / "summary.tsv");
    assert(SumTsv.Rows.size() == 5U);
    bool CheckedBind9Sel = false;
    bool CheckedResolverFuzz = false;
    for (const auto &Row : SumTsv.Rows) {
      if (Row.at("target") == "bind9" && Row.at("arm") == "selective_symcc") {
        CheckedBind9Sel = true;
        assert(Row.at("status") == "ok");
        assert(Row.at("ok_run_count") == "3");
        assert(Row.at("stable_unique_edges_mean") == "1230.000000");
        assert(Row.at("stable_unique_edges_ci95_lower") != "NA");
        assert(Row.at("stable_unique_edges_ci95_upper") != "NA");
      } else if (Row.at("target") == "bind9" && Row.at("arm") == "resolverfuzz") {
        CheckedResolverFuzz = true;
        assert(Row.at("status") == "unavailable_upstream_artifact");
        assert(Row.at("stable_unique_edges_mean") == "NA");
      }
    }
    assert(CheckedBind9Sel && CheckedResolverFuzz);

    const auto DeltaTsv = dnslab::parseTsvFile(EqOut / "delta_vs_baseline.tsv");
    bool CheckedBind9ExactP = false;
    bool CheckedCaresInsuff = false;
    for (const auto &Row : DeltaTsv.Rows) {
      if (Row.at("target") == "bind9" && Row.at("baseline_arm") == "afl_pp" &&
          Row.at("candidate_arm") == "selective_symcc" &&
          Row.at("metric") == "stable_unique_edges") {
        CheckedBind9ExactP = true;
        assert(Row.at("stat_test_status") == "ok");
        assert(Row.at("stat_test_method") == "exact_dp");
        assert(Row.at("mann_whitney_p_two_sided") == "0.100000");
        assert(Row.at("vargha_delaney_a12") == "1.000000");
        assert(Row.at("a12_magnitude") == "large");
        assert(Row.at("paired_n") == "3");
        assert(Row.at("paired_mean_difference") == "310.000000");
        assert(Row.at("paired_randomization_p_two_sided") == "0.250000");
        assert(Row.at("paired_test_status") == "ok");
        assert(Row.at("paired_test_method") == "exact_sign_flip");
      } else if (Row.at("target") == "c-ares" &&
                 Row.at("baseline_arm") == "afl_pp" &&
                 Row.at("candidate_arm") == "selective_symcc" &&
                 Row.at("metric") == "stable_unique_edges") {
        CheckedCaresInsuff = true;
        assert(Row.at("stat_test_status") == "insufficient_runs");
        assert(Row.at("mann_whitney_p_two_sided") == "NA");
        assert(Row.at("vargha_delaney_a12") == "NA");
        assert(Row.at("paired_test_status") == "insufficient_pairs");
      }
    }
    assert(CheckedBind9ExactP && CheckedCaresInsuff);

    const auto TsTsv = dnslab::parseTsvFile(EqOut / "timeseries.tsv");
    assert(TsTsv.Rows.size() == 24U); // 18 run rows + 6 aggregate rows
    std::map<std::string, double> LastElapsed;
    size_t AggRowCount = 0;
    for (const auto &Row : TsTsv.Rows) {
      const double Elapsed = std::stod(Row.at("elapsed_sec"));
      const std::string SeriesKey = Row.at("row_type") + "|" +
                                    Row.at("target") + "|" + Row.at("arm") +
                                    "|" + Row.at("repeat_index");
      if (LastElapsed.count(SeriesKey) != 0U) {
        assert(Elapsed >= LastElapsed[SeriesKey]);
      }
      LastElapsed[SeriesKey] = Elapsed;
      if (Row.at("row_type") == "aggregate") {
        ++AggRowCount;
        assert(Row.at("run_count") == "3");
        const double Mean = std::stod(Row.at("stable_unique_edges"));
        const double Lo = std::stod(Row.at("stable_unique_edges_ci95_lower"));
        const double Hi = std::stod(Row.at("stable_unique_edges_ci95_upper"));
        assert(Lo <= Mean && Mean <= Hi);
      } else {
        assert(Row.at("stable_unique_edges_ci95_lower") == "NA");
      }
    }
    assert(AggRowCount == 6U);

    std::ostringstream AblationManifest;
    AblationManifest
        << "{\"campaign_name\":\"producer_ablation\",\"wall_budget_sec\":300,"
           "\"cores_per_arm\":2,\"baseline_arm\":\"afl_pp\",\"runs\":[";
    bool FirstRun = true;
    for (const auto &Arm : {std::string("full_symcc_afl_legacy"),
                            std::string("full_symcc_afl")}) {
      for (int Repeat = 1; Repeat <= 3; ++Repeat) {
        if (!FirstRun) {
          AblationManifest << ',';
        }
        FirstRun = false;
        const int Seed = 1337 + Repeat * 101;
        const int Edges =
            (Arm == "full_symcc_afl_legacy" ? 100 : 100 + Repeat * 10);
        AblationManifest
            << "{\"target\":\"c-ares\",\"arm\":\"" << Arm
            << "\",\"repeat_index\":" << Repeat << ",\"random_seed\":"
            << Seed
            << ",\"status\":\"ok\",\"metrics\":{\"stable_unique_edges\":"
            << Edges << ",\"exclusive_edges\":0,\"valid_corpus_size\":10,"
               "\"corpus_imported\":0,\"execs_done\":100,\"wall_sec\":300,"
               "\"total_cpu_sec\":590,\"solver_time_sec\":1}}";
      }
    }
    AblationManifest << "]}";
    const auto AblationManifestPath = EqRoot / "producer_ablation.json";
    writeText(AblationManifestPath, AblationManifest.str());
    const auto AblationOut = EqRoot / "producer_ablation_out";
    assert(dnslab::runEqualWallAggregate(AblationManifestPath, AblationOut) ==
           0);
    const auto AblationDelta =
        dnslab::parseTsvFile(AblationOut / "delta_vs_baseline.tsv");
    bool CheckedProfilePair = false;
    for (const auto &Row : AblationDelta.Rows) {
      if (Row.at("baseline_arm") == "full_symcc_afl_legacy" &&
          Row.at("candidate_arm") == "full_symcc_afl" &&
          Row.at("metric") == "stable_unique_edges") {
        CheckedProfilePair = true;
        assert(Row.at("paired_n") == "3");
        assert(Row.at("paired_mean_difference") == "20.000000");
        assert(Row.at("paired_randomization_p_two_sided") == "0.250000");
        assert(Row.at("paired_test_method") == "exact_sign_flip");
      }
    }
    assert(CheckedProfilePair);

    // 6b. Verify selective_symcc_afl emits pairwise tests against every peer arm
    std::ostringstream SelPairsManifest;
    SelPairsManifest
        << "{\"campaign_name\":\"selective_pairs\",\"wall_budget_sec\":300,"
           "\"cores_per_arm\":2,\"baseline_arm\":\"afl_pp\",\"runs\":[";
    bool FirstSelRun = true;
    const std::vector<std::pair<std::string, int>> ArmBases = {
        {"afl_pp", 1000},
        {"afl_cmplog", 1050},
        {"afl_dst1_mutator", 1150},
        {"full_symcc_afl", 1100},
        {"selective_symcc_afl", 1200},
        {"selective_symcc_afl_mutator", 1300},
    };
    for (const auto &[Arm, BaseEdges] : ArmBases) {
      for (int Repeat = 1; Repeat <= 3; ++Repeat) {
        if (!FirstSelRun) {
          SelPairsManifest << ',';
        }
        FirstSelRun = false;
        const int Seed = 1337 + Repeat * 101;
        SelPairsManifest
            << "{\"target\":\"bind9\",\"arm\":\"" << Arm
            << "\",\"repeat_index\":" << Repeat << ",\"random_seed\":" << Seed
            << ",\"status\":\"ok\",\"metrics\":{\"stable_unique_edges\":"
            << (BaseEdges + Repeat * 10)
            << ",\"exclusive_edges\":5,\"valid_corpus_size\":50,"
               "\"corpus_imported\":10,\"execs_done\":1000,\"wall_sec\":300,"
               "\"total_cpu_sec\":590,\"solver_time_sec\":20}}";
      }
    }
    SelPairsManifest << "]}";
    const auto SelPairsPath = EqRoot / "selective_pairs.json";
    writeText(SelPairsPath, SelPairsManifest.str());
    const auto SelPairsOut = EqRoot / "selective_pairs_out";
    assert(dnslab::runEqualWallAggregate(SelPairsPath, SelPairsOut) == 0);
    const auto SelPairsDelta =
        dnslab::parseTsvFile(SelPairsOut / "delta_vs_baseline.tsv");
    std::set<std::string> ComparedAgainstSelective;
    std::set<std::string> ComparedAgainstCombined;
    for (const auto &Row : SelPairsDelta.Rows) {
      if (Row.at("metric") != "stable_unique_edges") {
        continue;
      }
      if (Row.at("candidate_arm") == "selective_symcc_afl") {
        ComparedAgainstSelective.insert(Row.at("baseline_arm"));
        assert(Row.at("stat_test_status") == "ok");
        assert(Row.at("paired_n") == "3");
        assert(Row.at("paired_test_status") == "ok");
        assert(Row.at("mann_whitney_min_p_two_sided") == "0.100000");
        assert(Row.at("paired_min_p_two_sided") == "0.250000");
      } else if (Row.at("candidate_arm") == "selective_symcc_afl_mutator") {
        ComparedAgainstCombined.insert(Row.at("baseline_arm"));
        assert(Row.at("stat_test_status") == "ok");
        assert(Row.at("paired_n") == "3");
        assert(Row.at("paired_test_status") == "ok");
        assert(Row.at("mann_whitney_min_p_two_sided") == "0.100000");
        assert(Row.at("paired_min_p_two_sided") == "0.250000");
      }
    }
    assert(ComparedAgainstSelective.count("afl_pp") == 1U);
    assert(ComparedAgainstSelective.count("afl_cmplog") == 1U);
    assert(ComparedAgainstSelective.count("afl_dst1_mutator") == 1U);
    assert(ComparedAgainstSelective.count("full_symcc_afl") == 1U);
    assert(ComparedAgainstCombined.count("afl_pp") == 1U);
    assert(ComparedAgainstCombined.count("afl_cmplog") == 1U);
    assert(ComparedAgainstCombined.count("afl_dst1_mutator") == 1U);
    assert(ComparedAgainstCombined.count("full_symcc_afl") == 1U);
    assert(ComparedAgainstCombined.count("selective_symcc_afl") == 1U);

    const auto StatJson = dnslab::json::loadRequiredJsonObject(
        SelPairsOut / "statistical_tests.json");
    const auto *Comps = std::get_if<dnslab::json::Value::Array>(
        &dnslab::json::findField(StatJson, "comparisons")->storage());
    assert(Comps != nullptr);
    bool CheckedCombinedPowerWarning = false;
    for (const auto &CompVal : *Comps) {
      const auto &CompObj =
          std::get<dnslab::json::Value::Object>(CompVal.storage());
      if (*dnslab::json::getNonEmptyString(
              dnslab::json::findField(CompObj, "baseline_arm")) ==
              "afl_dst1_mutator" &&
          *dnslab::json::getNonEmptyString(
              dnslab::json::findField(CompObj, "candidate_arm")) ==
              "selective_symcc_afl_mutator" &&
          *dnslab::json::getNonEmptyString(
              dnslab::json::findField(CompObj, "metric")) ==
              "stable_unique_edges") {
        CheckedCombinedPowerWarning = true;
        assert(*dnslab::json::getStrictBool(
                   dnslab::json::findField(CompObj,
                                           "low_repeat_power_warning")) ==
               true);
        assert(*dnslab::json::getStrictDouble(dnslab::json::findField(
                   CompObj, "mann_whitney_min_achievable_p_two_sided")) ==
               0.1);
        assert(*dnslab::json::getStrictDouble(dnslab::json::findField(
                   CompObj, "paired_min_achievable_p_two_sided")) == 0.25);
      }
    }
    assert(CheckedCombinedPowerWarning);
  }
}

} // namespace

int main() {
  testInputModelEvalPortedSuite();
  testQueueDigestAndProducerManifestAndMatrix();
  std::cout << "ALL_INPUT_MODEL_AND_MATRIX_PASS\n";
  return 0;
}
