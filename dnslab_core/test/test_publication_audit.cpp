#ifdef NDEBUG
#undef NDEBUG
#endif

#include "dnslab_core/json_parser.hpp"
#include "dnslab_core/matrix_runner.hpp"
#include "dnslab_core/process.hpp"
#include "dnslab_core/publication_audit.hpp"
#include "dnslab_core/statistics.hpp"
#include "dnslab_core/transcript.hpp"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
namespace json = dnslab::json;

namespace {

struct ScopedTempDir {
  fs::path Path;
  explicit ScopedTempDir(const std::string &Prefix) {
    std::string Pattern =
        (fs::temp_directory_path() / (Prefix + ".XXXXXX")).string();
    std::vector<char> Buf(Pattern.begin(), Pattern.end());
    Buf.push_back('\0');
    char *Created = ::mkdtemp(Buf.data());
    assert(Created != nullptr);
    Path = fs::path(Created);
  }
  ~ScopedTempDir() {
    std::error_code Ec;
    fs::remove_all(Path, Ec);
  }
};

void writeText(const fs::path &Path, const std::string &Content) {
  fs::create_directories(Path.parent_path());
  std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
  assert(Out.is_open());
  Out.write(Content.data(), static_cast<std::streamsize>(Content.size()));
  assert(Out.good());
}

void writeBytes(const fs::path &Path, const std::vector<uint8_t> &Bytes) {
  fs::create_directories(Path.parent_path());
  std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
  assert(Out.is_open());
  Out.write(reinterpret_cast<const char *>(Bytes.data()),
            static_cast<std::streamsize>(Bytes.size()));
  assert(Out.good());
}

void writeJsonFile(const fs::path &Path, const json::Value::Object &Obj) {
  json::atomicWriteJson(Path, json::Value(Obj), 2);
}

std::string readBytesStr(const fs::path &Path) {
  std::ifstream In(Path, std::ios::binary);
  assert(In.is_open());
  return std::string((std::istreambuf_iterator<char>(In)),
                     std::istreambuf_iterator<char>());
}

std::string formatRunName(int Index) {
  std::ostringstream S;
  S << "run-" << std::setw(2) << std::setfill('0') << Index;
  return S.str();
}

std::string formatTwoDigits(int Value) {
  std::ostringstream S;
  S << std::setw(2) << std::setfill('0') << Value;
  return S.str();
}

std::map<std::string, std::string> variantEnvFor(const std::string &Name) {
  if (Name == "full_stack") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  if (Name == "afl_only") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "0"}};
  }
  if (Name == "no_mutator") {
    return {{"ENABLE_DST1_MUTATOR", "0"},
            {"ENABLE_CACHE_DELTA", "1"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  if (Name == "no_cache_delta") {
    return {{"ENABLE_DST1_MUTATOR", "1"},
            {"ENABLE_CACHE_DELTA", "0"},
            {"ENABLE_TRIAGE", "1"},
            {"ENABLE_SYMCC", "1"}};
  }
  return {};
}

json::Value::Object makeEnvJson(const std::map<std::string, std::string> &Env) {
  json::Value::Object Obj;
  for (const auto &[K, V] : Env) {
    Obj[K] = V;
  }
  return Obj;
}

std::set<std::string>
extractIssueCodes(const std::vector<dnslab::PublicationAuditIssue> &Issues) {
  std::set<std::string> Codes;
  for (const auto &Issue : Issues) {
    Codes.insert(Issue.Code);
  }
  return Codes;
}

void setNestedField(json::Value::Object &Obj,
                    const std::vector<std::string> &Path, size_t Depth,
                    const json::Value &NewVal) {
  assert(Depth < Path.size());
  if (Depth + 1U == Path.size()) {
    Obj[Path[Depth]] = NewVal;
    return;
  }
  auto Child = std::get<json::Value::Object>(Obj.at(Path[Depth]).storage());
  setNestedField(Child, Path, Depth + 1U, NewVal);
  Obj[Path[Depth]] = std::move(Child);
}

json::Value::Object makeValidManifest(const fs::path &Root, int Index) {
  const auto RunDir = Root / formatRunName(Index);
  const auto QueueDir = RunDir / "queue_snapshot";
  writeBytes(QueueDir / "seed.bin", {'s', 'a', 'm', 'e', ' ', 'p', 'a', 'y', 'l',
                                     'o', 'a', 'd'});
  writeText(QueueDir / "queue_snapshot.meta.json",
            "{\"run\":" + std::to_string(Index) + "}\n");
  const auto Digest = dnslab::computeQueueSnapshotDigestV2(QueueDir);

  json::Value::Object AflMaster;
  AflMaster["enabled"] = true;
  AflMaster["started"] = true;
  AflMaster["pid"] = static_cast<std::int64_t>(100);
  AflMaster["command_summary"] = "afl-fuzz -M master -s " + std::to_string(Index);

  json::Value::Object AflSecondary;
  AflSecondary["enabled"] = false;
  AflSecondary["started"] = false;
  AflSecondary["pid"] = nullptr;
  AflSecondary["command_summary"] = nullptr;

  json::Value::Object Symcc;
  Symcc["enabled"] = true;
  Symcc["started"] = true;
  Symcc["pid"] = static_cast<std::int64_t>(101);
  Symcc["command_summary"] = "symcc_fuzzing_helper -a master";

  json::Value::Object Comps;
  Comps["afl_master"] = std::move(AflMaster);
  Comps["afl_secondary"] = std::move(AflSecondary);
  Comps["symcc"] = std::move(Symcc);

  json::Value::Object QSnap;
  QSnap["algorithm"] = dnslab::kQueueSnapshotDigestAlgorithm;
  QSnap["path"] = QueueDir.string();
  QSnap["sha256"] = Digest.SnapshotId;
  QSnap["snapshot_id"] = Digest.SnapshotId;
  QSnap["file_count"] = Digest.FileCount;
  QSnap["size_bytes"] = Digest.SizeBytes;

  json::Value::Object Manifest;
  Manifest["contract_name"] = "rq3_producer_execution_manifest";
  Manifest["contract_version"] = static_cast<std::int64_t>(1);
  Manifest["execution_mode"] = "independent_producer_generation";
  Manifest["status"] = "success";
  Manifest["exit_code"] = static_cast<std::int64_t>(0);
  Manifest["variant_name"] = "full_stack";
  Manifest["repeat_index"] = static_cast<std::int64_t>(Index);
  Manifest["producer_run_id"] = "producer-" + std::to_string(Index);
  Manifest["random_seed"] = static_cast<std::int64_t>(Index);
  Manifest["run_dir"] = RunDir.string();
  Manifest["started_at"] = "2026-10-30T00:" + formatTwoDigits(Index) + ":00Z";
  Manifest["finished_at"] =
      "2026-10-30T00:" + formatTwoDigits(Index) + ":30Z";
  Manifest["toggles"] = makeEnvJson(variantEnvFor("full_stack"));
  Manifest["components"] = std::move(Comps);
  Manifest["queue_snapshot"] = std::move(QSnap);
  return Manifest;
}

std::set<std::string>
auditManifestOnce(const fs::path &Root, const fs::path &RunDir, int Index,
                  const json::Value::Object &Manifest,
                  std::set<std::string> &SeenRunIds,
                  std::set<std::int64_t> &SeenSeeds,
                  const std::string &VariantName = "full_stack",
                  bool AllowReplay = false) {
  const auto ManifestPath = RunDir / "producer_execution_manifest.json";
  writeJsonFile(ManifestPath, Manifest);
  const std::string Before = readBytesStr(ManifestPath);
  std::vector<dnslab::PublicationAuditIssue> Issues;
  dnslab::auditProducerExecutionManifest(
      nullptr, RunDir, VariantName, Index, variantEnvFor(VariantName), Root,
      RunDir.filename().string(), AllowReplay, SeenRunIds, SeenSeeds, Issues);
  assert(readBytesStr(ManifestPath) == Before);
  return extractIssueCodes(Issues);
}

void testProvenanceCasesPortedFromPython() {
  // 1. Same payload & snapshot_id allow independent runs
  {
    ScopedTempDir Tmp("dnslab_pub_prov_1");
    auto First = makeValidManifest(Tmp.Path, 1);
    auto Second = makeValidManifest(Tmp.Path, 2);
    const auto &Q1 =
        std::get<json::Value::Object>(First.at("queue_snapshot").storage());
    const auto &Q2 =
        std::get<json::Value::Object>(Second.at("queue_snapshot").storage());
    assert(Q1.at("sha256").dump(0) == Q2.at("sha256").dump(0));
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, First, RunIds,
                             Seeds)
               .empty());
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-02", 2, Second, RunIds,
                             Seeds)
               .empty());
  }

  // 2. Missing, unknown, and replay modes rejected for full_stack
  {
    ScopedTempDir Tmp("dnslab_pub_prov_2");
    const std::vector<std::optional<std::string>> Modes = {
        std::nullopt, "", "unknown", "shared_queue_replay"};
    for (const auto &Mode : Modes) {
      auto Manifest = makeValidManifest(Tmp.Path, 1);
      if (!Mode.has_value()) {
        Manifest.erase("execution_mode");
      } else {
        Manifest["execution_mode"] = *Mode;
      }
      setNestedField(
          Manifest, {"components", "symcc", "started"}, 0,
          json::Value(!Mode.has_value() || *Mode != "shared_queue_replay"));
      std::set<std::string> RunIds;
      std::set<std::int64_t> Seeds;
      const auto Codes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1,
                                           Manifest, RunIds, Seeds);
      assert(Codes.count("invalid_producer_execution_mode") == 1U);
    }
  }

  // 3. All 17 contradictory/missing execution evidence subtests
  {
    struct Subtest {
      std::vector<std::string> Keys;
      json::Value Val;
      std::string ExpectedCode;
    };
    ScopedTempDir Tmp("dnslab_pub_prov_3");
    const std::vector<Subtest> Cases = {
        {{"producer_run_id"}, json::Value(nullptr), "missing_producer_run_id"},
        {{"random_seed"}, json::Value(nullptr), "missing_producer_random_seed"},
        {{"run_dir"}, json::Value(Tmp.Path.string()),
         "producer_run_directory_mismatch"},
        {{"started_at"}, json::Value(nullptr),
         "incomplete_producer_execution_manifest"},
        {{"started_at"}, json::Value("not-a-time"),
         "invalid_producer_execution_time"},
        {{"started_at"}, json::Value("2026-10-30T00:01:00"),
         "invalid_producer_execution_time"},
        {{"finished_at"}, json::Value("2026-10-29T00:01:00Z"),
         "invalid_producer_execution_time"},
        {{"status"}, json::Value("failed"), "invalid_producer_execution_state"},
        {{"exit_code"}, json::Value(false), "invalid_producer_execution_state"},
        {{"repeat_index"}, json::Value(true),
         "invalid_producer_execution_state"},
        {{"toggles", "ENABLE_SYMCC"}, json::Value("0"),
         "producer_toggle_mismatch"},
        {{"components", "symcc", "started"}, json::Value(false),
         "producer_symcc_state_mismatch"},
        {{"components", "afl_master"}, json::Value(nullptr),
         "producer_component_state_mismatch"},
        {{"components", "afl_master", "started"}, json::Value(false),
         "producer_component_state_mismatch"},
        {{"components", "afl_master", "pid"}, json::Value(nullptr),
         "incomplete_producer_component_evidence"},
        {{"components", "symcc", "command_summary"}, json::Value(""),
         "incomplete_producer_component_evidence"},
        {{"components", "afl_secondary", "started"}, json::Value(true),
         "producer_component_state_mismatch"},
    };
    for (size_t I = 0; I < Cases.size(); ++I) {
      const int Index = static_cast<int>(I + 1U);
      auto Manifest = makeValidManifest(Tmp.Path, Index);
      setNestedField(Manifest, Cases[I].Keys, 0, Cases[I].Val);
      std::set<std::string> RunIds;
      std::set<std::int64_t> Seeds;
      const auto Codes =
          auditManifestOnce(Tmp.Path, Tmp.Path / formatRunName(Index), Index,
                            Manifest, RunIds, Seeds);
      assert(Codes.count(Cases[I].ExpectedCode) == 1U);
    }
  }

  // 4. Run ID and seed reuse rejection
  {
    ScopedTempDir Tmp("dnslab_pub_prov_4");
    auto First = makeValidManifest(Tmp.Path, 1);
    auto Second = makeValidManifest(Tmp.Path, 2);
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, First, RunIds,
                             Seeds)
               .empty());
    Second["producer_run_id"] = First["producer_run_id"];
    Second["random_seed"] = First["random_seed"];
    const auto Codes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-02", 2,
                                         Second, RunIds, Seeds);
    assert(Codes.count("duplicate_producer_run_id") == 1U);
    assert(Codes.count("duplicate_producer_random_seed") == 1U);
  }

  // 5. Legacy v1 remains readable but ineligible
  {
    ScopedTempDir Tmp("dnslab_pub_prov_5");
    auto Manifest = makeValidManifest(Tmp.Path, 1);
    setNestedField(Manifest, {"queue_snapshot", "algorithm"}, 0,
                   json::Value("sha256-relative-path-size-content-v1"));
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    const auto Codes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1,
                                         Manifest, RunIds, Seeds);
    assert(Codes.count("invalid_queue_snapshot_algorithm") == 1U);
  }

  // 6. v2 digest tracks payload and relative path, ignores .meta.json
  {
    ScopedTempDir Tmp("dnslab_pub_prov_6");
    auto Manifest = makeValidManifest(Tmp.Path, 1);
    const fs::path Queue(std::get<std::string>(
        std::get<json::Value::Object>(Manifest.at("queue_snapshot").storage())
            .at("path")
            .storage()));
    const auto Before = dnslab::computeQueueSnapshotDigestV2(Queue);
    writeText(Queue / "seed.bin.meta.json", "{\"extra\":true}");
    writeText(Queue / "queue_snapshot.meta.json", "{\"run\":\"changed\"}");
    const auto AfterMeta = dnslab::computeQueueSnapshotDigestV2(Queue);
    assert(AfterMeta.SnapshotId == Before.SnapshotId);
    assert(AfterMeta.FileCount == Before.FileCount);
    assert(AfterMeta.SizeBytes == Before.SizeBytes);

    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, Manifest, RunIds,
                             Seeds)
               .empty());

    writeText(Queue / "seed.bin", "edit payload");
    const auto AfterEdit = dnslab::computeQueueSnapshotDigestV2(Queue);
    assert(AfterEdit.SnapshotId != Before.SnapshotId);
    RunIds.clear();
    Seeds.clear();
    const auto EditCodes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1,
                                             Manifest, RunIds, Seeds);
    assert(EditCodes.count("queue_snapshot_integrity_mismatch") == 1U);

    fs::rename(Queue / "seed.bin", Queue / "renamed.bin");
    const auto AfterRename = dnslab::computeQueueSnapshotDigestV2(Queue);
    assert(AfterRename.SnapshotId != AfterEdit.SnapshotId);
  }

  // 7. Snapshot escape and dangling symlink remain invalid
  {
    ScopedTempDir Tmp("dnslab_pub_prov_7");
    auto Manifest = makeValidManifest(Tmp.Path, 1);
    setNestedField(Manifest, {"queue_snapshot", "path"}, 0,
                   json::Value(Tmp.Path.string()));
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    const auto EscapeCodes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1,
                                               Manifest, RunIds, Seeds);
    assert(EscapeCodes.count("queue_snapshot_path_escape") == 1U);

    const fs::path Queue = Tmp.Path / "run-01/queue_snapshot";
    setNestedField(Manifest, {"queue_snapshot", "path"}, 0,
                   json::Value(Queue.string()));
    fs::create_symlink(Tmp.Path / "run-01/missing", Queue / "link.meta.json");
    RunIds.clear();
    Seeds.clear();
    const auto SymCodes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1,
                                            Manifest, RunIds, Seeds);
    assert(SymCodes.count("invalid_queue_snapshot_directory") == 1U);
  }

  // 8. Matrix replay manifest cannot claim generation or invent seed
  {
    ScopedTempDir Tmp("dnslab_pub_prov_8");
    const auto QueueDir = Tmp.Path / "source";
    writeText(QueueDir / "id:000001,orig:s1", "payload");
    const auto MatrixCfg = Tmp.Path / "matrix.json";
    writeText(
        MatrixCfg,
        "{\n"
        "  \"matrix_name\": \"replay_check\",\n"
        "  \"comparability\": {\n"
        "    \"resolver_pair\": \"bind9_vs_unbound\",\n"
        "    \"producer_profile\": \"poison-stateful\",\n"
        "    \"input_model\": \"DST1 transcript\",\n"
        "    \"source_queue_dir\": \"" + QueueDir.string() + "\",\n"
        "    \"seed_timeout_sec\": 1,\n"
        "    \"contract_version\": 1\n"
        "  },\n"
        "  \"runtime_env\": {\"FOLLOW_DIFF_INTERVAL_SEC\":\"0.01\","
        "\"FOLLOW_DIFF_WINDOW_IDLE_ROUNDS\":\"1\"},\n"
        "  \"variants\": [\n"
        "    {\"variant_name\":\"full_stack\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}},\n"
        "    {\"variant_name\":\"afl_only\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"1\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"0\"}},\n"
        "    {\"variant_name\":\"no_mutator\",\"env\":{\"ENABLE_DST1_MUTATOR\":\"0\",\"ENABLE_CACHE_DELTA\":\"1\",\"ENABLE_TRIAGE\":\"1\",\"ENABLE_SYMCC\":\"1\"}}\n"
        "  ]\n"
        "}\n");
    const auto BindBuild = Tmp.Path / "mock_bind";
    const auto BindBin = BindBuild / "bin/named/.libs/named";
    writeText(BindBin, "#!/bin/sh\nexit 0\n");
    assert(::chmod(BindBin.c_str(), 0755) == 0);
    // Run empty-id queue via campaign-matrix just to produce replay manifests
    fs::remove(QueueDir / "id:000001,orig:s1");
    writeText(QueueDir / "seed_only", "payload");
    const auto WorkRoot = Tmp.Path / "work";
    assert(dnslab::runCampaignMatrix(MatrixCfg, 0.2, 1, WorkRoot) == 0);

    const fs::path RunDir = WorkRoot / "matrix_runs/full_stack/run-01";
    const fs::path ManifestPath = RunDir / "producer_execution_manifest.json";
    auto Manifest = json::loadRequiredJsonObject(ManifestPath);
    assert(std::get<std::string>(Manifest.at("execution_mode").storage()) ==
           "shared_queue_replay");
    assert(std::holds_alternative<std::nullptr_t>(
        Manifest.at("random_seed").storage()));
    const auto &Comps =
        std::get<json::Value::Object>(Manifest.at("components").storage());
    const auto &Symcc =
        std::get<json::Value::Object>(Comps.at("symcc").storage());
    assert(std::get<bool>(Symcc.at("started").storage()) == false);

    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    const auto ReplayCodes =
        auditManifestOnce(Tmp.Path, RunDir, 1, Manifest, RunIds, Seeds);
    assert(ReplayCodes.count("invalid_producer_execution_mode") == 1U);

    // Spoof execution_mode and symcc.started -> caught by component checks
    Manifest["execution_mode"] = "independent_producer_generation";
    setNestedField(Manifest, {"components", "symcc", "started"}, 0,
                   json::Value(true));
    RunIds.clear();
    Seeds.clear();
    const auto SpoofCodes =
        auditManifestOnce(Tmp.Path, RunDir, 1, Manifest, RunIds, Seeds);
    assert(SpoofCodes.count("producer_component_state_mismatch") == 1U);
    assert(SpoofCodes.count("incomplete_producer_component_evidence") == 1U);
  }

  // 9. Missing metric format is NA, zero is 0.000000
  {
    assert(dnslab::formatStatOrNa(std::nullopt) == "NA");
    assert(dnslab::formatStatOrNa(0.0) == "0.000000");
  }
}

void testStrictRandomSeedBoundaries() {
  ScopedTempDir Tmp("dnslab_pub_seed_bounds");
  // Valid boundaries: 0, "0", 9223372036854775807
  {
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    auto M1 = makeValidManifest(Tmp.Path, 1);
    M1["random_seed"] = static_cast<std::int64_t>(0);
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, M1, RunIds,
                             Seeds)
               .empty());

    auto M2 = makeValidManifest(Tmp.Path, 2);
    M2["random_seed"] = "9223372036854775807";
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-02", 2, M2, RunIds,
                             Seeds)
               .empty());
  }

  // Leading-zero dedup: "0007" == 7
  {
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    auto M1 = makeValidManifest(Tmp.Path, 1);
    M1["random_seed"] = "0007";
    assert(auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, M1, RunIds,
                             Seeds)
               .empty());

    auto M2 = makeValidManifest(Tmp.Path, 2);
    M2["random_seed"] = static_cast<std::int64_t>(7);
    const auto Codes = auditManifestOnce(Tmp.Path, Tmp.Path / "run-02", 2, M2,
                                         RunIds, Seeds);
    assert(Codes.count("duplicate_producer_random_seed") == 1U);
  }

  // Rejected seeds
  const std::vector<json::Value> InvalidSeeds = {
      json::Value(true),
      json::Value(false),
      json::Value(1.5),
      json::Value(static_cast<std::int64_t>(-1)),
      json::Value("-1"),
      json::Value("+1"),
      json::Value("1e2"),
      json::Value("0x10"),
      json::Value(" 7"),
      json::Value("7 "),
      json::Value("7\n"),
      json::Value("nope"),
      json::Value("9223372036854775808"),
      json::Value("18446744073709551616"),
  };
  for (const auto &BadSeed : InvalidSeeds) {
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    auto M = makeValidManifest(Tmp.Path, 1);
    M["random_seed"] = BadSeed;
    const auto Codes =
        auditManifestOnce(Tmp.Path, Tmp.Path / "run-01", 1, M, RunIds, Seeds);
    assert(Codes.count("invalid_producer_random_seed") == 1U);
  }

  // Raw JSON literals (7.0 and 9223372036854775808) written verbatim on disk
  for (const std::string &RawLit : {"7.0", "9223372036854775808"}) {
    auto M = makeValidManifest(Tmp.Path, 1);
    M["random_seed"] = "__RAW_SEED_TOKEN__";
    const std::string JsonText = json::Value(M).dump(2);
    const std::string Replaced = [&]() {
      std::string Out = JsonText;
      const auto Pos = Out.find("\"__RAW_SEED_TOKEN__\"");
      assert(Pos != std::string::npos);
      Out.replace(Pos, std::string("\"__RAW_SEED_TOKEN__\"").size(), RawLit);
      return Out + "\n";
    }();
    const fs::path RunDir = Tmp.Path / "run-01";
    const fs::path ManifestPath = RunDir / "producer_execution_manifest.json";
    writeText(ManifestPath, Replaced);
    std::set<std::string> RunIds;
    std::set<std::int64_t> Seeds;
    std::vector<dnslab::PublicationAuditIssue> Issues;
    dnslab::auditProducerExecutionManifest(
        nullptr, RunDir, "full_stack", 1, variantEnvFor("full_stack"), Tmp.Path,
        "run-01", false, RunIds, Seeds, Issues);
    const auto Codes = extractIssueCodes(Issues);
    assert(Codes.count("invalid_producer_random_seed") == 1U);
  }
}

json::Value::Object
buildArtifactRef(const fs::path &Path, bool Optional = false) {
  json::Value::Object Ref;
  Ref["path"] = Path.string();
  Ref["optional"] = Optional;
  Ref["regeneration_command"] = "regen";
  if (!fs::is_regular_file(Path)) {
    Ref["exists"] = false;
    Ref["size_bytes"] = nullptr;
    Ref["sha256"] = nullptr;
  } else {
    const auto Integ = dnslab::computeFileIntegrity(Path);
    Ref["exists"] = true;
    Ref["size_bytes"] = *Integ.SizeBytes;
    Ref["sha256"] = *Integ.Sha256;
  }
  return Ref;
}

json::Value::Object ablationStatusFor(const std::map<std::string, std::string> &Env) {
  json::Value::Object Out;
  Out["mutator"] = Env.at("ENABLE_DST1_MUTATOR") == "1" ? "on" : "off";
  Out["cache-delta"] = Env.at("ENABLE_CACHE_DELTA") == "1" ? "on" : "off";
  Out["triage"] = Env.at("ENABLE_TRIAGE") == "1" ? "on" : "off";
  Out["symcc"] = Env.at("ENABLE_SYMCC") == "1" ? "on" : "off";
  return Out;
}

fs::path createFixtureCaseStudy(const fs::path &ReportDir,
                                const fs::path &RawRoot,
                                const std::string &SampleId,
                                const std::string &SemanticOutcome,
                                const std::string &SelectionReason,
                                bool SingleReviewerOnly) {
  const fs::path SampleDir = RawRoot / SampleId;
  fs::create_directories(SampleDir);
  json::Value::Object OracleObj;
  OracleObj["bind9.parse_ok"] = true;
  OracleObj["unbound.parse_ok"] = true;

  json::Value::Object MetaObj;
  MetaObj["sample_id"] = SampleId;
  writeJsonFile(SampleDir / "sample.meta.json", MetaObj);
  writeText(SampleDir / "sample.bin", "DST1-" + SampleId + "\n");
  writeJsonFile(SampleDir / "oracle.json", OracleObj);
  writeText(SampleDir / "bind9.stderr", "bind9 log\n");
  writeText(SampleDir / "unbound.stderr", "unbound log\n");
  for (const char *R : {"bind9", "unbound"}) {
    writeText(SampleDir / (std::string(R) + ".before.cache.txt"), "before\n");
    writeText(SampleDir / (std::string(R) + ".after.cache.txt"), "after\n");
  }

  json::Value::Object Paths;
  Paths["sample_bin_path"] = (SampleDir / "sample.bin").string();
  Paths["oracle_path"] = (SampleDir / "oracle.json").string();
  Paths["bind9_stderr_path"] = (SampleDir / "bind9.stderr").string();
  Paths["unbound_stderr_path"] = (SampleDir / "unbound.stderr").string();
  Paths["bind9_before_cache_path"] =
      (SampleDir / "bind9.before.cache.txt").string();
  Paths["bind9_after_cache_path"] =
      (SampleDir / "bind9.after.cache.txt").string();
  Paths["unbound_before_cache_path"] =
      (SampleDir / "unbound.before.cache.txt").string();
  Paths["unbound_after_cache_path"] =
      (SampleDir / "unbound.after.cache.txt").string();

  json::Value::Object Ctx;
  Ctx["primary"] = "bind9";
  Ctx["secondary"] = "unbound";

  json::Value::Object BindErr;
  BindErr["path"] = Paths["bind9_stderr_path"];
  BindErr["exists"] = true;
  json::Value::Object UnbErr;
  UnbErr["path"] = Paths["unbound_stderr_path"];
  UnbErr["exists"] = true;
  json::Value::Object StderrMap;
  StderrMap["bind9"] = std::move(BindErr);
  StderrMap["unbound"] = std::move(UnbErr);

  json::Value::Object RawEv;
  RawEv["resolver_context"] = std::move(Ctx);
  RawEv["paths"] = std::move(Paths);
  RawEv["oracle"] = std::move(OracleObj);
  RawEv["stderr"] = std::move(StderrMap);

  json::Value::Object AutoSum;
  AutoSum["semantic_outcome"] = SemanticOutcome;

  json::Value::Object Truth;
  Truth["status"] = "confirmed_relevant";
  Truth["reviewer_primary"] = "alice";
  Truth["judgment"] = "confirmed";
  Truth["decided_at"] = "2026-08-10T00:00:00Z";
  if (!SingleReviewerOnly) {
    Truth["reviewer_secondary"] = "reviewer-b";
    Truth["adjudicator"] = "reviewer-c";
  }

  json::Value::Object Payload;
  Payload["sample_id"] = SampleId;
  Payload["selection_reason"] = SelectionReason;
  Payload["replay_command"] =
      "dnslabctl sync-replay --sample " + (SampleDir / "sample.bin").string();
  Payload["raw_evidence"] = std::move(RawEv);
  Payload["automated_summary"] = std::move(AutoSum);
  Payload["manual_truth"] = std::move(Truth);

  const fs::path CasePath = ReportDir / "case_studies" / (SampleId + ".json");
  writeJsonFile(CasePath, Payload);
  return CasePath;
}

void buildMatrixFixture(const fs::path &MatrixRoot,
                        const std::vector<std::string> &VariantOrder,
                        bool LegacyNoCacheDeltaReplay,
                        bool SingleReviewerOnly) {
  const fs::path SummaryDir = MatrixRoot / "_summary";
  const fs::path SourceQueueDir = MatrixRoot / "source_queue";
  writeText(SourceQueueDir / "seed", "matrix source\n");

  json::Value::Object SeedProv;
  SeedProv["cold_start"] = true;
  SeedProv["seed_source_dir"] = (MatrixRoot / "seeds").string();
  SeedProv["seed_materialization_method"] = "filtered_from_source_corpus";
  SeedProv["seed_snapshot_id"] = std::string(40, 'a');
  SeedProv["regen_seeds"] = true;
  SeedProv["refilter_queries"] = true;
  SeedProv["stable_input_dir"] = (MatrixRoot / "stable").string();
  SeedProv["recorded_at"] = "2026-08-10T00:00:00Z";

  auto makeAggKey = [&](const std::string &VariantName) {
    json::Value::Object Key;
    Key["resolver_pair"] = "bind9_vs_unbound";
    Key["producer_profile"] = "poison-stateful";
    Key["input_model"] = "DST1 transcript";
    Key["source_queue_dir"] = SourceQueueDir.string();
    Key["budget_sec"] = static_cast<std::int64_t>(60);
    Key["seed_timeout_sec"] = static_cast<std::int64_t>(5);
    Key["variant_name"] = VariantName;
    Key["ablation_status"] = ablationStatusFor(variantEnvFor(VariantName));
    Key["contract_version"] = static_cast<std::int64_t>(1);
    return Key;
  };
  auto makeBaseKey = [&]() {
    json::Value::Object Key;
    Key["resolver_pair"] = "bind9_vs_unbound";
    Key["producer_profile"] = "poison-stateful";
    Key["input_model"] = "DST1 transcript";
    Key["source_queue_dir"] = SourceQueueDir.string();
    Key["budget_sec"] = static_cast<std::int64_t>(60);
    Key["seed_timeout_sec"] = static_cast<std::int64_t>(5);
    Key["repeat_count"] = static_cast<std::int64_t>(5);
    Key["contract_version"] = static_cast<std::int64_t>(1);
    return Key;
  };

  json::Value::Array VariantsArr;
  std::vector<std::string> TsvLines;
  {
    std::ostringstream Header;
    Header << "variant_name\trun_count\tvariance_status\taggregation_key\t"
              "baseline_compare_key";
    for (const char *M : dnslab::kMetricNames) {
      for (const char *S : {"mean", "stddev", "sample_stddev", "standard_error",
                            "ci95_lower", "ci95_upper"}) {
        Header << '\t' << M << '_' << S;
      }
    }
    TsvLines.push_back(Header.str());
  }

  for (size_t VIdx = 0; VIdx < VariantOrder.size(); ++VIdx) {
    const std::string &VariantName = VariantOrder[VIdx];
    const auto Env = variantEnvFor(VariantName);
    const bool IsReplayLegacy =
        (VariantName == "no_cache_delta" && LegacyNoCacheDeltaReplay);

    json::Value::Array RunsArr;
    std::map<std::string, std::vector<double>> MetricValues;
    for (const char *M : dnslab::kMetricNames) {
      MetricValues[M] = {};
    }

    for (int RepeatIdx = 1; RepeatIdx <= 5; ++RepeatIdx) {
      const fs::path RunDir =
          MatrixRoot / "matrix_runs" / VariantName / formatRunName(RepeatIdx);
      const fs::path ReportDir = RunDir / "campaign_reports/20260810_000000";
      const fs::path RawRoot = RunDir / "follow_diff";
      const fs::path SampleDir = RawRoot / ("sample-" + formatTwoDigits(RepeatIdx));
      json::Value::Object RawMeta;
      RawMeta["sample_id"] = SampleDir.filename().string();
      writeJsonFile(SampleDir / "sample.meta.json", RawMeta);
      writeText(SampleDir / "sample.bin", "sample\n");

      const fs::path SnapDir = RunDir / "producer_queue_snapshot";
      writeText(SnapDir / ("id:" + VariantName + "," + std::to_string(RepeatIdx)),
                VariantName + "-" + std::to_string(RepeatIdx) + "\n");
      writeText(SnapDir / "queue_snapshot.meta.json", "{\"ok\":true}\n");
      const auto SnapDigest = dnslab::computeQueueSnapshotDigestV2(SnapDir);

      json::Value::Object Comps;
      if (IsReplayLegacy) {
        json::Value::Object Symcc;
        Symcc["enabled"] = true;
        Symcc["started"] = false;
        Comps["symcc"] = std::move(Symcc);
      } else {
        json::Value::Object Master;
        Master["enabled"] = true;
        Master["started"] = true;
        Master["pid"] = static_cast<std::int64_t>(100);
        Master["command_summary"] = "afl-fuzz -M master";
        json::Value::Object Secondary;
        Secondary["enabled"] = false;
        Secondary["started"] = false;
        Secondary["pid"] = nullptr;
        Secondary["command_summary"] = nullptr;
        const bool SymOn = (Env.at("ENABLE_SYMCC") == "1");
        json::Value::Object Symcc;
        Symcc["enabled"] = SymOn;
        Symcc["started"] = SymOn;
        if (SymOn) {
          Symcc["pid"] = static_cast<std::int64_t>(101);
          Symcc["command_summary"] = "symcc_fuzzing_helper";
        } else {
          Symcc["pid"] = nullptr;
          Symcc["command_summary"] = nullptr;
        }
        Comps["afl_master"] = std::move(Master);
        Comps["afl_secondary"] = std::move(Secondary);
        Comps["symcc"] = std::move(Symcc);
      }

      json::Value::Object QSnap;
      QSnap["path"] = SnapDir.string();
      QSnap["snapshot_id"] = VariantName + "-queue-" + std::to_string(RepeatIdx);
      QSnap["algorithm"] = dnslab::kQueueSnapshotDigestAlgorithm;
      QSnap["file_count"] = SnapDigest.FileCount;
      QSnap["size_bytes"] = SnapDigest.SizeBytes;
      QSnap["sha256"] = SnapDigest.SnapshotId;

      json::Value::Object ProdManifest;
      ProdManifest["contract_name"] = "rq3_producer_execution_manifest";
      ProdManifest["contract_version"] = static_cast<std::int64_t>(1);
      ProdManifest["status"] = "success";
      ProdManifest["exit_code"] = static_cast<std::int64_t>(0);
      ProdManifest["execution_mode"] =
          IsReplayLegacy ? "shared_queue_replay"
                         : "independent_producer_generation";
      ProdManifest["variant_name"] = VariantName;
      ProdManifest["repeat_index"] = static_cast<std::int64_t>(RepeatIdx);
      ProdManifest["producer_run_id"] =
          VariantName + "-producer-" + std::to_string(RepeatIdx);
      if (IsReplayLegacy) {
        ProdManifest["random_seed"] = nullptr;
      } else {
        ProdManifest["random_seed"] =
            std::to_string(VIdx + 1U) + formatTwoDigits(RepeatIdx);
      }
      ProdManifest["started_at"] = "2026-08-10T00:00:00Z";
      ProdManifest["finished_at"] = "2026-08-10T00:01:00Z";
      ProdManifest["run_dir"] = RunDir.string();
      ProdManifest["toggles"] = makeEnvJson(Env);
      ProdManifest["components"] = std::move(Comps);
      ProdManifest["queue_snapshot"] = std::move(QSnap);
      const fs::path ProdManifestPath = RunDir / "producer_execution_manifest.json";
      writeJsonFile(ProdManifestPath, ProdManifest);

      const int MetricVal = static_cast<int>(VIdx) + RepeatIdx;
      json::Value::Object AnalysisStateObj;
      AnalysisStateObj["included"] = static_cast<std::int64_t>(MetricVal * 8);
      AnalysisStateObj["excluded"] = static_cast<std::int64_t>(MetricVal);
      AnalysisStateObj["unknown"] = static_cast<std::int64_t>(MetricVal);
      json::Value::Object DenomObj;
      DenomObj["analysis_state"] = std::move(AnalysisStateObj);

      json::Value::Object CompObj;
      CompObj["status"] = "comparable";
      CompObj["aggregation_key"] = makeAggKey(VariantName);
      CompObj["baseline_compare_key"] = makeBaseKey();

      json::Value::Object RunSummary;
      RunSummary["contract_version"] = static_cast<std::int64_t>(1);
      RunSummary["total_samples"] = static_cast<std::int64_t>(MetricVal * 10);
      RunSummary["needs_review_count"] = static_cast<std::int64_t>(MetricVal);
      RunSummary["cluster_count"] = static_cast<std::int64_t>(MetricVal);
      RunSummary["repro_rate"] = static_cast<double>(MetricVal) / 10.0;
      RunSummary["oracle_audit_candidate_count"] =
          static_cast<std::int64_t>(MetricVal);
      RunSummary["semantic_diff_count"] = static_cast<std::int64_t>(MetricVal);
      RunSummary["metric_denominators"] = std::move(DenomObj);
      RunSummary["comparability"] = std::move(CompObj);
      RunSummary["seed_provenance"] = SeedProv;

      const fs::path SummaryPath = ReportDir / "summary.json";
      writeJsonFile(SummaryPath, RunSummary);

      const auto Extracted = dnslab::extractCampaignMetrics(RunSummary);
      for (const char *M : dnslab::kMetricNames) {
        MetricValues[M].push_back(*Extracted.at(M));
      }

      const fs::path OracleAuditPath = ReportDir / "oracle_audit.tsv";
      const fs::path OracleRelPath = ReportDir / "oracle_reliability.json";
      const fs::path FailureTaxPath = ReportDir / "failure_taxonomy.tsv";
      const fs::path ExclPath = ReportDir / "exclusion_summary.tsv";
      const fs::path ClusterPath = ReportDir / "cluster.tsv";
      writeText(OracleAuditPath, "sample_id\toracle_diff\nsample\t1\n");
      writeText(OracleRelPath, "{\"signals\":{\"oracle_diff_any\":true}}\n");
      writeText(FailureTaxPath,
                "failure_bucket_primary\tfailure_bucket_detail\tcount\n"
                "semantic_diff\toracle_diff\t1\n");
      writeText(ExclPath,
                "failure_bucket_primary\tanalysis_state\tcount\n"
                "semantic_diff\tincluded\t1\n");
      writeText(ClusterPath, "cluster_key\tsample_count\tsample_ids\nc1\t1\ts\n");

      const fs::path CaseIndexPath = ReportDir / "case_studies/index.tsv";
      if (VIdx == 0U && RepeatIdx == 1) {
        const auto C1 = createFixtureCaseStudy(ReportDir, RawRoot, "sample-a",
                                               "oracle_diff", "reason-a",
                                               SingleReviewerOnly);
        const auto C2 = createFixtureCaseStudy(ReportDir, RawRoot, "sample-b",
                                               "cache_diff_interesting",
                                               "reason-b", SingleReviewerOnly);
        writeText(CaseIndexPath,
                  "sample_id\tsemantic_outcome\tselection_reason\tcase_study_path\n"
                  "sample-a\toracle_diff\treason-a\t" + C1.string() + "\n"
                  "sample-b\tcache_diff_interesting\treason-b\t" + C2.string() +
                      "\n");
      }

      const std::vector<std::pair<std::string, std::pair<std::string, double>>>
          ClaimDefs = {
              {"semantic_diff_count",
               {"semantic_diff_count", static_cast<double>(MetricVal)}},
              {"included_samples",
               {"metric_denominators.analysis_state.included",
                static_cast<double>(MetricVal * 8)}},
              {"excluded_samples",
               {"metric_denominators.analysis_state.excluded",
                static_cast<double>(MetricVal)}},
              {"unknown_samples",
               {"metric_denominators.analysis_state.unknown",
                static_cast<double>(MetricVal)}},
              {"repro_rate",
               {"repro_rate", static_cast<double>(MetricVal) / 10.0}},
              {"cluster_count",
               {"cluster_count", static_cast<double>(MetricVal)}},
          };
      json::Value::Array ClaimsArr;
      for (const auto &[CName, PathVal] : ClaimDefs) {
        json::Value::Object CObj;
        CObj["claim"] = CName;
        CObj["artifact"] = "campaign_summary";
        if (CName == "repro_rate") {
          CObj["value"] = PathVal.second;
        } else {
          CObj["value"] = static_cast<std::int64_t>(PathVal.second);
        }
        CObj["source_file_path"] = SummaryPath.string();
        CObj["field_path"] = PathVal.first;
        CObj["regeneration_command"] = "regen";
        CObj["guardrail"] = "仅用于回归样本。";
        ClaimsArr.emplace_back(std::move(CObj));
      }

      json::Value::Object RawRootObj;
      RawRootObj["path"] = RawRoot.string();
      RawRootObj["exists"] = true;
      RawRootObj["sample_dir_pattern"] = "<raw_sample_root>/<sample_id>/";
      RawRootObj["claim_review_artifacts"] =
          json::Value::Array{json::Value("sample.meta.json"),
                             json::Value("sample.bin")};

      json::Value::Object RegenObj;
      RegenObj["triage_rewrite"] = "regen";
      RegenObj["triage_report"] = "regen";
      RegenObj["campaign_report"] = "regen";
      RegenObj["case_study_export"] = "regen";

      json::Value::Object Bundle;
      Bundle["contract_name"] = "publication_evidence_bundle";
      Bundle["contract_version"] = static_cast<std::int64_t>(1);
      Bundle["campaign_summary"] = buildArtifactRef(SummaryPath);
      Bundle["oracle_audit"] = buildArtifactRef(OracleAuditPath);
      Bundle["oracle_reliability"] = buildArtifactRef(OracleRelPath);
      Bundle["failure_taxonomy"] = buildArtifactRef(FailureTaxPath);
      Bundle["exclusion_summary"] = buildArtifactRef(ExclPath);
      Bundle["cluster"] = buildArtifactRef(ClusterPath);
      Bundle["case_study_index"] = buildArtifactRef(CaseIndexPath, true);
      Bundle["raw_sample_root"] = std::move(RawRootObj);
      Bundle["seed_provenance"] = SeedProv;
      Bundle["regeneration_commands"] = std::move(RegenObj);
      Bundle["claims"] = std::move(ClaimsArr);

      const fs::path BundlePath = ReportDir / "evidence_bundle.json";
      writeJsonFile(BundlePath, Bundle);
      const auto BundleInteg = dnslab::computeFileIntegrity(BundlePath);
      json::Value::Object BundleIntegObj;
      BundleIntegObj["size_bytes"] = *BundleInteg.SizeBytes;
      BundleIntegObj["sha256"] = *BundleInteg.Sha256;

      const fs::path ClosePath = RunDir / "campaign_close.summary.json";
      writeText(ClosePath, "{\"status\":\"success\",\"exit_code\":0}\n");

      json::Value::Object RunEntry;
      RunEntry["repeat_index"] = static_cast<std::int64_t>(RepeatIdx);
      RunEntry["run_dir"] = RunDir.string();
      RunEntry["report_dir"] = ReportDir.string();
      RunEntry["summary_path"] = SummaryPath.string();
      RunEntry["close_summary_path"] = ClosePath.string();
      RunEntry["evidence_bundle_path"] = BundlePath.string();
      RunEntry["evidence_bundle_integrity"] = std::move(BundleIntegObj);
      RunEntry["producer_execution_manifest_path"] = ProdManifestPath.string();
      RunsArr.emplace_back(std::move(RunEntry));
    }

    json::Value::Object VarEntry;
    VarEntry["variant_name"] = VariantName;
    VarEntry["repeat_count"] = static_cast<std::int64_t>(5);
    VarEntry["env"] = makeEnvJson(Env);
    VarEntry["runs"] = std::move(RunsArr);
    VariantsArr.emplace_back(std::move(VarEntry));

    std::ostringstream Row;
    Row << VariantName << "\t5\tok\t"
        << json::Value(makeAggKey(VariantName)).dump(0) << '\t'
        << json::Value(makeBaseKey()).dump(0);
    for (const char *M : dnslab::kMetricNames) {
      const auto St = dnslab::computeMetricStatistics(MetricValues.at(M));
      Row << '\t' << dnslab::formatFloat6(St.Mean) << '\t'
          << dnslab::formatFloat6(St.Stddev) << '\t'
          << dnslab::formatFloat6(*St.SampleStddev) << '\t'
          << dnslab::formatFloat6(*St.StandardError) << '\t'
          << dnslab::formatFloat6(*St.Ci95Lower) << '\t'
          << dnslab::formatFloat6(*St.Ci95Upper);
    }
    TsvLines.push_back(Row.str());
  }

  json::Value::Object MatrixManifest;
  MatrixManifest["matrix_name"] = "audit-test-matrix";
  MatrixManifest["contract_version"] = static_cast<std::int64_t>(1);
  MatrixManifest["resolver_pair"] = "bind9_vs_unbound";
  MatrixManifest["producer_profile"] = "poison-stateful";
  MatrixManifest["input_model"] = "DST1 transcript";
  MatrixManifest["source_queue_dir"] = SourceQueueDir.string();
  MatrixManifest["budget_sec"] = static_cast<std::int64_t>(60);
  MatrixManifest["seed_timeout_sec"] = static_cast<std::int64_t>(5);
  MatrixManifest["repeat_count"] = static_cast<std::int64_t>(5);
  MatrixManifest["statistics"] = json::Value(dnslab::statisticsContract());
  MatrixManifest["variants"] = std::move(VariantsArr);

  writeJsonFile(SummaryDir / "matrix_manifest.json", MatrixManifest);
  std::ostringstream TsvAll;
  for (const auto &L : TsvLines) {
    TsvAll << L << '\n';
  }
  writeText(SummaryDir / "variant_summary.tsv", TsvAll.str());
}

void testCanonical3AndLegacy4VariantsAndMetricsAndCaseStudies() {
  // 1. Canonical 3-variant + single-reviewer case studies -> ready, count=15
  {
    ScopedTempDir Tmp("dnslab_pub_canon3");
    buildMatrixFixture(Tmp.Path, {"full_stack", "afl_only", "no_mutator"},
                       false, true);
    const auto Report = dnslab::auditPublicationMatrices({Tmp.Path});
    assert(Report.Status == "ready");
    assert(Report.IssueCount == 0);
    assert(Report.MatrixCount == 1);
    assert(Report.ReadyMatrixCount == 1);
    assert(Report.Matrices[0].VariantCount == 3);
    assert(Report.Matrices[0].RunCount == 15);
    assert(Report.Matrices[0].GenerativeVariantCount == 3);
    assert(Report.Matrices[0].LegacyNonGenerativeVariants.empty());
    assert(Report.Matrices[0].CaseStudyCount == 2);
  }

  // 2. Legacy 4-variant with no_cache_delta in shared_queue_replay AND independent mode
  for (const bool ReplayMode : {true, false}) {
    ScopedTempDir Tmp("dnslab_pub_legacy4");
    buildMatrixFixture(Tmp.Path,
                       {"full_stack", "afl_only", "no_mutator", "no_cache_delta"},
                       ReplayMode, true);
    const auto Report = dnslab::auditPublicationMatrices({Tmp.Path});
    assert(Report.Status == "ready");
    assert(Report.IssueCount == 0);
    assert(Report.Matrices[0].VariantCount == 4);
    assert(Report.Matrices[0].RunCount == 20);
    assert(Report.Matrices[0].GenerativeVariantCount == 3);
    assert(Report.Matrices[0].LegacyNonGenerativeVariants ==
           std::vector<std::string>{"no_cache_delta"});
  }

  // 3. Quoted strings and bools in summary metrics -> invalid_run_metric
  {
    ScopedTempDir Tmp("dnslab_pub_strict_metrics");
    buildMatrixFixture(Tmp.Path, {"full_stack", "afl_only", "no_mutator"},
                       false, true);
    const fs::path SumPath = Tmp.Path /
        "matrix_runs/full_stack/run-01/campaign_reports/20260810_000000/"
        "summary.json";
    auto SumObj = json::loadRequiredJsonObject(SumPath);
    SumObj["repro_rate"] = "0.5";
    SumObj["cluster_count"] = true;
    writeJsonFile(SumPath, SumObj);
    const auto Report = dnslab::auditPublicationMatrices({Tmp.Path});
    assert(Report.Status == "not_ready");
    const auto Codes = extractIssueCodes(Report.Matrices[0].Issues);
    assert(Codes.count("invalid_run_metric") == 1U);
  }

  // 4. Placeholder reviewer & cross-run sample_id dedup (failed sample-a reused in run-02)
  {
    ScopedTempDir Tmp("dnslab_pub_case_dedup");
    buildMatrixFixture(Tmp.Path, {"full_stack", "afl_only", "no_mutator"},
                       false, true);
    const fs::path Rep1 =
        Tmp.Path / "matrix_runs/full_stack/run-01/campaign_reports/20260810_000000";
    const fs::path CaseA = Rep1 / "case_studies/sample-a.json";
    auto CaseAObj = json::loadRequiredJsonObject(CaseA);
    setNestedField(CaseAObj, {"manual_truth", "reviewer_primary"}, 0,
                   json::Value("review1"));
    writeJsonFile(CaseA, CaseAObj);

    // Reference sample-a again in run-02 valid index.tsv (still must NOT count!)
    const fs::path Rep2 =
        Tmp.Path / "matrix_runs/full_stack/run-02/campaign_reports/20260810_000000";
    const fs::path Raw2 = Tmp.Path / "matrix_runs/full_stack/run-02/follow_diff";
    const auto C2Dup = createFixtureCaseStudy(Rep2, Raw2, "sample-a",
                                              "oracle_diff", "reason-dup", true);
    writeText(Rep2 / "case_studies/index.tsv",
              "sample_id\tsemantic_outcome\tselection_reason\tcase_study_path\n"
              "sample-a\toracle_diff\treason-dup\t" +
                  C2Dup.string() + "\n");
    const fs::path B2Path = Rep2 / "evidence_bundle.json";
    auto B2 = json::loadRequiredJsonObject(B2Path);
    B2["case_study_index"] =
        buildArtifactRef(Rep2 / "case_studies/index.tsv", true);
    writeJsonFile(B2Path, B2);
    auto M2 = json::loadRequiredJsonObject(
        Tmp.Path / "_summary/matrix_manifest.json");
    auto Vars = std::get<json::Value::Array>(M2.at("variants").storage());
    auto FsObj = std::get<json::Value::Object>(Vars[0].storage());
    auto Runs = std::get<json::Value::Array>(FsObj.at("runs").storage());
    auto Run2 = std::get<json::Value::Object>(Runs[1].storage());
    const auto Integ2 = dnslab::computeFileIntegrity(B2Path);
    json::Value::Object Integ2Obj;
    Integ2Obj["size_bytes"] = *Integ2.SizeBytes;
    Integ2Obj["sha256"] = *Integ2.Sha256;
    Run2["evidence_bundle_integrity"] = std::move(Integ2Obj);
    Runs[1] = json::Value(std::move(Run2));
    FsObj["runs"] = std::move(Runs);
    Vars[0] = json::Value(std::move(FsObj));
    M2["variants"] = std::move(Vars);
    writeJsonFile(Tmp.Path / "_summary/matrix_manifest.json", M2);

    const auto Report = dnslab::auditPublicationMatrices({Tmp.Path});
    assert(Report.Status == "not_ready");
    assert(Report.Matrices[0].CaseStudyCount == 1);
    const auto Codes = extractIssueCodes(Report.Matrices[0].Issues);
    assert(Codes.count("placeholder_case_study_reviewer") == 1U);
    assert(Codes.count("insufficient_case_studies") == 1U);
  }
}

dnslab::CommandResult runCmd(std::vector<std::string> Command) {
  dnslab::ProcessRequest Req;
  Req.Arguments = std::move(Command);
  return dnslab::runProcess(Req);
}

void testPublicationAuditCliExitCodes() {
  const fs::path Ctl =
      fs::current_path() / "build/linux/x86_64/release/dnslabctl";
  assert(fs::is_regular_file(Ctl));

  // Missing --matrix-root -> exit 2
  {
    const auto Res = runCmd({Ctl.string(), "publication-audit"});
    assert(Res.ExitCode == 2);
    assert(Res.StderrText.find("至少提供一个 --matrix-root") !=
           std::string::npos);
  }

  ScopedTempDir Tmp("dnslab_pub_cli");
  buildMatrixFixture(Tmp.Path / "matrix", {"full_stack", "afl_only", "no_mutator"},
                     false, true);

  // Below floor -> exit 2 and stderr exact messages
  {
    const auto ResRuns =
        runCmd({Ctl.string(), "publication-audit", "--matrix-root",
                (Tmp.Path / "matrix").string(), "--minimum-runs", "4"});
    assert(ResRuns.ExitCode == 2);
    assert(ResRuns.StderrText.find("--minimum-runs 不得低于论文硬门槛 5") !=
           std::string::npos);

    const auto ResCases =
        runCmd({Ctl.string(), "publication-audit", "--matrix-root",
                (Tmp.Path / "matrix").string(), "--minimum-case-studies", "1"});
    assert(ResCases.ExitCode == 2);
    assert(ResCases.StderrText.find("--minimum-case-studies 不得低于论文硬门槛 2") !=
           std::string::npos);
  }

  // Ready -> exit 0 and writes JSON/TSV/MD
  {
    const fs::path OutDir = Tmp.Path / "out_ready";
    const auto Res = runCmd(
        {Ctl.string(), "publication-audit", "--matrix-root",
         (Tmp.Path / "matrix").string(), "--output-dir", OutDir.string()});
    assert(Res.ExitCode == 0);
    assert(fs::is_regular_file(OutDir / "publication_readiness.json"));
    assert(fs::is_regular_file(OutDir / "publication_readiness_issues.tsv"));
    assert(fs::is_regular_file(OutDir / "publication_readiness.md"));
  }

  // Not ready -> exit 2 AND writes JSON/TSV/MD
  {
    const fs::path OutDir = Tmp.Path / "out_fail";
    const auto Res = runCmd(
        {Ctl.string(), "publication-audit", "--matrix-root",
         (Tmp.Path / "matrix").string(), "--minimum-runs", "6",
         "--output-dir", OutDir.string()});
    assert(Res.ExitCode == 2);
    assert(fs::is_regular_file(OutDir / "publication_readiness.json"));
    assert(fs::is_regular_file(OutDir / "publication_readiness_issues.tsv"));
    assert(fs::is_regular_file(OutDir / "publication_readiness.md"));
  }
}

} // namespace

int main() {
  testProvenanceCasesPortedFromPython();
  testStrictRandomSeedBoundaries();
  testCanonical3AndLegacy4VariantsAndMetricsAndCaseStudies();
  testPublicationAuditCliExitCodes();
  std::cout << "ALL_PUBLICATION_AUDIT_PASS\n";
  return 0;
}
