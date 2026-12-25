#include "afl.hpp"
#include "DST1Mutator.h"
#include "process.hpp"
#include "symcc.hpp"
#include "testcase.hpp"
#include "util.hpp"

#include <chrono>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <ctime>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <thread>
#include <optional>
#include <unordered_map>
#include <unordered_set>

using namespace symcc_fuzzing;

static const std::uint64_t kStatsIntervalSec = 60;
static const std::uint64_t kDefaultFrontierReloadSec = 15;
static const std::uint64_t kDefaultFrontierRetryLimit = 1;
static const int kTextManifestPriorityTier = 1;
static volatile std::sig_atomic_t gStopRequested = 0;

static void request_stop(int) {
  gStopRequested = 1;
  interruptActiveProcess();
}

enum class FrontierSource {
  CoverageFirstOnly,
  TextManifest,
  JsonManifest,
};

static std::string frontier_source_name(FrontierSource source) {
  switch (source) {
    case FrontierSource::CoverageFirstOnly:
      return "coverage-first only";
    case FrontierSource::TextManifest:
      return "text manifest";
    case FrontierSource::JsonManifest:
      return "semantic JSON manifest";
  }
  return "unknown";
}

struct JsonValue {
  enum class Type {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
  };

  Type type = Type::Null;
  bool bool_value = false;
  long long number_value = 0;
  std::string string_value;
  std::vector<JsonValue> array_value;
  std::map<std::string, JsonValue> object_value;
};

class JsonParser {
 public:
  explicit JsonParser(const std::string& input) : input_(input) {}

  JsonValue parse() {
    auto value = parse_value();
    skip_ws();
    if (pos_ != input_.size()) {
      fail("unexpected trailing characters");
    }
    return value;
  }

 private:
  const std::string& input_;
  std::size_t pos_ = 0;

  static void append_utf8(std::string& out, std::uint32_t code_point) {
    if (code_point <= 0x7F) {
      out.push_back(static_cast<char>(code_point));
      return;
    }
    if (code_point <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0U | ((code_point >> 6) & 0x1FU)));
      out.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
      return;
    }
    if (code_point <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0U | ((code_point >> 12) & 0x0FU)));
      out.push_back(static_cast<char>(0x80U | ((code_point >> 6) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
      return;
    }
    out.push_back(static_cast<char>(0xF0U | ((code_point >> 18) & 0x07U)));
    out.push_back(static_cast<char>(0x80U | ((code_point >> 12) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((code_point >> 6) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (code_point & 0x3FU)));
  }

  [[noreturn]] void fail(const std::string& reason) const {
    throw std::runtime_error("semantic frontier JSON parse error at byte " +
                             std::to_string(pos_) + ": " + reason);
  }

  void skip_ws() {
    while (pos_ < input_.size() &&
           std::isspace(static_cast<unsigned char>(input_[pos_]))) {
      ++pos_;
    }
  }

  bool consume_if(char expected) {
    skip_ws();
    if (pos_ < input_.size() && input_[pos_] == expected) {
      ++pos_;
      return true;
    }
    return false;
  }

  void expect(char expected) {
    if (!consume_if(expected)) {
      fail(std::string("expected '") + expected + "'");
    }
  }

  void expect_literal(const std::string& literal) {
    skip_ws();
    if (input_.compare(pos_, literal.size(), literal) != 0) {
      fail("expected '" + literal + "'");
    }
    pos_ += literal.size();
  }

  std::string parse_string_literal() {
    skip_ws();
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      fail("expected string");
    }

    ++pos_;
    std::string out;
    while (pos_ < input_.size()) {
      const char c = input_[pos_++];
      if (c == '"') {
        return out;
      }
      if (c != '\\') {
        out.push_back(c);
        continue;
      }

      if (pos_ >= input_.size()) {
        fail("unfinished escape sequence");
      }
      const char escaped = input_[pos_++];
      switch (escaped) {
        case '"':
        case '\\':
        case '/':
          out.push_back(escaped);
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          if (pos_ + 4 > input_.size()) {
            fail("incomplete unicode escape");
          }
          std::uint32_t code_point = 0;
          for (int i = 0; i < 4; ++i) {
            const char hex = input_[pos_++];
            code_point <<= 4;
            if (hex >= '0' && hex <= '9') {
              code_point |= static_cast<std::uint32_t>(hex - '0');
            } else if (hex >= 'a' && hex <= 'f') {
              code_point |= static_cast<std::uint32_t>(10 + (hex - 'a'));
            } else if (hex >= 'A' && hex <= 'F') {
              code_point |= static_cast<std::uint32_t>(10 + (hex - 'A'));
            } else {
              fail("invalid unicode escape");
            }
          }
          append_utf8(out, code_point);
          break;
        }
        default:
          fail(std::string("unsupported escape sequence: \\") + escaped);
      }
    }
    fail("unterminated string literal");
  }

  JsonValue parse_number() {
    skip_ws();
    const auto start = pos_;
    if (pos_ < input_.size() && input_[pos_] == '-') ++pos_;
    if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
      fail("invalid number");
    }
    while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
      ++pos_;
    }
    if (pos_ < input_.size() && (input_[pos_] == '.' || input_[pos_] == 'e' || input_[pos_] == 'E')) {
      fail("floating-point numbers are not supported in this manifest");
    }

    JsonValue value;
    value.type = JsonValue::Type::Number;
    try {
      value.number_value = std::stoll(input_.substr(start, pos_ - start));
    } catch (const std::exception&) {
      fail("number is out of range");
    }
    return value;
  }

  JsonValue parse_array() {
    expect('[');
    JsonValue value;
    value.type = JsonValue::Type::Array;
    skip_ws();
    if (consume_if(']')) {
      return value;
    }

    while (true) {
      value.array_value.push_back(parse_value());
      skip_ws();
      if (consume_if(']')) {
        break;
      }
      expect(',');
    }
    return value;
  }

  JsonValue parse_object() {
    expect('{');
    JsonValue value;
    value.type = JsonValue::Type::Object;
    skip_ws();
    if (consume_if('}')) {
      return value;
    }

    while (true) {
      const auto key = parse_string_literal();
      skip_ws();
      expect(':');
      auto inserted = value.object_value.emplace(key, parse_value());
      if (!inserted.second) {
        fail("duplicate object key '" + key + "'");
      }
      skip_ws();
      if (consume_if('}')) {
        break;
      }
      expect(',');
    }
    return value;
  }

  JsonValue parse_value() {
    skip_ws();
    if (pos_ >= input_.size()) {
      fail("unexpected end of input");
    }

    const char c = input_[pos_];
    if (c == '{') return parse_object();
    if (c == '[') return parse_array();
    if (c == '"') {
      JsonValue value;
      value.type = JsonValue::Type::String;
      value.string_value = parse_string_literal();
      return value;
    }
    if (c == 't') {
      expect_literal("true");
      JsonValue value;
      value.type = JsonValue::Type::Bool;
      value.bool_value = true;
      return value;
    }
    if (c == 'f') {
      expect_literal("false");
      JsonValue value;
      value.type = JsonValue::Type::Bool;
      value.bool_value = false;
      return value;
    }
    if (c == 'n') {
      expect_literal("null");
      JsonValue value;
      value.type = JsonValue::Type::Null;
      return value;
    }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
      return parse_number();
    }
    fail(std::string("unexpected character '") + c + "'");
  }
};

static std::string json_type_name(JsonValue::Type type) {
  switch (type) {
    case JsonValue::Type::Null:
      return "null";
    case JsonValue::Type::Bool:
      return "bool";
    case JsonValue::Type::Number:
      return "number";
    case JsonValue::Type::String:
      return "string";
    case JsonValue::Type::Array:
      return "array";
    case JsonValue::Type::Object:
      return "object";
  }
  return "unknown";
}

static const JsonValue& require_json_field(
    const std::map<std::string, JsonValue>& object,
    const std::string& field,
    const std::string& context) {
  const auto it = object.find(field);
  if (it == object.end()) {
    throw std::runtime_error("semantic frontier JSON contract error: missing field '" +
                             field + "' in " + context);
  }
  return it->second;
}

static void require_json_required_fields(
    const std::map<std::string, JsonValue>& object,
    const std::unordered_set<std::string>& required_fields,
    const std::string& context) {
  for (const auto& field : required_fields) {
    if (object.find(field) == object.end()) {
      throw std::runtime_error("semantic frontier JSON contract error: missing field '" +
                               field + "' in " + context);
    }
  }
}

static const std::map<std::string, JsonValue>& require_json_object(
    const JsonValue& value,
    const std::string& context) {
  if (value.type != JsonValue::Type::Object) {
    throw std::runtime_error("semantic frontier JSON contract error: " + context +
                             " must be an object, got " + json_type_name(value.type));
  }
  return value.object_value;
}

static const std::vector<JsonValue>& require_json_array(
    const JsonValue& value,
    const std::string& context) {
  if (value.type != JsonValue::Type::Array) {
    throw std::runtime_error("semantic frontier JSON contract error: " + context +
                             " must be an array, got " + json_type_name(value.type));
  }
  return value.array_value;
}

static std::string require_json_string(
    const JsonValue& value,
    const std::string& context) {
  if (value.type != JsonValue::Type::String) {
    throw std::runtime_error("semantic frontier JSON contract error: " + context +
                             " must be a string, got " + json_type_name(value.type));
  }
  return value.string_value;
}

static long long require_json_integer(
    const JsonValue& value,
    const std::string& context) {
  if (value.type != JsonValue::Type::Number) {
    throw std::runtime_error("semantic frontier JSON contract error: " + context +
                             " must be a number, got " + json_type_name(value.type));
  }
  return value.number_value;
}

static bool require_json_bool(
    const JsonValue& value,
    const std::string& context) {
  if (value.type != JsonValue::Type::Bool) {
    throw std::runtime_error("semantic frontier JSON contract error: " + context +
                             " must be a bool, got " + json_type_name(value.type));
  }
  return value.bool_value;
}

using SemanticTierMap = std::unordered_map<std::string, int>;

struct SemanticFrontierSnapshot {
  FrontierSource source = FrontierSource::CoverageFirstOnly;
  SemanticTierMap tiers;
  std::size_t entry_count = 0;
  std::string applied_at;
  std::string manifest_generated_at;
};

struct SemanticFrontierLoadResult {
  bool success = false;
  SemanticFrontierSnapshot snapshot;
  std::string reason;
};

struct SemanticFrontierManager {
  std::optional<std::filesystem::path> json_manifest_path;
  std::optional<std::filesystem::path> text_manifest_path;
  std::uint64_t reload_interval_sec = kDefaultFrontierReloadSec;
  std::uint64_t retry_limit = kDefaultFrontierRetryLimit;
  std::uint64_t last_reload_check_ms = 0;
  std::optional<std::filesystem::file_time_type> json_manifest_mtime;
  std::optional<std::filesystem::file_time_type> text_manifest_mtime;
  SemanticFrontierSnapshot snapshot;
  bool initialized = false;
};

struct CLI {
  std::string fuzzer_name;
  std::filesystem::path output_dir;
  std::string name;
  bool verbose = false;
  bool stdin_is_filename = false;  // -f: stdin 传入文件名而不是数据
  std::vector<std::string> command;
  std::vector<std::string> afl_target;  // AFL 编译的程序，用于 afl-showmap
  std::optional<std::filesystem::path> response_tail_dir;
  std::string response_tail_placeholder = "@@RESP_TAIL@@";
  std::optional<std::string> response_tail_env;
  bool require_poison_eligible = false;
  bool require_dst1_wire = false;
  std::optional<std::string> escalate_zero_gen_mode;
  bool fast_afl_bitmap = false;
  bool batch_filter_outputs = false;
  bool stream_filter_outputs = false;
  bool disable_stream_filter = false;
  bool edge_only_filter = false;
  bool expand_symcc_queue = false;
  int max_expand_depth = 3;
  double min_expand_yield = 0.03;
  std::size_t expand_yield_window = 16;
  pid_t opportunistic_secondary_pid = -1;
  std::uint64_t idle_resume_ms = 2000;
  std::uint64_t opportunistic_min_active_ms = 0;
  std::uint64_t max_symcc_input_bytes = 0;
  bool foreign_sync_only = false;
  std::optional<std::filesystem::path> symcc_dir_override;
};

static void usage() {
  std::cerr
      << "Usage: symcc_fuzzing_helper -a <fuzzer_name> -o <afl_output_dir> -n <symcc_name> [-v] [-t <afl_prog>] -- <symcc_program> [args...]\n"
      << "\n"
      << "Options:\n"
      << "  -a <name>    Name of the AFL fuzzer instance\n"
      << "  -o <dir>     AFL output directory\n"
      << "  -n <name>    Name for this SymCC instance\n"
      << "  -v           Verbose output\n"
      << "  -t <prog>    AFL-compiled target for afl-showmap (default: same as SymCC target)\n"
      << "  -r <dir>     Optional response-tail corpus directory\n"
      << "  -p <token>   Response-tail placeholder token in target args (default: @@RESP_TAIL@@)\n"
      << "  -e <name>    Optional env var name to pass response-tail sample path\n"
      << "  --require-poison-eligible\n"
      << "               Reject non-DST1 or poison-ineligible inputs and outputs\n"
      << "  --require-dst1-wire\n"
      << "               Require valid DST1 wire framing (and aligned section pre-check under dst1_response_sections)\n"
      << "  --escalate-zero-gen-mode <mode>\n"
      << "               Opt-in bounded single retry with SYMCC_SELECTIVE_MODE=<mode> when a wire-valid DST1 run yields 0 candidates\n"
      << "  --fast-afl-bitmap\n"
      << "               Sync AFL coverage baseline from AFL++ live fuzz_bitmap instead of per-file afl-showmap\n"
      << "  --batch-filter-outputs\n"
      << "               Deduplicate and batch-filter SymCC outputs (uses persistent afl-showmap -S when available, else -C bisection)\n"
      << "  --stream-filter-outputs\n"
      << "               Force-enable persistent afl-showmap -S streaming candidate filter (with automatic fallback if unsupported)\n"
      << "  --no-stream-filter-outputs\n"
      << "               Disable automatic persistent afl-showmap -S streaming upgrade under --batch-filter-outputs\n"
      << "  --edge-only-filter\n"
      << "               Ignore hitcount-only fluctuations during output filtering (stage only brand-new edges)\n"
      << "  --expand-symcc-queue\n"
      << "               When AFL queue has no new eligible seeds, expand staged SymCC queue seeds\n"
      << "  --max-expand-depth <N>\n"
      << "               Maximum multi-hop expansion depth from SymCC queue (default: 3)\n"
      << "  --min-expand-yield <F>\n"
      << "               Minimum sliding-window staged yield per expansion before throttling (default: 0.03; 0 disables)\n"
      << "  --expand-yield-window <N>\n"
      << "               Sliding window size for expansion yield gating (default: 16)\n"
      << "  --opportunistic-secondary-pid <PID>\n"
      << "               Companion AFL secondary PID/PGID to resume (SIGCONT) during SymCC idle and pause (SIGSTOP) before SymCC runs\n"
      << "  --idle-resume-ms <MS>\n"
      << "               Continuous idle threshold in ms before resuming companion AFL secondary (default: 2000)\n"
      << "  --opportunistic-min-active-ms <MS>\n"
      << "               Minimum companion AFL active burst duration in ms before pausing for new SymCC work (default: 0)\n"
      << "  --max-symcc-input-bytes <N>\n"
      << "               Optional hard input-size cap in bytes; larger queue seeds are skipped cleanly without launching SymCC (default: 0 = unlimited)\n"
      << "  --foreign-sync-only\n"
      << "               Write validated candidates only to the SymCC queue (for AFL++ -F sync); do not write to AFL master/queue\n"
      << "  --symcc-dir <dir>\n"
      << "               Override SymCC output directory (default: <output_dir>/<name>/<name>_symcc)\n"
      << "  @@           Use @@ in command for file input mode\n";
}

static CLI parse_args(int argc, char** argv) {
  CLI o;
  int i = 1;
  while (i < argc) {
    std::string a = argv[i];
    if (a == "-a" && i + 1 < argc) {
      o.fuzzer_name = argv[++i];
    } else if (a == "-o" && i + 1 < argc) {
      o.output_dir = argv[++i];
    } else if (a == "-n" && i + 1 < argc) {
      o.name = argv[++i];
    } else if (a == "-v") {
      o.verbose = true;
    } else if (a == "-t" && i + 1 < argc) {
      // AFL target 可以包含参数，用逗号分隔
      std::string target_str = argv[++i];
      std::istringstream iss(target_str);
      std::string token;
      while (std::getline(iss, token, ',')) {
        if (!token.empty()) o.afl_target.push_back(token);
      }
    } else if (a == "-r" && i + 1 < argc) {
      o.response_tail_dir = std::filesystem::path(argv[++i]);
    } else if (a == "-p" && i + 1 < argc) {
      o.response_tail_placeholder = argv[++i];
      if (o.response_tail_placeholder.empty()) {
        usage();
        throw std::runtime_error("-p requires a non-empty placeholder token");
      }
    } else if (a == "-e" && i + 1 < argc) {
      o.response_tail_env = argv[++i];
      if (o.response_tail_env->empty()) {
        usage();
        throw std::runtime_error("-e requires a non-empty environment variable name");
      }
    } else if (a == "--require-poison-eligible") {
      o.require_poison_eligible = true;
    } else if (a == "--require-dst1-wire") {
      o.require_dst1_wire = true;
    } else if (a == "--escalate-zero-gen-mode" && i + 1 < argc) {
      o.escalate_zero_gen_mode = argv[++i];
    } else if (a == "--fast-afl-bitmap") {
      o.fast_afl_bitmap = true;
    } else if (a == "--batch-filter-outputs") {
      o.batch_filter_outputs = true;
    } else if (a == "--stream-filter-outputs") {
      o.stream_filter_outputs = true;
    } else if (a == "--no-stream-filter-outputs") {
      o.disable_stream_filter = true;
    } else if (a == "--edge-only-filter") {
      o.edge_only_filter = true;
    } else if (a == "--expand-symcc-queue") {
      o.expand_symcc_queue = true;
    } else if (a == "--max-expand-depth" && i + 1 < argc) {
      o.max_expand_depth = std::max(1, std::stoi(argv[++i]));
    } else if (a == "--min-expand-yield" && i + 1 < argc) {
      o.min_expand_yield = std::max(0.0, std::stod(argv[++i]));
    } else if (a == "--expand-yield-window" && i + 1 < argc) {
      o.expand_yield_window = static_cast<std::size_t>(std::max(1, std::stoi(argv[++i])));
    } else if (a == "--opportunistic-secondary-pid" && i + 1 < argc) {
      o.opportunistic_secondary_pid = static_cast<pid_t>(std::stol(argv[++i]));
    } else if (a == "--idle-resume-ms" && i + 1 < argc) {
      o.idle_resume_ms = static_cast<std::uint64_t>(std::max<long long>(0, std::stoll(argv[++i])));
    } else if (a == "--opportunistic-min-active-ms" && i + 1 < argc) {
      o.opportunistic_min_active_ms =
          static_cast<std::uint64_t>(std::max<long long>(0, std::stoll(argv[++i])));
    } else if (a == "--max-symcc-input-bytes" && i + 1 < argc) {
      o.max_symcc_input_bytes =
          static_cast<std::uint64_t>(std::max<long long>(0, std::stoll(argv[++i])));
    } else if (a == "--foreign-sync-only") {
      o.foreign_sync_only = true;
    } else if (a == "--symcc-dir" && i + 1 < argc) {
      o.symcc_dir_override = std::filesystem::path(argv[++i]);
    } else if (a == "-h" || a == "--help") {
      usage();
      std::exit(0);
    } else if (a == "--") {
      ++i;
      break;
    } else if (!a.empty() && a[0] == '-') {
      usage();
      throw std::runtime_error("Unknown option: " + a);
    } else {
      break;
    }
    ++i;
  }

  for (; i < argc; ++i) o.command.push_back(argv[i]);
  if (o.fuzzer_name.empty() || o.output_dir.empty() || o.name.empty() || o.command.empty()) {
    usage();
    throw std::runtime_error("Missing required arguments");
  }
  return o;
}

struct Stats {
  std::uint64_t ok_count = 0;
  std::uint64_t ok_time_ms = 0;
  std::optional<std::uint64_t> solver_time_us;
  std::uint64_t solver_time_observations = 0;
  std::uint64_t zero_solver_query_executions = 0;
  std::uint64_t solver_time_missing = 0;
  std::uint64_t solver_query_count = 0;
  std::uint64_t fail_count = 0;
  std::uint64_t fail_time_ms = 0;
  std::uint64_t interrupted_count = 0;
  std::uint64_t interrupted_time_ms = 0;
  std::uint64_t high_value_candidates = 0;
  std::uint64_t high_value_processed = 0;
  std::uint64_t generated_candidates = 0;
  std::uint64_t staged_candidates = 0;
  std::uint64_t high_value_new_coverage = 0;
  std::uint64_t high_value_new_interesting = 0;
  std::uint64_t poison_ineligible_inputs = 0;
  std::uint64_t poison_ineligible_outputs = 0;
  std::uint64_t dst1_wire_ineligible_inputs = 0;
  std::uint64_t dst1_section_ineligible_inputs = 0;
  std::uint64_t oversized_skipped_inputs = 0;
  std::uint64_t zero_gen_escalation_attempts = 0;
  std::uint64_t zero_gen_escalation_staged = 0;
  std::uint64_t symcc_queue_expansions = 0;
  std::uint64_t expand_suppressed_count = 0;
  std::uint64_t dedup_skipped_outputs = 0;
  std::uint64_t stream_filter_evaluations = 0;
  std::uint64_t stream_filter_fallbacks = 0;
  std::uint64_t opportunistic_afl_active_ms = 0;
  std::uint64_t opportunistic_resume_count = 0;
  std::uint64_t opportunistic_pause_count = 0;

  void add(const SymCCResult& r) {
    solver_query_count += r.solver_query_count;
    if (r.solver_time_us) {
      solver_time_us = solver_time_us ? (*solver_time_us + *r.solver_time_us)
                                      : r.solver_time_us;
      solver_time_observations += 1;
    } else if (!r.killed && !r.interrupted && r.solver_query_count == 0) {
      zero_solver_query_executions += 1;
    } else {
      solver_time_missing += 1;
    }
    if (r.interrupted) {
      interrupted_count += 1;
      interrupted_time_ms += r.elapsed_ms;
    } else if (r.killed) {
      fail_count += 1;
      fail_time_ms += r.elapsed_ms;
    } else {
      ok_count += 1;
      ok_time_ms += r.elapsed_ms;
    }
  }

  void log(std::ostream& out) const {
    out << "Successful executions: " << ok_count << "\n";
    out << "Time in successful executions: " << ok_time_ms << "ms\n";
    if (ok_count) out << "Avg time per successful execution: " << (ok_time_ms / ok_count) << "ms\n";
    if (solver_time_us) {
      out << "Solver time (successful executions): " << (*solver_time_us / 1000ULL) << "ms\n";
      if (ok_time_ms) {
        const double share = (static_cast<double>(*solver_time_us) / 1000.0) / static_cast<double>(ok_time_ms) * 100.0;
        out << "Solver time share (successful executions): " << share << "% (-> " << (100.0 - share) << "% in execution)\n";
        out << "Avg solver time per successful execution: " << ((*solver_time_us / 1000ULL) / ok_count) << "ms\n";
      }
    }
    out << "Failed executions: " << fail_count << "\n";
    out << "Time spent on failed executions: " << fail_time_ms << "ms\n";
    out << "Interrupted executions: " << interrupted_count << "\n";
    out << "Time spent on interrupted executions: " << interrupted_time_ms << "ms\n";
    if (fail_count) out << "Avg time in failed executions: " << (fail_time_ms / fail_count) << "ms\n";
    out << "high_value_candidates: " << high_value_candidates << "\n";
    out << "high_value_processed: " << high_value_processed << "\n";
    out << "generated_candidates: " << generated_candidates << "\n";
    out << "staged_candidates: " << staged_candidates << "\n";
    out << "high_value_new_coverage: " << high_value_new_coverage << "\n";
    out << "high_value_new_interesting: " << high_value_new_interesting << "\n";
    out << "poison_ineligible_inputs: " << poison_ineligible_inputs << "\n";
    out << "poison_ineligible_outputs: " << poison_ineligible_outputs << "\n";
    out << "dst1_wire_ineligible_inputs: " << dst1_wire_ineligible_inputs << "\n";
    out << "dst1_section_ineligible_inputs: " << dst1_section_ineligible_inputs << "\n";
    out << "oversized_skipped_inputs: " << oversized_skipped_inputs << "\n";
    out << "zero_solver_query_executions: " << zero_solver_query_executions << "\n";
    out << "zero_gen_escalation_attempts: " << zero_gen_escalation_attempts << "\n";
    out << "zero_gen_escalation_staged: " << zero_gen_escalation_staged << "\n";
    out << "symcc_queue_expansions: " << symcc_queue_expansions << "\n";
    out << "expand_suppressed_count: " << expand_suppressed_count << "\n";
    out << "dedup_skipped_outputs: " << dedup_skipped_outputs << "\n";
    out << "stream_filter_evaluations: " << stream_filter_evaluations << "\n";
    out << "stream_filter_fallbacks: " << stream_filter_fallbacks << "\n";
    out << "opportunistic_afl_active_ms: " << opportunistic_afl_active_ms << "\n";
    out << "solver_query_count: " << solver_query_count << "\n";
    out << "--------------------------------------------------------------------------------\n";
  }

  void write_json(const std::filesystem::path& path, const char* status) const {
    const auto temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::trunc);
    if (!out) throw std::runtime_error("Failed to open helper metrics file: " + temporary);
    out << "{\n"
        << "  \"schema_version\": 1,\n"
        << "  \"status\": \"" << status << "\",\n"
        << "  \"execution_count\": " << (ok_count + fail_count + interrupted_count) << ",\n"
        << "  \"successful_executions\": " << ok_count << ",\n"
        << "  \"failed_executions\": " << fail_count << ",\n"
        << "  \"interrupted_executions\": " << interrupted_count << ",\n"
        << "  \"interrupted_time_ms\": " << interrupted_time_ms << ",\n"
        << "  \"solver_time_us\": ";
    if (solver_time_observations > 0 && solver_time_us.has_value()) {
      out << *solver_time_us;
    } else {
      out << "null";
    }
    out << ",\n"
        << "  \"solver_time_observations\": " << solver_time_observations << ",\n"
        << "  \"zero_solver_query_executions\": " << zero_solver_query_executions << ",\n"
        << "  \"solver_time_missing_executions\": " << solver_time_missing << ",\n"
        << "  \"solver_query_count\": " << solver_query_count << ",\n"
        << "  \"solver_outcome_status\": \"not_emitted_by_qsym_backend\",\n"
        << "  \"solver_sat_count\": null,\n"
        << "  \"solver_unsat_count\": null,\n"
        << "  \"solver_unknown_count\": null,\n"
        << "  \"solver_timeout_count\": null,\n"
        << "  \"generated_candidates\": " << generated_candidates << ",\n"
        << "  \"staged_candidates\": " << staged_candidates << ",\n"
        << "  \"dst1_wire_ineligible_inputs\": " << dst1_wire_ineligible_inputs << ",\n"
        << "  \"dst1_section_ineligible_inputs\": " << dst1_section_ineligible_inputs << ",\n"
        << "  \"oversized_skipped_inputs\": " << oversized_skipped_inputs << ",\n"
        << "  \"zero_gen_escalation_attempts\": " << zero_gen_escalation_attempts << ",\n"
        << "  \"zero_gen_escalation_staged\": " << zero_gen_escalation_staged << ",\n"
        << "  \"symcc_queue_expansions\": " << symcc_queue_expansions << ",\n"
        << "  \"expand_suppressed_count\": " << expand_suppressed_count << ",\n"
        << "  \"stream_filter_evaluations\": " << stream_filter_evaluations << ",\n"
        << "  \"stream_filter_fallbacks\": " << stream_filter_fallbacks << ",\n"
        << "  \"opportunistic_afl_active_ms\": " << opportunistic_afl_active_ms << ",\n"
        << "  \"opportunistic_resume_count\": " << opportunistic_resume_count << ",\n"
        << "  \"opportunistic_pause_count\": " << opportunistic_pause_count << "\n"
        << "}\n";
    out.flush();
    if (!out) throw std::runtime_error("Failed to write helper metrics file: " + temporary);
    out.close();

    std::error_code ec;
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
      std::filesystem::remove(temporary);
      throw std::runtime_error("Failed to publish helper metrics file: " + ec.message());
    }
  }
};

struct State {
  AflMap current_bitmap;
  AflMap afl_bitmap;
  struct ProcessedTestcaseMetadata {
    std::string canonical_path_key;
    int highest_consumed_tier = 0;
    std::uint64_t retry_count = 0;
    bool processed = false;
  };

  std::unordered_map<std::string, ProcessedTestcaseMetadata> processed_files;
  std::unordered_set<std::string> afl_coverage_inputs;
  TestcaseDir queue;
  TestcaseDir hangs;
  TestcaseDir crashes;
  Stats stats;
  std::uint64_t last_stats_ms = 0;
  std::ofstream stats_file;
  std::uint64_t response_tail_pick_count = 0;
  std::uint64_t afl_bitmap_sequence = 0;
  std::unordered_set<std::uint64_t> seen_output_hashes;
  std::unordered_map<std::string, int> symcc_queue_depth;
  std::deque<std::uint64_t> expand_recent_staged;
  bool expand_throttled = false;
};

class OpportunisticSecondaryController {
 public:
  explicit OpportunisticSecondaryController(pid_t pid) : target_pid_(pid) {}
  ~OpportunisticSecondaryController() {
    // Ensure a paused companion is not left wedged if helper exits unexpectedly.
    if (enabled() && paused_) {
      send_signal(SIGCONT);
      paused_ = false;
    }
  }

  bool enabled() const { return target_pid_ > 0; }
  bool is_running() const { return enabled() && running_; }
  std::uint64_t current_active_elapsed_ms(std::uint64_t now) const {
    return (enabled() && running_ && now >= active_since_ms_) ? (now - active_since_ms_) : 0;
  }
  std::uint64_t total_active_ms() const { return total_active_ms_; }
  std::uint64_t resume_count() const { return resume_count_; }
  std::uint64_t pause_count() const { return pause_count_; }

  void pause_initial() {
    if (!enabled()) return;
    if (send_signal(SIGSTOP)) {
      running_ = false;
      paused_ = true;
    }
  }

  bool resume(std::uint64_t now) {
    if (!enabled() || running_) return false;
    if (!send_signal(SIGCONT)) return false;
    running_ = true;
    paused_ = false;
    active_since_ms_ = now;
    resume_count_ += 1;
    return true;
  }

  bool pause(std::uint64_t now) {
    if (!enabled() || !running_) return false;
    if (now >= active_since_ms_) {
      total_active_ms_ += (now - active_since_ms_);
    }
    running_ = false;
    if (send_signal(SIGSTOP)) {
      paused_ = true;
      pause_count_ += 1;
      return true;
    }
    return false;
  }

  void finalize_for_shutdown(std::uint64_t now) {
    if (!enabled()) return;
    if (running_) {
      if (now >= active_since_ms_) {
        total_active_ms_ += (now - active_since_ms_);
      }
      running_ = false;
    }
    if (paused_) {
      send_signal(SIGCONT);
      paused_ = false;
    }
  }

 private:
  bool send_signal(int sig) const {
    if (target_pid_ <= 0) return false;
    if (::kill(-target_pid_, sig) == 0) return true;
    if (errno == ESRCH || errno == EPERM) {
      return ::kill(target_pid_, sig) == 0;
    }
    return false;
  }

  pid_t target_pid_ = -1;
  bool running_ = false;
  bool paused_ = false;
  std::uint64_t active_since_ms_ = 0;
  std::uint64_t total_active_ms_ = 0;
  std::uint64_t resume_count_ = 0;
  std::uint64_t pause_count_ = 0;
};

static State init_state(const std::filesystem::path& symcc_dir) {
  std::error_code ec;
  if (!std::filesystem::create_directories(symcc_dir, ec)) {
    if (ec) throw std::runtime_error("Failed to create SymCC directory: " + symcc_dir.string());
  }
  State s{
      {},
      {},
      {},
      {},
      TestcaseDir::create(symcc_dir / "queue"),
      TestcaseDir::create(symcc_dir / "hangs"),
      TestcaseDir::create(symcc_dir / "crashes"),
      {},
      now_ms(),
      std::ofstream(symcc_dir / "stats"),
      0,
      0,
      {},
      {},
      {},
      false};
  if (!s.stats_file) throw std::runtime_error("Failed to open stats file");
  return s;
}

static bool has_response_tail_placeholder(const std::vector<std::string>& command,
                                          const std::string& placeholder) {
  return std::find(command.begin(), command.end(), placeholder) != command.end();
}

static std::optional<std::filesystem::path> pick_response_tail_sample(
    const std::optional<std::filesystem::path>& response_tail_dir,
    std::uint64_t pick_count) {
  if (!response_tail_dir.has_value()) return std::nullopt;

  std::vector<std::filesystem::path> candidates;
  std::error_code ec;
  for (auto it = std::filesystem::directory_iterator(*response_tail_dir, ec);
       !ec && it != std::filesystem::directory_iterator();
       it.increment(ec)) {
    if (!it->is_regular_file()) continue;
    candidates.push_back(it->path());
  }

  if (candidates.empty()) return std::nullopt;

  std::sort(candidates.begin(), candidates.end());
  const auto idx = static_cast<std::size_t>(pick_count % candidates.size());
  return candidates[idx];
}

static std::optional<std::filesystem::file_time_type> read_manifest_mtime(
    const std::optional<std::filesystem::path>& manifest_path) {
  if (!manifest_path.has_value()) return std::nullopt;

  std::error_code ec;
  if (!std::filesystem::exists(*manifest_path, ec) || ec) return std::nullopt;

  const auto mtime = std::filesystem::last_write_time(*manifest_path, ec);
  if (ec) return std::nullopt;
  return mtime;
}

static std::string join_frontier_reasons(const std::vector<std::string>& reasons) {
  std::ostringstream out;
  bool first = true;
  for (const auto& reason : reasons) {
    if (reason.empty()) continue;
    if (!first) out << "; ";
    out << reason;
    first = false;
  }
  return first ? std::string("no additional reason") : out.str();
}

static std::string utc_timestamp_now() {
  const auto now = std::chrono::system_clock::now();
  const auto now_time = std::chrono::system_clock::to_time_t(now);
  std::tm utc_tm{};
#if defined(_WIN32)
  gmtime_s(&utc_tm, &now_time);
#else
  gmtime_r(&now_time, &utc_tm);
#endif

  std::ostringstream out;
  out << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
  return out.str();
}

static std::string format_frontier_snapshot_state(const SemanticFrontierSnapshot& snapshot) {
  std::ostringstream out;
  out << "source=" << frontier_source_name(snapshot.source)
      << ", applied_at=" << (snapshot.applied_at.empty() ? std::string("<unknown>")
                                                           : snapshot.applied_at)
      << ", current_entries=" << snapshot.entry_count;
  if (!snapshot.manifest_generated_at.empty()) {
    out << ", manifest_generated_at=" << snapshot.manifest_generated_at;
  }
  return out.str();
}

static void log_frontier_snapshot_event(const Logger& log,
                                        const std::string& action,
                                        const SemanticFrontierSnapshot& snapshot,
                                        const std::string& reason) {
  log.info(action + " semantic frontier snapshot from " + frontier_source_name(snapshot.source) +
           " (entries=" + std::to_string(snapshot.entry_count) + ", reason=" + reason + ")");
  log.info("Semantic frontier snapshot state: " + format_frontier_snapshot_state(snapshot));
}

static void log_frontier_keep_event(const Logger& log,
                                    const SemanticFrontierSnapshot& snapshot,
                                    const std::string& reason) {
  log.warn("Kept last-known-good semantic frontier snapshot from " +
           frontier_source_name(snapshot.source) + " (entries=" +
           std::to_string(snapshot.entry_count) + ", reason=" + reason + ")");
  log.warn("Semantic frontier snapshot state preserved: " +
           format_frontier_snapshot_state(snapshot));
}

static SemanticFrontierLoadResult load_text_frontier_snapshot(
    const std::optional<std::filesystem::path>& manifest_path) {
  SemanticFrontierLoadResult result;
  if (!manifest_path.has_value()) {
    result.reason = "SYMCC_HIGH_VALUE_MANIFEST not set";
    return result;
  }

  std::ifstream in(*manifest_path);
  if (!in) {
    result.reason = "cannot read text manifest at " + manifest_path->string();
    return result;
  }

  SemanticFrontierSnapshot snapshot;
  snapshot.source = FrontierSource::TextManifest;
  const auto base_dir = std::optional<std::filesystem::path>(manifest_path->parent_path());

  std::string line;
  while (std::getline(in, line)) {
    line = trim(std::move(line));
    if (line.empty() || line[0] == '#') continue;
    const auto key = canonicalize_testcase_path(std::filesystem::path(line), base_dir);
    auto& stored_tier = snapshot.tiers[key];
    stored_tier = std::max(stored_tier, kTextManifestPriorityTier);
  }

  snapshot.entry_count = snapshot.tiers.size();
  snapshot.applied_at = utc_timestamp_now();
  result.success = true;
  result.snapshot = std::move(snapshot);
  result.reason = "loaded text manifest at " + manifest_path->string();
  return result;
}

static SemanticFrontierLoadResult load_json_frontier_snapshot(
    const std::optional<std::filesystem::path>& manifest_path) {
  SemanticFrontierLoadResult result;
  if (!manifest_path.has_value()) {
    result.reason = "SYMCC_SEMANTIC_FRONTIER_MANIFEST not set";
    return result;
  }

  std::ifstream in(*manifest_path);
  if (!in) {
    result.reason = "cannot read semantic JSON manifest at " + manifest_path->string();
    return result;
  }

  std::ostringstream buffer;
  buffer << in.rdbuf();

  try {
    const auto payload = JsonParser(buffer.str()).parse();
    const auto& root_object = require_json_object(payload, "semantic frontier manifest");
    require_json_required_fields(root_object,
                                 {"contract_name", "contract_version", "generated_at", "root", "entries"},
                                 "semantic frontier manifest");

    const auto contract_name =
        require_json_string(require_json_field(root_object, "contract_name", "semantic frontier manifest"),
                            "semantic frontier manifest.contract_name");
    if (contract_name != "semantic_frontier_manifest") {
      throw std::runtime_error("semantic frontier JSON contract error: contract_name must be 'semantic_frontier_manifest'");
    }

    const auto contract_version =
        require_json_integer(require_json_field(root_object, "contract_version", "semantic frontier manifest"),
                             "semantic frontier manifest.contract_version");
    if (contract_version != 1) {
      throw std::runtime_error("semantic frontier JSON contract error: contract_version must be 1");
    }

    const auto generated_at = require_json_string(
        require_json_field(root_object, "generated_at", "semantic frontier manifest"),
        "semantic frontier manifest.generated_at");

    const auto manifest_root =
        require_json_string(require_json_field(root_object, "root", "semantic frontier manifest"),
                            "semantic frontier manifest.root");
    const auto entries =
        require_json_array(require_json_field(root_object, "entries", "semantic frontier manifest"),
                           "semantic frontier manifest.entries");

    SemanticFrontierSnapshot snapshot;
    snapshot.source = FrontierSource::JsonManifest;
    const auto default_base_dir = std::optional<std::filesystem::path>(manifest_path->parent_path());
    const auto root_base_dir = manifest_root.empty()
                                   ? default_base_dir
                                   : std::optional<std::filesystem::path>(std::filesystem::path(manifest_root));

    for (std::size_t index = 0; index < entries.size(); ++index) {
      const auto entry_context = "semantic frontier manifest.entries[" + std::to_string(index) + "]";
      const auto& entry = require_json_object(entries[index], entry_context);
      require_json_required_fields(entry,
                                   {"sample_path", "sample_id", "analysis_state", "semantic_outcome",
                                    "oracle_audit_candidate", "needs_manual_review", "priority_tier"},
                                   entry_context);

      const auto sample_path =
          require_json_string(require_json_field(entry, "sample_path", entry_context),
                              entry_context + ".sample_path");
      (void)require_json_string(require_json_field(entry, "sample_id", entry_context),
                                entry_context + ".sample_id");
      (void)require_json_string(require_json_field(entry, "analysis_state", entry_context),
                                entry_context + ".analysis_state");
      (void)require_json_string(require_json_field(entry, "semantic_outcome", entry_context),
                                entry_context + ".semantic_outcome");
      (void)require_json_bool(require_json_field(entry, "oracle_audit_candidate", entry_context),
                              entry_context + ".oracle_audit_candidate");
      (void)require_json_bool(require_json_field(entry, "needs_manual_review", entry_context),
                              entry_context + ".needs_manual_review");
      const auto priority_tier =
          require_json_integer(require_json_field(entry, "priority_tier", entry_context),
                               entry_context + ".priority_tier");
      if (priority_tier < 0 || priority_tier > 3) {
        throw std::runtime_error("semantic frontier JSON contract error: priority_tier must be within [0, 3]");
      }

      const auto key = canonicalize_testcase_path(std::filesystem::path(sample_path), root_base_dir);
      auto& stored_tier = snapshot.tiers[key];
      stored_tier = std::max(stored_tier, static_cast<int>(priority_tier));
    }

    snapshot.entry_count = snapshot.tiers.size();
    snapshot.applied_at = utc_timestamp_now();
    snapshot.manifest_generated_at = generated_at;
    result.success = true;
    result.snapshot = std::move(snapshot);
    result.reason = "loaded semantic JSON manifest at " + manifest_path->string();
    return result;
  } catch (const std::exception& e) {
    result.reason = e.what();
    return result;
  }
}

static std::uint64_t load_frontier_reload_sec(const Logger& log) {
  if (const char* reload_env = std::getenv("SYMCC_FRONTIER_RELOAD_SEC")) {
    const auto reload_value = trim(reload_env);
    if (!reload_value.empty()) {
      try {
        return static_cast<std::uint64_t>(std::stoull(reload_value));
      } catch (const std::exception&) {
        log.warn("Invalid SYMCC_FRONTIER_RELOAD_SEC='" + reload_value +
                 "'; fallback to default 15 seconds");
      }
    }
  }
  return kDefaultFrontierReloadSec;
}

static std::uint64_t load_frontier_retry_limit(const Logger& log) {
  if (const char* retry_env = std::getenv("SYMCC_FRONTIER_RETRY_LIMIT")) {
    const auto retry_value = trim(retry_env);
    if (!retry_value.empty()) {
      try {
        return static_cast<std::uint64_t>(std::stoull(retry_value));
      } catch (const std::exception&) {
        log.warn("Invalid SYMCC_FRONTIER_RETRY_LIMIT='" + retry_value +
                 "'; fallback to default 1");
      }
    }
  }
  return kDefaultFrontierRetryLimit;
}

static int semantic_tier_for_path(const SemanticTierMap& semantic_tiers,
                                  const std::string& canonical_path_key) {
  const auto it = semantic_tiers.find(canonical_path_key);
  return it == semantic_tiers.end() ? 0 : it->second;
}

static bool should_allow_semantic_revisit(const State::ProcessedTestcaseMetadata& metadata,
                                          int semantic_tier,
                                          std::uint64_t retry_limit) {
  return metadata.processed && semantic_tier > metadata.highest_consumed_tier &&
         metadata.retry_count < retry_limit;
}

static std::unordered_set<std::string> build_effective_seen_set(
    const State& state,
    const SemanticFrontierSnapshot& snapshot,
    std::uint64_t retry_limit) {
  std::unordered_set<std::string> effective_seen;
  effective_seen.reserve(state.processed_files.size());

  for (const auto& [canonical_path_key, metadata] : state.processed_files) {
    if (!metadata.processed) continue;

    const auto semantic_tier = semantic_tier_for_path(snapshot.tiers, canonical_path_key);
    if (should_allow_semantic_revisit(metadata, semantic_tier, retry_limit)) continue;
    effective_seen.insert(canonical_path_key);
  }

  return effective_seen;
}

static void record_processed_testcase(State& state,
                                      const std::filesystem::path& request_sample,
                                      int consumed_semantic_tier,
                                      bool consumed_retry_budget) {
  const auto canonical_path_key = canonicalize_testcase_path(request_sample);
  auto [it, inserted] = state.processed_files.try_emplace(canonical_path_key);
  auto& metadata = it->second;
  if (inserted || metadata.canonical_path_key.empty()) {
    metadata.canonical_path_key = canonical_path_key;
  }
  metadata.processed = true;
  metadata.highest_consumed_tier = std::max(metadata.highest_consumed_tier, consumed_semantic_tier);
  if (consumed_retry_budget) {
    metadata.retry_count += 1;
  }
}

static void maybe_reload_frontier_manifest(SemanticFrontierManager& frontier,
                                           const Logger& log) {
  const auto now = now_ms();
  const auto json_mtime = read_manifest_mtime(frontier.json_manifest_path);
  const auto text_mtime = read_manifest_mtime(frontier.text_manifest_path);

  bool should_attempt = !frontier.initialized;
  if (!should_attempt) {
    const auto interval_ms = frontier.reload_interval_sec * 1000ULL;
    const bool interval_elapsed = frontier.reload_interval_sec == 0 ||
                                  (now - frontier.last_reload_check_ms) >= interval_ms;
    const bool manifest_changed = json_mtime != frontier.json_manifest_mtime ||
                                  text_mtime != frontier.text_manifest_mtime;
    should_attempt = interval_elapsed && manifest_changed;
  }
  if (!should_attempt) return;

  const bool initial_load = !frontier.initialized;
  frontier.initialized = true;
  frontier.last_reload_check_ms = now;
  frontier.json_manifest_mtime = json_mtime;
  frontier.text_manifest_mtime = text_mtime;

  std::vector<std::string> reasons;
  const auto json_result = load_json_frontier_snapshot(frontier.json_manifest_path);
  if (json_result.success) {
    frontier.snapshot = json_result.snapshot;
    log_frontier_snapshot_event(log, initial_load ? "Loaded" : "Reloaded", frontier.snapshot,
                                initial_load ? "initial load via semantic JSON manifest"
                                             : "manifest mtime changed");
    return;
  }
  reasons.push_back("semantic JSON fallback: " + json_result.reason);

  if (!initial_load && frontier.snapshot.source == FrontierSource::JsonManifest) {
    log_frontier_keep_event(log, frontier.snapshot, join_frontier_reasons(reasons));
    return;
  }

  const auto text_result = load_text_frontier_snapshot(frontier.text_manifest_path);
  if (text_result.success) {
    frontier.snapshot = text_result.snapshot;
    log_frontier_snapshot_event(log, initial_load ? "Loaded" : "Reloaded", frontier.snapshot,
                                join_frontier_reasons(reasons));
    return;
  }
  reasons.push_back("text manifest fallback: " + text_result.reason);

  if (!initial_load && frontier.snapshot.source == FrontierSource::TextManifest) {
    log_frontier_keep_event(log, frontier.snapshot, join_frontier_reasons(reasons));
    return;
  }

  frontier.snapshot = SemanticFrontierSnapshot{};
  frontier.snapshot.applied_at = utc_timestamp_now();
  log_frontier_snapshot_event(log, initial_load ? "Loaded" : "Reloaded", frontier.snapshot,
                              join_frontier_reasons(reasons));
}

enum class TestcaseResult { Uninteresting, New, Hang, Crash };

static geninput::DST1Mutator::ValidationResult validate_poison_eligible_file(
    const std::filesystem::path& testcase) {
  std::ifstream in(testcase, std::ios::binary);
  if (!in) {
    return {geninput::DST1Mutator::ValidationError::InputTooShort};
  }
  const std::vector<std::uint8_t> bytes{
      std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  return geninput::DST1Mutator::validatePoisonEligible(bytes);
}

static bool validate_dst1_wire_file(const std::filesystem::path& testcase,
                                    std::string* reason_out = nullptr) {
  std::ifstream in(testcase, std::ios::binary);
  if (!in) {
    if (reason_out) *reason_out = "unreadable";
    return false;
  }
  const std::vector<std::uint8_t> bytes{
      std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  const auto wire = geninput::DST1Mutator::validateWire(bytes);
  if (!wire.ok()) {
    if (reason_out) *reason_out = geninput::DST1Mutator::validationErrorName(wire.Error);
    return false;
  }
  const auto parsed = geninput::DST1Mutator::parse(bytes);
  if (!parsed.has_value() || parsed->Responses.empty()) {
    if (reason_out) *reason_out = "missing_response";
    return false;
  }
  for (const auto& resp : parsed->Responses) {
    if (resp.size() < 12U) {
      if (reason_out) *reason_out = "response_shorter_than_dns_header";
      return false;
    }
  }
  return true;
}

enum class Dst1SectionEligibility {
  Eligible,
  WireInvalid,
  MalformedQuestion,
  EmptySections,
};

static bool skip_dns_name_exact(const std::vector<std::uint8_t>& pkt, std::size_t& pos) {
  std::size_t steps = 0;
  while (pos < pkt.size() && steps < pkt.size()) {
    const std::uint8_t label = pkt[pos];
    if (label == 0U) {
      pos += 1U;
      return true;
    }
    const std::uint8_t tag = label & 0xC0U;
    if (tag == 0xC0U) {
      if (pos + 2U > pkt.size()) return false;
      pos += 2U;
      return true;
    }
    if (tag != 0U) return false;
    const std::size_t label_len = static_cast<std::size_t>(label);
    if (label_len > 63U || pos + 1U + label_len > pkt.size()) return false;
    pos += 1U + label_len;
    ++steps;
  }
  return false;
}

static Dst1SectionEligibility check_dst1_response_sections_eligible(
    const std::filesystem::path& testcase,
    std::string* reason_out = nullptr) {
  std::ifstream in(testcase, std::ios::binary);
  if (!in) {
    if (reason_out) *reason_out = "unreadable";
    return Dst1SectionEligibility::WireInvalid;
  }
  const std::vector<std::uint8_t> bytes{
      std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  const auto wire = geninput::DST1Mutator::validateWire(bytes);
  if (!wire.ok()) {
    if (reason_out) *reason_out = geninput::DST1Mutator::validationErrorName(wire.Error);
    return Dst1SectionEligibility::WireInvalid;
  }
  const auto parsed = geninput::DST1Mutator::parse(bytes);
  if (!parsed.has_value() || parsed->Responses.empty()) {
    if (reason_out) *reason_out = "missing_response";
    return Dst1SectionEligibility::WireInvalid;
  }
  bool any_post_question_bytes = false;
  for (const auto& resp : parsed->Responses) {
    if (resp.size() < 12U) {
      if (reason_out) *reason_out = "response_shorter_than_dns_header";
      return Dst1SectionEligibility::WireInvalid;
    }
    const std::uint16_t qdcount =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(resp[4]) << 8U) | resp[5]);
    std::size_t pos = 12U;
    for (std::uint16_t q = 0; q < qdcount; ++q) {
      if (!skip_dns_name_exact(resp, pos) || pos + 4U > resp.size()) {
        if (reason_out) *reason_out = "malformed_dns_question";
        return Dst1SectionEligibility::MalformedQuestion;
      }
      pos += 4U;
    }
    if (pos < resp.size()) {
      any_post_question_bytes = true;
    }
  }
  if (!any_post_question_bytes) {
    if (reason_out) *reason_out = "empty_post_question_sections";
    return Dst1SectionEligibility::EmptySections;
  }
  return Dst1SectionEligibility::Eligible;
}

static std::optional<std::uint64_t> hash_file_fnv1a(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) return std::nullopt;
  std::uint64_t h = 14695981039346656037ULL;
  char buf[4096];
  while (in.read(buf, sizeof(buf)) || in.gcount() > 0) {
    const auto n = static_cast<std::size_t>(in.gcount());
    for (std::size_t i = 0; i < n; ++i) {
      h ^= static_cast<std::uint8_t>(buf[i]);
      h *= 1099511628211ULL;
    }
  }
  return h;
}

static std::optional<std::filesystem::path> best_expandable_symcc_testcase(
    const std::filesystem::path& symcc_queue_dir,
    const std::unordered_set<std::string>& seen,
    const std::unordered_map<std::string, int>& depth_map,
    int max_expand_depth,
    int* picked_depth_out) {
  std::optional<std::filesystem::path> best;
  std::optional<TestcaseScore> best_score;
  int best_depth = 1;

  std::error_code ec;
  for (auto it = std::filesystem::directory_iterator(symcc_queue_dir, ec);
       !ec && it != std::filesystem::directory_iterator();
       it.increment(ec)) {
    std::error_code type_ec;
    if (!it->is_regular_file(type_ec) || type_ec) continue;
    const auto p = it->path();
    const auto name = p.filename().string();
    if (name.rfind("id:", 0) != 0 || name.size() < 9) continue;
    const auto key = canonicalize_testcase_path(p);
    if (seen.find(key) != seen.end()) continue;

    int depth = 1;
    if (const auto dit = depth_map.find(key); dit != depth_map.end()) {
      depth = dit->second;
    }
    if (depth >= max_expand_depth) continue;

    // Prefer shallower depth first (encoded via negative depth in semantic_tier slot).
    auto sc = score_testcase(p, max_expand_depth - depth);
    if (!best.has_value() || sc > *best_score) {
      best = p;
      best_score = sc;
      best_depth = depth;
    }
  }

  if (best.has_value() && picked_depth_out != nullptr) {
    *picked_depth_out = best_depth;
  }
  return best;
}

static void sync_afl_queue_coverage(
    const AflConfig& afl,
    const std::filesystem::path& bitmap_dir,
    const std::optional<std::filesystem::path>& response_tail_sample,
    State& state,
    const Logger& log,
    bool fast_afl_bitmap = false) {
  if (fast_afl_bitmap && !response_tail_sample.has_value()) {
    if (auto afl_fb = afl.read_afl_fuzz_bitmap(); afl_fb.has_value()) {
      state.afl_bitmap.merge_normalized(*afl_fb);
      state.current_bitmap.merge_normalized(*afl_fb);
      return;
    }
    // Before AFL++ writes fuzz_bitmap (first ~1-2 min), batch-scan the queue once if > 16 files.
    const auto qfiles = afl.queue_testcases();
    if (qfiles.size() > 16) {
      const auto batch_dir = bitmap_dir / (".afl_qbatch_" + std::to_string(state.afl_bitmap_sequence++));
      const auto batch_map = bitmap_dir / (".afl_qbatch_map_" + std::to_string(state.afl_bitmap_sequence++));
      std::error_code ec;
      std::filesystem::create_directories(batch_dir, ec);
      std::size_t copied = 0;
      for (const auto& tc : qfiles) {
        const auto key = canonicalize_testcase_path(tc) + "\n<no-response-tail>";
        if (state.afl_coverage_inputs.find(key) != state.afl_coverage_inputs.end()) continue;
        const auto dst = batch_dir / (std::to_string(copied++) + "_" + tc.filename().string());
        std::filesystem::create_hard_link(tc, dst, ec);
        if (ec) {
          ec.clear();
          std::filesystem::copy_file(tc, dst, std::filesystem::copy_options::overwrite_existing, ec);
        }
        state.afl_coverage_inputs.insert(key);
      }
      if (copied > 0) {
        try {
          const auto br = afl.run_showmap_batch(batch_map, batch_dir);
          if (br.kind == AflShowmapResult::Kind::Success && br.bitmap.has_value()) {
            state.afl_bitmap.merge(*br.bitmap);
            state.current_bitmap.merge(*br.bitmap);
          }
        } catch (const std::exception& e) {
          log.warn("Batch AFL queue baseline failed: " + std::string(e.what()));
        }
      }
      std::filesystem::remove_all(batch_dir, ec);
      std::filesystem::remove(batch_map, ec);
      return;
    }
  }

  std::uint64_t scanned = 0;
  std::uint64_t coverage_updates = 0;
  const auto response_tail_key = response_tail_sample.has_value()
                                     ? canonicalize_testcase_path(*response_tail_sample)
                                     : std::string("<no-response-tail>");

  for (const auto& testcase : afl.queue_testcases()) {
    const auto key = canonicalize_testcase_path(testcase) + "\n" + response_tail_key;
    if (state.afl_coverage_inputs.find(key) != state.afl_coverage_inputs.end()) continue;

    const auto bitmap_path =
        bitmap_dir / (".afl_queue_bitmap_" + std::to_string(state.afl_bitmap_sequence++));
    try {
      const auto result = afl.run_showmap(bitmap_path, testcase, response_tail_sample);
      if (result.kind == AflShowmapResult::Kind::Success && result.bitmap.has_value()) {
        state.afl_bitmap.merge(*result.bitmap);
        if (state.current_bitmap.merge(*result.bitmap)) coverage_updates += 1;
      } else {
        log.warn("AFL queue baseline skipped non-successful testcase: " + testcase.string());
      }
      state.afl_coverage_inputs.insert(key);
      scanned += 1;
    } catch (const std::exception& e) {
      log.warn("Failed to merge AFL queue coverage for " + testcase.string() + ": " +
               std::string(e.what()));
    }

    std::error_code remove_ec;
    std::filesystem::remove(bitmap_path, remove_ec);
  }

  if (scanned > 0) {
    log.info("Merged AFL queue coverage baseline: scanned=" + std::to_string(scanned) +
             " coverage_updates=" + std::to_string(coverage_updates) +
             " total_scanned=" + std::to_string(state.afl_coverage_inputs.size()) +
             " response_tail=" + response_tail_key);
  }
}

// 从父测试用例文件名提取 ID (格式: id:NNNNNN,...)
static std::string extract_parent_id(const std::filesystem::path& parent) {
  auto name = parent.filename().string();
  // 格式: id:NNNNNN,...
  if (name.rfind("id:", 0) == 0 && name.size() >= 9) {
    return name.substr(3, 6);
  }
  return "000000";
}

static TestcaseResult process_new_testcase(const std::filesystem::path& testcase,
                                           const std::filesystem::path& parent,
                                           const std::filesystem::path& tmp_dir,
                                           const std::optional<std::filesystem::path>& response_tail_sample,
                                           const AflConfig& afl,
                                           State& state,
                                           const Logger& log,
                                           bool require_poison_eligible,
                                           bool foreign_sync_only,
                                           bool& copied_to_afl,
                                           int parent_depth = 0,
                                           bool edge_only_filter = false) {
  copied_to_afl = false;
  // log.debug("Processing test case " + testcase.string());
  if (require_poison_eligible) {
    const auto validation = validate_poison_eligible_file(testcase);
    if (!validation.ok()) {
      state.stats.poison_ineligible_outputs += 1;
      log.warn("Rejected poison-ineligible SymCC output " + testcase.string() +
               ": " + geninput::DST1Mutator::validationErrorName(validation.Error));
      return TestcaseResult::Uninteresting;
    }
  }
  // 每个测试用例使用不同的 bitmap 文件避免冲突
  const auto testcase_bitmap_path = tmp_dir / ("bitmap_" + testcase.filename().string());
  
  AflShowmapResult r;
  try {
    r = afl.run_showmap(testcase_bitmap_path, testcase, response_tail_sample);
  } catch (const std::exception& e) {
    log.warn("afl-showmap failed: " + std::string(e.what()));
    return TestcaseResult::Uninteresting;
  }

  if (r.kind == AflShowmapResult::Kind::Success && r.bitmap.has_value()) {
    AflMap candidate_bitmap = state.current_bitmap;
    const bool interesting = edge_only_filter
                                 ? candidate_bitmap.merge_edges_only(*r.bitmap)
                                 : candidate_bitmap.merge(*r.bitmap);
    if (interesting) {
      // log.debug("Test case provides new coverage!");
      // 复制到 SymCC 队列
      std::filesystem::path symcc_dst;
      try {
        symcc_dst = copy_testcase(testcase, state.queue, parent);
        state.symcc_queue_depth[canonicalize_testcase_path(symcc_dst)] = parent_depth + 1;
      } catch (const std::exception& e) {
        log.warn("Failed to copy to SymCC queue: " + std::string(e.what()));
        return TestcaseResult::Uninteresting;
      }

      if (!foreign_sync_only) {
        // 关键：复制到 AFL 队列让 AFL 继续 fuzz（旧兼容模式）
        const auto src_id = extract_parent_id(parent);
        std::string copy_err;
        if (!afl.copy_to_afl_queue(testcase, src_id, &copy_err)) {
          log.warn("Failed to copy to AFL queue: " + copy_err);
          std::error_code remove_ec;
          std::filesystem::remove(symcc_dst, remove_ec);
          if (state.queue.next_id > 0) {
            state.queue.next_id -= 1;
          }
          return TestcaseResult::Uninteresting;
        }
      }
      state.current_bitmap = std::move(candidate_bitmap);
      copied_to_afl = true;
      return TestcaseResult::New;
    }
    return TestcaseResult::Uninteresting;
  }
  if (r.kind == AflShowmapResult::Kind::Hang) {
    log.info("Ignoring new test case " + testcase.string() + " because afl-showmap timed out on it");
    return TestcaseResult::Hang;
  }

  // Crash
  log.info("Test case " + testcase.string() + " crashes afl-showmap; archiving");
  try {
    copy_testcase(testcase, state.crashes, parent);
  } catch (const std::exception& e) {
    log.warn("Failed to archive crash: " + std::string(e.what()));
  }
  if (foreign_sync_only) {
    try {
      const auto symcc_dst = copy_testcase(testcase, state.queue, parent);
      state.symcc_queue_depth[canonicalize_testcase_path(symcc_dst)] = parent_depth + 1;
      copied_to_afl = true;
    } catch (const std::exception& e) {
      log.warn("Failed to stage crash in SymCC foreign-sync queue: " + std::string(e.what()));
    }
  } else {
    const auto src_id = extract_parent_id(parent);
    std::string copy_err;
    if (!afl.copy_to_afl_queue(testcase, src_id, &copy_err)) {
      log.warn("Failed to copy crash to AFL queue: " + copy_err);
    } else {
      copied_to_afl = true;
    }
  }
  return TestcaseResult::Crash;
}

static void filter_batch_outputs(
    const std::vector<std::filesystem::path>& cases,
    std::size_t begin,
    std::size_t end,
    const std::filesystem::path& parent,
    const std::filesystem::path& tmp_dir,
    const std::optional<std::filesystem::path>& response_tail_sample,
    const AflConfig& afl,
    State& state,
    const Logger& log,
    bool require_poison_eligible,
    bool foreign_sync_only,
    int parent_depth,
    bool edge_only_filter,
    std::uint64_t& batch_seq,
    std::uint64_t& num_new_coverage,
    std::uint64_t& num_interesting) {
  const std::size_t count = end - begin;
  if (count == 0) return;

  if (count <= 4) {
    for (std::size_t i = begin; i < end; ++i) {
      bool copied_to_afl = false;
      const auto tr = process_new_testcase(cases[i], parent, tmp_dir, response_tail_sample,
                                           afl, state, log, require_poison_eligible,
                                           foreign_sync_only, copied_to_afl, parent_depth,
                                           edge_only_filter);
      if (tr == TestcaseResult::New) num_new_coverage += 1;
      if (copied_to_afl) num_interesting += 1;
    }
    return;
  }

  const auto seq = batch_seq++;
  const auto batch_dir = tmp_dir / ("batch_" + std::to_string(seq));
  const auto batch_map = tmp_dir / ("batch_map_" + std::to_string(seq));
  std::error_code ec;
  std::filesystem::create_directories(batch_dir, ec);
  for (std::size_t i = begin; i < end; ++i) {
    const auto dst = batch_dir / (std::to_string(i - begin) + "_" + cases[i].filename().string());
    std::filesystem::create_hard_link(cases[i], dst, ec);
    if (ec) {
      ec.clear();
      std::filesystem::copy_file(cases[i], dst, std::filesystem::copy_options::overwrite_existing, ec);
    }
  }

  AflShowmapResult br{AflShowmapResult::Kind::Hang, std::nullopt};
  try {
    br = afl.run_showmap_batch(batch_map, batch_dir, edge_only_filter);
  } catch (const std::exception& e) {
    log.warn("Batch afl-showmap failed, falling back to single-file: " + std::string(e.what()));
  }
  std::filesystem::remove_all(batch_dir, ec);
  std::filesystem::remove(batch_map, ec);

  if (br.kind == AflShowmapResult::Kind::Success && br.bitmap.has_value()) {
    const bool has_new = edge_only_filter
                             ? state.current_bitmap.has_new_edges(*br.bitmap)
                             : state.current_bitmap.has_new_bits(*br.bitmap);
    if (!has_new) {
      return;
    }
    const std::size_t mid = begin + count / 2;
    filter_batch_outputs(cases, begin, mid, parent, tmp_dir, response_tail_sample, afl, state,
                         log, require_poison_eligible, foreign_sync_only, parent_depth,
                         edge_only_filter, batch_seq, num_new_coverage, num_interesting);
    filter_batch_outputs(cases, mid, end, parent, tmp_dir, response_tail_sample, afl, state,
                         log, require_poison_eligible, foreign_sync_only, parent_depth,
                         edge_only_filter, batch_seq, num_new_coverage, num_interesting);
    return;
  }

  // Fallback to single-file evaluation so crashes/hangs are still archived accurately.
  for (std::size_t i = begin; i < end; ++i) {
    bool copied_to_afl = false;
    const auto tr = process_new_testcase(cases[i], parent, tmp_dir, response_tail_sample,
                                         afl, state, log, require_poison_eligible,
                                         foreign_sync_only, copied_to_afl, parent_depth,
                                         edge_only_filter);
    if (tr == TestcaseResult::New) num_new_coverage += 1;
    if (copied_to_afl) num_interesting += 1;
  }
}

static void filter_stream_outputs(
    const std::vector<std::filesystem::path>& cases,
    const std::filesystem::path& parent,
    const std::filesystem::path& tmp_dir,
    const std::optional<std::filesystem::path>& response_tail_sample,
    const AflConfig& afl,
    State& state,
    const Logger& log,
    bool require_poison_eligible,
    bool foreign_sync_only,
    int parent_depth,
    bool edge_only_filter,
    bool allow_batch_fallback,
    std::unique_ptr<AflShowmapStream>& showmap_stream,
    std::uint64_t& num_new_coverage,
    std::uint64_t& num_interesting) {
  for (std::size_t idx = 0; idx < cases.size(); ++idx) {
    const auto& testcase = cases[idx];
    if (require_poison_eligible) {
      const auto validation = validate_poison_eligible_file(testcase);
      if (!validation.ok()) {
        state.stats.poison_ineligible_outputs += 1;
        log.warn("Rejected poison-ineligible SymCC output " + testcase.string() +
                 ": " + geninput::DST1Mutator::validationErrorName(validation.Error));
        continue;
      }
    }

    if (!showmap_stream) {
      // Stream already disabled by a previous fallback; filter remainder via batch/single.
      if (allow_batch_fallback && !response_tail_sample.has_value() && !require_poison_eligible) {
        std::uint64_t batch_seq = 0;
        filter_batch_outputs(cases, idx, cases.size(), parent, tmp_dir, response_tail_sample,
                             afl, state, log, require_poison_eligible, foreign_sync_only,
                             parent_depth, edge_only_filter, batch_seq, num_new_coverage,
                             num_interesting);
        return;
      }
      for (std::size_t j = idx; j < cases.size(); ++j) {
        bool copied_to_afl = false;
        const auto tr = process_new_testcase(cases[j], parent, tmp_dir, response_tail_sample,
                                             afl, state, log, require_poison_eligible,
                                             foreign_sync_only, copied_to_afl, parent_depth,
                                             edge_only_filter);
        if (tr == TestcaseResult::New) num_new_coverage += 1;
        if (copied_to_afl) num_interesting += 1;
      }
      return;
    }

    auto sr = showmap_stream->evaluate_file(testcase);
    if (!sr.stream_healthy) {
      // Restart persistent streaming proxy once before falling back.
      std::string err;
      if (showmap_stream->start(&err)) {
        sr = showmap_stream->evaluate_file(testcase);
      }
    }
    if (!sr.stream_healthy) {
      log.warn("Persistent afl-showmap -S stream failed; falling back to batch/single-file filtering");
      showmap_stream->stop();
      showmap_stream.reset();
      state.stats.stream_filter_fallbacks += 1;
      --idx;  // reprocess current candidate via fallback path above
      continue;
    }

    state.stats.stream_filter_evaluations += 1;
    if (sr.kind == AflShowmapResult::Kind::Success) {
      if (state.current_bitmap.has_new_sparse(sr.edges, edge_only_filter)) {
        std::filesystem::path symcc_dst;
        try {
          symcc_dst = copy_testcase(testcase, state.queue, parent);
          state.symcc_queue_depth[canonicalize_testcase_path(symcc_dst)] = parent_depth + 1;
        } catch (const std::exception& e) {
          log.warn("Failed to copy to SymCC queue: " + std::string(e.what()));
          continue;
        }
        if (!foreign_sync_only) {
          const auto src_id = extract_parent_id(parent);
          std::string copy_err;
          if (!afl.copy_to_afl_queue(testcase, src_id, &copy_err)) {
            log.warn("Failed to copy to AFL queue: " + copy_err);
            std::error_code remove_ec;
            std::filesystem::remove(symcc_dst, remove_ec);
            if (state.queue.next_id > 0) state.queue.next_id -= 1;
            continue;
          }
        }
        state.current_bitmap.merge_sparse(sr.edges, edge_only_filter, afl.map_size);
        num_new_coverage += 1;
        num_interesting += 1;
      }
    } else if (sr.kind == AflShowmapResult::Kind::Hang) {
      log.info("Ignoring new test case " + testcase.string() +
               " because streaming afl-showmap timed out on it");
    } else {
      log.info("Test case " + testcase.string() + " crashes streaming afl-showmap; archiving");
      try {
        copy_testcase(testcase, state.crashes, parent);
      } catch (const std::exception& e) {
        log.warn("Failed to archive crash: " + std::string(e.what()));
      }
      if (foreign_sync_only) {
        try {
          const auto symcc_dst = copy_testcase(testcase, state.queue, parent);
          state.symcc_queue_depth[canonicalize_testcase_path(symcc_dst)] = parent_depth + 1;
          num_interesting += 1;
        } catch (const std::exception& e) {
          log.warn("Failed to stage crash in SymCC foreign-sync queue: " + std::string(e.what()));
        }
      } else {
        const auto src_id = extract_parent_id(parent);
        std::string copy_err;
        if (!afl.copy_to_afl_queue(testcase, src_id, &copy_err)) {
          log.warn("Failed to copy crash to AFL queue: " + copy_err);
        } else {
          num_interesting += 1;
        }
      }
    }
  }
}

static std::uint64_t test_input(const SymCCInput& input,
                       const SymCC& symcc,
                       const AflConfig& afl,
                       State& state,
                       const Logger& log,
                       bool request_is_high_value,
                       int consumed_semantic_tier,
                       bool consumed_retry_budget,
                       bool require_poison_eligible,
                       bool foreign_sync_only,
                       bool fast_afl_bitmap = false,
                       bool batch_filter_outputs = false,
                       int parent_depth = 0,
                       bool edge_only_filter = false,
                       std::unique_ptr<AflShowmapStream>* showmap_stream = nullptr,
                       const std::optional<std::string>& escalate_zero_gen_mode = std::nullopt,
                       const std::map<std::string, std::string>& initial_env_overrides = {},
                       bool count_initial_as_escalation = false) {
  log.info("Running SymCC on request sample " + input.request_sample.string());
  if (input.response_tail_sample.has_value()) {
    log.info("Using response-tail sample " + input.response_tail_sample->string());
  }

  const auto tmp_dir = create_temp_dir("symcc_fuzzing");
  const auto output_dir = tmp_dir / "output";

  std::uint64_t num_interesting = 0;
  std::uint64_t num_total = 0;
  std::uint64_t num_new_coverage = 0;

  // 覆盖依赖 request 与 response-tail 组合，执行前先合并该组合的 AFL 基线。
  sync_afl_queue_coverage(afl, tmp_dir, input.response_tail_sample, state, log, fast_afl_bitmap);

  SymCCResult res;
  try {
    res = symcc.run(input, output_dir, initial_env_overrides);
  } catch (const std::exception& e) {
    log.error("SymCC execution failed: " + std::string(e.what()));
    record_processed_testcase(state, input.request_sample, consumed_semantic_tier,
                              consumed_retry_budget);
    // 清理临时目录
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    return 0;
  }
  if (gStopRequested && res.killed) {
    res.killed = false;
    res.interrupted = true;
    res.solver_time_us.reset();
  }

  bool escalated_this_input = count_initial_as_escalation;
  if (count_initial_as_escalation) {
    state.stats.zero_gen_escalation_attempts += 1;
  }

  // Bounded single escalation retry when primary selective run produced zero candidates.
  if (!escalated_this_input && escalate_zero_gen_mode.has_value() &&
      !escalate_zero_gen_mode->empty() && res.test_cases.empty() &&
      !res.killed && !res.interrupted && !gStopRequested) {
    const char* cur_mode = std::getenv("SYMCC_SELECTIVE_MODE");
    const std::string cur_mode_str = cur_mode ? std::string(cur_mode) : std::string();
    if (cur_mode_str != *escalate_zero_gen_mode) {
      log.info("Zero candidates under '" + cur_mode_str + "'; bounded single retry with SYMCC_SELECTIVE_MODE=" +
               *escalate_zero_gen_mode + " on " + input.request_sample.string());
      state.stats.add(res);
      state.stats.zero_gen_escalation_attempts += 1;
      escalated_this_input = true;
      const auto retry_dir = tmp_dir / "output_escalated";
      try {
        res = symcc.run(input, retry_dir, {{"SYMCC_SELECTIVE_MODE", *escalate_zero_gen_mode}});
        if (gStopRequested && res.killed) {
          res.killed = false;
          res.interrupted = true;
          res.solver_time_us.reset();
        }
      } catch (const std::exception& e) {
        log.warn("Escalated SymCC retry failed: " + std::string(e.what()));
        res = SymCCResult{};
      }
    }
  }

  // SymCC 运行期间 AFL 仍可能扩展 queue，判定回流前先更新基线。
  sync_afl_queue_coverage(afl, tmp_dir, input.response_tail_sample, state, log, fast_afl_bitmap);

  if (showmap_stream != nullptr && *showmap_stream != nullptr &&
      !input.response_tail_sample.has_value()) {
    std::vector<std::filesystem::path> unique_cases;
    unique_cases.reserve(res.test_cases.size());
    for (const auto& new_test : res.test_cases) {
      num_total += 1;
      if (const auto h = hash_file_fnv1a(new_test); h.has_value()) {
        if (!state.seen_output_hashes.insert(*h).second) {
          state.stats.dedup_skipped_outputs += 1;
          continue;
        }
      }
      unique_cases.push_back(new_test);
    }
    filter_stream_outputs(unique_cases, input.request_sample, tmp_dir,
                          input.response_tail_sample, afl, state, log,
                          require_poison_eligible, foreign_sync_only, parent_depth,
                          edge_only_filter, batch_filter_outputs, *showmap_stream,
                          num_new_coverage, num_interesting);
  } else if (batch_filter_outputs && !input.response_tail_sample.has_value() && !require_poison_eligible) {
    std::vector<std::filesystem::path> unique_cases;
    unique_cases.reserve(res.test_cases.size());
    for (const auto& new_test : res.test_cases) {
      num_total += 1;
      if (const auto h = hash_file_fnv1a(new_test); h.has_value()) {
        if (!state.seen_output_hashes.insert(*h).second) {
          state.stats.dedup_skipped_outputs += 1;
          continue;
        }
      }
      unique_cases.push_back(new_test);
    }
    std::uint64_t batch_seq = 0;
    filter_batch_outputs(unique_cases, 0, unique_cases.size(), input.request_sample, tmp_dir,
                         input.response_tail_sample, afl, state, log, require_poison_eligible,
                         foreign_sync_only, parent_depth, edge_only_filter, batch_seq,
                         num_new_coverage, num_interesting);
  } else {
    for (const auto& new_test : res.test_cases) {
      bool copied_to_afl = false;
      const auto tr = process_new_testcase(new_test, input.request_sample, tmp_dir,
                                           input.response_tail_sample, afl, state, log,
                                           require_poison_eligible, foreign_sync_only,
                                           copied_to_afl, parent_depth, edge_only_filter);
      num_total += 1;
      if (tr == TestcaseResult::New) {
        num_new_coverage += 1;
      }
      if (copied_to_afl) {
        num_interesting += 1;
      }
    }
  }
  if (foreign_sync_only) {
    log.info("Generated " + std::to_string(num_total) + " test cases, staged " +
             std::to_string(num_interesting) + " in foreign-sync queue");
  } else {
    log.info("Generated " + std::to_string(num_total) + " test cases, copied " +
             std::to_string(num_interesting) + " to AFL queue");
  }

  if (res.killed) {
    if (res.exit_code == 124) {
      log.info("The target process timed out (exit=124); archiving to " + state.hangs.path.string());
    } else if (res.signaled) {
      log.info("The target process was terminated by signal " + std::to_string(res.term_signal) +
               "; archiving to " + state.hangs.path.string());
    } else {
      log.info("The target process was killed (exit=" + std::to_string(res.exit_code) +
               ", probably timeout/OOM); archiving to " + state.hangs.path.string());
    }
    try {
      copy_testcase(input.request_sample, state.hangs, input.request_sample);
    } catch (const std::exception& e) {
      log.warn("Failed to archive hang: " + std::string(e.what()));
    }
  }
  record_processed_testcase(state, input.request_sample, consumed_semantic_tier,
                            consumed_retry_budget);
  state.stats.add(res);
  state.stats.generated_candidates += num_total;
  state.stats.staged_candidates += num_interesting;
  if (escalated_this_input) {
    state.stats.zero_gen_escalation_staged += num_interesting;
  }
  if (request_is_high_value) {
    state.stats.high_value_new_coverage += num_new_coverage;
    state.stats.high_value_new_interesting += num_interesting;
  }

  // 清理临时目录
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  return num_interesting;
}

int main(int argc, char** argv) {
  try {
    std::signal(SIGINT, request_stop);
    std::signal(SIGTERM, request_stop);
    std::signal(SIGPIPE, SIG_IGN);
    auto options = parse_args(argc, argv);
    Logger log{options.verbose};

    log.info("SymCC Fuzzing Helper (C++ version) starting...");
    log.info("AFL fuzzer: " + options.fuzzer_name);
    log.info("Output dir: " + options.output_dir.string());

    // 检查用户指定的目标程序是否存在
    if (!options.command.empty()) {
      std::filesystem::path target_bin = options.command[0];
      if (!std::filesystem::exists(target_bin)) {
        log.error("Target program does not exist: " + target_bin.string());
        log.error("Please provide the path to SymCC-compiled binary!");
        return 1;
      }
      log.info("Target binary: " + target_bin.string());
    }

    if (!std::filesystem::is_directory(options.output_dir)) {
      log.error("The directory " + options.output_dir.string() + " does not exist!");
      return 1;
    }

    // AFL 目录结构: output_dir / name / fuzzer_name
    const auto fuzzer_dir = options.output_dir / options.name / options.fuzzer_name;
    auto afl_queue = fuzzer_dir / "queue";
    if (!std::filesystem::is_directory(afl_queue)) {
      log.error("The AFL queue " + afl_queue.string() + " does not exist!");
      return 1;
    }

    // SymCC 输出目录: 默认 output_dir / name / (name + "_symcc")，可通过 --symcc-dir 覆盖
    const auto symcc_dir = options.symcc_dir_override.has_value()
                               ? *options.symcc_dir_override
                               : (options.output_dir / options.name / (options.name + "_symcc"));
    if (std::filesystem::is_directory(symcc_dir)) {
      bool can_reuse_empty_foreign_skeleton = false;
      if (options.foreign_sync_only && !std::filesystem::exists(symcc_dir / "stats")) {
        const auto qdir = symcc_dir / "queue";
        std::error_code qec;
        if (!std::filesystem::exists(qdir, qec) ||
            (std::filesystem::is_directory(qdir, qec) && std::filesystem::is_empty(qdir, qec))) {
          can_reuse_empty_foreign_skeleton = true;
        }
      }
      if (!can_reuse_empty_foreign_skeleton) {
        log.error(symcc_dir.string() + " already exists; resuming is not supported");
        return 1;
      }
    }
    if (options.foreign_sync_only) {
      log.info("Foreign-sync-only mode enabled: writing candidates exclusively to " +
               (symcc_dir / "queue").string());
    }

    if (options.response_tail_dir.has_value() && !std::filesystem::is_directory(*options.response_tail_dir)) {
      log.error("Response-tail corpus directory does not exist: " + options.response_tail_dir->string());
      return 1;
    }
    if (options.response_tail_dir.has_value()) {
      std::error_code ec;
      std::filesystem::directory_iterator it(*options.response_tail_dir, ec);
      if (ec || it == std::filesystem::directory_iterator()) {
        log.error("Response-tail corpus directory is empty or unreadable: " + options.response_tail_dir->string());
        return 1;
      }
      const bool has_placeholder = has_response_tail_placeholder(options.command, options.response_tail_placeholder);
      if (!has_placeholder && !options.response_tail_env.has_value()) {
        log.error("Response-tail corpus requires either placeholder token in command (-p) or env mapping (-e)");
        return 1;
      }
    } else if (options.response_tail_env.has_value()) {
      log.error("-e requires -r <response_tail_dir>");
      return 1;
    }

    auto symcc = SymCC::make(symcc_dir, options.command, options.stdin_is_filename,
                             options.response_tail_placeholder, options.response_tail_env);
    // log.debug("SymCC config: use_stdin=" + std::string(symcc.use_standard_input ? "yes" : "no") +
    //           ", stdin_is_filename=" + std::string(symcc.stdin_is_filename ? "yes" : "no"));
    
    // 如果用户没指定 AFL target，默认使用和 SymCC 相同的命令
    std::vector<std::string> afl_target = options.afl_target;
    if (afl_target.empty()) {
      // 警告：fuzzer_stats 中的 target 可能与 SymCC 测试的 target 不同
      log.warn("No AFL target specified (-t), will use target from fuzzer_stats");
      log.warn("If afl-showmap times out, specify AFL-compiled target with -t <path>");
    } else {
      log.info("Using custom AFL target: " + afl_target[0]);
    }
    
    auto afl = AflConfig::load_from_fuzzer_output(fuzzer_dir, afl_target);
    afl.response_tail_placeholder = options.response_tail_placeholder;
    afl.response_tail_env = options.response_tail_env;
    log.info("AFL++ map size: " + std::to_string(afl.map_size));
    // log.debug("AFL showmap: " + afl.showmap_path.string());
    // log.debug("Target command: " + (afl.target_command.empty() ? "(empty)" : afl.target_command[0]));
    
    State state = init_state(symcc_dir);
    const auto machine_metrics_path = symcc_dir / "metrics.json";
    log.info("SymCC directory created: " + symcc_dir.string());
    state.stats.write_json(machine_metrics_path, "running");

    if (!options.response_tail_dir.has_value()) {
      sync_afl_queue_coverage(afl, symcc_dir, std::nullopt, state, log, options.fast_afl_bitmap);
    }

    std::unique_ptr<AflShowmapStream> showmap_stream;
    const bool want_stream_filter =
        !options.disable_stream_filter &&
        (options.stream_filter_outputs || options.batch_filter_outputs) &&
        !options.response_tail_dir.has_value();
    if (want_stream_filter) {
      if (AflShowmapStream::probe_support(afl)) {
        auto candidate_stream =
            std::make_unique<AflShowmapStream>(afl, options.edge_only_filter, 5000);
        std::string stream_err;
        if (candidate_stream->start(&stream_err)) {
          showmap_stream = std::move(candidate_stream);
          log.info("Persistent streaming afl-showmap -S candidate filter enabled");
        } else {
          state.stats.stream_filter_fallbacks += 1;
          log.warn("Failed to start persistent afl-showmap -S (" + stream_err +
                   "); falling back to batch/single-file filtering");
        }
      } else {
        if (options.stream_filter_outputs) {
          state.stats.stream_filter_fallbacks += 1;
        }
        log.info("afl-showmap -S streaming mode unavailable or incompatible; using batch/single-file filtering");
      }
    }

    SemanticFrontierManager frontier;

    if (const char* manifest_env = std::getenv("SYMCC_HIGH_VALUE_MANIFEST")) {
      std::string manifest_value = trim(manifest_env);
      if (!manifest_value.empty()) {
        frontier.text_manifest_path = std::filesystem::path(manifest_value);
        log.info("SYMCC_HIGH_VALUE_MANIFEST set: " + frontier.text_manifest_path->string());
      }
    }
    if (const char* semantic_env = std::getenv("SYMCC_SEMANTIC_FRONTIER_MANIFEST")) {
      std::string semantic_value = trim(semantic_env);
      if (!semantic_value.empty()) {
        frontier.json_manifest_path = std::filesystem::path(semantic_value);
        log.info("SYMCC_SEMANTIC_FRONTIER_MANIFEST set: " + frontier.json_manifest_path->string());
      }
    }
    frontier.reload_interval_sec = load_frontier_reload_sec(log);
    frontier.retry_limit = load_frontier_retry_limit(log);
    log.info("SYMCC_FRONTIER_RELOAD_SEC effective value: " +
             std::to_string(frontier.reload_interval_sec));
    log.info("SYMCC_FRONTIER_RETRY_LIMIT effective value: " +
             std::to_string(frontier.retry_limit));
    maybe_reload_frontier_manifest(frontier, log);

    OpportunisticSecondaryController opp_secondary(options.opportunistic_secondary_pid);
    if (opp_secondary.enabled()) {
      opp_secondary.pause_initial();
      log.info("Opportunistic Worker-2 core sharing enabled for companion PID=" +
               std::to_string(options.opportunistic_secondary_pid) +
               " (idle_resume_ms=" + std::to_string(options.idle_resume_ms) +
               ", min_active_ms=" + std::to_string(options.opportunistic_min_active_ms) + ")");
    }
    std::uint64_t idle_since_ms = 0;

    while (!gStopRequested) {
      maybe_reload_frontier_manifest(frontier, log);

      bool picked_high_value = false;
      std::uint64_t high_value_candidates = 0;
      int picked_semantic_tier = 0;
      const auto effective_seen =
          build_effective_seen_set(state, frontier.snapshot, frontier.retry_limit);
      auto next = afl.best_new_testcase(effective_seen,
                                        frontier.snapshot.tiers.empty() ? nullptr : &frontier.snapshot.tiers,
                                        &picked_high_value,
                                        &high_value_candidates,
                                        &picked_semantic_tier);
      state.stats.high_value_candidates += high_value_candidates;
      int current_input_depth = 0;
      bool from_symcc_expansion = false;
      if (next.has_value() && state.expand_throttled) {
        // Fresh AFL queue arrival resets expansion throttle so new frontiers can be expanded.
        state.expand_throttled = false;
        state.expand_recent_staged.clear();
      }
      if (!next.has_value() && options.expand_symcc_queue) {
        auto exp_cand = best_expandable_symcc_testcase(state.queue.path, effective_seen,
                                                       state.symcc_queue_depth,
                                                       options.max_expand_depth,
                                                       &current_input_depth);
        if (exp_cand.has_value()) {
          if (state.expand_throttled) {
            state.stats.expand_suppressed_count += 1;
          } else {
            next = std::move(exp_cand);
            from_symcc_expansion = true;
            state.stats.symcc_queue_expansions += 1;
            log.info("Expanding staged SymCC queue seed (depth=" +
                     std::to_string(current_input_depth) + "): " + next->string());
          }
        }
      }
      if (!next.has_value()) {
        const auto idle_now = now_ms();
        if (idle_since_ms == 0) {
          idle_since_ms = idle_now;
        }
        if (opp_secondary.enabled() && !opp_secondary.is_running() &&
            (idle_now - idle_since_ms) >= options.idle_resume_ms) {
          if (opp_secondary.resume(idle_now)) {
            log.info("SymCC idle >= " + std::to_string(options.idle_resume_ms) +
                     "ms: resumed companion AFL worker PID=" +
                     std::to_string(options.opportunistic_secondary_pid));
          }
        }
        // Poll frequently when opportunistic sharing is enabled so new AFL seeds preempt promptly.
        const int sleep_ticks = opp_secondary.enabled() ? 5 : 50;
        for (int s = 0; s < sleep_ticks && !gStopRequested; ++s) {
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
      } else {
        const auto canonical_path_key = canonicalize_testcase_path(*next);
        std::map<std::string, std::string> initial_env_overrides;
        bool count_initial_as_escalation = false;

        // Run size & DST1 eligibility pre-checks BEFORE pausing companion AFL so
        // rejected inputs never trigger wasted SIGSTOP/idle stalls.
        if (options.max_symcc_input_bytes > 0) {
          std::error_code sz_ec;
          const auto sz = std::filesystem::file_size(*next, sz_ec);
          if (!sz_ec && sz > options.max_symcc_input_bytes) {
            state.stats.oversized_skipped_inputs += 1;
            log.info("Skipped oversized SymCC seed (" + std::to_string(sz) + "B > " +
                     std::to_string(options.max_symcc_input_bytes) + "B): " + next->string());
            record_processed_testcase(state, *next, picked_semantic_tier, false);
            continue;
          }
        }
        if (options.require_poison_eligible) {
          const auto validation = validate_poison_eligible_file(*next);
          if (!validation.ok()) {
            state.stats.poison_ineligible_inputs += 1;
            log.warn("Rejected poison-ineligible AFL input " + next->string() +
                     ": " + geninput::DST1Mutator::validationErrorName(validation.Error));
            record_processed_testcase(state, *next, picked_semantic_tier, false);
            continue;
          }
        } else if (options.require_dst1_wire) {
          std::string wire_reason;
          if (!validate_dst1_wire_file(*next, &wire_reason)) {
            state.stats.dst1_wire_ineligible_inputs += 1;
            record_processed_testcase(state, *next, picked_semantic_tier, false);
            continue;
          }
          // Align pre-check with SelectiveInput under dst1_response_sections when runtime fallback is unset.
          const char* sel_mode_env = std::getenv("SYMCC_SELECTIVE_MODE");
          const char* fb_mode_env = std::getenv("SYMCC_SELECTIVE_FALLBACK_MODE");
          const bool sections_mode =
              (sel_mode_env != nullptr && std::string(sel_mode_env) == "dst1_response_sections");
          const bool runtime_fb_enabled = (fb_mode_env != nullptr && *fb_mode_env != '\0');
          if (sections_mode && !runtime_fb_enabled) {
            std::string sec_reason;
            const auto elig = check_dst1_response_sections_eligible(*next, &sec_reason);
            if (elig == Dst1SectionEligibility::MalformedQuestion ||
                elig == Dst1SectionEligibility::EmptySections) {
              state.stats.dst1_section_ineligible_inputs += 1;
              if (options.escalate_zero_gen_mode.has_value() &&
                  !options.escalate_zero_gen_mode->empty()) {
                log.info("Aligned DST1 pre-check (" + sec_reason + ") escalating directly to " +
                         *options.escalate_zero_gen_mode + " on " + next->string());
                initial_env_overrides["SYMCC_SELECTIVE_MODE"] = *options.escalate_zero_gen_mode;
                count_initial_as_escalation = true;
              } else {
                log.info("Aligned DST1 pre-check skipped guaranteed fail-closed input (" +
                         sec_reason + "): " + next->string());
                record_processed_testcase(state, *next, picked_semantic_tier, false);
                continue;
              }
            }
          }
        }

        // Coalesce bursty arrivals by honoring optional minimum companion active window.
        if (opp_secondary.is_running() && options.opportunistic_min_active_ms > 0) {
          const auto active_elapsed = opp_secondary.current_active_elapsed_ms(now_ms());
          if (active_elapsed < options.opportunistic_min_active_ms) {
            const auto wait_ms = std::min<std::uint64_t>(
                100, options.opportunistic_min_active_ms - active_elapsed);
            std::this_thread::sleep_for(std::chrono::milliseconds(wait_ms));
            continue;
          }
        }

        idle_since_ms = 0;
        if (opp_secondary.is_running()) {
          if (opp_secondary.pause(now_ms())) {
            log.info("New SymCC work ready: paused companion AFL worker PID=" +
                     std::to_string(options.opportunistic_secondary_pid));
          }
        }
        if (picked_high_value) {
          state.stats.high_value_processed += 1;
          log.info("Picked high-value request sample from " +
                   frontier_source_name(frontier.snapshot.source) + " (tier=" +
                   std::to_string(picked_semantic_tier) + "): " + next->string());
        }
        bool consumed_retry_budget = false;
        if (!from_symcc_expansion) {
          if (const auto it = state.processed_files.find(canonical_path_key);
              it != state.processed_files.end()) {
            const auto& metadata = it->second;
            consumed_retry_budget =
                should_allow_semantic_revisit(metadata, picked_semantic_tier, frontier.retry_limit);
            if (consumed_retry_budget) {
              log.info("Allowing semantic frontier revisit for request sample " + next->string() +
                       " after strict tier promotion (" +
                       std::to_string(metadata.highest_consumed_tier) + " -> " +
                       std::to_string(picked_semantic_tier) + ", retry " +
                       std::to_string(metadata.retry_count + 1) + "/" +
                       std::to_string(frontier.retry_limit) + ")");
            }
          }
        }
        SymCCInput symcc_input;
        symcc_input.request_sample = *next;
        symcc_input.response_tail_sample =
            pick_response_tail_sample(options.response_tail_dir, state.response_tail_pick_count);
        if (symcc_input.response_tail_sample.has_value()) {
          state.response_tail_pick_count += 1;
        }
        const auto staged_in_run = test_input(
            symcc_input, symcc, afl, state, log, picked_high_value,
            picked_semantic_tier, consumed_retry_budget,
            options.require_poison_eligible, options.foreign_sync_only,
            options.fast_afl_bitmap, options.batch_filter_outputs,
            current_input_depth, options.edge_only_filter,
            &showmap_stream, options.escalate_zero_gen_mode,
            initial_env_overrides, count_initial_as_escalation);
        if (from_symcc_expansion && options.min_expand_yield > 0.0) {
          state.expand_recent_staged.push_back(staged_in_run);
          while (state.expand_recent_staged.size() > options.expand_yield_window) {
            state.expand_recent_staged.pop_front();
          }
          const std::size_t warmup = std::min<std::size_t>(options.expand_yield_window, 8);
          if (state.expand_recent_staged.size() >= warmup) {
            std::uint64_t sum_staged = 0;
            for (const auto v : state.expand_recent_staged) sum_staged += v;
            const double yield = static_cast<double>(sum_staged) /
                                 static_cast<double>(state.expand_recent_staged.size());
            if (yield < options.min_expand_yield) {
              state.expand_throttled = true;
              log.info("Throttling --expand-symcc-queue: sliding-window staged yield " +
                       std::to_string(yield) + " < " + std::to_string(options.min_expand_yield) +
                       " over " + std::to_string(state.expand_recent_staged.size()) + " expansions");
            }
          }
        }
      }

      const auto now = now_ms();
      if ((now - state.last_stats_ms) > kStatsIntervalSec * 1000ULL) {
        state.stats.opportunistic_afl_active_ms = opp_secondary.total_active_ms();
        state.stats.opportunistic_resume_count = opp_secondary.resume_count();
        state.stats.opportunistic_pause_count = opp_secondary.pause_count();
        state.stats.log(state.stats_file);
        state.stats_file.flush();
        state.stats.write_json(machine_metrics_path, "running");
        state.last_stats_ms = now;
        
        // 控制台输出简要统计
        log.info("Stats: ok=" + std::to_string(state.stats.ok_count) +
                 " fail=" + std::to_string(state.stats.fail_count) +
                 " high_value_processed=" + std::to_string(state.stats.high_value_processed) +
                 " high_value_new_coverage=" + std::to_string(state.stats.high_value_new_coverage) +
                 " high_value_new_interesting=" + std::to_string(state.stats.high_value_new_interesting) +
                  " processed=" + std::to_string(state.processed_files.size()));
      }
    }
    opp_secondary.finalize_for_shutdown(now_ms());
    state.stats.opportunistic_afl_active_ms = opp_secondary.total_active_ms();
    state.stats.opportunistic_resume_count = opp_secondary.resume_count();
    state.stats.opportunistic_pause_count = opp_secondary.pause_count();
    state.stats.log(state.stats_file);
    state.stats_file.flush();
    state.stats.write_json(machine_metrics_path, "stopped");
    log.info("Stopped cleanly and wrote machine-readable helper metrics.");
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Fatal: " << e.what() << "\n";
    return 1;
  }
}
