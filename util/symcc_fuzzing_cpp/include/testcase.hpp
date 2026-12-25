#pragma once

#include <filesystem>
#include <optional>
#include <string>

namespace symcc_fuzzing {

std::string canonicalize_testcase_path(
    const std::filesystem::path& p,
    const std::optional<std::filesystem::path>& base_dir = std::nullopt);

struct TestcaseDir {
  std::filesystem::path path;
  std::uint64_t next_id = 0;

  static TestcaseDir create(const std::filesystem::path& p);
};

// Copy testcase into target_dir using name derived from parent.
std::filesystem::path copy_testcase(const std::filesystem::path& testcase,
                                    TestcaseDir& target_dir,
                                    const std::filesystem::path& parent);

// Score function: higher is better.
struct TestcaseScore {
  int semantic_tier = 0;
  bool not_foreign_sync = true;   // Fresh native AFL seeds outrank sync:foreign* re-imports
  bool compact_size = true;       // Inputs <= 4096 B outrank oversized blobs
  bool new_coverage = false;
  bool preferred_compact = true;  // Compact <= 1024 B seeds solve faster on complex parsers/resolvers
  bool derived_from_seed = false;
  long long neg_file_size = -(1LL << 62);
  std::string base_name;

  // Lexicographical comparison.
  bool operator<(const TestcaseScore& o) const {
    if (semantic_tier != o.semantic_tier) return semantic_tier < o.semantic_tier;
    if (not_foreign_sync != o.not_foreign_sync) return not_foreign_sync < o.not_foreign_sync;
    if (compact_size != o.compact_size) return compact_size < o.compact_size;
    if (new_coverage != o.new_coverage) return new_coverage < o.new_coverage;
    if (preferred_compact != o.preferred_compact) return preferred_compact < o.preferred_compact;
    if (derived_from_seed != o.derived_from_seed) return derived_from_seed < o.derived_from_seed;
    if (neg_file_size != o.neg_file_size) return neg_file_size < o.neg_file_size;
    return base_name < o.base_name;
  }
  bool operator>(const TestcaseScore& o) const { return o < *this; }
};

TestcaseScore score_testcase(const std::filesystem::path& p, int semantic_tier = 0);

}  // namespace symcc_fuzzing
