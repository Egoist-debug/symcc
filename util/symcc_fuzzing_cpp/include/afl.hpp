#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/types.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace symcc_fuzzing {

struct AflShowmapResult {
  enum class Kind {
    Success,
    Hang,
    Crash,
  };

  Kind kind;
  std::optional<std::vector<std::uint8_t>> bitmap;
};

class AflMap {
 public:
  AflMap() = default;

  bool empty() const { return !data_.has_value(); }
  std::size_t size() const { return data_ ? data_->size() : 0; }

  // Merge another map into this map. Returns true if the merge produced
  // new information (as defined by AFL++ hitcount bucketing).
  bool merge(const std::vector<std::uint8_t>& other);

  // Merge an already hitcount-bucketed bitmap (e.g., inverted AFL++ fuzz_bitmap).
  bool merge_normalized(const std::vector<std::uint8_t>& normalized);

  // Non-mutating check whether a raw bitmap contains any new bucket bits.
  bool has_new_bits(const std::vector<std::uint8_t>& other_raw) const;

  // Non-mutating check whether a raw bitmap hits any previously-unseen edge (0 -> non-zero).
  bool has_new_edges(const std::vector<std::uint8_t>& other_raw) const;

  // Merge raw bitmap, returning true only if at least one previously-unseen edge was hit.
  bool merge_edges_only(const std::vector<std::uint8_t>& other_raw);

  // Sparse edge-list checks/merges used by persistent afl-showmap -S streaming proxy.
  bool has_new_sparse(const std::vector<std::pair<std::uint32_t, std::uint8_t>>& edges,
                      bool edge_only) const;
  bool merge_sparse(const std::vector<std::pair<std::uint32_t, std::uint8_t>>& edges,
                    bool edge_only,
                    std::size_t min_map_size = 65536);

  const std::optional<std::vector<std::uint8_t>>& data() const { return data_; }

 private:
  // Normalize AFL/AFL++ raw hitcounts into buckets, as AFL++ does for
  // "new bits" detection.
  static std::uint8_t classify_hitcount(std::uint8_t v);
  static void normalize_in_place(std::vector<std::uint8_t>& v);

  std::optional<std::vector<std::uint8_t>> data_;
};

struct AflConfig {
  std::filesystem::path showmap_path;
  std::vector<std::string> target_command;  // target program and args (without "--")
  bool use_standard_input = false;
  bool use_qemu_mode = false;
  std::filesystem::path queue_dir;
  std::filesystem::path fuzzer_output_dir;  // AFL output directory for this fuzzer
  std::string response_tail_placeholder = "@@RESP_TAIL@@";
  std::optional<std::string> response_tail_env;

  // AFL++ map size handling.
  std::size_t map_size = 65536;

  static AflConfig load_from_fuzzer_output(const std::filesystem::path& fuzzer_output_dir,
                                           const std::vector<std::string>& custom_target = {});
  std::vector<std::filesystem::path> queue_testcases() const;
  std::optional<std::filesystem::path> best_new_testcase(
      const std::unordered_set<std::string>& seen,
      const std::unordered_map<std::string, int>* semantic_frontier = nullptr,
      bool* picked_high_value = nullptr,
      std::uint64_t* high_value_candidates = nullptr,
      int* picked_semantic_tier = nullptr) const;

  AflShowmapResult run_showmap(const std::filesystem::path& bitmap_out,
                              const std::filesystem::path& testcase,
                              const std::optional<std::filesystem::path>& response_tail_sample =
                                  std::nullopt) const;

  // Read AFL++ live fuzz_bitmap (virgin_bits) and invert into normalized seen-bits mask.
  std::optional<std::vector<std::uint8_t>> read_afl_fuzz_bitmap() const;

  // Batch afl-showmap -C over a directory of testcases (parses edge:count text map).
  AflShowmapResult run_showmap_batch(const std::filesystem::path& text_map_out,
                                     const std::filesystem::path& corpus_dir,
                                     bool edge_only = false) const;
  
  // 将新测试用例复制到 AFL 队列中，让 AFL 也能使用；失败时返回 false 并填充 error_out
  bool copy_to_afl_queue(const std::filesystem::path& testcase,
                         const std::string& src_id,
                         std::string* error_out = nullptr) const;
};

struct AflShowmapStreamResult {
  AflShowmapResult::Kind kind = AflShowmapResult::Kind::Hang;
  std::vector<std::pair<std::uint32_t, std::uint8_t>> edges;
  bool stream_healthy = false;
};

class AflShowmapStream {
 public:
  AflShowmapStream(const AflConfig& config, bool edge_only, int timeout_ms = 5000);
  ~AflShowmapStream();

  AflShowmapStream(const AflShowmapStream&) = delete;
  AflShowmapStream& operator=(const AflShowmapStream&) = delete;

  static bool probe_support(const AflConfig& config);

  bool start(std::string* error_out = nullptr);
  void stop();
  bool is_running() const { return child_pid_ > 0 && write_fd_ >= 0 && read_fd_ >= 0; }

  AflShowmapStreamResult evaluate_bytes(const std::vector<std::uint8_t>& payload);
  AflShowmapStreamResult evaluate_file(const std::filesystem::path& path);

 private:
  const AflConfig& config_;
  bool edge_only_ = false;
  int timeout_ms_ = 5000;
  pid_t child_pid_ = -1;
  int write_fd_ = -1;
  int read_fd_ = -1;
};

}  // namespace symcc_fuzzing
