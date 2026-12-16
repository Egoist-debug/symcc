# Design

## Context

See [proposal.md](proposal.md) for the full empirical diagnosis from the 57 archived Release runs (`exp-rq1-rq2-6h-20261213` and `exp-rq3-partial-3h-20261214`) against `HEAD` (`8a45580`).

Key constraints that govern this design:
1. **Zero Python in production scripts and tooling** (`openspec/specs/python-removal-and-script-migration/spec.md`): All new aggregation, RQ4 attribution, offline replay, and backfill tooling must be implemented in C++17 (`dnslabctl`, `symcc_fuzzing_helper`, `gen_input`, `runtime`), Bash, `jq`, and standard POSIX/LLVM tools.
2. **Backward compatibility with existing regression suites**: Existing tests (`test_equal_wall_accounting.sh`, `test_equal_wall_run_manifest.sh`, `test_afl_dst1_custom_callbacks.sh`, `test_runtime_selective_symbolization.sh`, `test_symcc_foreign_sync_only.sh`, `test_unbound_mutator_fidelity.sh`, and `dnslab_core` unit tests) must keep passing without silent weakening.
3. **Provenance separation**: Prior GitHub Release archives remain immutable; updated run manifests include the new switches/profiles so `--reuse-completed` never mixes pre-optimization and post-optimization runs.
4. **Multi-architecture support**: The codebase runs on both `x86_64` (GCP campaign servers) and `aarch64`/`arm64` (local dev/verification hosts). Note that `build/linux/<arch>/release` must be resolved dynamically rather than assuming `x86_64`.

## Goals / Non-Goals

**Goals:**
- Fix all P0 campaign/aggregation/accounting defects so every metric (`worker_cpu_sec`, `solver_time_sec`, `sampling_cpu_sec`, `statistical_tests.json`) is accurate and complete.
- Eliminate the 71%–88% Worker-2 idle time and 43% candidate-filtering CPU waste in hybrid arms while strictly preserving the 2-core equal-wall budget.
- Remove Unbound's 5–7 exec/s bottleneck and 90-second SymCC hard-timeout losses, reduce BIND9's cross-iteration nondeterminism, add persistent mode to RQ3 harnesses, and make `afl_dst1_mutator` a strong, fair structured greybox baseline.
- Close selective symbolization blind spots (33.9%–35.6% zero-gen executions and frozen critical header fields) via aligned pre-checks and opt-in adaptive escalation.
- Provide native C++ `dnslabctl` tooling to immediately re-analyze archived Release data (complete Selective comparisons + solver-time backfill + RQ4 source attribution).

**Non-Goals:**
- Rewriting or mutating archived GitHub Release tarballs (all backfill/re-aggregation operates into new output directories).
- Solving the Clang 21 AArch64 LLVM `InstCombinePass` crash in Unbound's `services/mesh.c` (tracked separately as an upstream compiler issue; Unbound remains an x86_64 RQ2 target and `-O0` diagnostic fallback on ARM64).
- Executing new 24-hour multi-core server campaigns inside this implementation change (verification uses unit tests, shell regressions, and bounded local smoke benchmarks).

## Decisions

### 1. Accurate Process-Tree CPU Accounting (`cgroup v2` + `/proc` fallback)
- **Decision**: Add `scripts/lib/experiment_cpu_accounting.sh` providing two backends:
  1. **Primary (`cgroup_v2`)**: If the runner has delegated cgroup v2 access (via writable `/sys/fs/cgroup` subtree or `systemd-run --user --scope` with `CPUAccounting=yes`), launch each worker inside its own leaf cgroup and read `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_throttled`, `throttled_usec`) directly.
  2. **Fallback (`proc_tree_rusage`)**: When unprivileged environments lack cgroup delegation, sample cumulative CPU ticks (`/proc/<pid>/stat` fields 14–17: `utime + stime + cutime + cstime`) across the entire descendant process tree of each worker immediately before sending `SIGTERM` (and periodically in the monitor loop, tracking the high-water mark per live PID plus reaped children via `/usr/bin/time`), taking `max(time_rusage, proc_tree_total)`.
- **Rationale**: Pure `/usr/bin/time` loses persistent AFL++ children that are killed without parent `wait()` (causing 333 s vs 21,600 s distortion on BIND9). A dual-tier design works cleanly both on dedicated servers (cgroup v2) and unprivileged dev/CI containers (`/proc` fallback).
- **Alternatives considered**: Requiring root/sudo for cgroup v2 (rejected: breaks unprivileged tests and container runs); relying only on AFL's `fuzzer_stats` (rejected: does not exist for SymCC helper or third-party tools).

### 2. Interruption-Tolerant `solver_time_sec` Reporting
- **Decision**: Keep `symcc_fuzzing_helper`'s `interrupted_executions` and `interrupted_time_ms` counters in `metrics.json`, but update `run_equal_wall_benchmark.sh` so that whenever `status == "stopped"`, `solver_time_observations > 0`, and `solver_time_us` is numeric:
  - If `interrupted_executions == 0`: `metric_status.solver_time = "complete"`.
  - If `interrupted_executions > 0`: `metric_status.solver_time = "completed_only_tail_interrupted"`, while still exporting numeric `metrics.solver_time_sec = solver_time_us / 1e6` alongside `metrics.interrupted_wall_sec = interrupted_time_ms / 1e3`.
- **Rationale**: In 6 h/24 h campaigns on busy targets, wall-budget `SIGTERM` almost always arrives mid-execution. Discarding 1,400 completed solver measurements because of 1 cleanly terminated tail execution destroys RQ2 efficiency analysis.

### 3. Non-Intrusive Offline Timeseries Replay (`--timeseries-mode offline|online`)
- **Decision**: Default `--timeseries-mode` to `offline`. During `[0, WALL_SEC]`, each `--sample-interval-sec` tick records a lightweight snapshot directory containing hardlinks (or filename manifest) of `master/queue` and `secondary/queue` (~1 ms, zero `afl-showmap` invocations). After workers exit, the runner scores snapshots offline:
  - When real `afl-showmap` supports per-file output (`-i <corpus_dir> -o <out_dir>` without `-C`), run 3 passes over the union of all unique queue files across all snapshots (only 3 passes total instead of `3 × N_snapshots`, ~24× faster!), compute each file's 3-run stable edge set, and reconstruct each snapshot's exact edge count via prefix union.
  - When running against stub/mock `afl-showmap` (e.g., `test_equal_wall_accounting.sh`) or if per-file mode fails, fall back cleanly to 3-pass `afl-showmap -C` per snapshot offline.
  - Keep `sampling_cpu_sec` measuring snapshot+timeseries replay CPU and `evaluation_cpu_sec` measuring final corpus scoring CPU so `total_measured_cpu_sec == worker_cpu_sec + sampling_cpu_sec + evaluation_cpu_sec` stays invariant.
- **Alternatives considered**: Relying only on AFL's `plot_data` `edges_found` (rejected: not 3-run denoised and incompatible across BIND9/Unbound/third-party arms).

### 4. Unbounded Multi-Slot Campaign Scheduling & Complete `selective_symcc_afl` Comparisons
- **Decision**:
  - Define `LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"` in `scripts/run_server_24h_campaigns.sh`.
  - Replace `paired_slot=$(((rep - 1) % PARALLEL_SLOTS))` with dynamic idle-slot allocation (`wait_for_any_slot`) across `0..PARALLEL_SLOTS-1`, while preserving deterministic `(target, rep)` seed pairing (`seed = 1337 + rep * 101`) and recording each run's `cpu_set` in `run_manifest.json`.
  - In `dnslab_core/src/aggregation.cpp`, emit all pairwise comparisons for both `"selective_symcc_afl"` and legacy `"selective_symcc"` against every peer arm on the same target.
  - Separate `MASTER_AFL_BIN`/`MASTER_AFL_LD` from `SECONDARY_AFL_BIN`/`SECONDARY_AFL_LD` in `run_equal_wall_benchmark.sh` so BIND9 `afl_cmplog` secondary runs plain `AFL_BIN`.
  - Add a shared `scripts/lib/experiment_paths.sh` helper resolving `build/linux/<arch>/release` from `uname -m` (mapping `aarch64` → `arm64`, `x86_64` → `x86_64`, honoring existing symlink if present).

### 5. Streaming `afl-showmap -S` Candidate Filter Proxy in `symcc_fuzzing_helper`
- **Decision**: Implement a persistent `AflShowmapStream` class in `util/symcc_fuzzing_cpp/` communicating over pipes with `afl-showmap -S -q [-e] -t 5000 -m none -- <target_cmd>`:
  - Protocol (verified from `afl-showmap++5.03c -h`): write `[uint32_t len][bytes]`, read `[uint16_t status][uint32_t num_edges][(uint32_t edge, uint8_t hitcount) * num_edges][uint32_t stdout_len][stdout][uint32_t stderr_len][stderr]`.
  - Decode `status & 0x03`: `0 = ok`, `1 = timeout/hang`, `2 = crash`.
  - On pipe EOF or child exit, restart the proxy once; if startup fails or `afl-showmap` lacks `-S` (e.g., stub binaries in shell tests), fall back cleanly to `filter_batch_outputs` (`afl-showmap -C`).
  - Note: For targets with `@@` file-input mode or `response_tail_sample`, fall back to `filter_batch_outputs` because `-S` feeds test cases via stdin/forkserver.
- **Rationale**: Eliminates $O(k \log N)$ batch restarts and nondeterministic bisection storms on BIND9 (saving ~7,400 CPU-s per 6 h run).

### 6. Opportunistic Worker-2 Core Sharing (`SIGSTOP`/`SIGCONT` Companion AFL)
- **Decision**: Add opt-in `--opportunistic-secondary-pid <pid>` (and `--idle-resume-ms <ms>`, default `5000`) to `symcc_fuzzing_helper`, controlled by `--opportunistic-worker2` / `producer_profile` in `run_equal_wall_benchmark.sh`:
  - In `run_equal_wall_benchmark.sh`, when enabled for a hybrid arm, launch a companion `afl-fuzz -S symcc_idle_afl` bound to the same 2-core `CPU_SET` (different BIND9 port pair when `TARGET=bind9`), immediately send `SIGSTOP` to its process group (`-pgid`), and pass its PGID/PID to `symcc_fuzzing_helper`.
  - When `symcc_fuzzing_helper` finds no eligible AFL or expandable SymCC testcase for `idle_resume_ms`, it sends `SIGCONT` to `-pgid` and sleeps in short 500 ms polls checking for new AFL queue entries.
  - The instant a new eligible seed appears (or before running any SymCC execution), `symcc_fuzzing_helper` sends `SIGSTOP` to `-pgid` before spawning SymCC, ensuring at most 2 workers (Master + either SymCC or Companion Secondary) execute simultaneously.
  - On helper exit (`SIGTERM`/`SIGINT`), the helper leaves the companion stopped or hands off to `run_equal_wall_benchmark.sh` cleanup, which sends `SIGCONT` followed immediately by `SIGTERM` so the companion flushes `fuzzer_stats`/queue and exits cleanly without hanging.
- **Rationale**: Directly eliminates the 71%–88% Worker-2 idle paradox while maintaining strict 2-core equal-wall parity. Recorded in `run_manifest.json` (`producer_switches.opportunistic_worker2`) so it can be cleanly ablated against pure SymCC Worker-2.

### 7. QSYM Process-Level Budget, Context Switch, and Adaptive Selective Escalation
- **Decision**:
  - **Runtime (`runtime/include/Config.h`, `runtime/src/Config.cpp`, `runtime/src/backends/qsym/Runtime.cpp`)**:
    - Parse `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` into `g_config.maxTotalSolverTimeMs`. In `EnhancedQsymSolver::pushPathConstraint`, check `solving_time_ >= (*g_config.maxTotalSolverTimeMs * 1000ULL)`; once exceeded, return immediately without calling `addJcc`.
    - Parse `SYMCC_QSYM_CONTEXT_SENSITIVE` (`0`/`1`, default `1`) and check it in `AflTraceMap::isInterestingContext` (`runtime/src/backends/qsym/qsym/qsym/pintool/afl_trace_map.cpp`).
    - In `Solver::saveValues` (`solver.cpp`), hash concrete `values` with FNV-1a 64-bit against an in-process `std::unordered_set<uint64_t>` (plus size) to skip byte-identical outputs before disk I/O, and replace the byte-by-byte loop with a single `of.write(reinterpret_cast<const char*>(values.data()), values.size())`.
  - **Adaptive Selective Escalation (`SelectiveInput.cpp` + `symcc_fuzzing_helper`)**:
    - Parse opt-in `SYMCC_SELECTIVE_FALLBACK_MODE` (supporting `dst1_response_full`). When `selectiveMode == Dst1ResponseSections` and `advanceStreamingDst1` hits `malformed_dns_question` or finishes with empty `dst1Intervals_` on a wire-valid DST1 framing, escalate cleanly to `Dst1ResponseFull` (still freezing DST1 header + client/post-check queries) instead of failing closed. When unset, strict fail-closed behavior is untouched.
    - In `symcc_fuzzing_helper`, align `validate_dst1_wire_file` (or add section-parse check when `--require-dst1-wire` runs without fallback) and add `--escalate-zero-gen-mode <mode>` to retry 0-candidate seeds once with the escalated mode.
    - Add an opt-in selective config profile or multi-range support in `benchmarks.lock.json` (e.g., `libpcap`: `20:24,40:` covering linktype + packet payload; `libpng`: `24:29,33:` covering IHDR bit-depth/color/compression/filter/interlace + post-IHDR chunks), validated by `run_smoke_pregate.sh` (ensuring magic/framing bytes remain 100% invariant).

### 8. Benchmark Harness Persistent Mode & Non-Destructive `afl_dst1_mutator`
- **Decision**:
  - **Unbound (`experiments/benchmarks/patches/unbound/0001-unbound-1.24.2-fuzzme-harness.patch`)**:
    - Remove dead `materialize_transcript_responses` / `cleanup_transcript_responses` `/tmp` I/O when `memory_responses` is populated.
    - In `unbound-fuzzme.c`, guard an AFL persistent loop with `#ifdef __AFL_FUZZ_TESTCASE_LEN` (`__AFL_FUZZ_INIT(); while (__AFL_LOOP(1000)) { ... }`), keep the loopback mutator server thread alive across loop iterations (updating memory responses under mutex per iteration), configure small cache sizes (`msg-cache-size: 64k`, `rrset-cache-size: 64k`), and bound Unbound retry/timeout options (`infra-host-ttl: 1`, `outbound-msg-retry: 1`, `jostle-timeout: 50`, `unknown-server-time-limit: 100`).
    - Regenerate patch SHA-256 in `benchmarks.lock.json`.
  - **RQ3 (`stdin_driver_main.c`, `libpcap_fuzz.c`)**:
    - Wrap execution in `#ifdef __AFL_FUZZ_TESTCASE_LEN` with `__AFL_FUZZ_INIT()` and `while (__AFL_LOOP(10000))` (using `fmemopen((void*)buf, len, "rb")` in `libpcap_fuzz.c` passed to `pcap_fopen_offline`). Single-shot `stdin`/`argv[1]` paths remain identical for SymCC and CLI usage.
  - **BIND9 (`0001-bind9-v9.20.22-afl-symcc-cache-harness.patch`)**:
    - Flush view cache between persistent iterations (via `dns_view_flushcache` / `dns_cache_flush`) in `request_injector_thread` and cap `persistent_loop_limit` (e.g., 500–1000) to prevent unbounded state accumulation. Expose optional `AFL_LLVM_ALLOWLIST` in `build_structured_benchmarks.sh` scoped to `lib/dns`, `lib/ns`, `bin/named` (excluding noisy `lib/isc` timer/lock internals) as a documented build switch.
  - **`afl_dst1_mutator` (`gen_input/src/afl_dst1_mutator.cpp`, `DST1Mutator.cpp`)**:
    - Introduce `DST1_POST_PROCESS_MODE` env var (`strict` [default, preserves `test_afl_dst1_custom_callbacks.sh`], `wire` [accepts wire-valid DST1 + repairs length fields without rejecting non-poison-eligible responses], `passthrough` [returns input unchanged if non-poison-eligible so AFL++ native havoc/splice survives]). Set `DST1_POST_PROCESS_MODE=passthrough` in `run_equal_wall_benchmark.sh` for the `afl_dst1_mutator` arm.
    - Add rich mutation families to `DST1Mutator`: append/duplicate RR across Answer/Authority/Additional, mutate RR type/class/TTL/RDATA bytes, inject valid/boundary DNS compression pointers (`0xC0..`), and add/clone response entries.

### 9. Native C++ `dnslabctl` RQ4 Attribution & Backfill Subcommands
- **Decision**: Add two subcommands to `dnslabctl`:
  - `dnslabctl backfill-helper-metrics --run-dir <dir> [--output <json>]`: parses final block of `symcc_sync/stats` + `helper.log` generated/staged counts and emits a validated sidecar JSON matching `metrics.json` schema.
  - `dnslabctl rq4-attribute --edges <file> --corpus-dir <dir> --afl-bin <bin> [--cov-bin <llvm_cov_bin>] --output-dir <dir>`: runs `afl-showmap` per-file trace (or `-S`) to map each exclusive edge ID to its smallest triggering corpus file, computes a greedy minimal set-cover of triggering inputs, runs optional `llvm-cov` (`LLVM_PROFILE_FILE` + `llvm-profdata` + `llvm-cov export`) to extract covered functions/source lines, and writes `rq4_dossier.json` and `rq4_dossier.tsv`.

## Risks / Trade-offs

- **[Risk] Changing harnesses/patches/mutator invalidates comparability with old Release runs** → **Mitigation**: `run_manifest.json` fingerprints already hash `benchmarks.lock.json`, target binaries, helper binary, mutator `.so`, and runner scripts, so `--reuse-completed` isolates prior runs automatically. All optimizations are grouped into clean P0/P1/P2 milestones so P0 tooling can first re-analyze existing Release data before new campaigns run.
- **[Risk] Opportunistic Worker-2 (`SIGSTOP`/`SIGCONT`) could cause subtle AFL sync races or orphaned stopped processes on crash** → **Mitigation**: Track companion PGID in both helper and runner; runner `EXIT` trap always sends `SIGCONT` then `SIGTERM` (and `SIGKILL` after grace period) to the companion PGID; helper never pauses companion during `AFL_FINAL_SYNC` shutdown; add a dedicated shell integration test verifying pause/resume and clean exit.
- **[Risk] `afl-showmap -S` streaming mode may behave differently on multi-threaded BIND9 `named` persistent daemon** → **Mitigation**: Validate `-S` end-to-end on both single-process targets (`libpcap`, `c-ares`, `unbound`) and `bind9`; automatically detect non-zero exit/timeout on probe and fall back to `-C` batch mode for any target whose CLI requires non-stdin flags or fails streaming handshake.
- **[Risk] QSYM `runtime/src/backends/qsym/qsym` is a git submodule** → **Mitigation**: Check submodule cleanliness/tracking before editing `solver.cpp`/`afl_trace_map.cpp`; prefer placing process-level solver budget and wrapper hooks in `runtime/src/backends/qsym/Runtime.cpp` (parent repo) where possible, and only patch the QSYM submodule if cleanly tracked or via CMake/xmake overlay/fork commit.
- **[Risk] Multi-range RQ3 selective configs (`libpcap` `20:24,40:`, `libpng` `24:29,33:`) might increase candidate header invalidity** → **Mitigation**: Keep `magic` (`0:4` for pcap, `0:8` for png) and framing length/CRC bytes strictly concrete; verify 100% framing-byte preservation in `run_smoke_pregate.sh` and support A/B comparison against original single-tail ranges (`40:`, `33:`).
- **[Risk] BIND9 cache flush inside persistent loop could trigger lock assertions in `named`** → **Mitigation**: Invoke cache flush on the `isc_loop` thread / safe server context or cap `persistent_loop_limit` cleanly; validate via `test_named_afl_persistent_driver.sh` and `test_bind9_selective_symbolic_closure.sh`.
