# Proposal

## Why

Analysis of the 57 completed runs across the two GitHub pre-releases (`exp-rq1-rq2-6h-20261213` and `exp-rq3-partial-3h-20261214`) against the current `HEAD` (`8a45580`) reveals that the remaining coverage, efficiency, and statistical gaps in the Selective DSE experiments stem primarily from concrete engineering defects and bottlenecks in the experimental stack rather than fundamental method limitations:

- **Measurement and orchestration defects**: `scripts/run_server_24h_campaigns.sh` references an undefined `LOCK_FILE` under `set -u`; `dnslab_core/src/aggregation.cpp` looks up legacy `"selective_symcc"` instead of `"selective_symcc_afl"`, omitting all Selective-vs-Full/CmpLog/Mutator statistical tests; `/usr/bin/time` misses 90%–98% of AFL++ persistent child CPU time (e.g., 333 s recorded over 6 h on BIND9 vs. 17,104 s on Worker 2); `run_equal_wall_benchmark.sh` discards complete cumulative `solver_time_sec` as `null` whenever normal wall-budget SIGTERM interrupts the final execution; online 3-pass `afl-showmap` sampling steals up to ~6 min per sample on Unbound inside the 2-core fuzzing budget; and `paired_slot` caps server concurrency at `REPEATS` slots.
- **Hybrid producer idle and filtering waste**: Worker 2 sits idle for 71%–88% of wall time (BIND9 Selective: 6,162 s / 21,606 s; c-ares: ~1,300 s / 10,800 s; libpcap: 1,473 s / 10,800 s), turning 2-core hybrid runs into ~1.15-core fuzzing; meanwhile, recursive `afl-showmap -C` bisection consumes 43% (7,408 CPU-s) of BIND9 Full Worker 2 CPU filtering 166,611 mostly redundant candidates, and Unbound suffers 51–52 ninety-second hard timeouts per 6 h run (~77 min wasted) due to missing process-level solver budgets.
- **Static selective blind spots**: 33.9%–35.6% of BIND9/Unbound Selective SymCC executions produce zero candidates because `validate_dst1_wire_file` admits malformed-question responses that `SelectiveInput` immediately fails closed, and freezing all 12 DNS response header bytes prevents flipping response-header branches (contributing to Full reaching 159 / 46 exclusive edges missed by Selective on BIND9 / Unbound).
- **Benchmark harness and mutator distortions**: Unbound runs at only 5–7 exec/s (no `__AFL_LOOP`, redundant `/tmp` writes despite in-memory responses, unbounded retries); BIND9 AFL stability is only 7.6%–35.9%; RQ3 harnesses lack `__AFL_LOOP` (47%–63% kernel `sys` overhead); and `afl_dst1_mutator` trails `afl_pp` by 1,047 edges on BIND9 because `afl_custom_post_process` discards all non-`poison_eligible` AFL havoc/splice mutations while offering only 5 shallow mutation operators.

Addressing these issues in a single structured OpenSpec change ensures all future multi-core campaigns (RQ1–RQ4) are fast, methodologically sound, and free of avoidable engineering confounds while preserving strict provenance separation from prior Release archives.

## What Changes

### P0 — Experimental Integrity, Accounting, and Orchestration
- Fix unbound `LOCK_FILE` in `scripts/run_server_24h_campaigns.sh`, remove the `REPEATS` concurrency ceiling in slot scheduling, add `--include-producer-ablation` pass-through in `scripts/run_campaigns.sh`, auto-detect architecture release directories (`x86_64`/`arm64`), and decouple BIND9 secondary AFL worker from the CmpLog binary.
- Fix `dnslab_core/src/aggregation.cpp` to emit pairwise Mann–Whitney U, Vargha–Delaney $\hat{A}_{12}$, and paired sign-flip randomization tests for `selective_symcc_afl` against every peer arm (`full_symcc_afl`, `afl_cmplog`, `afl_dst1_mutator`, `afl_pp`, and third-party baselines).
- Replace `/usr/bin/time`-only worker CPU accounting with cgroup v2 `cpu.stat` (when available) and `/proc` process-tree accounting fallback so persistent AFL++ children are fully measured.
- Preserve completed cumulative `solver_time_sec` separately from shutdown-interrupted tail wall time when `WALL_SEC` SIGTERM terminates an in-flight SymCC execution.
- Switch periodic timeseries scoring from intrusive online 3-pass `afl-showmap` runs to lightweight in-run snapshots with offline per-file trace replay and timestamped prefix union (zero fuzzing-window CPU interference), while keeping backward-compatible accounting fields.
- Upgrade `scripts/run_rq1_solver_timeout_sensitivity.sh` to support multi-seed paired blocks and batched candidate deduplication/validation (eliminating per-candidate process forks).
- Add native C++ `dnslabctl` subcommands (zero Python, per `python-removal-and-script-migration`) for RQ4 exclusive-edge-to-source attribution (`llvm-cov` + minimal triggering inputs + DNS semantic phase bucketing) and offline Release metric backfill from raw `symcc_sync/stats`.

### P1 — Hybrid Producer Efficiency and Adaptive Selective Symbolization
- Replace `filter_batch_outputs` recursive `afl-showmap -C` bisection in `util/symcc_fuzzing_cpp/` with a persistent streaming `afl-showmap -S` proxy (with automatic fallback for older/mock `afl-showmap` binaries).
- Add opportunistic Worker-2 core sharing inside the fixed 2-CPU allocation: pause/resume a secondary AFL++ worker via `SIGSTOP`/`SIGCONT` so Worker 2 runs greybox mutations whenever SymCC has no eligible queued inputs, yielding immediately on new frontier seeds.
- Add QSYM runtime process-level solver time budget (`SYMCC_MAX_TOTAL_SOLVER_TIME_MS`), configurable context-sensitivity switch (`SYMCC_QSYM_CONTEXT_SENSITIVE`), and in-memory output deduplication with buffered writes in `Solver::saveValues`.
- Gate `--expand-symcc-queue` by sliding-window staged yield and improve `score_testcase` to deprioritize foreign-sync near-duplicates and oversized inputs.
- Align `symcc_fuzzing_helper` DST1 pre-filtering with `SelectiveInput`'s response-question parser and add opt-in adaptive selective escalation (escalating zero-constraint/malformed-question DST1 seeds from `dst1_response_sections` to `dst1_response_full`, plus multi-range configuration support for RQ3 targets such as `libpcap` and `libpng`).

### P2 — Target Harnesses and Structured Mutator Fidelity
- Optimize `unbound-fuzzme` patch: remove dead `/tmp` response materialization, add AFL `__AFL_LOOP` persistent execution with per-iteration cache/state reset, and cap upstream retry backoff.
- Improve BIND9 persistent harness stability via per-iteration cache flush / deterministic PRNG hygiene and optional instrumentation scope control for noisy background `libisc` paths.
- Add `#ifdef __AFL_FUZZ_TESTCASE_LEN` persistent mode (`__AFL_LOOP`) to `experiments/benchmarks/harnesses/stdin_driver_main.c` (`c-ares`, `libpng`, `zlib`) and `libpcap_fuzz.c` (via `fmemopen`), while documenting `c-ares`'s rapid saturation role.
- Upgrade `gen_input/src/afl_dst1_mutator.cpp` and `DST1Mutator`: add configurable `DST1_POST_PROCESS_MODE` (`strict` default for unit-test compatibility; `wire` / `passthrough` for hybrid greybox campaigns so AFL++ havoc/splice mutations are not discarded) and add RR/RDATA/compression mutation operators.

## Capabilities

### New Capabilities
- `benchmark-harness-and-mutator-efficiency`: Persistent-mode benchmark harness throughput and stability requirements (`unbound`, `bind9`, RQ3 parsers) and non-destructive structured `DST1` mutator operation with RR/RDATA mutation operators.

### Modified Capabilities
- `cpp-dnslabctl-experiment-pipeline`: Complete `selective_symcc_afl` pairwise statistical comparisons, cgroup v2 / `/proc` process-tree CPU accounting, interruption-safe solver-time reporting, offline timeseries replay, unbounded multi-slot scheduling, multi-seed paired RQ1 sweeps, and native C++ RQ4 attribution/backfill subcommands.
- `runtime-selective-symbolization`: Process-level solver time budgets, configurable QSYM context pruning, deduplicated buffered candidate emission, and adaptive selective-region escalation without breaking strict fail-closed defaults.
- `symcc-helper-library-isolation-and-queue-integrity`: Streaming `afl-showmap -S` candidate filtering, aligned DST1 section pre-checks, yield-gated queue expansion with improved seed scoring, and opportunistic Worker-2 core sharing within the strict 2-core budget.

## Impact

- **Orchestration & Scripts**: `scripts/run_equal_wall_benchmark.sh`, `scripts/run_server_24h_campaigns.sh`, `scripts/run_campaigns.sh`, `scripts/run_rq1_solver_timeout_sensitivity.sh`, `scripts/build_structured_benchmarks.sh`, `scripts/lib/*`.
- **C++ Aggregation & Analysis**: `dnslab_core/src/aggregation.cpp`, `dnslab_core/src/main.cpp`, new C++ attribution/backfill modules in `dnslab_core/`, and `dnslab_core/test/*`.
- **Hybrid Producer**: `util/symcc_fuzzing_cpp/src/{main.cpp,afl.cpp,symcc.cpp,testcase.cpp,process.cpp}` and headers.
- **SymCC / QSYM Runtime**: `runtime/src/SelectiveInput.cpp`, `runtime/src/Config.cpp`, `runtime/include/Config.h`, `runtime/src/backends/qsym/Runtime.cpp`, and QSYM `solver.cpp` / `afl_trace_map.cpp`.
- **Benchmark Harnesses & Mutator**: `experiments/benchmarks/harnesses/{stdin_driver_main.c,libpcap_fuzz.c}`, `experiments/benchmarks/patches/{unbound,bind9}/*`, `experiments/benchmarks/benchmarks.lock.json`, and `gen_input/src/{afl_dst1_mutator.cpp,DST1Mutator.cpp}`.
- **Provenance & Compatibility**: All changes honor the zero-Python policy (`python-removal-and-script-migration`). Updated run fingerprints automatically isolate new runs from prior GitHub Release data so legacy and optimized results are never mixed.
