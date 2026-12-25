# Design

## Context

See `proposal.md` (Why & What Changes) for the empirical post-RQ3 findings driving this change. Key codebase and environment constraints shaping the implementation:

- **Host & Build Stack**: 4-core ARM64 (`aarch64`, LLVM 21), C++17 (`dnslab_core`, `util/symcc_fuzzing_cpp`, `gen_input`) + Bash + `jq`. Zero new production Python dependencies are permitted (`openspec/specs/python-removal-and-script-migration/spec.md`).
- **Frozen Campaign Provenance**: All completed Stage 1–5 runs live under `experiments/results/arm64_20261216/`. New recalibrations, ablations, and `n=5` extensions must preserve existing frozen artifacts (using versioned output directories or `--reuse-completed` with strict manifest fingerprint matching) so pre/post comparisons remain auditable.
- **Root Causes Verified in Source**:
  1. `scripts/run_rq4_dossier.sh:182-184,277` passes only `afl_ld` (`--ld-library-path`) to `dnslabctl rq4-attribute`, and `dnslab_core/src/release_analysis.cpp:978-1035` reuses `Options.Environment` for both `afl-showmap` and `CovBin` while exporting full-run functions with `--skip-branches` and omitting shared objects (`libdns-9.20.22.so`, `libns-9.20.22.so`, `libisc-9.20.22.so`). `v9.20.22-cov/lib/*/.libs/*.so` already exist on disk.
  2. `util/symcc_fuzzing_cpp/src/main.cpp:2256-2299` invokes `opp_secondary.pause()` (`SIGSTOP`) *before* `validate_dst1_wire_file` / `check_dst1_response_sections_eligible`, causing every ineligible BIND9 seed (500–750/run) to stall companion AFL for a full 2s `idle_resume_ms` window.
  3. `util/symcc_fuzzing_cpp/src/symcc.cpp:199-204` and `main.cpp:653-661` lump clean 0-query executions (which emit no `[STAT] SMT:` line) into `solver_time_missing_executions`.
  4. `scripts/build_structured_benchmarks.sh:213` omits `SYMCC_AUTO_CONCRETIZE_NONLINEAR=1` and `SYMCC_AUTO_CONCRETIZE_REPORT`, leaving `libpng`/`zlib`/`bind9`/`libpcap`/`c-ares` without Layer-1 compile-time skip reports; meanwhile `libpng` selective runs archived 17–23 hangs/run of 27–32 KB inputs hitting the 20s timeout.
  5. `scripts/run_cve_ttt_benchmark.sh:311-366` lacks P1a runtime parameters, opportunistic Worker-2 sharing, and AFL `src:`/`sync:foreign_0` lineage tracing.
  6. `libpcap`'s `20:24,40:` range freezes control-bearing header fields (`magic` `[0:4)`, `version` `[4:8)`, `snaplen` `[16:20)`, `incl_len`/`orig_len` `[32:40)`), causing `selective` (`1474.7`) to lose to `full` (`1589.0`, `full \ sel = 99`).

## Goals / Non-Goals

**Goals:**
- Achieve `cov_status == "llvm_cov_ok"` across all positive RQ4 targets (`bind9`, `unbound`, `libpng`) with differential `cov(case) \ cov(greybox_union)` function, line (`file:line`), and branch attribution.
- Bring `scripts/run_cve_ttt_benchmark.sh` to 100% P1a/opportunistic runtime parity with `run_equal_wall_benchmark.sh`, add deterministic lineage classification, and lock a second DNS resolver CVE evaluated at `n >= 5`.
- Eliminate wasted companion AFL pauses on ineligible/oversized seeds, reduce pause/resume thrashing on BIND9 combined arms, cap pathological multi-KB SymCC hangs, and cleanly separate zero-query executions from missing SMT telemetry.
- Reproducibly wire opt-in Layer-1 auto-concretization into `build_structured_benchmarks.sh`, empirically recalibrate `libpcap` selective ranges, stabilize Unbound's `post_check_query` bimodal variance, complete P1a + `2×2` producer ablations and `n=5` power scaling, and synchronize `selective-dse-paper/` to a green `check_paper_claim_alignment.sh` gate.

**Non-Goals:**
- Replacing Z3/QSYM solver internals or rewriting SymCC's core IR pass beyond opt-in build integration.
- Running full 24-hour campaigns on 4 cores; equal-wall budgets remain grounded at 6h (RQ2) and 1h (RQ3) with `n = 5` repeats on core arms, documented transparently in the manuscript.
- Introducing any new Python runtime dependencies in `scripts/` or `dnslab_core/`.

## Decisions

### Decision 1: Independent `--cov-ld-library-path`, repeatable `--cov-object`, and streaming differential `llvm-cov` subtraction in `dnslabctl rq4-attribute`
- **Choice**: Extend `dnslab::Rq4AttributeOptions` (`dnslab_core/include/dnslab/release_analysis.hpp` & `src/{main.cpp,release_analysis.cpp}`) with:
  - `std::optional<std::string> CovLdLibraryPath` (`--cov-ld-library-path`): applied ONLY to `CovReq.Environment["LD_LIBRARY_PATH"]` when running `Options.CovBin`, leaving `Options.Environment["LD_LIBRARY_PATH"]` untouched for `afl-showmap`.
  - `std::vector<std::filesystem::path> CovObjects` (repeatable `--cov-object <path>`): appended as `-object <path>` to `llvm-cov export` so BIND9's `libdns-9.20.22.so`, `libns-9.20.22.so`, and `libisc-9.20.22.so` symbols and regions are exported alongside `named`.
  - `std::optional<std::filesystem::path> GreyboxProfdata` (`--greybox-profdata <path>`): exported once via `llvm-cov export` (with `--skip-expansions`, retaining branch/segment data) into three compact sets: `CoveredFunctions`, `CoveredLines` (`file:line` where segment execution count > 0), and `CoveredBranches` (`file:line:col` true/false branch hits > 0). Each minimal set-cover case computes exact set difference `case \ greybox_union`.
- **Orchestration in `scripts/run_rq4_dossier.sh`**:
  - Add `resolve_target_cov_ld()` and `resolve_target_cov_objects()` (for `bind9`, pointing to `v9.20.22-cov/lib/{dns,isc,isccc,isccfg,ns}/.libs` and its `libdns`/`libns`/`libisc` `.so` files).
  - For each target with `excl_cnt > 0` and `cov_bin` present, replay the cached greybox corpus union through `cov_bin` with `LLVM_PROFILE_FILE=".../gb_%p_%m.profraw"` (batched or streamed with bounded concurrency) and merge once via `llvm-profdata merge -sparse` into `greybox_union.profdata`, reusing it across both `selective_symcc_afl` and `selective_symcc_afl_mutator`.
- **Alternatives Considered**:
  - *Relying on `rpath` rebuilds of BIND9 `-cov`*: Rejected because BIND9 libtool builds require explicit library path resolution and changing build recipes risks breaking existing tests; `--cov-ld-library-path` + `--cov-object` cleanly isolates any dynamically linked target.
  - *Post-processing `llvm-cov` JSON with Python*: Rejected to honor the C++17 + Bash + `jq` zero-Python production constraint and reuse `release_analysis.cpp`'s existing streaming $O(1)$-memory JSON parser (preventing multi-GB DOM allocations on large BIND9 exports).

### Decision 2: Pre-pause eligibility gate, bursty opportunistic scheduling, input size cap, and telemetry split in `symcc_fuzzing_helper`
- **Choice**:
  1. **Re-order eligibility before `SIGSTOP`** (`util/symcc_fuzzing_cpp/src/main.cpp`): Evaluate `--max-symcc-input-bytes`, `--require-poison-eligible`, and `--require-dst1-wire` (including section-aligned pre-check) *immediately after* selecting `next` and *before* calling `opp_secondary.pause()`. If rejected, mark processed and `continue` while keeping companion AFL running uninterrupted.
  2. **Minimum companion active window (`--opportunistic-min-active-ms`, default `0` for backward compatibility, recommended `3000–5000ms` in combined mutator arms)**: Track `active_since_ms_` in `OpportunisticSecondaryController`; if companion AFL is active and `now - active_since_ms_ < min_active_ms`, sleep briefly and let fresh AFL seeds accumulate before pausing once to drain a batch of eligible SymCC seeds.
  3. **Oversized input cap (`--max-symcc-input-bytes`, default `0` = unlimited; recommended `8192` for `libpng` / `4096` for DNS)**: Skip pathological 27–32 KB seeds cleanly before SymCC launch, recording `oversized_skipped_inputs` in `metrics.json`.
  4. **Compact-valid scoring (`util/symcc_fuzzing_cpp/src/testcase.cpp`)**: Refine `score_testcase` to slightly boost compact (`<= 1024B`) native `+cov` seeds carrying multi-RR / compression-pointer structure while preserving existing foreign-sync de-prioritization.
  5. **Zero-query telemetry separation (`symcc.cpp` + `main.cpp` + `run_equal_wall_benchmark.sh`)**: When `!r.killed && !r.interrupted && !r.solver_time_us.has_value() && r.solver_query_count == 0`, increment `zero_solver_query_executions` instead of `solver_time_missing_executions`; reserve `solver_time_missing_executions` strictly for killed runs or runs with `solver_query_count > 0` lacking `[STAT] SMT:`.
- **Alternatives Considered**:
  - *Fixed time-slicing (e.g. 50%/50% timer)*: Rejected because SymCC work is bursty; pre-pause filtering + min-active coalescing adapts naturally to both idle and active solving phases without starving SymCC when high-value seeds arrive.

### Decision 3: CVE TTT P1a parity, Bash+`jq` ancestry walker, and DNS resolver CVE selection criteria
- **Choice**:
  - Mirror `run_equal_wall_benchmark.sh`'s P1a options in `scripts/run_cve_ttt_benchmark.sh` (`--max-total-solver-time-ms`, `--symcc-run-timeout-sec`, `--opportunistic-worker2`, plus optional `SYMCC_MAX_EXPR_*`/`SYMCC_SITE_TIMEOUT_LIMIT`/`SYMCC_MAX_CONSTRAINT_DEPS` pass-through) and launch the companion AFL secondary in `SIGSTOP` state when `--opportunistic-worker2` is active.
  - Implement a pure Bash+`jq` lineage tracer in `run_cve_ttt_benchmark.sh` that starts from the winning queue filename, parses `src:XXXXXX` / `sync:foreign_0` / `sync:secondary` tokens iteratively across `afl_out/{master,secondary}/queue/` (bounded depth with cycle guard), and classifies:
    - `direct_symcc`: triggering file itself has `sync:foreign_0` (or comes directly from `symcc_sync/queue/`).
    - `symcc_derived`: triggering file is AFL-mutated (`op:*`) but its ancestor graph contains >= 1 `sync:foreign_0` node.
    - `afl_native_only`: zero `sync:foreign_0` ancestors anywhere in its derivation DAG.
  - Select a second locked CVE on **BIND9 or Unbound** meeting strict determinism criteria: (a) pinned upstream git tag & 40-char SHA, (b) pure offline loopback/stdin harness with ASan/UBSan or deterministic assertion oracle (zero wall-clock nondeterminism), (c) requires valid DNS framing + multi-field RDATA/compression/cache constraints (e.g., historical BIND9/Unbound RDATA parsing, compression-loop/NSEC3/EDNS/RRset cache defect reproduced in a clean minimal harness), and (d) runs at `n = 5` repeats across all 6 arms.
- **Alternatives Considered**:
  - *Keeping only `CVE-2025-66293-libpng`*: Rejected because reviewers will note that a single non-DNS parser CVE does not directly demonstrate vulnerability-finding utility on the paper's primary DNS resolver domain, especially since `libpng` selective `r2` was `afl_native_only`.

### Decision 4: Opt-in Layer-1 build integration, `libpcap` range sweep, and Unbound `post_check_query` mutator operator
- **Choice**:
  - Add `--auto-concretize-nonlinear` to `scripts/build_structured_benchmarks.sh` so `mode=symcc` exports `SYMCC_AUTO_CONCRETIZE_NONLINEAR=1` and `SYMCC_AUTO_CONCRETIZE_REPORT=<target_dir>_auto_concretize_report.tsv`. Audit reports on `libpng`/`zlib`/`bind9`/`libpcap`/`c-ares` immediately confirm whether `crc32`/`adler32` or hash helpers are auto-skipped without false positives on parsers.
  - Build a dedicated Bash+`jq` sweep script (`scripts/run_libpcap_range_sweep.sh` or sub-mode of a unified microbenchmark script) testing `full`, `4:`, `4:8,16:24,32:`, `16:24,32:`, `20:24,32:`, and `20:24,40:` across `experiments/benchmarks/seeds/libpcap/` under identical 500ms/4s budgets and measuring 3-run denoised `afl-showmap` edge coverage + solver time. Update `benchmarks.lock.json` to the winning range and rerun `libpcap` 1h×3; keep the old `20:24,40:` run archived as an over-constraining case study for the paper.
  - Add a low-probability (`~5–10%`) `post_check_query` mutation operator in `gen_input/src/DST1Mutator.cpp` (mutating QTYPE among common/DNSSEC types, QCLASS, and RD/CD/AD flags while keeping the question wire-valid) so Unbound runs reliably exercise the 153-edge `post_check_query` code paths instead of depending on random havoc luck.

### Decision 5: Staged execution ordering & ARM64 compute budget discipline
- **Choice**: Sequence experiments strictly by ROI and wall-clock cost on the 4-core ARM64 host (2 parallel 2-core slots):
  1. **Phase A — Code Fixes & Fast Validation (< 30 min)**: Fix RQ4 `llvm-cov` differential attribution & rerun `run_rq4_dossier.sh` on existing `arm64_20261216`; fix helper scheduling/telemetry & Layer-1 build flag; run all C++/Bash regression tests.
  2. **Phase B — Microbenchmarks & Calibration (~1–2 hours)**: Run `libpcap` range sweep + `libpcap` 1h×3 rerun (~3h wall across 2 slots = ~6 runs for `selective`, or full 12 runs = 6h); run P1a Layer-by-Layer microbenchmark ablation on Unbound's 15 calibration seeds (~15 min); audit Layer-1 reports on `libpng`/`zlib` and verify `libpng` hangs drop to 0.
  3. **Phase C — CVE TTT Parity & 2nd DNS CVE (~4–8 hours)**: Rerun `CVE-2025-66293-libpng` (`n=5`, 30m) with P1a parity + lineage, and run the locked DNS resolver CVE (`n=5`, 30m).
  4. **Phase D — High-Power `n=5` Scaling & `2×2` Producer Ablation (~18–36 hours unattended)**: Extend core BIND9/Unbound arms (`afl_dst1_mutator`, `selective_symcc_afl_mutator`, `selective_symcc_afl`, `full_symcc_afl`, `afl_cmplog`) from `n=3` to `n=5` (reusing completed r1–r3 where manifests match, or rerunning improved combined arm cleanly) + `libpng` `n=5` + BIND9 `2×2` legacy-producer cells.
  5. **Phase E — Manuscript Sync & Submission Gate (~1–2 hours)**: Update all tables/sections in `selective-dse-paper/` and pass `scripts/check_paper_claim_alignment.sh --campaign-root <frozen_root>`.

## Risks / Trade-offs

- **[Manifest fingerprint drift on `--reuse-completed`]** → Editing `util/symcc_fuzzing_cpp/` or `gen_input/` changes binary SHA-256 and `git diff` hashes inside `run_manifest.json`. Mitigation: Run RQ4 dossier fix against frozen `arm64_20261216` *first* (purely post-hoc analysis, zero campaign rerun needed); for any post-edit campaign extensions (`n=5`, improved combined arm, recalibrated `libpcap`), commit cleanly first and store post-fix refined runs in a clean versioned campaign root (e.g., `experiments/results/arm64_post_rq3_v2/`) or explicitly record provenance boundaries rather than silently mixing binaries across repeats of the same arm.
- **[Greybox-union `llvm-cov` replay runtime on BIND9]** → Replaying ~20k–30k greybox corpus files one-by-one through BIND9 `-cov` could be slow if `named` starts/stops per input. Mitigation: Confirm whether BIND9 `-cov` supports persistent/batch stdin replay or chunked directory replay, cap parallelism safely to 4 cores, and cache `greybox_union.profdata` once per target inside the dossier output directory so reruns are instant.
- **[`libpcap` may still favor `full` over any static byte-range freeze]** → If PCAP's 24-byte global header and 16-byte packet header are predominantly control-bearing, even `4:` or `4:8,16:24,32:` may only tie `full`. Mitigation: Frame this honestly in the paper as a principled scope-boundary finding ("selective DSE helps when framing/metadata bytes are large relative to control-bearing header fields, as in DNS/PNG, and approaches full DSE when headers are tiny and control-dense, as in PCAP") backed by the sweep data.
- **[DNS CVE reproducibility & time-to-trigger budget]** → Some historical BIND9/Unbound CVEs require specific zone setups or multi-message state not exposed by single-transcript replay. Mitigation: Require strict `--verify-only` PoC and clean-seed oracle gates during candidate vetting before investing compute in `n=5` TTT runs.
- **[`n=5` combined-arm rerun compute time on 4-core ARM64]** → Adding 2 repeats × 6h across 2 targets × 5 arms = 20 runs = ~60h wall across 2 parallel slots. Mitigation: Prioritize highest-leverage pairs first (`selective_symcc_afl_mutator` vs `afl_dst1_mutator` vs `selective_symcc_afl` vs `full_symcc_afl` on BIND9 & Unbound = 16 runs or 8 runs per target, plus `libpng` 1h×2 = 2h), and use `--reuse-completed` for unchanged baseline arms where binary digests stay identical.

## Migration Plan

1. Keep `experiments/results/arm64_20261216/` strictly immutable as the Stage 1–5 baseline archive (write updated differential RQ4 outputs to a new directory `experiments/results/arm64_20261216/rq4_dossier_diff/` or versioned campaign root).
2. Implement code/script changes in small, tested commits (`dnslabctl` + `run_rq4_dossier.sh` → `symcc_fuzzing_helper` + `DST1Mutator` → `build_structured_benchmarks.sh` + `run_cve_ttt_benchmark.sh` → ablation/sweep scripts), verifying existing unit/regression tests remain green at every commit.
3. Run experiments in Phases A–D with deterministic manifests and `--verify-only` pre-gates.
4. Synchronize `selective-dse-paper/` and run `scripts/check_paper_claim_alignment.sh` as the final release gate.
5. Rollback is trivial: every new CLI flag (`--cov-ld-library-path`, `--cov-object`, `--greybox-profdata`, `--opportunistic-min-active-ms`, `--max-symcc-input-bytes`, `--auto-concretize-nonlinear`) defaults to backward-compatible off/unset behavior.
