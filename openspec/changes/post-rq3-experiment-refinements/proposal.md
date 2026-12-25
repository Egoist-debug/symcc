# Proposal

## Why

The post-fix ARM64 campaign (`experiments/results/arm64_20261216`, spanning 4-granularity RQ1, P1a calibration, 6-arm RQ2 across BIND9/Unbound, 4-target RQ3 across `c-ares`/`libpcap`/`libpng`/`zlib`, CVE-2025-66293 TTT, and verified full RQ4 dossier) completed cleanly, proving selective DSE's core solver-time reductions (-53% to -59%) and exclusive deep-branch reachability (+22/+46 verified BIND9, +8/+17 verified Unbound, +54 verified `libpng` edges), but exposed six concrete correctness, attribution, calibration, and statistical-power gaps that would weaken peer-review defensibility if left unresolved before manuscript submission. Addressing these defects, recalibrations, scheduler bottlenecks, ablations, and manuscript synchronization items in a dedicated post-RQ3 change ensures every published claim is backed by clean differential attribution, runtime-parity CVE evaluation, optimal cross-protocol configuration, and `n >= 5` statistical significance.

## What Changes

- **Fix RQ4 `llvm-cov` BIND9 library isolation and add differential source/line/branch attribution**:
  - Extend `dnslabctl rq4-attribute` (`dnslab_core/src/{main.cpp,release_analysis.cpp}`) with independent `--cov-ld-library-path`, repeatable `--cov-object <shared-lib>`, and `--greybox-profdata <path>` so coverage runs never inherit AFL `.so` paths and emit exact differential `cov(case) \ cov(greybox_union)` functions, lines, and branch regions instead of full-run function dumps with `--skip-branches`.
  - Update `scripts/run_rq4_dossier.sh` to resolve target-specific coverage shared libraries (`experiments/subjects/bind9/v9.20.22-cov/lib/{dns,isc,isccc,isccfg,ns}/.libs`), pass `libdns`/`libns`/`libisc` `-object` arguments, merge the greybox union `.profdata` once per target, and re-generate a clean verified RQ4 dossier with zero `no_profraw_generated` failures on BIND9.
- **Close CVE TTT runtime-parity, provenance-lineage, and benchmark-diversity gaps**:
  - Update `scripts/run_cve_ttt_benchmark.sh` to propagate full RQ2/RQ3 P1a runtime controls (`--max-total-solver-time-ms`, `--symcc-run-timeout-sec`, `--opportunistic-worker2`, `SYMCC_MAX_EXPR_MIX_SCORE`, `SYMCC_MAX_EXPR_DEPTH`, `SYMCC_SITE_TIMEOUT_LIMIT`, `SYMCC_MAX_CONSTRAINT_DEPS`) and record ancestor lineage provenance (`direct_symcc` / `symcc_derived` / `afl_native_only`) for every triggering input by walking AFL `src:` and `sync:foreign_0` chains.
  - Add a second locked historical DNS resolver defect (BIND9 or Unbound) requiring valid DNS framing plus multi-field RDATA/cache constraints to `experiments/benchmarks/cve_defects.lock.json` and run both locked CVEs at `n >= 5`.
- **Fix helper scheduling stalls, `libpng` oversized-input timeouts, and telemetry accounting**:
  - Move DST1 wire/section eligibility pre-checks (`validate_dst1_wire_file` / `check_dst1_response_sections_eligible`) in `util/symcc_fuzzing_cpp/src/main.cpp` ahead of `opp_secondary.pause()` so ineligible AFL seeds never `SIGSTOP` the companion AFL worker for wasted 2s idle windows.
  - Add configurable opportunistic burst/min-active scheduling (`--opportunistic-min-active-ms`), optional oversized-seed cap (`--max-symcc-input-bytes` to eliminate the 27–32 KB `libpng` 20s timeouts), and compact-valid priority refinement in `util/symcc_fuzzing_cpp/src/testcase.cpp` to recover combined-arm BIND9 AFL throughput (`17.6M -> 22M+`).
  - Separate clean zero-query executions (`zero_solver_query_executions`) from genuinely missing `[STAT] SMT` telemetry (`solver_time_missing_executions`) in `util/symcc_fuzzing_cpp/src/{symcc.cpp,main.cpp}` and `scripts/run_equal_wall_benchmark.sh`.
- **Wire opt-in Layer-1 compile-time auto-concretization across benchmark builds, recalibrate `libpcap`, and stabilize Unbound's bimodal plateau**:
  - Add `--auto-concretize-nonlinear` (`SYMCC_AUTO_CONCRETIZE_NONLINEAR=1` + per-target `SYMCC_AUTO_CONCRETIZE_REPORT`) to `scripts/build_structured_benchmarks.sh` so all SymCC targets (including `libpng`/`zlib` `crc32`/`adler32` and `bind9`/`libpcap`) can reproducibly build and audit Layer-1 skips without breaking default locked verification.
  - Run a reproducible `libpcap` single-seed byte-range granularity sweep (`full`, `4:`, `4:8,16:24,32:`, `16:24,32:`, `20:24,32:`, `20:24,40:`) to diagnose why `20:24,40:` over-froze `magic`/`snaplen`/`incl_len`/`orig_len` (`1474.7` vs `full` `1589.0`, `full \ sel = 99`), lock the empirically calibrated range in `experiments/benchmarks/benchmarks.lock.json`, rerun `libpcap` 1h×3, and retain `20:24,40:` as over-constraining sensitivity evidence.
  - Add a low-probability `post_check_query` QTYPE/QCLASS/flags mutation operator in `gen_input/src/DST1Mutator.cpp` to stabilize Unbound's 153-edge `post_check_query` bimodal plateau (`r2=2,998` vs `r3=3,205`).
- **Execute missing ablations, scale statistical power to `n >= 5`, and synchronize the manuscript**:
  - Run the controlled P1a Layer-by-Layer microbenchmark ablation (`Baseline` -> `+L1` -> `+L1+L2` -> `+L1+L2+L3`) on Unbound's 15 calibration seeds and the paired `2×2` Producer ablation (`--include-producer-ablation`) on BIND9.
  - Scale core RQ2 arms (BIND9/Unbound) and `libpng` RQ3 to `n = 5` independent repeats (unlocking exact two-sided `p < 0.05` inference).
  - Synchronize `selective-dse-paper/` (`sections/`, `tables/`, `data/`, `pcr.md`) with all frozen post-fix artifacts and pass `scripts/check_paper_claim_alignment.sh` with zero violations.

## Capabilities

### New Capabilities
- `rq4-differential-attribution-dossier`: End-to-end differential RQ4 exclusive-edge dossier pipeline resolving isolated target `llvm-cov` shared libraries and `-object` binaries, subtracting greybox-union coverage (`cov(case) \ cov(greybox_union)`), and producing verified paper-ready function/line/branch attribution tables.
- `cve-ttt-parity-and-lineage`: Runtime-parity CVE Time-to-Trigger benchmarking across both parser and DNS resolver defects with P1a solver/opportunistic controls, `n >= 5` repeats, and automated AFL/SymCC ancestor lineage attribution (`direct_symcc` / `symcc_derived` / `afl_native_only`).
- `manuscript-artifact-synchronization`: Frozen-artifact synchronization and zero-placeholder submission gate aligning all `selective-dse-paper/` tables, text, budgets, ablations, and RQ1–RQ4/CVE claims with verified post-fix campaign outputs.

### Modified Capabilities
- `symcc-helper-library-isolation-and-queue-integrity`: Require DST1 eligibility filtering prior to companion AFL `SIGSTOP`, burst/windowed opportunistic scheduling with oversized-input capping and compact-valid scoring, and explicit separation of zero-query executions from missing solver-time telemetry.
- `benchmark-harness-and-mutator-efficiency`: Add opt-in Layer-1 compile-time auto-concretization with audit reports to `scripts/build_structured_benchmarks.sh`, recalibrate `libpcap` selective byte ranges via granularity sweep, and add `post_check_query` mutation diversity to `DST1Mutator`.
- `cpp-dnslabctl-experiment-pipeline`: Extend `dnslabctl rq4-attribute` with `--cov-ld-library-path`, repeatable `--cov-object`, and `--greybox-profdata` differential coverage subtraction, and add reproducible P1a layer-ablation and `2×2` producer-ablation workflow support (C++17 + Bash + `jq` only, zero new Python dependencies).

## Impact

- **C++ Core & Helper**: `dnslab_core/src/main.cpp`, `dnslab_core/src/release_analysis.cpp`, `dnslab_core/include/dnslab/` (RQ4 options header), `util/symcc_fuzzing_cpp/src/{main.cpp,symcc.cpp,testcase.cpp}`, `util/symcc_fuzzing_cpp/include/symcc.hpp`, `gen_input/include/DST1Mutator.h`, `gen_input/src/DST1Mutator.cpp`.
- **Benchmark & Orchestration Scripts**: `scripts/run_rq4_dossier.sh`, `scripts/run_cve_ttt_benchmark.sh`, `scripts/build_structured_benchmarks.sh`, `scripts/run_equal_wall_benchmark.sh`, `scripts/run_server_24h_campaigns.sh`, `scripts/check_paper_claim_alignment.sh`, plus a new Bash+`jq` P1a layer-ablation / `libpcap` range-sweep script under `scripts/`.
- **Manifests & Tests**: `experiments/benchmarks/benchmarks.lock.json`, `experiments/benchmarks/cve_defects.lock.json`, regression tests under `test/` (including `test/test_rq4_dossier_pipeline.sh`, helper opportunistic/telemetry tests, and `DST1Mutator` tests).
- **Manuscript & Campaign Outputs**: `selective-dse-paper/{sections,tables,data,pcr.md}` and frozen campaign artifacts under `experiments/results/arm64_20261216/` (superseding remaining post-RQ3 follow-ups from `strengthen-paper-competitiveness-roadmap` while keeping its Stage 1–5 audit trail intact).
- **Constraint Check**: All production code and scripts remain strictly C++17 + Bash + `jq` with zero new production Python dependencies; existing default locked SHA-256 verification and unit tests remain backward-compatible.
