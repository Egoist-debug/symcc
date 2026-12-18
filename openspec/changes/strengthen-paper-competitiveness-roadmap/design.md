# Design

## Context

See [`proposal.md`](proposal.md) for the competitiveness audit findings and motivation.

Current repository state as of commit `7ffe62f` (`paper/selective-dse`):
- Both SymCC compiler/runtime correctness blockers on ARM64 Clang 21 (`ArrayType` in `Symbolizer.cpp` and `(_ BitVec 1)` / `Bool` unsigned-overflow Z3 sort mismatch in `RuntimeCommon.cpp` / QSYM `Runtime.cpp`) are fixed and verified (`bind9` Pre-Gate B smoke `ok=14, fail=0`; RQ1 `Aborted=0` and `a_aaaa_answer` jumped from `235` to `336` edges).
- An active 4-core ARM64 campaign (`experiments/results/arm64_20261216`) is running RQ1 + RQ2 (`6h × 3`, reusing 9 verified pure-AFL BIND9 baselines) + RQ3 (`3h × 3`).
- `dnslab_core` already implements `equal-wall-aggregate` (Mann–Whitney U, $\hat{A}_{12}$, paired sign-flip) and `rq4-attribute` in native C++17 with zero Python dependencies.
- `scripts/run_rq1_solver_timeout_sensitivity.sh` still pulls `full` and `dst1_response_rdata` from the pre-fix `n=5` snapshot `docs/phase2_go_no_go.json`.

Design constraints:
- Preserve zero production Python dependencies (`C++17` + `Bash` + `jq` only).
- Do not disturb or invalidate the running `arm64_20261216` campaign; all changes apply after it finishes (or in a fresh output directory).
- Keep default RQ2/RQ3 matrix semantics backward-compatible so existing regression tests (`test_campaign_orchestration.sh`, `test_equal_wall_run_manifest.sh`, `test_rq1_timeout_sweep.sh`, `dnslab_core` unit tests) stay green.

## Goals / Non-Goals

**Goals:**
- Close every high-impact Reviewer-2 vulnerability in strict ROI order (P0 → P4):
  1. **P0**: Same-environment, same-runtime, same-`n` (15-trial) 4-granularity RQ1 comparison table.
  2. **P1**: First-class combined arm (`selective_symcc_afl_mutator`) completing the six-arm incremental RQ2 ablation (`afl_pp`, `afl_cmplog`, `afl_dst1_mutator`, `full_symcc_afl`, `selective_symcc_afl`, `selective_symcc_afl_mutator`) on both `bind9` and `unbound`.
  3. **P2**: Automated, replay-verified RQ4 exclusive deep-branch dossier covering both `selective_symcc_afl` and `selective_symcc_afl_mutator` with `llvm-cov` source line attribution.
  4. **P3**: Reproducible 1–2 historical CVE / confirmed-defect Time-to-Trigger (TTT) evaluation suite (including `selective_symcc_afl_mutator` on DNS targets).
  5. **P4**: Paired `2×2` producer ablation, `n >= 5` statistical-power scaling, and automated fail-closed paper-to-artifact provenance alignment gate before submission.

**Non-Goals:**
- Building an online cross-resolver differential frontier daemon (`frontier_watcher`) — deferred to thesis follow-up.
- Replacing QSYM or adding new SMT solver algorithms.
- Requiring third-party container baselines (`ResolverFuzz`/`ResolFuzz`/`SymQEMU`) to run on hosts without Docker/nested virtualization (existing fail-closed probing remains).

## Decisions

### Decision 1: Measure all 4 RQ1 granularities in one paired sweep and demote Phase 2 frozen numbers to metadata
- **Choice**: Extend `scripts/run_rq1_solver_timeout_sensitivity.sh` Step 3/3 to run `full`, `dst1_response_full`, `dst1_response_sections` (reusing the `500ms` sweep summary from Step 2/3), and `dst1_response_rdata` across the exact same `--seeds <csv>` (`11,23,37`, `n=15`) on the current post-fix `bind9-symcc`. Emit `seed_count` and per-seed means alongside totals; keep `phase2_frozen_reference` only as an audit field, never mixed into `.granularities[]`.
- **Rationale**: Eliminates the single biggest methodological flaw in RQ1 (comparing `n=5` pre-overflow-fix runs against `n=15` post-fix runs) at a cost of only ~5 minutes of wall time.
- **Alternative considered**: Only normalizing totals by `seed_count` while keeping frozen `n=5` rows. Rejected because `full` and `dst1_response_rdata` were measured *before* the `RuntimeCommon.cpp` overflow fix and on a different architecture/toolchain.

### Decision 2: Orchestrate RQ4 via a dedicated `llvm-cov` sidecar build + `scripts/run_rq4_dossier.sh`
- **Choice**: Add an opt-in `--with-cov` flag to `scripts/build_structured_benchmarks.sh` producing separate `*-cov` binaries (`-fprofile-instr-generate -fcoverage-mapping`) outside the locked `afl`/`cmplog`/`symcc` directories, and drive `dnslabctl rq4-attribute` from `scripts/run_rq4_dossier.sh` with a 3-replay `afl-showmap -e` exclusivity verification step.
- **Rationale**: Keeps all 21 locked campaign binary digests untouched while enabling exact `file:line` and function attribution (e.g., BIND9 `qpcache.c`, `resolver.c`, `rdata.c`; Unbound `iterator/`; `libpng` chunk decoders; `libpcap` BPF/filter parsers) rather than opaque AFL edge IDs.
- **Alternative considered**: Mapping AFL edge IDs via disassembly/debug symbols of `-afl` binaries. Rejected as brittle under `-O2` inlining and hash collisions compared to `llvm-cov`.

### Decision 3: Curate 1–2 high-signal, deterministic CVE / defect targets with strict survival-analysis reporting
- **Choice**: Lock 1–2 historical defects in `experiments/benchmarks/cve_defects.lock.json` prioritizing (a) one DNS resolver parsing/validation or cache-logic CVE in BIND9/Unbound (e.g., a known assertion failure / malformed RDATA or compression/glue handling CVE reproducible in-process under our DST1 harness) and (b) one structured parser CVE in `libpng` or `libpcap` reachable behind framing headers (`start:` range). Report `triggered_count / total_repeats`, median TTT with right-censoring (`> T`), and PoC SHA-256.
- **Rationale**: Directly answers the security-venue objection ("do exclusive edges find real bugs faster?") without turning the paper into a massive 20-CVE benchmark paper.
- **Alternative considered**: Injecting synthetic LAVA-M-style bugs. Rejected because security reviewers strongly discount synthetic bugs relative to real historical CVEs / real assertions.

### Decision 4: Elevate `selective_symcc_afl_mutator` to a mandatory 6th RQ2 arm completing the incremental ablation
- **Choice**: Keep `selective_symcc_afl` (plain AFL++ + Selective SymCC) as the "Selective DSE only" ablation and `afl_dst1_mutator` as the "Structure-aware Mutator only" ablation, and add `selective_symcc_afl_mutator` (AFL++ with `libafl_dst1_mutator.so` + Selective SymCC helper, strictly 2 cores) as the mandatory 6th RQ2 arm enabled via `--include-combined-mutator-arm` (preserving default 5-arm backward compatibility for existing unit tests). Compute both `exclusive/<target>_selective_exclusive_vs_greybox.edges` and `exclusive/<target>_selective_mutator_exclusive_vs_greybox.edges` during campaign aggregation.
- **Incremental reuse plan with live `arm64_20261216`**: After the active 5-arm RQ2 campaign finishes (30 runs), invoke `run_server_24h_campaigns.sh --suite rq2 --include-combined-mutator-arm --reuse-completed` with `REUSE_PURE_AFL_BASELINES=1` on the same output root. All 30 completed 5-arm runs are reused untouched; only the 6 new `selective_symcc_afl_mutator` runs (`bind9` and `unbound` × 3 repeats = 18h on 2 slots) execute before unified 6-arm aggregation runs.
- **Rationale**: Both `libafl_dst1_mutator.so` and `selective_symcc_afl` are authored by this work, and selective DSE is designed as a targeted constraint-solving complement to AFL mutation. Evaluating all six arms directly answers both Reviewer-2 questions: (a) `selective_symcc_afl_mutator vs afl_dst1_mutator` isolates the net value of selective DSE on top of strong structured mutation, and (b) `selective_symcc_afl_mutator vs selective_symcc_afl` quantifies how structured mutation strengthens the hybrid loop.
- **Alternative considered**: Replacing `selective_symcc_afl` with `selective_symcc_afl_mutator` directly or leaving the combined arm conditional. Rejected because replacing `selective_symcc_afl` would confound selective DSE with custom mutation, while leaving it conditional would omit the full integrated system from the main RQ2/RQ4 results.

### Decision 5: Add a fail-closed paper-claim alignment gate in Bash + `jq`
- **Choice**: Implement `scripts/check_paper_claim_alignment.sh` verifying (1) zero `\pendingtag` / `PENDING_SERVER_24H_DATA` strings in `selective-dse-paper/`, (2) wall-clock duration and repeat-count agreement between `runs_manifest.json` and paper text/tables, (3) single-provenance `seed_count` uniformity in `rq1_granularity_comparison.json`, and (4) SHA-256 consistency of copied `.tsv` data files under `selective-dse-paper/data/`.
- **Rationale**: Prevents accidental submission of stale `24h` claims when `6h`/`3h` data is reported, or stale pre-fix RQ1 numbers.

## Risks / Trade-offs

- **[Compute budget for `n=5` and 24h runs on 4-core host]** → Mitigation: Execute P0 (~5m), P1 incremental 6th arm (6 runs × 6h / 2 slots = 18h, reusing all 30 completed 5-arm RQ2 runs), and P2 RQ4 dossier (~10m) directly on the current 4-core ARM64 host; design P3 (CVE TTT, e.g., 1h–3h × 5) and P4 (`n=5` + 2×2 ablation) to scale seamlessly via `--parallel-slots` when a 16+ core server is available, while the alignment gate enforces honest reporting of whatever wall budget (`6h` vs `24h`) was actually executed.
- **[Historical DNS CVE build drift on Clang 21 / ARM64]** → Mitigation: Screen candidate CVEs in a dedicated pre-check task (Task 3.1) for clean compilation under Clang 21 + SymCC before locking `cve_defects.lock.json`; fall back to a confirmed historical `libpng`/`libpcap` CVE + BIND9 assertion/semantic-oracle defect if an older BIND9 branch fails to compile cleanly with modern OpenSSL/libuv.
- **[`afl_dst1_mutator` + SymCC interaction noise]** → Mitigation: Unset `AFL_CUSTOM_MUTATOR_LIBRARY` in `symcc_fuzzing_helper`'s environment (already enforced in `run_equal_wall_benchmark.sh:806`) and record both `mutator_sha256` and `helper_sha256` in `run_manifest.json`.
- **[Working tree cleanliness during live campaigns]** → Mitigation: All planning artifacts live exclusively under `openspec/changes/strengthen-paper-competitiveness-roadmap/` until explicitly committed/applied after the current campaign completes.
