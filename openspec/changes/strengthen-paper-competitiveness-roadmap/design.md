# Design

## Context

See [`proposal.md`](proposal.md) for the competitiveness audit findings and motivation.

Current repository state as of `2026-12-20` (`paper/selective-dse`):
- Both SymCC compiler/runtime correctness blockers on ARM64 Clang 21 (`ArrayType` in `Symbolizer.cpp` and `(_ BitVec 1)` / `Bool` unsigned-overflow Z3 sort mismatch in `RuntimeCommon.cpp` / QSYM `Runtime.cpp`) are fixed and verified (`bind9` Pre-Gate B smoke `ok=14, fail=0`; RQ1 `Aborted=0` and `a_aaaa_answer` jumped from `235` to `336` edges).
- In `experiments/results/arm64_20261216`, RQ1 and all 30/30 RQ2 runs (`bind9` + `unbound`, 5 arms × 3 repeats × 6h) have completed (`docs/RQ2_ARM64_ExperimentDataAndUnboundDiagnosis.md`), while RQ3 (`3h × 3`) is actively running.
- Completed RQ2 forensic diagnosis revealed a general DSE bottleneck on Unbound: `util/storage/lookup3.c::hashlittle` (`1,416` `_sym_*` relocations) is unconditionally invoked per RR in `msgparse.c`/`dname.c` and branched on via `p->hash == h`, driving `35.9 ms/q` Z3 latency (`4.7×` BIND9), ~`89` `90s` hard-kill timeouts per run (`37%` Core 2 wasted; `268` timeouts yielding `7` staged seeds), and zero AFL imports in Hours 2–6; meanwhile `afl_dst1_mutator` won `A12 = 1.000` on both resolvers.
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
  2. **P1a**: Automatic, annotation-free three-layer defense against hash/crypto/non-linear symbolic stalls (compile-time IR mixing auto-concretizer + runtime QSYM `Expr` complexity auto-concretizer + adaptive branch-site circuit breaker & budget/Unbound harness alignment).
  3. **P1b**: First-class combined arm (`selective_symcc_afl_mutator`, with `opportunistic_worker2`) completing the six-arm incremental RQ2 ablation (`afl_pp`, `afl_cmplog`, `afl_dst1_mutator`, `full_symcc_afl`, `selective_symcc_afl`, `selective_symcc_afl_mutator`) on both `bind9` and unblocked `unbound`.
  4. **P2**: Automated, replay-verified RQ4 exclusive deep-branch dossier covering both `selective_symcc_afl` and `selective_symcc_afl_mutator` with `llvm-cov` source line attribution.
  5. **P3**: Reproducible 1–2 historical CVE / confirmed-defect Time-to-Trigger (TTT) evaluation suite (including `selective_symcc_afl_mutator` on DNS targets).
  6. **P4**: Paired `2×2` producer ablation, `n >= 5` statistical-power scaling, and automated fail-closed paper-to-artifact provenance alignment gate before submission.

**Non-Goals:**
- Building an online cross-resolver differential frontier daemon (`frontier_watcher`) — deferred to thesis follow-up.
- Replacing QSYM or modifying Z3 internal SMT decision procedures (our defense operates cleanly at the LLVM IR, QSYM expression-builder, and solver-dispatch layers).
- Requiring manual per-function hash/crypto annotations for every new benchmark target.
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
- **Incremental reuse plan with live `arm64_20261216`**: After the active RQ3 campaign finishes and P1a lands, invoke `run_server_24h_campaigns.sh --suite rq2 --include-combined-mutator-arm --reuse-completed` with `REUSE_PURE_AFL_BASELINES=1`. All 15 completed BIND9 runs (or 9 pure-AFL baselines if P1a is also enabled uniformly on BIND9) and all 9 completed Unbound pure-AFL runs (`afl_pp`, `afl_cmplog`, `afl_dst1_mutator`) are reused untouched; Unbound's unblocked SymCC arms and the 6 `selective_symcc_afl_mutator` runs execute cleanly before unified 6-arm aggregation runs.
- **Rationale**: Both `libafl_dst1_mutator.so` and `selective_symcc_afl` are authored by this work, and selective DSE is designed as a targeted constraint-solving complement to AFL mutation. Evaluating all six arms directly answers both Reviewer-2 questions: (a) `selective_symcc_afl_mutator vs afl_dst1_mutator` isolates the net value of selective DSE on top of strong structured mutation, and (b) `selective_symcc_afl_mutator vs selective_symcc_afl` quantifies how structured mutation strengthens the hybrid loop.
- **Alternative considered**: Replacing `selective_symcc_afl` with `selective_symcc_afl_mutator` directly or leaving the combined arm conditional. Rejected because replacing `selective_symcc_afl` would confound selective DSE with custom mutation, while leaving it conditional would omit the full integrated system from the main RQ2/RQ4 results.

### Decision 5: Add a fail-closed paper-claim alignment gate in Bash + `jq`
- **Choice**: Implement `scripts/check_paper_claim_alignment.sh` verifying (1) zero `\pendingtag` / `PENDING_SERVER_24H_DATA` strings in `selective-dse-paper/`, (2) wall-clock duration and repeat-count agreement between `runs_manifest.json` and paper text/tables, (3) single-provenance `seed_count` uniformity in `rq1_granularity_comparison.json`, and (4) SHA-256 consistency of copied `.tsv` data files under `selective-dse-paper/data/`.
- **Rationale**: Prevents accidental submission of stale `24h` claims when `6h`/`3h` data is reported, or stale pre-fix RQ1 numbers.

### Decision 6: Automatic, annotation-free three-layer defense against hash/crypto/non-linear symbolic stalls
- **Choice**: Eliminate hash/crypto/checksum stalls without maintaining manual per-function allow/blocklists via three complementary, opt-in layers applied identically to both `full` and `selective` SymCC arms:
  1. **Layer 1 — Compile-Time IR Auto-Detector (`compiler/Pass.cpp`, `SYMCC_AUTO_CONCRETIZE_NONLINEAR`)**: Analyze each LLVM `Function` for cyclic SSA `PHI` bit-mixing recurrences (ARX rounds combining `Xor` + `Shl`/`LShr`/`AShr`/`llvm.fshl`/`llvm.fshr`/`Mul` + `Add`/`Sub`) and constant-table XOR loops (`crc32` / S-box). Apply a strict purity guard (leaf/read-only-memory scalar or digest-writing functions with low protocol control-flow / no external protocol calls) so real parser functions are never concretized. Log every auto-concretized function + score to `SYMCC_AUTO_CONCRETIZE_REPORT`, with optional `SYMCC_CONCRETIZE_FUNCTIONS` / `SYMCC_FORCE_SYMBOLIZE_FUNCTIONS` overrides for ablation only.
  2. **Layer 2 — Runtime Expression Complexity Auto-Concretizer (`qsym::Expr` / `ExprBuilder` / `Runtime.cpp`, `SYMCC_MAX_EXPR_MIX_SCORE`, `SYMCC_MAX_EXPR_DEPTH`)**: Cache two $O(1)$ integer metrics per `Expr` node (`mix_score_` and `depth_`; linear ops `Extract`/`Concat`/`ZExt`/`SExt`/`Read` add `0`; non-linear `Xor`/`Mul`/`Div`/`Shift` and ARX transitions add `1–2`). When a newly built expression exceeds `SYMCC_MAX_EXPR_MIX_SCORE` (calibrated default `~20–24`) or `SYMCC_MAX_EXPR_DEPTH` (default `~64`), immediately return concrete `nullptr` shadow. This catches `static inline` hashes (e.g., BIND9 `isc_siphash24_one`), cross-function loops (`dname_pkt_hash`), and unknown/custom crypto mid-computation *before* AST blowup, while leaving normal protocol parsing (`mix_score ≈ 0–4`) 100% symbolic.
  3. **Layer 3 — Online Solver Circuit Breaker & Process/Harness Budgeting (`EnhancedQsymSolver`, `run_equal_wall_benchmark.sh`, Unbound patches)**: Track consecutive Z3 timeouts per `site_id` (`SYMCC_SITE_TIMEOUT_LIMIT`, default `2`) and distinct input-byte dependency fan-in (`SYMCC_MAX_CONSTRAINT_DEPS`, default `32`) to automatically cool down intractable branch sites; wire existing `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` (e.g., `8000`) and `SYMCC_RUN_TIMEOUT_SEC` (e.g., `20`) into equal-wall hybrid runs; and relax Unbound's SymCC-mode RTT/retry settings (`infra-cache-max-rtt=5000`, `jostle-timeout=5000`, `max-sent-count=1`, dedup shadow reinjection, `SO_RCVTIMEO=5ms`) without touching AFL binaries.
- **Conceptual boundary (internal hashes vs protocol checksums)**: Concretizing internal data-structure hashes (`lookup3`, `SipHash`, `FNV`, `jhash`) is semantically lossless because exact linear key comparisons (`type ==`, `dname_compare == 0`) immediately follow bucket lookup and remain symbolic. Concretizing protocol integrity checksums (`CRC32`, `Adler32`) prevents solver stalls, while checksum repair remains an orthogonal mutator/post-processor concern.
- **Rationale**: Solves both coupled pathologies (non-solver AST explosion AND Z3 inversion timeouts) generally across unseen targets without manual annotation burden, and makes the defense itself a clean, principled systems contribution alongside selective byte-range symbolization.
- **Alternative considered**: Hand-annotating `lookup3.c` only in Unbound's `Makefile`. Rejected as target-specific, brittle against inlining (`siphash.h`), and ungeneralizable to RQ3/real-world binaries.

## Risks / Trade-offs

- **[Over-concretization of legitimate protocol arithmetic under Layer 1 / Layer 2]** → Mitigation: Enforce the Layer 1 purity guard, calibrate `SYMCC_MAX_EXPR_MIX_SCORE` / `SYMCC_MAX_EXPR_DEPTH` across BIND9, Unbound, c-ares, libpcap, and libpng microbenchmarks (verifying zero loss of linear protocol-field solving and zero BIND9 RQ1 coverage regression), emit `SYMCC_AUTO_CONCRETIZE_REPORT` for manual audit, and keep all three layers toggleable for controlled ablation.

- **[Compute budget for `n=5` and 24h runs on 4-core host]** → Mitigation: Execute P0 (~5m), P1 incremental 6th arm (6 runs × 6h / 2 slots = 18h, reusing all 30 completed 5-arm RQ2 runs), and P2 RQ4 dossier (~10m) directly on the current 4-core ARM64 host; design P3 (CVE TTT, e.g., 1h–3h × 5) and P4 (`n=5` + 2×2 ablation) to scale seamlessly via `--parallel-slots` when a 16+ core server is available, while the alignment gate enforces honest reporting of whatever wall budget (`6h` vs `24h`) was actually executed.
- **[Historical DNS CVE build drift on Clang 21 / ARM64]** → Mitigation: Screen candidate CVEs in a dedicated pre-check task (Task 3.1) for clean compilation under Clang 21 + SymCC before locking `cve_defects.lock.json`; fall back to a confirmed historical `libpng`/`libpcap` CVE + BIND9 assertion/semantic-oracle defect if an older BIND9 branch fails to compile cleanly with modern OpenSSL/libuv.
- **[`afl_dst1_mutator` + SymCC interaction noise]** → Mitigation: Unset `AFL_CUSTOM_MUTATOR_LIBRARY` in `symcc_fuzzing_helper`'s environment (already enforced in `run_equal_wall_benchmark.sh:806`) and record both `mutator_sha256` and `helper_sha256` in `run_manifest.json`.
- **[Working tree cleanliness during live campaigns]** → Mitigation: All planning artifacts live exclusively under `openspec/changes/strengthen-paper-competitiveness-roadmap/` until explicitly committed/applied after the current campaign completes.
