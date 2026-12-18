# Proposal

## Why

Following the completion of the ARM64 compiler `ArrayType` fix (`16ef6f8`), the QSYM unsigned-overflow `(_ BitVec 1)` / `Bool` Z3 sort-mismatch fix (`7ffe62f`, which eliminated `SIGABRT` crashes inside BIND9's `cache_message` path and lifted `a_aaaa_answer` RQ1 new edges by +43%), and the initial RQ1/RQ2 empirical campaign, a publication-readiness competitiveness audit against our CCF-B Security Conference target ([`pcr.md`](../../../selective-dse-paper/pcr.md)) identified five concrete gaps that a critical reviewer ("Reviewer 2") is most likely to challenge:

1. **Mixed-provenance RQ1 granularity table**: [`run_rq1_solver_timeout_sensitivity.sh`](../../../scripts/run_rq1_solver_timeout_sensitivity.sh) currently measures `dst1_response_full` and `dst1_response_sections` live (`n=15` trials on the fixed runtime), while splicing `full` and `dst1_response_rdata` from the pre-fix frozen Phase 2 snapshot (`n=5` trials in `docs/phase2_go_no_go.json`), creating an unaligned sample-size and pre/post-fix comparison.
2. **Missing full integrated system arm (`selective_symcc_afl_mutator`)**: Both `libafl_dst1_mutator.so` and `selective_symcc_afl` are first-party components of this project, and selective DSE is designed specifically to complement structure-aware AFL++ mutation on deep symbolic constraints. On BIND9 (6h × 3), `afl_dst1_mutator` alone reaches a median of `5,952` stable edges (`24.4M–28.8M` execs). Without evaluating the combined arm `selective_symcc_afl_mutator` as a mandatory RQ2/RQ4/CVE arm, RQ2 only evaluates each component in isolation ("Mutator only" and "Selective DSE only") and lacks the complete six-arm incremental ablation (`afl_pp` → `afl_cmplog` → `afl_dst1_mutator` → `full_symcc_afl` → `selective_symcc_afl` → `selective_symcc_afl_mutator`).
3. **Unautomated RQ4 deep-branch source dossier**: While `dnslabctl rq4-attribute` exists in `dnslab_core`, there is no end-to-end script and `llvm-cov` coverage-build workflow producing a verified 3–5 branch source-level dossier proving that `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` exclusive edges reach security-critical parsing and cache-validation logic.
4. **Absence of real defect / historical CVE Time-to-Trigger (TTT) evidence**: Coverage and exclusive edges alone invite the security-venue critique that extra edges may not translate into faster vulnerability discovery.
5. **Statistical power (`n=3`), attribution (`2×2` producer ablation), and manuscript-to-data alignment**: With `n=3`, exact two-sided Mann–Whitney U cannot drop below $p = 0.10$ (paired sign-flip minimum $p = 0.25$); `selective-dse-paper/` currently references `24h` durations while the 4-core host runs `6h`/`3h`; and the 4 helper performance switches have not yet been ablated in a paired `2×2` run on the fixed runtime.

This change establishes a prioritized, ROI-ordered OpenSpec roadmap to close these five competitiveness gaps after the current ARM64 RQ1/RQ2/RQ3 campaign finishes.

## What Changes

- **Phase P0 (Immediate, ~5 min compute) — Unified Same-Environment RQ1 4-Granularity Alignment**:
  - Extend `scripts/run_rq1_solver_timeout_sensitivity.sh` to measure all four granularities (`full`, `dst1_response_full`, `dst1_response_sections`, `dst1_response_rdata`) on the exact same post-fix binary, host, and `--seeds <csv>` paired seed blocks (`n=15` each), adding explicit `seed_count` and per-seed normalized columns (`mean_generated_per_seed`, `mean_valid_per_seed`, `mean_stable_new_edges_per_seed`) to `rq1_granularity_comparison.{json,tsv}` and quarantining legacy Phase 2 frozen numbers as historical reference only.
- **Phase P1 (Mandatory Core System Arm) — First-Class Combined Arm (`selective_symcc_afl_mutator`) & Six-Arm RQ2 Evaluation**:
  - Promote `selective_symcc_afl_mutator` (AFL++ with `libafl_dst1_mutator.so` + Selective SymCC helper under the identical 2-core equal-wall budget) to a mandatory evaluated arm in RQ2 (`bind9` and `unbound`), establishing a complete six-arm incremental ablation: `afl_pp`, `afl_cmplog`, `afl_dst1_mutator` (Mutator only), `full_symcc_afl`, `selective_symcc_afl` (Selective DSE only), and `selective_symcc_afl_mutator` (Full Integrated System).
  - Reuse all 30 completed 5-arm RQ2 runs from `arm64_20261216` via `--reuse-completed` + `REUSE_PURE_AFL_BASELINES=1` and incrementally run the 6 new combined-arm runs (`bind9` and `unbound` × 3 repeats = 18h on 2 slots), followed by unified six-arm `dnslabctl equal-wall-aggregate` inference.
- **Phase P2 (High ROI, Core Paper Ammunition) — Automated RQ4 Exclusive Deep-Branch Source Dossier**:
  - Add a reproducible `llvm-cov` coverage-build recipe (for `bind9`, `unbound`, `libpng`, `libpcap`) and a post-campaign `scripts/run_rq4_dossier.sh` pipeline invoking `dnslabctl rq4-attribute` on both `exclusive/*_selective_exclusive_vs_greybox.edges` and `exclusive/*_selective_mutator_exclusive_vs_greybox.edges` to output a machine-verified dossier (`rq4_dossier.{json,tsv,md}`) detailing 3–5 security-relevant exclusive branches (file:line, minimal input SHA-256, candidate origin, DNS/parser semantic phase, and constraint rationale).
- **Phase P3 (Strong-Accept Upgrade) — Real Defect / Historical CVE Time-to-Trigger Benchmark**:
  - Define and lock 1–2 reproducible historical CVEs or confirmed resolver/parser defects (selected from BIND9/Unbound/libpng/libpcap with deterministic crash/sanitizer or semantic-oracle triggers) and add an equal-wall TTT runner (`scripts/run_cve_ttt_benchmark.sh`) comparing `afl_pp`, `afl_cmplog`, `afl_dst1_mutator`, `full_symcc_afl`, `selective_symcc_afl`, and (on DNS targets) `selective_symcc_afl_mutator`.
- **Phase P4 (Strong-Accept Scaling & Pre-Submission Gate) — Paired `2×2` Producer Ablation, `n>=5` Statistical Power, and Paper-to-Artifact Alignment Gate**:
  - Support paired `2×2` producer ablation (`--include-producer-ablation`) and `n>=5` multi-core server execution (`--repeats 5`, unlocking two-sided exact $p < 0.05$).
  - Add an automated pre-submission gate (`scripts/check_paper_claim_alignment.sh`) verifying that all numbers, wall durations (`6h`/`3h` vs `24h`), repeat counts (`n`), and RQ1–RQ4 six-arm tables in `selective-dse-paper/` match frozen JSON/TSV campaign artifacts with zero stale placeholders or mixed pre/post-fix snapshots.

### Out of Scope

- Does **not** interrupt, modify binaries, or invalidate the currently running ARM64 RQ1/RQ2/RQ3 campaign (`arm64_20261216`); implementation begins only after explicit user authorization (`openspec-apply-change`) and campaign completion.
- Does **not** build an online 6-resolver differential frontier daemon (`frontier_watcher`) or alter the core `compiler/` LLVM IR instrumentation pass.
- Does **not** introduce production Python dependencies into `scripts/` or `dnslab_core/` (all production tooling remains C++17 + Bash + `jq`).

## Capabilities

### New Capabilities
- `rq4-exclusive-branch-dossier`: Reproducible post-campaign orchestration and `llvm-cov` source-attribution pipeline turning both `selective_symcc_afl` and `selective_symcc_afl_mutator` exclusive edges (vs `afl_pp ∪ afl_cmplog ∪ afl_dst1_mutator`) into a machine-verified deep-branch dossier for RQ4.
- `cve-defect-reproduction-benchmark`: Locked historical CVE / confirmed parser-or-resolver defect reproduction harness measuring equal-wall Time-to-Trigger (TTT) and trigger rates across all evaluated fuzzing and hybrid arms (including `selective_symcc_afl_mutator` on DNS targets).
- `paper-claim-alignment-gate`: Automated pre-submission audit ensuring `selective-dse-paper/` tables (including the six-arm RQ2 table), durations, repeat counts, and quantitative claims strictly match verified post-fix campaign JSON/TSV artifacts.

### Modified Capabilities
- `cpp-dnslabctl-experiment-pipeline`: Require same-environment 4-granularity RQ1 sweeps with per-seed normalized outputs (no mixed pre-fix `n=5` snapshots in primary tables), statistical-power support for `n>=5` and complete six-arm incremental ablation inference for `selective_symcc_afl_mutator`, and explicit provenance accounting for verified pure-AFL baseline reuse.
- `benchmark-harness-and-mutator-efficiency`: Support the first-class combined `selective_symcc_afl_mutator` equal-wall arm pairing `libafl_dst1_mutator.so` with `selective_symcc_afl` under identical 2-core budgets (with exclusive-edge output vs greybox/CmpLog/Mutator), plus opt-in `llvm-cov` source-coverage builds for RQ4 attribution.

## Impact

- **Experiment Scripts**: `scripts/run_rq1_solver_timeout_sensitivity.sh`, `scripts/run_equal_wall_benchmark.sh`, `scripts/run_server_24h_campaigns.sh`, `scripts/build_structured_benchmarks.sh`, plus new `scripts/run_rq4_dossier.sh`, `scripts/run_cve_ttt_benchmark.sh`, and `scripts/check_paper_claim_alignment.sh`.
- **C++ Core (`dnslab_core/`)**: `dnslab_core/src/aggregation.cpp` (combined arm `selective_symcc_afl_mutator` comparisons & `n>=5` power notes) and `dnslab_core/src/main.cpp` (`rq4-attribute` dossier export polish).
- **Benchmark Manifests & Tests**: `experiments/benchmarks/` (locked CVE defect entries & optional `cov` build recipe), `test/` (regression tests for 4-granularity RQ1 output schema, combined arm manifest/wiring, RQ4 dossier pipeline, and paper-alignment checker).
- **Paper Artifacts & Roadmap**: `selective-dse-paper/{data,tables,sections}/` and `openspec/ROADMAP.md` (updated only upon apply/sync, keeping the live campaign working tree clean).
