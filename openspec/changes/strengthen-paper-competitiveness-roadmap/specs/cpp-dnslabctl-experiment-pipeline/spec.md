# Spec Delta

## ADDED Requirements

### Requirement: Same-environment four-granularity RQ1 measurement and per-seed normalization
The RQ1 sweep runner SHALL measure all four BIND9 symbolization granularities (`full`, `dst1_response_full`, `dst1_response_sections`, `dst1_response_rdata`) on the same post-fix runtime binary and paired `--seeds <csv>` set, emitting explicit `seed_count` and per-seed normalized columns without mixing frozen Phase 2 rows into primary comparison tables.

#### Scenario: Primary RQ1 granularity table aligns all four modes on identical seed count and binary
- **WHEN** `run_rq1_solver_timeout_sensitivity.sh` executes with `--seeds 11,23,37` and granularity comparison enabled
- **THEN** `rq1_granularity_comparison.json` and `rq1_granularity_comparison.tsv` SHALL report all four modes (`full`, `dst1_response_full`, `dst1_response_sections`, `dst1_response_rdata`) measured with identical `seed_count` (`15`), matching binary/runtime SHA-256 provenance, `negative_control_max_noise == 0`, and explicit per-seed normalized means, while storing any historical Phase 2 reference separately under metadata rather than as primary table rows

#### Scenario: Zero-crash runtime invariant holds across RQ1 granularity trials
- **WHEN** the four-granularity RQ1 sweep completes on `BIND9 v9.20.22`
- **THEN** every non-timed-out trial across all four modes SHALL exit cleanly (`exit_code == 0`) with zero `z3::exception` / `SIGABRT` crashes

### Requirement: High-power statistical aggregation and six-arm incremental ablation inference
`dnslabctl equal-wall-aggregate` SHALL support campaigns with `n >= 5` independent repeats and SHALL emit complete six-arm pairwise inference comparing `selective_symcc_afl_mutator` against every peer arm (including `vs afl_dst1_mutator` and `vs selective_symcc_afl`) alongside standard baseline comparisons.

#### Scenario: Combined mutator-plus-selective arm receives full incremental ablation inference
- **WHEN** a campaign manifest includes `selective_symcc_afl_mutator` alongside `afl_pp`, `afl_cmplog`, `afl_dst1_mutator`, `full_symcc_afl`, and `selective_symcc_afl` for the same target
- **THEN** `statistical_tests.json` and `delta_vs_baseline.tsv` SHALL include Mann–Whitney U $p$-values, Vargha–Delaney $\hat{A}_{12}$ effect sizes, and seed-matched paired sign-flip $p$-values for `selective_symcc_afl_mutator` against every peer arm, isolating both selective-DSE gain over `afl_dst1_mutator` and structured-mutation gain over `selective_symcc_afl`

#### Scenario: Low-repeat statistical ceiling is explicitly surfaced
- **WHEN** `dnslabctl equal-wall-aggregate` aggregates any comparison with fewer than 5 repeats per arm (`n < 5`)
- **THEN** the statistical output SHALL record the minimum achievable two-sided exact $p$-value for that sample size alongside the observed $p$-value so downstream reports cannot misinterpret insufficient sample size as absence of effect
