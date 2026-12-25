# Spec Delta

## MODIFIED Requirements

### Requirement: Native C++ RQ4 exclusive-edge attribution and release-metric backfill
`dnslabctl` SHALL provide native C++ subcommands (with zero Python dependency) to backfill completed solver metrics from raw `symcc_sync/stats` archives and to attribute `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` exclusive edges to minimal triggering inputs, isolated `llvm-cov` source/line/branch locations, differential `cov(case) \ cov(greybox_union)` attributions, and DNS semantic phase buckets.

#### Scenario: Release solver-time backfill extracts exact completed metrics from raw stats
- **WHEN** `dnslabctl backfill-helper-metrics` inspects a run directory containing raw `symcc_sync/stats`
- **THEN** it SHALL emit a sidecar JSON containing parsed `successful_executions`, `failed_executions`, `ok_time_ms`, `fail_time_ms`, `solver_time_sec`, and `symcc_queue_expansions` without mutating archived Release files

#### Scenario: RQ4 attribution produces a machine-readable exclusive-edge dossier
- **WHEN** `dnslabctl rq4-attribute` receives an exclusive edge list, corpus directory, and coverage binary
- **THEN** it SHALL identify minimal triggering inputs per exclusive edge, map covered functions/lines when an LLVM coverage binary is supplied, and emit a structured JSON/TSV dossier

#### Scenario: RQ4 attribution isolates coverage runtime libraries and includes shared objects
- **WHEN** `dnslabctl rq4-attribute` is invoked with `--cov-bin <bin>`, `--cov-ld-library-path <paths>`, and one or more repeatable `--cov-object <so>` arguments
- **THEN** `afl-showmap` SHALL continue using `--ld-library-path`, the coverage binary SHALL execute exclusively with `LD_LIBRARY_PATH` set to `--cov-ld-library-path`, and `llvm-cov export` SHALL pass every `--cov-object` alongside `--cov-bin` so shared-library targets such as BIND9 (`libdns`, `libns`, `libisc`) generate valid `.profraw` profiles and resolve symbols cleanly

#### Scenario: Differential llvm-cov attribution subtracts greybox-union coverage
- **WHEN** `dnslabctl rq4-attribute` receives `--greybox-profdata <merged.profdata>` alongside `--cov-bin`
- **THEN** it SHALL compute per-case differential coverage (`cov(case) \ cov(greybox_union)`) at function, executed-line (`file:line`), and branch-region granularity (without forcing `--skip-branches`), emitting concise `differential_functions`, `differential_lines`, and `differential_branches` fields in `rq4_dossier.json` and `rq4_dossier.tsv`

## ADDED Requirements

### Requirement: Reproducible P1a layer ablation and paired 2x2 producer ablation pipelines
The experiment toolchain (implemented strictly in C++17 + Bash + `jq`) SHALL support a controlled P1a layer-by-layer microbenchmark ablation (`Baseline` -> `+L1` -> `+L1+L2` -> `+L1+L2+L3`) on Unbound's locked calibration seeds and paired `2×2` producer-profile ablation (`Full`/`Selective` × `legacy`/`optimized`) on BIND9, plus `n >= 5` repeat aggregation across core RQ2/RQ3 arms.

#### Scenario: P1a layer ablation isolates marginal timeout and solver-time impact of each defense layer
- **WHEN** the P1a ablation runner executes the four layer configurations (`Baseline`, `+L1`, `+L1+L2`, `+L1+L2+L3`) across the 15 locked Unbound calibration seeds under identical solver and wall timeouts
- **THEN** it SHALL output machine-readable JSON/TSV reporting per-configuration timeout count, mean/median/max wall time, solver time, and generated candidates for direct table inclusion

#### Scenario: Paired 2x2 producer ablation isolates selective symbolization from producer optimizations
- **WHEN** `scripts/run_server_24h_campaigns.sh --suite rq2 --include-producer-ablation` runs on BIND9 and is aggregated by `dnslabctl equal-wall-aggregate`
- **THEN** `summary.tsv` and `statistical_tests.json` SHALL report all four `2×2` cells (`full`/`selective` × `legacy`/`optimized`) with pairwise effect sizes isolating selective symbolization gain under both legacy and optimized producer profiles
