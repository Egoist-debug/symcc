# cpp-dnslabctl-experiment-pipeline Specification

## Purpose

Consolidate all DNS differential fuzzing orchestration, triage, statistical aggregation, input-model evaluation, multi-resolver reporting, and shell workflow helpers into `dnslabctl` as a single C++ source of truth.

## Requirements

### Requirement: Complete single-source dnslabctl CLI surface
`dnslabctl` SHALL provide native C++ implementations for all retained experiment and analysis commands (`follow-diff`, `triage`, `triage-report`, `parse-cache`, `replay-diff-cache`, `dump-cache`, `fetch`, `input-model-eval`, `campaign-aggregate`, `campaign-matrix`, `resolver-matrix-aggregate`, `rq3-snapshot`, `resolver-capability-report`) and emit `dnslabctl` regenerate commands in all generated reports.

#### Scenario: Report artifacts reference dnslabctl regenerate commands
- **WHEN** `dnslabctl report` or `dnslabctl campaign-report` generates `evidence_bundle.json`
- **THEN** every artifact `regenerate_command` SHALL invoke `dnslabctl` and SHALL NOT reference `python3 -m tools.dns_diff.cli`

#### Scenario: Continuous follow-diff and offline triage rewrite
- **WHEN** a caller runs `dnslabctl follow-diff` or `dnslabctl triage --root <dir> --rewrite`
- **THEN** `dnslabctl` SHALL continuously consume queue entries or rewrite existing `triage.json` filter labels and `cluster_key` values using the unified C++ cache projection contract

### Requirement: Strict JSON parsing and statistical confidence contract
`dnslabctl` SHALL parse JSON inputs using a single shared parser that preserves strict distinctions among integers, floating-point numbers, booleans, and strings, and SHALL compute sample standard deviation (`n-1`) and 95% Student-t confidence intervals while rejecting malformed metric types.

#### Scenario: Single-run statistics preserve NA/null instead of zero
- **WHEN** `dnslabctl campaign-aggregate` aggregates an experiment variant with only `1` run
- **THEN** `variance_status` SHALL be `insufficient_runs`, `sample_stddev`, `standard_error`, `ci95_lower`, and `ci95_upper` SHALL be `null`/`NA`, and `rq3-snapshot` SHALL preserve `NA` for unverified mean/interval fields

#### Scenario: Numeric strings and booleans rejected in metric aggregation
- **WHEN** an input `summary.json` supplies a boolean (`true`/`false`) or quoted string (such as `"1.0"`) for a numeric metric field
- **THEN** `dnslabctl` statistics computation SHALL reject the value with an error rather than coercing it into a float

### Requirement: Canonical three-variant matrix runner and provenance separation
`dnslabctl campaign-matrix` SHALL execute the canonical three-variant generation set (`full_stack`, `afl_only`, `no_mutator`) defined in `experiments/matrices/*.json`, record explicit `execution_mode`, and compute `v2` queue snapshot digests excluding `*.meta.json` sidecar files.

#### Scenario: Matrix execution outputs canonical variants and v2 digest
- **WHEN** `dnslabctl campaign-matrix` runs with a matrix configuration under `experiments/matrices/`
- **THEN** it SHALL produce `variant_summary.tsv` and `matrix_manifest.json` containing the three canonical variants, explicit `execution_mode`, and `sha256-relative-path-size-content-v2` queue digests unaffected by `*.meta.json` edits

#### Scenario: Multi-resolver aggregation preserves execution_mode and grouping columns
- **WHEN** `dnslabctl resolver-matrix-aggregate` merges multiple resolver `variant_summary.tsv` outputs
- **THEN** `resolver_variant_summary.tsv` and `resolver_full_stack.tsv` SHALL preserve `execution_mode`, `generation_evidence`, `source_queue_dir`, and all metric statistics columns in their headers

### Requirement: Fair input-model evaluation with per-sample metadata
`dnslabctl input-model-eval` SHALL evaluate `dst1_transcript`, `query_only`, `random_packet`, and `legacy_response_tail` models against `BIND9`, write per-sample `sample.meta.json` files with SHA-256 identity and command provenance, and report unapplicable `effective_post_check_rate` as `null` rather than `0.0`.

#### Scenario: Timeout or non-applicable post-check does not produce false zero metrics
- **WHEN** a sample execution times out or belongs to a model without post-check capability
- **THEN** `input-model-eval` SHALL keep timeout samples explicitly accounted for in failure denominators and output `null`/`NA` for non-applicable post-check rates

### Requirement: Shell helper subcommands for producer orchestration
`dnslabctl` SHALL expose `queue-snapshot-digest`, `producer-manifest`, and `frontier-sync` subcommands so shell orchestration scripts manage queue digests, producer manifests, and semantic frontier synchronization without inline Python.

#### Scenario: Producer scripts invoke dnslabctl for manifest and digest updates
- **WHEN** `named_experiment/run_named_afl_symcc.sh` records `producer_execution_manifest.json` or computes a queue snapshot
- **THEN** `dnslabctl producer-manifest` and `dnslabctl queue-snapshot-digest` SHALL produce valid JSON manifests and deterministic `v2` SHA-256 digests directly

### Requirement: Complete pairwise statistical inference for selective_symcc_afl
Equal-wall campaign aggregation in `dnslabctl` SHALL compute independent-sample Mann–Whitney U, Vargha–Delaney $\hat{A}_{12}$, and seed-matched paired sign-flip randomization tests comparing `selective_symcc_afl` against every other arm present for the same target, in addition to baseline comparisons against `afl_pp` and legacy-vs-optimized producer ablations.

#### Scenario: Aggregation emits Selective comparisons against Full, CmpLog, and Mutator arms
- **WHEN** `dnslabctl equal-wall-aggregate` processes a campaign manifest containing `afl_pp`, `afl_cmplog`, `afl_dst1_mutator`, `full_symcc_afl`, and `selective_symcc_afl`
- **THEN** `statistical_tests.json` and `delta_vs_baseline.tsv` SHALL include pairwise comparison rows with `selective_symcc_afl` against each peer arm alongside all `afl_pp` baseline rows

#### Scenario: Legacy selective_symcc arm name remains supported
- **WHEN** `dnslabctl equal-wall-aggregate` aggregates an older manifest using the arm name `selective_symcc`
- **THEN** pairwise comparisons against `selective_symcc` SHALL continue to be emitted without breaking existing tests

### Requirement: Accurate process-tree worker CPU accounting via cgroup v2 or /proc fallback
The equal-wall benchmark runner SHALL measure full worker process-tree CPU time—including persistent-mode AFL++ children and forkserver descendants—using cgroup v2 `cpu.stat` when available, falling back to live `/proc` process-tree traversal combined with `/usr/bin/time` and recording the active accounting method in `run_result.json`.

#### Scenario: Persistent AFL++ child CPU is captured completely
- **WHEN** an equal-wall run executes an AFL++ worker with a persistent child process for wall budget `T`
- **THEN** `worker1_cpu_sec` and `worker2_cpu_sec` SHALL reflect cumulative process-tree CPU time rather than omitting unwaited persistent child CPU, and `cpu_breakdown.accounting_method` SHALL record `cgroup_v2` or `proc_tree_rusage`

#### Scenario: Unavailable cgroup delegation falls back cleanly without failing the run
- **WHEN** cgroup v2 delegation is unavailable to an unprivileged runner
- **THEN** the runner SHALL automatically fall back to `/proc` process-tree accounting with explicit provenance in `run_result.json`

### Requirement: Shutdown-interruption-tolerant solver time telemetry
When wall-budget termination interrupts an in-flight SymCC execution at run end, the equal-wall runner SHALL still preserve the cumulative completed `solver_time_sec` from all finished executions while separately recording `interrupted_executions` and `interrupted_wall_sec` with an explicit status.

#### Scenario: Final-execution SIGTERM does not erase completed solver time
- **WHEN** `symcc_fuzzing_helper` finishes at least one SymCC execution with observed solver time and receives `SIGTERM` during a subsequent execution
- **THEN** `run_result.json` SHALL report numeric `metrics.solver_time_sec` from completed executions, set `metric_status.solver_time` to `completed_only_tail_interrupted`, and record `interrupted_executions` and `interrupted_wall_sec`

#### Scenario: Zero completed solver observations remain null
- **WHEN** no SymCC execution completes with an observed solver time
- **THEN** `metrics.solver_time_sec` SHALL remain `null` and `metric_status.solver_time` SHALL remain `incomplete`

### Requirement: Non-intrusive offline timeseries coverage reconstruction
By default, periodic timeseries coverage scoring SHALL record lightweight in-run queue snapshots without invoking `afl-showmap` during the `[0, WALL_SEC]` fuzzing window, and SHALL reconstruct 3-run intersected `timeseries.tsv` coverage offline after worker shutdown while preserving separate `sampling_cpu_sec` and `evaluation_cpu_sec` accounting.

#### Scenario: Offline timeseries replay eliminates in-run CPU contention
- **WHEN** `run_equal_wall_benchmark.sh` runs with `--sample-interval-sec > 0` under the default offline timeseries mode
- **THEN** `afl-showmap` SHALL NOT execute while fuzzing workers are active, `timeseries.tsv` SHALL be populated after workers exit via 3-run denoised replay, and `total_measured_cpu_sec` SHALL equal `worker_cpu_sec + sampling_cpu_sec + evaluation_cpu_sec`

#### Scenario: Explicit online sampling mode remains selectable for compatibility
- **WHEN** a caller passes `--timeseries-mode online`
- **THEN** the runner SHALL execute periodic in-run scoring inside the allocated two-CPU set as before

### Requirement: Reliable multi-slot, multi-architecture campaign orchestration and RQ1 paired sweeps
Campaign scripts SHALL define `LOCK_FILE` explicitly, allow all configured `--parallel-slots` up to available 2-CPU pairs regardless of `REPEATS`, pass `--include-producer-ablation` through `run_campaigns.sh`, resolve build release directories from host architecture, avoid running CmpLog instrumentation on BIND9 secondary workers, and support multi-seed paired RQ1 sweeps with batched candidate validation.

#### Scenario: High-core campaign uses all requested parallel slots
- **WHEN** `run_server_24h_campaigns.sh` runs with `--repeats 3 --parallel-slots 6` on a host with at least 12 CPUs
- **THEN** up to 6 two-CPU slots SHALL execute concurrently without being capped at 3 slots, and `verify_symcc_pre_gates` SHALL resolve `LOCK_FILE` without requiring caller environment exports

#### Scenario: Multi-seed RQ1 sweep emits paired per-seed-class timeout blocks
- **WHEN** `run_rq1_solver_timeout_sensitivity.sh` executes with `--seeds 11,23,37`
- **THEN** it SHALL run all configured solver timeouts within each `(seed_class, random_seed)` block in deterministic shuffled order and validate candidates in batch without per-file subprocess forks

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

### Requirement: Reproducible P1a layer ablation and paired 2x2 producer ablation pipelines
The experiment toolchain (implemented strictly in C++17 + Bash + `jq`) SHALL support a controlled P1a layer-by-layer microbenchmark ablation (`Baseline` -> `+L1` -> `+L1+L2` -> `+L1+L2+L3`) on Unbound's locked calibration seeds and paired `2×2` producer-profile ablation (`Full`/`Selective` × `legacy`/`optimized`) on BIND9, plus `n >= 5` repeat aggregation across core RQ2/RQ3 arms.

#### Scenario: P1a layer ablation isolates marginal timeout and solver-time impact of each defense layer
- **WHEN** the P1a ablation runner executes the four layer configurations (`Baseline`, `+L1`, `+L1+L2`, `+L1+L2+L3`) across the 15 locked Unbound calibration seeds under identical solver and wall timeouts
- **THEN** it SHALL output machine-readable JSON/TSV reporting per-configuration timeout count, mean/median/max wall time, solver time, and generated candidates for direct table inclusion

#### Scenario: Paired 2x2 producer ablation isolates selective symbolization from producer optimizations
- **WHEN** `scripts/run_server_24h_campaigns.sh --suite rq2 --include-producer-ablation` runs on BIND9 and is aggregated by `dnslabctl equal-wall-aggregate`
- **THEN** `summary.tsv` and `statistical_tests.json` SHALL report all four `2×2` cells (`full`/`selective` × `legacy`/`optimized`) with pairwise effect sizes isolating selective symbolization gain under both legacy and optimized producer profiles
