# Spec Delta

## ADDED Requirements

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
`dnslabctl` SHALL provide native C++ subcommands (with zero Python dependency) to backfill completed solver metrics from raw `symcc_sync/stats` archives and to attribute `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` exclusive edges to minimal triggering inputs, source locations (via `llvm-cov`), and DNS semantic phase buckets.

#### Scenario: Release solver-time backfill extracts exact completed metrics from raw stats
- **WHEN** `dnslabctl backfill-helper-metrics` inspects a run directory containing raw `symcc_sync/stats`
- **THEN** it SHALL emit a sidecar JSON containing parsed `successful_executions`, `failed_executions`, `ok_time_ms`, `fail_time_ms`, `solver_time_sec`, and `symcc_queue_expansions` without mutating archived Release files

#### Scenario: RQ4 attribution produces a machine-readable exclusive-edge dossier
- **WHEN** `dnslabctl rq4-attribute` receives an exclusive edge list, corpus directory, and coverage binary
- **THEN** it SHALL identify minimal triggering inputs per exclusive edge, map covered functions/lines when an LLVM coverage binary is supplied, and emit a structured JSON/TSV dossier
