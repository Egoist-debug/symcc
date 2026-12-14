# Spec Delta

## ADDED Requirements

### Requirement: Non-parametric statistical significance and effect size reporting
`dnslabctl` statistics and multi-run comparison outputs SHALL compute two-sided Mann-Whitney U *p*-values and Vargha-Delaney $\hat{A}_{12}$ effect sizes across repeated runs (`n >= 3`) between compared fuzzing variants or tools, outputting `statistical_tests.json` and columns in `delta_vs_baseline.tsv`.

#### Scenario: Multi-run comparison produces valid Mann-Whitney U and A12 statistics
- **WHEN** two comparable variants or tools each provide at least `3` valid numeric observations for a metric
- **THEN** `dnslabctl` SHALL compute and persist exact or tie-corrected two-sided Mann-Whitney U *p*-value, Vargha-Delaney $\hat{A}_{12} \in [0, 1]$, `sample_stddev (n-1)`, and 95% Student-t confidence interval

#### Scenario: Insufficient runs or non-numeric metrics preserve null and NA safely
- **WHEN** either compared group has fewer than `3` observations or missing metric values
- **THEN** `dnslabctl` SHALL emit `null`/`NA` and `insufficient_runs` status rather than fabricating zero *p*-values or coercing missing values to `0`

### Requirement: Time-series convergence snapshots and equal-wall multi-target summaries
`dnslabctl` campaign aggregation SHALL emit periodic `timeseries.tsv` snapshots indexed by elapsed wall-clock seconds and aggregate two-core equal-wall comparisons across multiple structured targets while preserving backward compatibility with legacy three-variant matrices.

#### Scenario: Time-series export records monotonic coverage progression across runs
- **WHEN** a multi-target equal-wall campaign completes with periodic coverage sampling enabled
- **THEN** `timeseries.tsv` SHALL contain per-run and aggregated mean/CI rows indexed by non-decreasing elapsed seconds for de-noised unique `afl-showmap` edges, `corpus_imported`, and valid corpus size

### Requirement: Run provenance validation and resource accounting
Every equal-wall run SHALL persist a canonical run manifest containing its target, arm, repeat index, wall budget, random seed, solver budget, producer profile, benchmark-lock digest, executable digests, seed-corpus digest, and source revision. Resume logic SHALL reuse a completed run only when its manifest matches the requested configuration. Campaign workers SHALL inherit a fixed two-CPU affinity, and periodic coverage scoring CPU time SHALL be reported separately from worker CPU time and in total measured CPU time.

#### Scenario: Resume accepts only a matching complete run
- **WHEN** `--reuse-completed` encounters a result with a missing or mismatching manifest
- **THEN** the campaign SHALL preserve that result in an isolated stale-run directory and execute the requested configuration instead of merging the old result

#### Scenario: Sampling and worker CPU are reported separately
- **WHEN** an equal-wall run performs periodic `afl-showmap` scoring
- **THEN** its result SHALL report worker CPU, sampling CPU, and their sum, with both workers constrained to the allocated two-CPU set

### Requirement: Machine-readable SymCC and candidate-flow telemetry
The SymCC helper SHALL atomically publish cumulative execution count, solver-query count, solver time, generated candidate count, staged candidate count, queue expansions, execution failures, and shutdown-interrupted executions. The equal-wall runner SHALL include this payload in `run_result.json`. Solver outcome counts SHALL remain `null` with an explicit status when the active backend does not emit SAT/UNSAT/timeout outcomes.

#### Scenario: Complete helper telemetry survives normal and signal-driven shutdown
- **WHEN** the helper exits after its wall budget or receives SIGINT/SIGTERM
- **THEN** it SHALL publish a final atomic metrics file and the runner SHALL copy its available counters into the run result

#### Scenario: Missing or unsupported solver telemetry is not reported as zero
- **WHEN** the helper metrics file is absent, invalid, or the backend omits solver outcome codes
- **THEN** the run result SHALL use `null` and a status explaining which telemetry is incomplete or unavailable

### Requirement: Paired analysis for shared repeat seeds
Equal-wall campaign aggregation SHALL match observations by repeat index and random seed and report paired per-block differences with a two-sided paired randomization test when at least three complete blocks are available. Existing independent-sample Mann–Whitney U and Vargha-Delaney outputs SHALL remain available for compatibility.

#### Scenario: Matched runs produce paired differences and randomization inference
- **WHEN** candidate and baseline runs contain matching repeat indices and random seeds
- **THEN** aggregation SHALL report each matched difference, paired sample count, and a paired randomization *p*-value, excluding unmatched or incomplete blocks

#### Scenario: Legacy results remain aggregatable
- **WHEN** a campaign contains results without seed or manifest metadata
- **THEN** existing summary and Mann–Whitney outputs SHALL remain available while paired statistics report an explicit unavailable status
