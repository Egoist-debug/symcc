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
