# Spec Delta

## Purpose

Isolate concurrent AFL++ and SymCC worker ports and reply timeouts in `named_experiment/run_named_afl_symcc.sh`, enable genuine AFL++ `-F` foreign queue synchronization via `symcc_fuzzing_helper --foreign-sync-only`, and record complete two-core equal-wall process-tree CPU accounting without introducing online differential watcher overhead.

## ADDED Requirements

### Requirement: Per-worker port isolation and decoupled SymCC reply timeout
`named_experiment/run_named_afl_symcc.sh` and `poison-stateful.env` SHALL render distinct listen and forwarder UDP ports in per-worker `named.conf` files for AFL master, AFL secondary, and SymCC helper, SHALL decouple `SYMCC_REPLY_TIMEOUT_MS` (default `5000`) from concrete AFL `REPLY_TIMEOUT_MS` (`80`), and SHALL default `poison-stateful` SymCC runs to `dst1_response_sections` and `SYMCC_SOLVER_TIMEOUT_MS=500`.

#### Scenario: Concurrent AFL and SymCC workers bind isolated UDP ports without contention
- **WHEN** `run_named_afl_symcc.sh` launches two-core greybox (`master` + `secondary`) or two-core hybrid (`master` + `symcc_fuzzing_helper`) configurations
- **THEN** each worker receives a distinct listen port and mutator forwarder port in its rendered `named.conf` so no two concurrent `named` processes contend on `55301`/`55300`

#### Scenario: SymCC target receives dedicated reply timeout while AFL keeps fast concrete timeout
- **WHEN** `poison-stateful` runs with `REPLY_TIMEOUT_MS=80` and `SYMCC_REPLY_TIMEOUT_MS=5000`
- **THEN** concrete AFL `named` receives `NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80` while SymCC `named` receives `NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=5000` so symbolic solving reaches `dns_rdata_fromwire` without premature reply timeout

### Requirement: Genuine AFL foreign queue sync with backward-compatible helper mode
`symcc_fuzzing_helper` SHALL support an opt-in `--foreign-sync-only` flag that writes validated candidates exclusively to `<helper_run_root>/<helper_run_name>/queue`, and `run_named_afl_symcc.sh` SHALL launch AFL master with `-F <helper_symcc_queue>`, `AFL_SYNC_TIME=1`, and `AFL_FINAL_SYNC=1` when SymCC is enabled while preserving legacy behavior when `--foreign-sync-only` is omitted.

#### Scenario: Live SymCC solved candidates import into AFL master via foreign sync
- **WHEN** `run_named_afl_symcc.sh` runs `symcc_fuzzing_helper --foreign-sync-only` alongside `afl-fuzz -M master -F <helper_symcc_queue>`
- **THEN** `symcc_fuzzing_helper` does not write untracked `,symcc` files into `master/queue`, and AFL master imports solved candidates as `sync:foreign_0` with accurate `corpus_imported` counts

#### Scenario: Legacy helper invocation without foreign-sync-only preserves existing regressions
- **WHEN** existing regression suites invoke `symcc_fuzzing_helper` without `--foreign-sync-only`
- **THEN** the helper retains existing queue copy behavior so all prior coverage-baseline and real-feedback tests continue to pass

### Requirement: Two-core equal-wall process-tree CPU accounting
`run_named_afl_symcc.sh` and `dnslabctl producer-manifest` SHALL measure descendant process-tree CPU time (`user_sec + sys_sec`) and wall time for each started worker (`afl_master`, `afl_secondary`, `symcc_helper`) and record them alongside the active variant switches (`ENABLE_DST1_MUTATOR`, `ENABLE_SYMCC`, `SYMCC_SELECTIVE_MODE`, `SYMCC_SOLVER_TIMEOUT_MS`) in `producer_execution_manifest.json`.

#### Scenario: Producer execution manifest records complete two-core worker telemetry
- **WHEN** any two-core equal-wall greybox or hybrid producer run completes
- **THEN** `producer_execution_manifest.json` SHALL record wall duration, per-component CPU times, `total_measured_cpu_sec`, and exact selective/mutator switch values without launching an online differential frontier watcher

### Requirement: Reproducible producer optimization profiles
The equal-wall harness SHALL expose `legacy` and `optimized` producer profiles. The legacy profile SHALL disable fast AFL bitmap synchronization, batch output filtering, edge-only filtering, and SymCC queue expansion. The optimized profile SHALL enable those four existing options. Each run manifest SHALL record the resolved profile and every individual switch so a Full/Selective × profile ablation can be executed and audited.

#### Scenario: Producer profile controls all four helper optimizations
- **WHEN** an equal-wall Full or Selective SymCC arm is run with either profile
- **THEN** the helper command line and run manifest SHALL contain the profile's exact fast-bitmap, batch-filter, edge-only-filter, and queue-expansion values

#### Scenario: Campaign includes the producer profile ablation
- **WHEN** the campaign is started with the producer-ablation option
- **THEN** it SHALL execute Full and Selective SymCC under both profiles with the same repeat seed, wall budget, target, and solver timeout
