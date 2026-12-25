# Spec Delta

## MODIFIED Requirements

### Requirement: Yield-gated queue expansion and improved testcase scoring
`symcc_fuzzing_helper` SHALL gate `--expand-symcc-queue` with a sliding-window staged yield threshold (`--min-expand-yield`), deprioritize foreign-sync duplicates and oversized inputs in `score_testcase`, favor compact valid high-novelty seeds, and support an optional `--max-symcc-input-bytes <N>` cap skipping oversized seeds before spawning SymCC.

#### Scenario: Low-yield SymCC queue expansion throttles automatically
- **WHEN** `--expand-symcc-queue` is enabled and consecutive SymCC expansion executions produce staged yield below the configured threshold after warmup
- **THEN** the helper SHALL pause further expansion until new AFL queue inputs advance coverage, recording suppressed expansion opportunities in stats

#### Scenario: Foreign-sync near-duplicates are scored below fresh AFL discoveries
- **WHEN** both a fresh native AFL queue item and an AFL `sync:foreign_0` re-import are eligible for SymCC execution
- **THEN** `score_testcase` SHALL prioritize the fresh native AFL discovery over the already-solved foreign-sync re-import

#### Scenario: Oversized queue seeds above configured cap are skipped without stalling SymCC
- **WHEN** `--max-symcc-input-bytes <N>` is configured (for example, capping multi-kilobyte `libpng` inputs that trigger 20s hard timeouts) and an AFL queue seed exceeds `N` bytes
- **THEN** the helper SHALL skip spawning SymCC for that seed, mark it processed without pausing the companion AFL worker, and increment an `oversized_skipped_inputs` counter in `metrics.json`

### Requirement: Opportunistic Worker-2 core sharing during SymCC idle periods
Within a two-core hybrid arm, `symcc_fuzzing_helper` and `run_equal_wall_benchmark.sh` SHALL support `--opportunistic-secondary-pid <pid>` to resume a companion AFL++ worker (`SIGCONT`) during SymCC idle periods, pause it (`SIGSTOP`) only after candidate eligibility and size pre-checks pass, and support `--opportunistic-min-active-ms` burst coalescing under strict two-core bounds.

#### Scenario: Ineligible seeds never pause the companion AFL worker
- **WHEN** opportunistic Worker-2 sharing is active alongside `--require-dst1-wire` (or `--require-poison-eligible` or `--max-symcc-input-bytes`) and the next queued AFL seed fails eligibility pre-checks
- **THEN** the helper SHALL reject and record the ineligible seed WITHOUT sending `SIGSTOP` to the companion secondary AFL++ process group and SHALL NOT reset the companion's active window

#### Scenario: Minimum active window coalesces bursty seed arrivals
- **WHEN** `--opportunistic-min-active-ms <MS>` is configured and the companion AFL worker has been active for less than `<MS>` milliseconds when a single new AFL seed arrives
- **THEN** the helper SHALL defer pausing the companion until the minimum active window elapses (unless stopping for shutdown), reducing `opportunistic_pause_count` and preserving companion AFL++ throughput while maintaining strict two-core concurrency

#### Scenario: Companion AFL worker consumes idle Worker-2 cycles and yields on new seeds
- **WHEN** a hybrid arm runs with opportunistic Worker-2 sharing enabled and the SymCC input queue drains for longer than the idle threshold
- **THEN** the helper SHALL send `SIGCONT` to the companion secondary AFL++ process group, send `SIGSTOP` only immediately before launching an eligible SymCC target execution, and record `opportunistic_afl_active_ms`, `opportunistic_pause_count`, and `opportunistic_resume_count` in `metrics.json`

#### Scenario: Clean shutdown terminates paused companion worker without hanging
- **WHEN** the wall-clock budget expires while the companion secondary AFL++ worker is stopped (`SIGSTOP`)
- **THEN** shutdown logic SHALL resume and terminate the companion process cleanly so `AFL_FINAL_SYNC` or exit waits never deadlock

## ADDED Requirements

### Requirement: Distinct zero-query and missing solver-time telemetry accounting
`symcc_fuzzing_helper` and `run_equal_wall_benchmark.sh` SHALL distinguish clean SymCC executions that invoked zero SMT solver queries from executions whose solver-time telemetry is genuinely missing (such as hard-killed timeouts or corrupted `[STAT] SMT` output).

#### Scenario: Clean zero-constraint execution is not counted as missing solver telemetry
- **WHEN** a SymCC target process exits cleanly (`!killed`, `!interrupted`) with `solver_query_count == 0` and no `[STAT] SMT:` line on stderr
- **THEN** the helper SHALL increment `zero_solver_query_executions` rather than `solver_time_missing_executions`, and `run_result.json` SHALL report `solver_time_missing_executions` exclusively for genuinely missing observations

#### Scenario: Hard-killed or malformed telemetry runs remain flagged as missing
- **WHEN** a SymCC target process times out (`exit=124`), is killed by a signal, or executes solver queries (`solver_query_count > 0`) without emitting a valid `[STAT] SMT:` timing line
- **THEN** the helper SHALL increment `solver_time_missing_executions` and preserve the existing conservative audit warning
