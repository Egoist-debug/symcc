# symcc-helper-library-isolation-and-queue-integrity Specification

## Purpose

Isolate SymCC child `LD_LIBRARY_PATH` from AFL `afl-showmap`, enforce honest queue copy error reporting in `symcc_fuzzing_helper`, and ensure deterministic `-n` worker scheduling and optional configure adaptation in `named_experiment/run_named_afl_symcc.sh`.

## Requirements

### Requirement: Isolated SymCC target library search path with backward compatibility
`symcc_fuzzing_helper` SHALL support optional `SYMCC_TARGET_LD_LIBRARY_PATH` to override `LD_LIBRARY_PATH` exclusively for spawned SymCC child processes while preserving AFL `LD_LIBRARY_PATH` for `afl-showmap` and preserving caller `LD_LIBRARY_PATH` inheritance when unset.

#### Scenario: Explicit SymCC target library path isolates child execution from AFL libraries
- **WHEN** `SYMCC_TARGET_LD_LIBRARY_PATH` is set when invoking `symcc_fuzzing_helper`
- **THEN** spawned SymCC target processes receive `SYMCC_TARGET_LD_LIBRARY_PATH` as `LD_LIBRARY_PATH` while `afl-showmap` retains the AFL library path

#### Scenario: Unset target library path preserves caller inheritance
- **WHEN** `SYMCC_TARGET_LD_LIBRARY_PATH` is unset
- **THEN** spawned SymCC target processes inherit the caller's `LD_LIBRARY_PATH` without breaking existing helper regressions

### Requirement: Honest queue copy error reporting in symcc_fuzzing_helper
`symcc_fuzzing_helper` SHALL surface errors when copying a solved candidate to the SymCC queue or AFL queue fails, and SHALL NOT count failed copies as `New` coverage or copied AFL queue items.

#### Scenario: Unwritable AFL queue rejects false positive New and copied counts
- **WHEN** `symcc_fuzzing_helper` validates an interesting candidate while the target AFL queue directory is unwritable
- **THEN** the helper logs the queue copy failure explicitly and does NOT report the testcase as `New` or copied

### Requirement: Deterministic single-worker scheduling and stub-safe isolation in named orchestration
`named_experiment/run_named_afl_symcc.sh` SHALL supply `SYMCC_TARGET_LD_LIBRARY_PATH` when SymCC libraries exist, pass `-n` (`SYMCC_NAMED_CPU_COUNT` defaulting to `1`) to SymCC `named`, stop `-n`-invoked processes reliably, and detect optional `BIND9` configure flags cleanly.

#### Scenario: Producer orchestration configures SymCC worker count and library isolation safely
- **WHEN** `run_named_afl_symcc.sh` launches or tears down SymCC `named` in either full builds or stubbed test harnesses
- **THEN** `helper_env` exports `SYMCC_TARGET_LD_LIBRARY_PATH` when SymCC `.libs` exist, SymCC `named` receives `-n`, `stop_all` matches the command regardless of `-n`, and stubbed producer tests pass without requiring built `.libs`

### Requirement: Persistent streaming afl-showmap candidate filtering proxy
`symcc_fuzzing_helper` SHALL support a persistent streaming `afl-showmap -S` filtering mode (`--stream-filter-outputs`, used automatically when `--batch-filter-outputs` is enabled and `afl-showmap -S` is supported) that reuses a single forkserver to evaluate deduplicated candidates in one pass without $O(k \log N)$ batch bisection or per-candidate process restarts, falling back cleanly to batch/single-file `afl-showmap` when `-S` is unavailable or incompatible with target arguments.

#### Scenario: Streaming proxy filters candidate batches in one pass and isolates crashes or hangs
- **WHEN** `symcc_fuzzing_helper` evaluates deduplicated SymCC candidates using streaming `afl-showmap -S`
- **THEN** each candidate SHALL be scored over the persistent streaming protocol, candidates covering new edges SHALL be staged immediately, crashing candidates SHALL be archived to `crashes/` and staged without triggering single-file re-evaluation of the remaining batch, and hanging candidates SHALL be skipped cleanly

#### Scenario: Unsupported afl-showmap binary falls back transparently
- **WHEN** the configured `afl-showmap` binary does not advertise `-S` support or streaming startup fails
- **THEN** `symcc_fuzzing_helper` SHALL log the fallback once and continue filtering via the existing batch/single-file `afl-showmap` path

### Requirement: Aligned DST1 section eligibility pre-check and zero-yield escalation
When `--require-dst1-wire` is active alongside selective DST1 execution, `symcc_fuzzing_helper` SHALL align its pre-check with `SelectiveInput` so inputs that would trigger guaranteed concrete fail-closed runs are either skipped early or escalated via opt-in `--escalate-zero-gen-mode <mode>` (e.g., retrying zero-candidate `dst1_response_sections` seeds once under `dst1_response_full`).

#### Scenario: Guaranteed fail-closed DST1 inputs do not waste SymCC executions
- **WHEN** `--require-dst1-wire` runs with section-aligned pre-checking enabled and an AFL queue seed has a malformed DNS response question section without escalation configured
- **THEN** the helper SHALL skip spawning the SymCC target for that seed and increment a dedicated diagnostic counter

#### Scenario: Opt-in zero-gen escalation retries under broader response mode
- **WHEN** `--escalate-zero-gen-mode dst1_response_full` is configured and a wire-valid DST1 seed yields zero generated candidates under `dst1_response_sections`
- **THEN** the helper SHALL perform at most one bounded retry with `SYMCC_SELECTIVE_MODE=dst1_response_full` and record escalation attempts and staged outputs in helper metrics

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

### Requirement: Distinct zero-query and missing solver-time telemetry accounting
`symcc_fuzzing_helper` and `run_equal_wall_benchmark.sh` SHALL distinguish clean SymCC executions that invoked zero SMT solver queries from executions whose solver-time telemetry is genuinely missing (such as hard-killed timeouts or corrupted `[STAT] SMT` output).

#### Scenario: Clean zero-constraint execution is not counted as missing solver telemetry
- **WHEN** a SymCC target process exits cleanly (`!killed`, `!interrupted`) with `solver_query_count == 0` and no `[STAT] SMT:` line on stderr
- **THEN** the helper SHALL increment `zero_solver_query_executions` rather than `solver_time_missing_executions`, and `run_result.json` SHALL report `solver_time_missing_executions` exclusively for genuinely missing observations

#### Scenario: Hard-killed or malformed telemetry runs remain flagged as missing
- **WHEN** a SymCC target process times out (`exit=124`), is killed by a signal, or executes solver queries (`solver_query_count > 0`) without emitting a valid `[STAT] SMT:` timing line
- **THEN** the helper SHALL increment `solver_time_missing_executions` and preserve the existing conservative audit warning
