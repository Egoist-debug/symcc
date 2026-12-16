# Spec Delta

## ADDED Requirements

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
`symcc_fuzzing_helper` SHALL gate `--expand-symcc-queue` using a configurable sliding-window staged yield threshold (`--min-expand-yield`, defaulting to adaptive gating) so low-ROI multi-hop expansion stops automatically, and SHALL deprioritize foreign-sync near-duplicate descendants and oversized inputs in `score_testcase`.

#### Scenario: Low-yield SymCC queue expansion throttles automatically
- **WHEN** `--expand-symcc-queue` is enabled and consecutive SymCC expansion executions produce staged yield below the configured threshold after warmup
- **THEN** the helper SHALL pause further expansion until new AFL queue inputs advance coverage, recording suppressed expansion opportunities in stats

#### Scenario: Foreign-sync near-duplicates are scored below fresh AFL discoveries
- **WHEN** both a fresh native AFL queue item and an AFL `sync:foreign_0` re-import are eligible for SymCC execution
- **THEN** `score_testcase` SHALL prioritize the fresh native AFL discovery over the already-solved foreign-sync re-import

### Requirement: Opportunistic Worker-2 core sharing during SymCC idle periods
Within a two-core equal-wall hybrid arm, `symcc_fuzzing_helper` and `run_equal_wall_benchmark.sh` SHALL support an opt-in `--opportunistic-secondary-pid <pid>` coordination mechanism that resumes a companion secondary AFL++ worker (`SIGCONT`) when SymCC has no pending work for an idle threshold and pauses it (`SIGSTOP`) immediately before resuming SymCC execution, keeping total concurrent active workers bounded to two cores.

#### Scenario: Companion AFL worker consumes idle Worker-2 cycles and yields on new seeds
- **WHEN** a hybrid arm runs with opportunistic Worker-2 sharing enabled and the SymCC input queue drains for longer than the idle threshold
- **THEN** the helper SHALL send `SIGCONT` to the companion secondary AFL++ process group, send `SIGSTOP` before launching the next SymCC target execution, and record `opportunistic_afl_active_ms` in `metrics.json`

#### Scenario: Clean shutdown terminates paused companion worker without hanging
- **WHEN** the wall-clock budget expires while the companion secondary AFL++ worker is stopped (`SIGSTOP`)
- **THEN** shutdown logic SHALL resume and terminate the companion process cleanly so `AFL_FINAL_SYNC` or exit waits never deadlock
