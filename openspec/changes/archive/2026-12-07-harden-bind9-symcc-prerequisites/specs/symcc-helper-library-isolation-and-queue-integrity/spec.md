# Spec Delta: symcc-helper-library-isolation-and-queue-integrity

## Purpose

Isolate SymCC child `LD_LIBRARY_PATH` from AFL `afl-showmap`, enforce honest queue copy error reporting in `symcc_fuzzing_helper`, and ensure deterministic `-n` worker scheduling and optional configure adaptation in `named_experiment/run_named_afl_symcc.sh`.

## ADDED Requirements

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
