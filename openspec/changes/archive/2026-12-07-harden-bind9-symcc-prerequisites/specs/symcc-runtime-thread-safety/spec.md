# Spec Delta: symcc-runtime-thread-safety

## Purpose

Ensure the SymCC runtime submodule tracks an explicit local branch and executes safely across concurrent instrumented threads without data races, startup lock contention, or `mmap64` input-offset corruption.

## ADDED Requirements

### Requirement: Multi-thread safe SymCC runtime execution and branch tracking
The SymCC runtime submodule SHALL track a local branch (`dev`) and isolate per-thread call state and synchronize shared shadow, expression, GC, input-tracking, and solver state across concurrent instrumented threads while keeping concrete startup execution lock-free.

#### Scenario: Concurrent instrumented pthreads execute symbolic operations safely
- **WHEN** multiple instrumented pthreads concurrently copy, branch on, and solve symbolic memory within the same process
- **THEN** execution completes without crashes, data races, or lost shadow expressions and produces valid solver candidates

#### Scenario: Concrete startup execution avoids shadow-map lock contention
- **WHEN** an instrumented target performs concrete initialization before any symbolic byte enters shadow memory
- **THEN** concrete fast-path checks bypass shadow-map lock acquisition and preserve normal startup behavior

### Requirement: Accurate mmap64 input-offset symbolization and dual-backend build health
The SymCC runtime SHALL assign accurate input offsets `off + i` across `mmap64` symbolic input reads and SHALL compile cleanly on both `qsym` and `simple` backends without regressing existing single-thread feedback tests.

#### Scenario: Reading symbolic input via mmap64 preserves exact byte offsets
- **WHEN** an instrumented program maps a symbolic input file via `mmap64` and branches on bytes at nonzero map offsets
- **THEN** the solver attributes constraints to the exact byte indices `off + i` so generated candidates patch the correct file offsets

#### Scenario: Both runtime backends build cleanly and pass existing feedback regression
- **WHEN** the runtime is compiled under both `qsym` and `simple` configurations and `test/test_symcc_real_feedback.sh` runs under `qsym`
- **THEN** compilation succeeds and existing real-feedback assertions pass unchanged
