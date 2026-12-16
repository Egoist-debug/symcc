# Spec Delta

## ADDED Requirements

### Requirement: Process-level cumulative solver time budget in QSYM backend
The SymCC QSYM runtime SHALL support an optional `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` environment variable capping cumulative Z3 solving time within a single target execution so that once reached, subsequent branch constraints are skipped and the process finishes concretely, flushing telemetry cleanly instead of triggering external hard-kill timeouts.

#### Scenario: Process finishes cleanly after hitting cumulative solver budget
- **WHEN** a SymCC target executes with `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` set to a positive millisecond threshold and cumulative Z3 solving time reaches that threshold
- **THEN** further solver invocations SHALL be bypassed for the remainder of the process, previously generated candidates SHALL remain intact, and the process SHALL exit cleanly with recorded `solver_time_us`

#### Scenario: Unset cumulative solver budget preserves existing behavior
- **WHEN** `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` is unset or empty
- **THEN** the QSYM backend SHALL apply only the configured per-query `SYMCC_SOLVER_TIMEOUT_MS` limit

### Requirement: Configurable QSYM context-sensitive branch pruning and buffered deduplicated emission
The QSYM backend SHALL honor an optional `SYMCC_QSYM_CONTEXT_SENSITIVE` toggle (`0` or `1`, defaulting to `1` for backward compatibility) controlling whether `context_map_` triggers re-solving already-seen branches, and `Solver::saveValues` SHALL deduplicate identical output payloads in memory within a process and write candidate files in a single buffered write call.

#### Scenario: Disabling context-sensitive re-solving suppresses redundant solver queries
- **WHEN** `SYMCC_QSYM_CONTEXT_SENSITIVE=0` is set
- **THEN** QSYM SHALL skip `isInterestingContext` triggers for already-covered branch edges while continuing to solve uncovered branch edges

#### Scenario: Duplicate concrete models within a single run are emitted once
- **WHEN** multiple path constraints in one SymCC execution solve to byte-identical candidate buffers
- **THEN** `Solver::saveValues` SHALL skip duplicate file writes in memory and write each unique candidate payload in a single buffered write

### Requirement: Opt-in adaptive selective escalation for DST1 and multi-range RQ3 configurations
The SymCC runtime SHALL support an opt-in `SYMCC_SELECTIVE_FALLBACK_MODE` (default disabled, preserving strict fail-closed behavior) allowing `dst1_response_sections` to escalate to `dst1_response_full` when a valid DST1 response has a malformed question section or zero post-question section bytes, and `benchmarks.lock.json` plus the runtime SHALL support multi-interval `SYMCC_SYMBOLIC_RANGES` specifications for RQ3 targets.

#### Scenario: Opt-in escalation symbolizes response headers when sections are unparseable or empty
- **WHEN** `SYMCC_SELECTIVE_MODE=dst1_response_sections` and `SYMCC_SELECTIVE_FALLBACK_MODE=dst1_response_full` are set on a wire-valid DST1 transcript whose response has malformed question labels or zero post-question section bytes
- **THEN** the runtime SHALL freeze DST1 outer framing and client/post-check queries while symbolizing the response payload bytes instead of emitting zero symbolic bytes

#### Scenario: Default mode preserves strict fail-closed semantics
- **WHEN** `SYMCC_SELECTIVE_FALLBACK_MODE` is unset
- **THEN** `dst1_response_sections` SHALL continue failing closed to concrete on malformed DNS response questions, preserving all existing selective symbolization regression contracts

#### Scenario: Multi-interval ranges selectively include critical header fields while freezing framing
- **WHEN** `SYMCC_SYMBOLIC_RANGES` specifies comma-separated disjoint ranges (such as `20:24,40:` for `libpcap` linktype+payload or `24:29,33:` for `libpng` IHDR color/depth/interlace+chunks)
- **THEN** only bytes inside the union of those intervals SHALL receive symbolic shadow while framing magic, lengths, and checksums outside them remain concrete
