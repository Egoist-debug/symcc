# Spec Delta

## ADDED Requirements

### Requirement: Automatic compile-time non-linear hash and crypto function concretization
The SymCC compiler pass SHALL provide an opt-in automatic detector (`SYMCC_AUTO_CONCRETIZE_NONLINEAR`) that identifies pure non-linear bit-mixing, ARX hash, and constant-table XOR loops directly from LLVM IR without manual per-function annotations, leaving detected functions concrete while preserving symbolic execution across protocol parsing functions and emitting an auditable compile-time report when configured.

#### Scenario: Hash and checksum mixing loops are auto-concretized without manual lists
- **WHEN** a target containing ARX hash or constant-table XOR mixing functions (such as Unbound `lookup3` or `crc32`) is compiled with `SYMCC_AUTO_CONCRETIZE_NONLINEAR=1`
- **THEN** the compiler pass SHALL automatically skip symbolic instrumentation in each detected pure mixing function, record the function name and IR mixing score to `SYMCC_AUTO_CONCRETIZE_REPORT` when set, and preserve symbolic propagation across downstream protocol key-comparison and parsing checks

#### Scenario: Protocol control-flow parsers are protected from over-concretization
- **WHEN** a function performs protocol control-flow parsing or external resolver calls alongside routine bitwise masks or shifts
- **THEN** the compiler purity guard SHALL keep the function fully symbolized and SHALL NOT auto-concretize it

#### Scenario: Explicit opt-in default and overrides preserve backward compatibility and ablation
- **WHEN** `SYMCC_AUTO_CONCRETIZE_NONLINEAR` is unset or `0`
- **THEN** the compiler pass SHALL preserve existing full-function instrumentation behavior, while optional `SYMCC_CONCRETIZE_FUNCTIONS` and `SYMCC_FORCE_SYMBOLIZE_FUNCTIONS` overrides SHALL allow targeted ablation testing

### Requirement: Runtime bounded non-linear expression complexity auto-concretization
The SymCC QSYM runtime SHALL support configurable runtime expression complexity bounds (`SYMCC_MAX_EXPR_MIX_SCORE` and `SYMCC_MAX_EXPR_DEPTH`) that track non-linear mixing score and expression depth in $O(1)$ per expression node and automatically concretize any symbolic expression exceeding either threshold mid-computation, handling inlined and cross-function hash or cryptographic loops without manual annotations.

#### Scenario: Inlined or cross-function hash mixing self-concretizes before AST blowup
- **WHEN** symbolic input bytes undergo repeated non-linear `Xor`, rotate/shift, multiply, or ARX mixing operations whose cumulative `mix_score` or `depth` exceeds `SYMCC_MAX_EXPR_MIX_SCORE` or `SYMCC_MAX_EXPR_DEPTH`
- **THEN** the runtime SHALL immediately return a concrete shadow value for that expression and increment a complexity-concretization telemetry counter rather than continuing to grow the symbolic expression DAG

#### Scenario: Linear protocol field comparisons remain fully symbolic
- **WHEN** symbolic input bytes undergo standard protocol parsing operations such as byte extraction, concatenation, length arithmetic, flag masking, and case-insensitive domain-name comparison below the configured thresholds
- **THEN** those expressions SHALL remain symbolic and continue reaching the SMT solver normally

### Requirement: Adaptive branch-site timeout circuit breaker
The SymCC QSYM solver SHALL support an optional per-branch-site adaptive circuit breaker (`SYMCC_SITE_TIMEOUT_LIMIT` and `SYMCC_MAX_CONSTRAINT_DEPS`) that tracks solver timeouts per branch site and symbolic input-byte dependency fan-in per constraint, automatically skipping intractable branch sites after repeated timeouts while continuing to solve tractable protocol branches in the same execution.

#### Scenario: Repeatedly timing-out branch site is cooled down automatically
- **WHEN** a branch site hits `SYMCC_SITE_TIMEOUT_LIMIT` consecutive solver timeouts within a single target execution
- **THEN** subsequent hits at that branch site SHALL bypass Z3 negation for the remainder of the execution, increment a skipped-intractable-site telemetry counter, and leave other branch sites unaffected

#### Scenario: High-fan-in scalar constraints bypass the solver before stalling
- **WHEN** a branch constraint depends on more distinct symbolic input bytes than `SYMCC_MAX_CONSTRAINT_DEPS`
- **THEN** the solver SHALL bypass SMT negation for that constraint and record the bypass in runtime telemetry
