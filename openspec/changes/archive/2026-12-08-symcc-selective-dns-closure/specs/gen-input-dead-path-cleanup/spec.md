# Spec Delta: gen-input-dead-path-cleanup

## Purpose

Remove permanently disabled three-phase grammar-mining dead code and its unused Z3 link dependency from `gen_input` while keeping active DST1 seed generation, mutation, and fail-closed CLI error behavior intact.

## ADDED Requirements

### Requirement: Removal of disabled three-phase dead code and unused Z3 dependency
`gen_input` SHALL remove the disabled three-phase source and header modules (`ThreePhaseGenerator`, `PlaceholderEngine`, `ConstraintManager`, `InputPrefix`, `SymCCIntegration`) and drop unused `z3` linkage from `gen_input` and `gen_input_lib` while preserving all active DST1 seed generation, mutator, `dnslabctl`, and `symcc_fuzzing_helper` targets.

#### Scenario: Clean build and active DST1 tests succeed after dead-code removal
- **WHEN** the disabled three-phase modules and Z3 linkage are removed from `gen_input/` and `gen_input/xmake.lua`
- **THEN** `gen_input`, `gen_input_lib`, `afl_dst1_mutator`, `dnslabctl`, and `symcc_fuzzing_helper` build cleanly without `libz3` linkage on `gen_input`, and all active DST1 format and mutator regression tests pass

### Requirement: Fail-closed CLI rejection for removed three-phase mode
`gen_input` SHALL continue rejecting `--three-phase` explicitly with a non-zero exit status and diagnostic message explaining that three-phase mode is unsupported.

#### Scenario: Invoking gen_input with --three-phase fails closed
- **WHEN** `gen_input --three-phase` is invoked
- **THEN** the binary exits non-zero and prints an explicit unsupported diagnostic without reporting misleading completion statistics
