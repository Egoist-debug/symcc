# Spec Delta

## MODIFIED Requirements

### Requirement: Non-destructive structured DST1 custom mutator with RR and RDATA operators
`libafl_dst1_mutator.so` SHALL expose `DST1_POST_PROCESS_MODE` (`strict` | `wire` | `passthrough`, defaulting to `strict`) and SHALL extend `DST1Mutator` with RR insertion/duplication, RDATA mutation, compression-pointer injection, multi-response growth, and low-probability `post_check_query` QTYPE/QCLASS/flag mutation operators without discarding native AFL++ mutations.

#### Scenario: Campaign mode preserves AFL native mutations alongside structured DST1 mutations
- **WHEN** `run_equal_wall_benchmark.sh` runs the `afl_dst1_mutator` or `selective_symcc_afl_mutator` arm with `DST1_POST_PROCESS_MODE=passthrough` (or `wire`)
- **THEN** `afl_custom_post_process` SHALL NOT discard valid non-`poison_eligible` AFL havoc/splice mutations, allowing corpus size and edge coverage to grow beyond fixed seed templates

#### Scenario: Structured DST1 fuzzing generates RR and RDATA diversity while preserving wire validity
- **WHEN** `afl_custom_fuzz` mutates a valid DST1 transcript across multiple iterations
- **THEN** it SHALL exercise RR addition/duplication, RDATA byte/type mutations, and compression-pointer mutations in addition to header/query/section-count mutations while keeping emitted candidates DST1-parseable

#### Scenario: Structured DST1 fuzzing diversifies post_check_query fields while staying wire-valid
- **WHEN** `afl_custom_fuzz` mutates DST1 transcripts containing a `post_check_query` across repeated iterations
- **THEN** it SHALL periodically mutate `post_check_query` QTYPE, QCLASS, and header flags while preserving a valid DNS question section so resolver campaigns reliably traverse `post_check_query` code paths

#### Scenario: Default strict mode preserves existing custom-callback regression tests
- **WHEN** `DST1_POST_PROCESS_MODE` is unset during `test_afl_dst1_custom_callbacks.sh`
- **THEN** `afl_custom_post_process` SHALL retain strict canonicalization and invalid-input rejection behavior

## ADDED Requirements

### Requirement: Opt-in compile-time non-linear auto-concretization in benchmark builds
`scripts/build_structured_benchmarks.sh` SHALL provide an opt-in `--auto-concretize-nonlinear` mode that compiles target SymCC binaries with `SYMCC_AUTO_CONCRETIZE_NONLINEAR=1` and emits a per-target `*_auto_concretize_report.tsv` audit artifact while leaving default build digests and `--verify-only` checks backward-compatible when omitted.

#### Scenario: Opt-in Layer-1 build records skipped mixing functions per target
- **WHEN** `scripts/build_structured_benchmarks.sh --targets <list> --auto-concretize-nonlinear` builds SymCC targets (such as `unbound`, `bind9`, `libpng`, `libpcap`, `zlib`, `c-ares`)
- **THEN** the SymCC build environment SHALL export `SYMCC_AUTO_CONCRETIZE_NONLINEAR=1` and a per-target `SYMCC_AUTO_CONCRETIZE_REPORT` path, persisting the exact list of auto-concretized functions alongside the built binary

#### Scenario: Default build without flag preserves locked baseline behavior
- **WHEN** `scripts/build_structured_benchmarks.sh` runs without `--auto-concretize-nonlinear`
- **THEN** `SYMCC_AUTO_CONCRETIZE_NONLINEAR` SHALL remain unset/disabled and `--verify-only` SHALL continue validating the locked target binaries without error

### Requirement: Empirically calibrated cross-protocol selective byte ranges
The repository SHALL provide a reproducible granularity-sweep workflow for cross-protocol RQ3 targets (specifically `libpcap`) that evaluates candidate `SYMCC_SYMBOLIC_RANGES` policies on paired seeds under equal solver budgets, records coverage and solver-time trade-offs, and updates `experiments/benchmarks/benchmarks.lock.json` only with empirically validated ranges while preserving prior over-constrained ranges as sensitivity evidence.

#### Scenario: Libpcap granularity sweep distinguishes framing from control-bearing header fields
- **WHEN** the `libpcap` selective byte-range sweep runs across `full` and candidate ranges covering combinations of global magic/version/snaplen and packet header length fields (`4:`, `4:8,16:24,32:`, `16:24,32:`, `20:24,32:`, `20:24,40:`)
- **THEN** it SHALL emit machine-readable TSV/JSON results reporting stable edges, generated valid candidates, and solver time per range so the locked `benchmarks.lock.json` range reflects the empirical sweet spot (or documents an honest negative boundary if header control fields dominate)
