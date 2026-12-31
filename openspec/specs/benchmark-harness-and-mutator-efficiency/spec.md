# benchmark-harness-and-mutator-efficiency Specification

## Purpose

Ensure benchmark harnesses deliver realistic persistent-mode fuzzing throughput and deterministic coverage stability across DNS resolvers and structured parsers, while guaranteeing that the structured DST1 custom mutator enriches rather than suppresses AFL++ native mutations.

## Requirements

### Requirement: Persistent-mode throughput optimization for Unbound benchmark harness
The `unbound-fuzzme` benchmark harness SHALL remove redundant per-execution `/tmp` response-file materialization when responses are served from memory, SHALL support AFL++ persistent execution (`__AFL_LOOP`) with per-iteration cache and context state reset in AFL/CmpLog builds while keeping single-shot stdin execution for SymCC builds, and SHALL configure bounded upstream retry/timeout behavior so fuzzing throughput reaches realistic rates without multi-second stalls.

#### Scenario: Unbound AFL build runs in persistent mode without /tmp file churn
- **WHEN** `unbound-fuzzme` compiled with `afl-clang-fast` executes under `afl-fuzz` on DST1 transcripts
- **THEN** it SHALL process multiple test cases per forkserver child via `__AFL_LOOP`, create zero temporary response files under `/tmp`, reset resolver cache state between iterations, and preserve oracle and SymCC shadow-reinjection semantics

#### Scenario: Unbound SymCC build preserves single-shot shadow reinjection
- **WHEN** `unbound-fuzzme` compiled with `symcc` executes a single DST1 transcript on stdin
- **THEN** it SHALL run once, reinject symbolic shadows on reply bytes `[2..len)` via `unbound_afl_symcc_reinject_shadow_reply`, and pass all existing Unbound mutator fidelity and smoke pre-gate tests

### Requirement: Persistent-mode execution for RQ3 parser harnesses
The RQ3 benchmark drivers (`stdin_driver_main.c` for `c-ares`, `libpng`, and `zlib`, and `libpcap_fuzz.c` via `fmemopen`) SHALL enable AFL++ shared-memory persistent execution (`__AFL_FUZZ_INIT`, `__AFL_LOOP`) when compiled with `afl-clang-fast` while preserving single-shot stdin and `argv[1]` file execution for SymCC builds and standalone invocations.

#### Scenario: AFL-compiled RQ3 binaries use shared-memory persistent loop
- **WHEN** `c-ares-afl`, `libpcap-afl`, `libpng-afl`, or `zlib-afl` executes under `afl-fuzz`
- **THEN** the harness SHALL serve inputs via `__AFL_FUZZ_TESTCASE_BUF` inside `__AFL_LOOP(10000)` without per-iteration `fork()` overhead while keeping 100% deterministic edge stability

#### Scenario: SymCC and standalone CLI invocations retain single-shot file and stdin behavior
- **WHEN** an RQ3 binary compiled with `symcc` or invoked directly with `<file` or `<argv[1]>` executes
- **THEN** it SHALL read the single input once and exit cleanly with intact symbolic shadow propagation

### Requirement: Improved BIND9 persistent harness determinism and cache hygiene
The `bind9` persistent AFL harness SHALL reset resolver cache state between persistent-loop iterations (or bound persistent batch size with deterministic state hygiene) and support an opt-in compile-time instrumentation scope excluding noisy `libisc` timer/scheduler internals so AFL++ stability improves substantially over baseline 7%–36% levels without losing `libdns`/`libns` coverage visibility.

#### Scenario: Per-iteration state hygiene reduces cross-iteration edge noise
- **WHEN** identical DST1 transcripts execute repeatedly inside BIND9's persistent `__AFL_LOOP`
- **THEN** cached RRsets from prior iterations SHALL NOT leak into subsequent iterations, improving AFL++ `stability` while keeping all existing BIND9 persistent driver and selective symbolic closure regressions passing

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
