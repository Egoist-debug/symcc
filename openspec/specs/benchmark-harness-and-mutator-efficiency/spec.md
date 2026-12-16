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
`libafl_dst1_mutator.so` SHALL expose a configurable `DST1_POST_PROCESS_MODE` (`strict` | `wire` | `passthrough`, defaulting to `strict` when unset for backward compatibility with existing callback unit tests) and SHALL expand `DST1Mutator` with RR insertion/duplication, RDATA payload mutation, compression-pointer injection, and multi-response growth operators so `afl_dst1_mutator` campaigns do not discard AFL++ native havoc/splice mutations or cap corpus diversity.

#### Scenario: Campaign mode preserves AFL native mutations alongside structured DST1 mutations
- **WHEN** `run_equal_wall_benchmark.sh` runs the `afl_dst1_mutator` arm with `DST1_POST_PROCESS_MODE=passthrough` (or `wire`)
- **THEN** `afl_custom_post_process` SHALL NOT discard valid non-`poison_eligible` AFL havoc/splice mutations, allowing corpus size and edge coverage to grow beyond fixed seed templates

#### Scenario: Structured DST1 fuzzing generates RR and RDATA diversity while preserving wire validity
- **WHEN** `afl_custom_fuzz` mutates a valid DST1 transcript across multiple iterations
- **THEN** it SHALL exercise RR addition/duplication, RDATA byte/type mutations, and compression-pointer mutations in addition to header/query/section-count mutations while keeping emitted candidates DST1-parseable

#### Scenario: Default strict mode preserves existing custom-callback regression tests
- **WHEN** `DST1_POST_PROCESS_MODE` is unset during `test_afl_dst1_custom_callbacks.sh`
- **THEN** `afl_custom_post_process` SHALL retain strict canonicalization and invalid-input rejection behavior
