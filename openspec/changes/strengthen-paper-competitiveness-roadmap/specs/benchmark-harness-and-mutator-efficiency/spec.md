# Spec Delta

## ADDED Requirements

### Requirement: First-class combined DST1 mutator and selective SymCC hybrid arm
The equal-wall runner and campaign controller SHALL support the combined `selective_symcc_afl_mutator` arm pairing AFL++ (`libafl_dst1_mutator.so`) with the isolated `selective_symcc_afl` helper under the same 2-core equal-wall CPU budget, emitting both manifest provenance and exclusive-edge sets against greybox baselines.

#### Scenario: Combined arm isolates mutator environment from SymCC helper while preserving 2-core parity
- **WHEN** `run_equal_wall_benchmark.sh` runs with `--arm selective_symcc_afl_mutator` on `bind9` or `unbound`
- **THEN** AFL++ master SHALL load `AFL_CUSTOM_MUTATOR_LIBRARY=$MUTATOR_LIB` with `-F $SYMCC_SYNC_QUEUE`, `symcc_fuzzing_helper` SHALL run with `AFL_CUSTOM_MUTATOR_LIBRARY` unset inside the same 2-CPU affinity set and cgroup accounting boundary, and `run_manifest.json` SHALL record both `mutator_sha256` and `helper_sha256`

#### Scenario: Six-arm RQ2 campaign emits combined-arm exclusive edges while keeping 5-arm default backward-compatible
- **WHEN** `run_server_24h_campaigns.sh --suite rq2` runs with `--include-combined-mutator-arm`
- **THEN** it SHALL execute `selective_symcc_afl_mutator` alongside the five baseline/ablation arms and write `exclusive/<target>_selective_mutator_exclusive_vs_greybox.edges` (`selective_symcc_afl_mutator \ (afl_pp ∪ afl_cmplog ∪ afl_dst1_mutator)`), while omitting the flag SHALL preserve the legacy five-arm matrix for existing tests

### Requirement: Optional LLVM source-based coverage build recipe for RQ4 attribution
`scripts/build_structured_benchmarks.sh` SHALL support an opt-in coverage build mode (`--with-cov`) that compiles `llvm-cov` (`-fprofile-instr-generate -fcoverage-mapping`) binaries for locked targets without altering existing `afl`, `cmplog`, or `symcc` binary SHA-256 digests.

#### Scenario: Coverage binaries build alongside locked campaign binaries without mutating digests
- **WHEN** `scripts/build_structured_benchmarks.sh --targets bind9,unbound,libpng,libpcap --with-cov` runs
- **THEN** separate `*-cov` binaries SHALL be produced for `dnslabctl rq4-attribute`, and `scripts/build_structured_benchmarks.sh --verify-only` SHALL continue to verify identical SHA-256 hashes for all 21 locked campaign ELFs

### Requirement: Bounded per-seed SymCC solver budgeting and Unbound SymCC retry isolation
The equal-wall benchmark runner SHALL support configurable per-seed cumulative solver time budgets (`SYMCC_MAX_TOTAL_SOLVER_TIME_MS`) and SymCC process wall timeouts (`SYMCC_RUN_TIMEOUT_SEC`) recorded in `run_manifest.json`, and the Unbound harness SHALL relax internal RTT/retry timeouts and avoid duplicate shadow reinjection in SymCC mode without altering pure AFL binaries.

#### Scenario: Equal-wall hybrid runs enforce graceful per-seed solver budgets with manifest provenance
- **WHEN** `run_equal_wall_benchmark.sh` runs any SymCC hybrid arm with per-seed solver budget and timeout configured
- **THEN** the helper SHALL pass `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` and `SYMCC_RUN_TIMEOUT_SEC` to SymCC executions identically across `full` and `selective` arms, record both values in `run_manifest.json`, and allow executions reaching the solver budget to exit cleanly and flush telemetry

#### Scenario: Unbound SymCC mode prevents retry amplification while keeping AFL binary digests unchanged
- **WHEN** `unbound-fuzzme` executes under a SymCC runtime environment (`SYMCC_INPUT_FILE` or `SYMCC_OUTPUT_DIR` set)
- **THEN** it SHALL relax `infra-cache-max-rtt` and `jostle-timeout` to SymCC-safe bounds, disable upstream retries, avoid re-symbolizing duplicate replies during retries or post-check fallbacks, and use short mutator-thread stop latency without changing behavior or SHA-256 digests of the pure AFL/CmpLog binaries
