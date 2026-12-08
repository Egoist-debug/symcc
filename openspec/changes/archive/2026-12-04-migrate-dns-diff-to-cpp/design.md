# Design

## Context

See `proposal.md` for motivation and scope boundaries. Currently `/home/egoist/dev/symcc` contains a partial C++17 core (`dnslab_core` + `dnslabctl`) alongside ~15.6k LOC of Python orchestration (`tools/dns_diff/`) and secondary replay harnesses (`tools/*_replay_harness.py` + `tools/dns_replay_support.py`). Key existing C++ primitives we will build directly upon include:
- `dnslab_core/include/dnslab_core/json_value.hpp` (`dnslab::json::Value` with `std::nullptr_t`, `bool`, `std::int64_t`, `double`, `std::string`, `Array`, `Object`)
- `dnslab_core/include/dnslab_core/transcript.hpp` & `src/transcript.cpp` (`sha256Hex` + DST1 parsing)
- `dnslab_core/include/dnslab_core/process.hpp` & `src/process.cpp` (`runProcess`)
- `dnslab_core/src/{cache_analysis,evidence_contract,follow_diff,reporting,concrete_adapters,resolver_lock,oracle,replay_failure,experiment_config}.cpp`

Two concrete architectural debts exist inside `dnslab_core` today:
1. `follow_diff.cpp` and `reporting.cpp` each define an identical private `JsonParser` class instead of a shared header/source parser.
2. `concrete_adapters.cpp` delegates `dnsmasq`, `smartdns`, `maradns`, and `knot-resolver` execution/cache-dump to external `python3 tools/*_replay_harness.py` subprocesses, while `reporting.cpp` still emits `python3 -m tools.dns_diff.cli` regenerate commands.

## Goals / Non-Goals

**Goals:**
- Make `dnslab_core` and the `dnslabctl` binary the sole implementation of DNS differential replay, triage, statistics, matrix execution, input-model evaluation, reporting, and publication auditing.
- Replace all Python replay harnesses with POSIX C++17 socket/process drivers inside `dnslab_core`.
- Eliminate all project-owned Python files and `python3` runtime invocations in production scripts, CI, and tests, using C++ unit tests and `jq` for shell regressions.
- Close lingering second-batch contract defects (`no_cache_delta` equivalence consolidation into 3 canonical variants, `PRODUCER_RANDOM_SEED` ASCII decimal range + leading-zero deduplication, strict numeric metric checks, and `resolver-matrix-aggregate` header preservation) directly in C++.

**Non-Goals:**
- Modifying `compiler/` or `runtime/` for selective SymCC symbolization or running live BIND9 symbolic closure (deferred to Step 2 OpenSpec change).
- Wiring live online `follow-diff` feedback into `run_named_afl_symcc.sh` or executing large-scale paper experiments (deferred to Steps 3 and 4).
- Rewriting upstream SymCC `xmake.lua` `lit` test fallback or touching the third-party `runtime/` git submodule.

## Decisions

### 1. Third-Party Library Adoption & Shared JSON/Crypto Wrappers
- **Choice**: Adopt mature system C/C++ libraries wherever suitable rather than reimplementing general-purpose functionality:
  - **JSON parsing (`nlohmann/json`)**: Back `dnslab::json::parse(std::string_view)` (`dnslab_core/include/dnslab_core/json_parser.hpp` and `src/json_parser.cpp`) with `nlohmann::json` mapped into `dnslab::json::Value` (`nullptr`, `bool`, `std::int64_t`, `double`, `std::string`, `Array`, `Object`), preserving existing `dnslab_core` call sites and removing the duplicated private `JsonParser` classes in `follow_diff.cpp` and `reporting.cpp`.
  - **Cryptographic hashing (OpenSSL `libcrypto`)**: Back `Sha1Hasher`, `Sha256Hasher`, `sha1Hex`, `sha256Hex`, `sha1FileHex`, and `sha256FileHex` in `transcript.cpp` with OpenSSL `<openssl/evp.h>` (`-lcrypto`).
  - **UUID v4 generation (`libuuid`)**: Use `<uuid/uuid.h>` (`uuid_generate_random`, `-luuid`) for `dnslabctl producer-manifest --init-identity`.
  - **CLI parsing (`CLI11`)**: Use `<CLI/CLI.hpp>` for newly added `dnslabctl` subcommands (repeatable `--matrix-root`, typed flags, defaults, help formatting).
- **Domain-specific code kept minimal**: Strict DNS wire negative-control validation (`DnsWireValidator`), the fixed 30-entry Student-t critical table (`student_t_df_le_30_normal_asymptotic`), and POSIX resolver process/signal/socket harnesses remain minimal direct C++17 implementations because existing DNS libraries (such as `libldns`) are too permissive for negative-control rejection assertions.
- **Alternative Considered**: Zero-dependency hand-written JSON parser and SHA-1/SHA-256 routines. Rejected per engineering policy preferring mature third-party C++ libraries (`nlohmann-json3-dev`, `libssl-dev`, `uuid-dev`, `libcli11-dev`).

### 2. Native POSIX C++ Replay Harnesses Inside `dnslab_core`
- **Choice**: Create `dnslab_core/include/dnslab_core/native_replay_harness.hpp` and `dnslab_core/src/native_replay_harness.cpp` implementing:
  - `DnsWireValidator`: strict DNS name decompression (pointer loop/forward-pointer/255-byte checks), Question validation, `isAcceptableDnsResponse` (handling `A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `SRV`, `DNAME`, `OPT`), and `matchingQuestion`.
  - `ReplayUpstream`: thread-safe UDP responder (and optional TCP listener thread for `maradns`/Deadwood) sharing a single mutex across query capture, ID-only response patching, and socket send verification (`fake_reply_dispatched` set true only when send succeeds on a matching query).
  - Direct process runners for `dnsmasq`, `smartdns`, `maradns` (compiling/caching the minimal `LD_PRELOAD` `chroot/setuid/setgid/setgroups` C shim via `cc -shared -fPIC`), and `knot-resolver` (`kresd.config.lua` + `LD_LIBRARY_PATH` + `data.mdb`/`lock.mdb`/`ruledb` cleanup), invoked directly by `concrete_adapters.cpp` (`runSample` and `dumpCache`).
- **Rationale**: Eliminates 4 Python subprocess launches per replay (~100–200ms startup savings per sample and zero Python runtime dependency) while preserving identical `ORACLE_SUMMARY` and cache dump outputs expected by `oracle.cpp` and `cache_analysis.cpp`.
- **Alternative Considered**: Re-implementing Deadwood's sandbox intercept directly in `dnslabctl` as an `.so` target in `xmake.lua`. Kept on-demand `cc -shared -fPIC` (or cached build-dir `.so` with fallback `cc`) so `dnslabctl` works standalone regardless of working directory; either produces identical behavior and avoids cross-target `LD_LIBRARY_PATH` coupling.

### 3. Modular C++ Experiment Pipeline Units & 3-Variant Matrix Relocation
- **Choice**: Split new `dnslabctl` domains into focused C++ translation units linked into `dnslab_core`:
  - `statistics.hpp/.cpp`: `computeMetricStatistics` (sample stddev `n-1`, Student-t 95% CI table for `df=1..30` and `1.96` beyond, `n=1` -> `std::nullopt`, rejecting booleans/non-finite/string inputs).
  - `aggregation.hpp/.cpp`: `campaign-aggregate`, `resolver-matrix-aggregate` (explicitly preserving `execution_mode`, `generation_evidence`, `source_queue_dir`, and all metric suffix columns), `rq3-snapshot`, and `resolver-capability-report`.
  - `input_model_eval.hpp/.cpp`: RQ1 `input-model-eval` writing per-sample `sample.meta.json`, input SHA-256, and `null`/`NA` for non-applicable post-check rates.
  - `matrix_runner.hpp/.cpp`: `campaign-matrix`, `queue-snapshot-digest` (`sha256-relative-path-size-content-v2` excluding `*.meta.json`), `producer-manifest` (JSON creation/update/inspection), and `frontier-sync` (manifest normalization for `named_experiment/run_named_afl_symcc.sh` & `scripts/run_bind9_full_long_suite.sh`).
  - `target_ops.hpp/.cpp`: `parse-cache` (exposing existing `cache_analysis.cpp` parsers as TSV), `replay-diff-cache`, `dump-cache`, and `fetch` (reusing `resolver_lock.cpp` + `concrete_adapters.cpp`).
  - Extend `follow_diff.hpp/.cpp` with continuous `follow-diff`, `triage --rewrite`, and `triage-report`.
  - Move `tools/dns_diff/config/*.json` to `experiments/matrices/*.json` containing only the 3 canonical generation variants (`full_stack`, `afl_only`, `no_mutator`).
- **Rationale**: Keeps individual `.cpp` files cohesive instead of bloating `main.cpp` (already 2,637 lines) or `reporting.cpp` (3,331 lines).
- **Alternative Considered**: Merging everything into `reporting.cpp` and `main.cpp`. Rejected due to compile-time and reviewability degradation.

### 4. Streamlined Single-Source `publication-audit`
- **Choice**: Implement `dnslab_core/include/dnslab_core/publication_audit.hpp` and `src/publication_audit.cpp` covering:
  - Canonical 3-variant check (`full_stack`, `afl_only`, `no_mutator`) with legacy `no_cache_delta` recognized solely as non-generative historical label;
  - `minimum_runs >= 5` and `minimum_case_studies >= 2` floor enforcement;
  - Strict `execution_mode == "independent_producer_generation"` check for generation readiness (rejecting `shared_queue_replay` and missing/unknown modes);
  - `PRODUCER_RANDOM_SEED` ASCII `[0-9]+` parsing up to `9223372036854775807` with leading-zero canonicalization (`"0007"` -> `7`), allowing equal `v2` queue digests across distinct valid seeds;
  - Byte-size + `sha256Hex` checks for required evidence artifacts, strict numeric metric recomputation, run comparability, and single-reviewer case study adjudication rejecting placeholder reviewer IDs and deduplicating by `sample_id`.
- **Rationale**: Drops obsolete Python-vs-C++ dual-backend compatibility complexity and historical `v1` fallback loopholes while preserving 100% of the scientific validity guarantees needed for Steps 2–4.

### 5. Script, CI, and Test Migration to `dnslabctl` + C++ Tests + `jq`
- **Choice**:
  - Replace all inline `python3` heredocs in `named_experiment/run_named_afl_symcc.sh`, `unbound_experiment/run_unbound_afl_symcc.sh`, `scripts/*.sh`, and `scripts/lib/real_experiment_paths.sh` with `dnslabctl` CLI calls (`lock-resolved-tag`, `queue-snapshot-digest`, `producer-manifest`, `frontier-sync`, `campaign-matrix`, etc.).
  - Port all 12 `test/*.py` suites into new C++ test targets in `dnslab_core/test/` registered in `dnslab_core/xmake.lua` (compiled with `-Wall -Wextra -Wpedantic` and `add_undefines("NDEBUG")`).
  - Update retained `test/*.sh` scripts to assert via `dnslabctl` and `jq`, delete obsolete Python-only/dual-backend-only tests (`test_tools_dns_diff_cli_dnslabctl_forward_smoke.sh`, `test_resolver_backend_matrix_compare.sh`, `test_real_follow_diff_dnslabctl_backend_matrix.sh`, `test_follow_diff_dnslabctl_backend_*`, etc.), and update `.github/workflows/dns_diff_regressions.yml` to drop `setup-python` and run C++ + migrated shell regressions.
- **Rationale**: Matches the user's zero-Python decision while making unit tests compiled, fast, and statically type-checked.

## Risks / Trade-offs

- **Risk**: `maradns`/Deadwood non-root `LD_PRELOAD` shim requires a C compiler (`cc`) at runtime or build time. -> **Mitigation**: Pre-compile `deadwood_sandbox_shim.so` into the build output or cache directory if `cc` is present, and fail cleanly with an explicit diagnostic if neither prebuilt shim nor `cc` exists.
- **Risk**: Native C++ POSIX socket/process orchestration could leak child resolver processes or file descriptors on timeout or signal. -> **Mitigation**: Wrap socket FDs and child PIDs in RAII guards, use non-blocking/poll/timeout waits with `SIGTERM` -> `SIGKILL` escalation + `waitpid`, and cover timeout and crash paths with ASan/UBSan tests.
- **Risk**: Large migration surface (~80 `test/*.sh` files containing `python3` assertions) creates risk of breaking test coverage during conversion. -> **Mitigation**: Classify every `test/*.sh` upfront (delete dual-backend/Python-only tests, consolidate pure unit assertions into `dnslab_core/test/` C++ targets, and migrate retained integration tests systematically with `jq` + `dnslabctl`), running each migrated suite before removing `tools/dns_diff`.
- **Risk**: Removing `tools/dns_diff` changes paths referenced in older documentation (`docs/DNSPoison*.md`, `named_experiment/StatefulDNSExperiment.md`). -> **Mitigation**: Update active operational docs (`experiments/README.md`, `named_experiment/StatefulDNSExperiment.md`) to `dnslabctl` commands and `experiments/matrices/*.json`; leave archived historical status snapshots untouched unless referencing missing active entrypoints.

## Migration Plan

1. **Build Foundation & Harnesses in C++ (non-breaking)**: Add `json_parser`, `native_replay_harness`, wire `concrete_adapters.cpp` directly to C++ harnesses, update `reporting.cpp` regenerate commands, and verify with C++ unit tests + ASan/UBSan.
2. **Complete `dnslabctl` Subcommands & Audit**: Implement remaining pipeline modules (`statistics`, `aggregation`, `input_model_eval`, `matrix_runner`, `target_ops`, `publication_audit`, continuous `follow-diff`, `triage`) and port all 12 Python unit test suites into `dnslab_core/test/` targets.
3. **Relocate Matrix Configs & Switch Production Scripts/CI**: Move `tools/dns_diff/config/*.json` to `experiments/matrices/*.json` (3 canonical variants) and update `named_experiment/`, `unbound_experiment/`, `scripts/`, and `.github/workflows/dns_diff_regressions.yml` to call `dnslabctl` exclusively.
4. **Migrate Shell Tests & Delete Python Files**: Convert retained `test/*.sh` to `dnslabctl` + `jq`, delete `tools/dns_diff/`, `tools/*replay*.py`, `test/*.py`, and obsolete dual-backend tests, then verify full `xmake` build, C++ test targets, shell regressions, and zero project `.py`/`python3` occurrences.
5. **Rollback Strategy**: Because implementation happens in clean git commits on the `paper` branch, any regression during cutover can be isolated or reverted commit-by-commit before final Python deletion.
