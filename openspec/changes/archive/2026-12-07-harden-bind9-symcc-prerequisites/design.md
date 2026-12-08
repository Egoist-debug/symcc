# Design

## Context

See `proposal.md` and `specs/*/spec.md` for motivation and requirements. Observed baseline state in `/home/egoist/dev/symcc`:
- **Host dependencies**: `libuv1-dev` (`1.51.0-2ubuntu1`), `liburcu-dev` (`0.15.6-1`), `libtool` (`2.5.4-9`), `libssl-dev` (`3.5.5-1ubuntu3.8`), `libz3-dev` (`4.13.3-1build1`), `llvm-21-dev` (`1:21.1.8-6ubuntu1`), `autoreconf`, `afl-clang-fast`, `afl-fuzz`, `xmake`, and `jq` are installed and verified. `libnghttp2-dev` and `libjemalloc-dev` are absent from `pkg-config`.
- **`runtime/` submodule (`Egoist-debug/symcc-rt`)**: Checked out at detached HEAD `b8a9939`. `RuntimeCommon.cpp` stores `g_return_value` and `g_function_arguments` as plain process globals; `Shadow.h` / `Shadow.cpp` (`g_shadow_pages`), `GarbageCollection.cpp` (`expressionRegions`), `LibcWrappers.cpp` (`inputFileDescriptor`, `inputOffset`), `backends/qsym/Runtime.cpp` (`allocatedExpressions`, `g_expr_builder`, `g_solver`, `g_call_stack_manager`, `g_test_case_handler`), and `backends/simple/Runtime.cpp` (`allocatedExpressions`, `g_solver`, `stdinBytes`) lack synchronization, whereas `named` runs `named_g_mainloop` and `request_injector_thread` concurrently. Additionally, `LibcWrappers.cpp` `SYM(mmap64)` advances `inputOffset = off + len` before passing `inputOffset` to `_sym_get_input_byte`.
- **`patch/{fuzz,cache}/bind9`**: In `resolver_afl_symcc_orchestrator.c`, `execute_transcript_case()` materializes `/tmp/named-resolver-afl-symcc-*` response files and mutates process environment via `setenv`/`unsetenv` (`NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*`) on `request_injector_thread`, racing with `getenv()` inside `mutator_server.c` and `dispatch.c` on `named_g_mainloop`, even though `named_resolver_afl_symcc_mutator_server_set_responses()` already supplies the in-memory `transcript.responses`.
- **`util/symcc_fuzzing_cpp` & `named_experiment/run_named_afl_symcc.sh`**: `SymCC::run` inherits `LD_LIBRARY_PATH` unconditionally (checked by `test/test_symcc_afl_coverage_baseline.sh` line 185); `AflConfig::copy_to_afl_queue` (`src/afl.cpp:347-351`) and `process_new_testcase` (`src/main.cpp:1103-1114`) swallow copy failures silently; `run_named_afl_symcc.sh` passes AFL `ld_path` to `helper_env`, omits `-n` on SymCC `named`, has a rigid `stop_all()` `pkill -f` pattern, and `test/test_named_producer_execution.sh` stubs `afl_ld_library_path` without real built `$SYMCC_TREE/.libs`.
- **Builds**: `build/linux/x86_64/release/` does not yet contain `symcc`/`sym++`/`libsymcc.so`/`libsymcc-rt.so`/`gen_input`, and `experiments/subjects/bind9/v9.20.22{,-afl,-symcc}` are not yet materialized or built.

## Goals / Non-Goals

**Goals:**
- Stabilize `runtime/` on branch `dev`, make `runtime/` thread-safe across concurrent instrumented threads with lock-free concrete fast-path and blocking-syscall separation, and fix `SYM(mmap64)` offset indexing.
- Eliminate the POSIX `setenv`/`getenv` multi-thread UB race and `/tmp` response file churn in `patch/{fuzz,cache}/bind9` while keeping legacy non-DST1 behavior and `test_named_patch_split.sh` parity intact.
- Isolate SymCC child `LD_LIBRARY_PATH` via `SYMCC_TARGET_LD_LIBRARY_PATH` without breaking existing tests, surface queue copy errors honestly in `symcc_fuzzing_helper`, and harden `run_named_afl_symcc.sh` (`-n`, `stop_all()`, optional configure flags).
- Build the SymCC toolchain and clean synchronized `BIND9 v9.20.22` AFL and SymCC binaries, verifying ELF linkage and real `DST1` concrete smoke execution.

**Non-Goals:**
- Selective symbolization (`SYMCC_SYMBOLIC_RANGES` / `SYMCC_SELECTIVE_MODE`), `gen_input` three-phase cleanup, RDATA shadow probes, 7-stage closure, or Go/No-Go benchmarks (kept in `symcc-selective-dns-closure` and reconciled after this change lands).

## Decisions

### 1. `runtime/` Submodule Branch & Synchronization Design
- **Choice**:
  - Checkout/create local branch `dev` from `b8a9939` inside `/home/egoist/dev/symcc/runtime`.
  - In `runtime/src/RuntimeCommon.cpp`, declare `g_return_value` and `g_function_arguments` as `thread_local` so each instrumented thread maintains independent call-frame symbolic parameter and return slots.
  - In `runtime/include/Shadow.h` and `runtime/src/Shadow.cpp`, add:
    - `extern std::atomic<bool> g_has_symbolic_shadow;` initialized `false`, set `true` whenever a non-null `SymExpr` is written into shadow memory (`_sym_write_memory`, `_sym_make_symbolic`, `_sym_memset`, `_sym_memcpy`, `_sym_memmove`). `isConcrete(...)` performs a lock-free relaxed/acquire check of `!g_has_symbolic_shadow.load(std::memory_order_acquire)` first, avoiding mutex overhead during concrete `named` startup and configuration parsing.
    - `std::recursive_mutex &runtimeMutex();` accessed via `std::lock_guard<std::recursive_mutex>` at runtime API entry points covering `g_shadow_pages` lookups/allocations, `expressionRegions`, `allocatedExpressions`, `LibcWrappers` `inputFileDescriptor`/`inputOffset`, and `qsym`/`simple` solver, `g_expr_builder`, `g_call_stack_manager`, `g_test_case_handler`, and `stdinBytes`.
  - **Blocking Syscall Separation**: In `SYM(read)`, `SYM(fread)`, `SYM(fgets)`, `SYM(getc)`, `SYM(fgetc)`, `SYM(open)`, `SYM(fopen)`, `SYM(fopen64)`, `SYM(mmap64)`, `SYM(lseek64)`, `SYM(fseek)`, `SYM(fseeko)`, and `SYM(fseeko64)`, invoke the underlying OS syscall/libc operation **before** acquiring `runtimeMutex()` so one thread blocked inside `read()` never blocks another thread executing symbolic operations.
  - **Recursive Mutex Rationale**: `NonNullReadShadowIterator::operator*` invokes `_sym_build_integer`, `_sym_make_symbolic` invokes `_sym_get_input_byte`, and `EnhancedQsymSolver::saveValues` invokes `g_test_case_handler` (which may reset parameter expressions); `std::recursive_mutex` avoids re-entrant self-deadlock on the same thread while protecting cross-thread invariants.
  - **Fix `SYM(mmap64)` (`runtime/src/LibcWrappers.cpp`)**: Replace the broken post-increment loop with `_sym_make_symbolic(result, len, off)` and set `inputOffset = off + len` under `runtimeMutex()`.
- **Alternative Considered**: Per-page shadow striping plus thread-local Z3 contexts/solvers. Rejected for prerequisite hardening because QSYM's `ExprBuilder`, `DependencyForest`, and `Solver` are tightly coupled singletons and SymCC `named` targets `-n 1` worker; a coarse `recursive_mutex` with lock-free concrete fast-path solves thread-safety cleanly and deterministically.

### 2. Eliminating `setenv`/`unsetenv` Multi-Thread Race in `patch/{fuzz,cache}/bind9`
- **Choice**:
  - In `resolver_afl_symcc_mutator_server.c` (both `patch/fuzz/bind9` and `patch/cache/bind9`):
    - Add `bool memory_response_override;` to `named_resolver_afl_symcc_mutator_server_t`.
    - In `named_resolver_afl_symcc_mutator_server_set_responses(...)`, set `g_server->memory_response_override = true;` even when `response_count == 0` (storing `g_server->memory_response_count = 0`).
    - In `named_resolver_afl_symcc_mutator_server_clear_responses(...)`, set both `g_server->memory_response_count = 0` and `g_server->memory_response_override = false`.
    - In `load_response_packet(...)`, when `server != NULL && server->memory_response_override` is true: if `server->memory_response_count == 0`, return `0` immediately instead of falling through to `pick_response_tail_path()` (`getenv("NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*")`); if `memory_response_count > 0`, return the selected in-memory packet as before.
  - In `resolver_afl_symcc_orchestrator.c` (both `patch/fuzz/bind9` and `patch/cache/bind9`):
    - Remove `materialize_transcript_responses()`, `cleanup_transcript_responses()`, `restore_env_var()`, and `setenv`/`unsetenv` calls from `execute_transcript_case()`, calling `named_resolver_afl_symcc_mutator_server_set_responses(transcript.responses, transcript.response_lens, transcript.response_count)` before dispatch and `named_resolver_afl_symcc_mutator_server_clear_responses()` in `done:`.
  - Keep `NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*` handling intact inside `mutator_server.c` when `memory_response_override` is false so legacy non-`DST1` requests and `test/test_track3_harness_and_shadow.c` continue working identically.
- **Alternative Considered**: Passing response vectors through per-request `arg` in `dns_dispatchmgr_setudpresphook`. Rejected because `mutator_server.c` already exposes `set_responses`/`clear_responses` used by `test_track3_harness_and_shadow.c`; adding `memory_response_override` is minimal, thread-safe with serialized `execute_transcript_case()`, and preserves the 10-file contract checked by `test/test_named_patch_split.sh`.

### 3. SymCC Helper Library Isolation & Honest Queue Copy Error Handling
- **Choice**:
  - **`util/symcc_fuzzing_cpp/src/symcc.cpp`**: In `SymCC::run`, check `std::getenv("SYMCC_TARGET_LD_LIBRARY_PATH")`. When non-null and non-empty, set `env["LD_LIBRARY_PATH"] = target_ld_path` on the SymCC child process; when unset, leave `LD_LIBRARY_PATH` untouched so `SymCC::run` inherits the caller's environment (preserving `test/test_symcc_afl_coverage_baseline.sh` line 185). `AflConfig::run_showmap` continues inheriting the caller's AFL `LD_LIBRARY_PATH`.
  - **`util/symcc_fuzzing_cpp/include/afl.hpp` & `src/afl.cpp`**: Change `AflConfig::copy_to_afl_queue(...)` return type from `void` to `bool` (or throw `std::runtime_error` on `std::filesystem::copy_file` failure with diagnostic logging; returning `bool` or throwing is caught cleanly by callers).
  - **`util/symcc_fuzzing_cpp/src/main.cpp`**: In `process_new_testcase(...)`, check both `copy_testcase(testcase, state.queue, parent)` and `afl.copy_to_afl_queue(testcase, src_id)`. If `afl.copy_to_afl_queue` fails (e.g., `chmod 0555` unwritable AFL `master/queue`), log a clear warning/error and do **NOT** return `TestcaseResult::New` (return `TestcaseResult::Uninteresting` or track a copy error counter) so `Generated X test cases, copied Y to AFL queue` never falsely claims success.
- **Alternative Considered**: Adding a new CLI flag `--symcc-ld-library-path`. Rejected because `SYMCC_TARGET_LD_LIBRARY_PATH` environment variable requires zero CLI breaking changes across `run_named_afl_symcc.sh` and existing tests.

### 4. `run_named_afl_symcc.sh` Hardening & Synchronized `BIND9 v9.20.22` Build
- **Choice**:
  - Add `symcc_ld_library_path()` in `named_experiment/run_named_afl_symcc.sh`: if `$SYMCC_TREE` exists and contains `*/.libs`, collect them with `find "$SYMCC_TREE" -type d -path '*/.libs' | sort` and append `dirname "$SYMCC_CC_BIN"` (location of `libsymcc-rt.so`); otherwise return empty cleanly without `die`, preserving stubbed tests such as `test/test_named_producer_execution.sh`.
  - In `start_all()`: when `ENABLE_SYMCC=1` and `symcc_ld_path` is non-empty, append `SYMCC_TARGET_LD_LIBRARY_PATH="$symcc_ld_path"` to `helper_env`; compute `symcc_cpu_count="${SYMCC_NAMED_CPU_COUNT:-${NAMED_CPU_COUNT:-1}}"` and pass `-n "$symcc_cpu_count"` to SymCC `named` in `helper_cmd` (and include `-n,"$NAMED_CPU_COUNT"` in `helper_target_csv` when `NAMED_CPU_COUNT` is set).
  - In `stop_all()`: relax the `pkill -f` regex from `named -g -c` to matching `named .* -c $NAMED_CONF -A resolver-afl-symcc:${MUTATOR_ADDR}` (escaped appropriately) so `named -n 1 -g -c ...` is reliably cleaned up.
  - In `build_afl_named()` / `build_symcc_named()`: inspect `./configure --help` and `pkg-config` dynamically to add `--disable-doh` if `libnghttp2` is absent and `--disable-doh` is supported (and handle optional `jemalloc` flags only if `./configure --help` advertises them and `pkg-config` lacks `jemalloc`), then fetch locked `v9.20.22` (`e6099075cd523b9715839000a28d32dae6640956`) via `dnslabctl fetch --target bind9` and compile both AFL and SymCC trees.

## Risks / Trade-offs

- **Risk**: Holding `runtimeMutex()` across blocking `read()` / `fread()` calls in multi-threaded targets could stall all other threads. -> **Mitigation**: Execute the OS `read()` / `fread()` / `open()` outside `runtimeMutex()`, acquiring the lock only for the non-blocking shadow, `inputOffset`, and solver updates afterward.
- **Risk**: `BIND9 v9.20.22` configure flags for `doh` / `jemalloc` could differ slightly from older `9.18` flags. -> **Mitigation**: Query `$tree/configure --help` dynamically before appending optional disable flags rather than guessing flags upfront.
- **Risk**: Changing `AflConfig::copy_to_afl_queue` / `process_new_testcase` behavior could affect existing baseline tests if any test uses read-only queues. -> **Mitigation**: Run `test/test_symcc_afl_coverage_baseline.sh`, `test/test_symcc_real_feedback.sh`, `test/test_symcc_semantic_priority.sh`, and `test/test_symcc_semantic_revisit.sh` immediately after rebuilding `symcc_fuzzing_helper`.

## Migration / Verification Plan

1. **Runtime Submodule & Thread-Safety**: Create branch `dev` in `runtime/`, implement TLS + concrete fast-path + `recursive_mutex` + `mmap64` fix, compile both `qsym` and `simple` backends, and run `test/test_runtime_thread_safety.sh` + `test/test_symcc_real_feedback.sh`.
2. **BIND9 Patch Race Removal**: Update `patch/{fuzz,cache}/bind9` `mutator_server.c` & `orchestrator.c`, verify `test/test_named_patch_split.sh` and `test/test_track3_harness_and_shadow.sh`.
3. **Helper & Script Hardening**: Update `util/symcc_fuzzing_cpp` and `named_experiment/run_named_afl_symcc.sh`, verify `test/test_symcc_afl_coverage_baseline.sh` (with new isolation & unwritable-queue tests), `test/test_named_bind9_git_bootstrap.sh`, and `test/test_named_producer_execution.sh`.
4. **Toolchain & Synchronized `BIND9 v9.20.22` Build**: Build full SymCC toolchain, fetch & build `v9.20.22-afl` and `v9.20.22-symcc`, audit ELF linkage (`libsymcc-rt.so` + SymCC `libdns`) and SHA-256 provenance, and execute a real `DST1` concrete smoke run on both binaries alongside the full `dnslab_core` C++ test suite.
