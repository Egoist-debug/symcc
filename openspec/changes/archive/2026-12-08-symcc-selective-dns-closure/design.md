# Design

## Context

See `proposal.md` and `specs/*/spec.md` for motivation, requirements, and scope boundaries. Following archived Stage 2.0 (`2026-12-07-harden-bind9-symcc-prerequisites`), `/home/egoist/dev/symcc` sits on a hardened prerequisite baseline:
- **Compiler & Runtime**: LLVM 21 SymCC compiler pass (`compiler/Pass.cpp`, `compiler/Symbolizer.cpp`) and `runtime/` submodule (`symcc-rt`, local branch `dev` commit `cd911ef`) built with QSYM + system Z3 `4.13.3` and verified on both `qsym` and `simple` backends. `runtime/` already provides `thread_local` argument/return buffers, atomic `g_has_symbolic_shadow` concrete fast-path, `runtimeMutex()`, `inputIoMutex()`, and `FileStreamLock` enforcing strict global lock ordering `FILE * lock (flockfile) -> inputIoMutex() -> runtimeMutex()`, as well as offset-accurate `mmap64_symbolized`. However, `runtime/` still unconditionally marks every byte read from `stdin` or `SYMCC_INPUT_FILE` via `_sym_make_symbolic` -> `_sym_get_input_byte`.
- **BIND9 Target & Patches**: Host build dependencies (`libuv1-dev`, `liburcu-dev`, `libcap-dev`, `libtool`, `autoreconf`, `libssl-dev`) are provisioned, `experiments/subjects/bind9/v9.20.22` is cloned cleanly at locked commit `e6099075cd523b9715839000a28d32dae6640956`, and synchronized `v9.20.22-afl` (`763f96...`) and `v9.20.22-symcc` (`d331f8...`) binaries build and pass 115-byte `DST1` smoke runs. `patch/{fuzz,cache}/bind9` use race-free `memory_response_override` in `resolver_afl_symcc_mutator_server.c` and no longer mutate env vars during `execute_transcript_case()`, while `resolver_afl_symcc_orchestrator.c:print_stats_and_exit()` terminates `named` via `_exit(0)`.
- **Plumbing & `gen_input`**: `util/symcc_fuzzing_cpp` supports `SYMCC_TARGET_LD_LIBRARY_PATH` isolation and atomic `candidate_bitmap` + dual-queue commit/rollback; `named_experiment/run_named_afl_symcc.sh` provides `symcc_ld_library_path()`, `-n 1` SymCC worker scheduling, and forced `autoreconf -fi` sync. Remaining gaps in `gen_input/` and Phase 2 plumbing are: `FormatAwareGenerator` still relies on post-hoc `applySemanticFreeze` instead of passing `SYMCC_SYMBOLIC_RANGES`, 5 disabled three-phase file pairs plus unused `z3` linkage remain in `gen_input/`, `run_named_afl_symcc.sh` does not yet forward `SYMCC_SELECTIVE_*` env vars, and `named` lacks opt-in hop-by-hop shadow diagnostic probes and empirical 7-stage closure / Go-No-Go data.

## Goals / Non-Goals

**Goals:**
- Implement true byte-range and DST1-aware selective symbolization (`SelectiveInput`) in `runtime/` (`qsym` and `simple` backends) while keeping complete concrete input bytes intact in QSYM `inputs_` for valid candidate emission and integrating cleanly inside Stage 2.0's `FileStreamLock -> inputIoMutex() -> runtimeMutex()` lock hierarchy.
- Implement `_exit(0)`-safe `SYMCC_SELECTIVE_STATS_FILE` telemetry (via incremental atomic flush plus optional weak flush hook prior to `_exit(0)`).
- Wire `run_named_afl_symcc.sh` optional `SYMCC_SELECTIVE_*` forwarding, instrument zero-overhead opt-in hop-by-hop shadow probes down to `libdns` RDATA parsing, and resynchronize `v9.20.22-symcc`.
- Execute a reproducible, falsifiable 7-stage `BIND9` symbolic closure verification and controlled Full-vs-Selective + equal-CPU-budget micro-benchmark yielding `phase2_go_no_go.json` and `docs/Phase2GoNoGoReport.md`.
- Upgrade `gen_input` to pass `SYMCC_SYMBOLIC_RANGES` natively and remove the 5 disabled three-phase dead-code pairs and unused `z3` link dependency.

**Non-Goals:**
- Re-implementing Stage 2.0 runtime thread safety, `mmap64` offset fixes, `memory_response_override`, `SYMCC_TARGET_LD_LIBRARY_PATH` isolation, or atomic helper queue commits (already delivered and regression-tested).
- Modifying `compiler/` LLVM IR pass instrumentation unless empirical `BIND9` verification identifies a concrete compiler bug (in which case a targeted update would be proposed).
- Wiring live `dnslabctl follow-diff` loops into `run_named_afl_symcc.sh` or executing multi-round 5-variant paper experiments (Phase 3 Direction A).
- Extending `cache_analysis.cpp` or building the ground-truth negative-cache benchmark (Phase 4 Direction B, executed only if Phase 2 concludes No-Go).

## Decisions

### 1. Runtime Selective Symbolization (`SelectiveInput`), Concrete/Symbolic Split & `_exit(0)` Telemetry
- **Choice**: Add `runtime/include/SelectiveInput.h` and `runtime/src/SelectiveInput.cpp` (compiled into both `qsym` and `simple` runtime targets in `runtime/xmake.lua`), controlled by `Config` fields parsed in `runtime/src/Config.cpp`:
  - `SYMCC_SYMBOLIC_RANGES`: comma-separated byte intervals (`start:end` half-open `[start, end)`, `start-end` inclusive `[start, end]`, or single offset `off`), strictly validated on load (fail-closed `std::runtime_error` on syntax errors, negative values, or `start > end`).
  - `SYMCC_SELECTIVE_MODE`: `all` (default when unset), `dst1_response_rdata`, `dst1_response_sections`, or `dst1_response_full`.
  - `SYMCC_SELECTIVE_RESPONSE_INDEX`: optional `0`-based index or comma list restricting `dst1_*` modes to specific response slots (`< response_count`).
  - `SYMCC_SELECTIVE_STATS_FILE` / `SYMCC_SELECTIVE_DEBUG`: opt-in telemetry recording total bytes, symbolic bytes, resolved intervals, constraint count, and testcase count (silent when unset).
- **Concrete vs Symbolic Separation**:
  - Introduce `_sym_record_input_byte(size_t offset, uint8_t concrete_value)` in `RuntimeCommon.h` + `backends/{qsym,simple}/Runtime.cpp`. In QSYM, `_sym_record_input_byte` ALWAYS calls `g_enhanced_solver->pushInputByte(offset, value)` so `Solver::getConcreteValues()` preserves every concrete byte (DST1 header, lengths, queries, DNS framing) when emitting solved testcases.
  - `_sym_make_symbolic(data, byte_length, input_offset)` first feeds all bytes to `SelectiveInput::ingestBytes(...)` and `_sym_record_input_byte(...)`. Only offsets matching `SelectiveInput::isOffsetSymbolic(offset)` invoke `_sym_get_input_byte(offset, val)` and store non-null `SymExpr` into `ReadWriteShadow`; unselected offsets explicitly write `nullptr` (concrete) into shadow memory. Because Stage 2.0 routes `read`, `fread`, `fgets`, and `mmap64` input symbolization through `_sym_make_symbolic` (while `getc`/`fgetc` can consult a single-byte selective helper `SelectiveInput::ingestByte` + `_sym_record_input_byte` before returning `_sym_get_input_byte` or `nullptr`), all input wrappers honor selective masking consistently.
  - **Input Buffering for DST1 Parsing**: For `FileInput`, pre-load the input file (bounded to 16 MiB) using plain OS/stdio calls before locking `runtimeMutex()` so full DST1 structure is resolved prior to the first chunk; for `StdinInput`, buffer incoming `read`/`fread`/`fgets`/`getc`/`fgetc` bytes at `[offset, offset + len)` and resolve DST1 offsets as soon as the prefix/payload is available (`named` reads the entire <=16 KB DST1 in one `read(STDIN_FILENO, ...)` call). If `SYMCC_SELECTIVE_MODE` is `dst1_*` and input does not parse as valid DST1 (`MAGIC="DST1"`, `response_count <= 16`, exact segment length match), fail closed by keeping all offsets concrete (`nullptr`) and logging a one-time diagnostic warning when debug/stats are enabled.
  - **`_exit(0)`-Safe Stats Flush**: Because `named`'s `print_stats_and_exit()` exits with `_exit(0)` (bypassing `atexit()` and static destructors), `SelectiveInput` must flush stats incrementally when stats-tracked events change (writing via temp-file + `rename` or O_TRUNC POSIX `write` under `runtimeMutex()`) AND export an optional C symbol `_sym_flush_selective_stats(void)` declared weakly in `resolver_afl_symcc_orchestrator.c` and called immediately before `_exit(0)`. Never rely solely on C++ destructors or `atexit()`.
  - **DST1 + RFC 1035 Offset Resolver**: Implement a minimal (~150 LOC) self-contained parser in `SelectiveInput.cpp` computing exact file offsets:
    - Prefix `10 + 2 * response_count`, `client_query`, `responses[0..N-1]`, `post_check_query`.
    - For each selected response `[resp_start, resp_end)`: parse 12-byte DNS header (`qdcount`, `ancount`, `nscount`, `arcount`), skip `qdcount` questions to `question_end`.
    - `dst1_response_full` -> `[resp_start, resp_end)`.
    - `dst1_response_sections` -> `[resp_start + question_end, resp_end)`.
    - `dst1_response_rdata` -> walk `ancount + nscount + arcount` RRs (`skipName` handling compression pointers `0xC0` with loop/bounds checks, 10-byte RR fixed header, `rdlength`), emit `[rdata_start, rdata_start + rdlength)`.
- **Alternative Considered**: Filtering constraints post-hoc in `qsym/solver.cpp` by ignoring expressions referencing header byte indices, or writing a post-processor to rewrite `FreezeDNSHeaderQuestion`. Rejected because post-hoc solver filtering still creates and simplifies huge symbolic ASTs in `Shadow`/`ExprBuilder` and pays full propagation overhead on concrete header/config operations; keeping unselected bytes `nullptr` in shadow eliminates instrumentation overhead at the source.

- **Streaming validation and candidate publication**: Incremental DST1 parsing may provisionally mark RDATA before the rest of the stream arrives. Keep its branch constraints pending until EOF confirms the complete input, then solve against all concrete bytes through the existing file/callback output paths. If later bytes or EOF invalidate the input, discard pending constraints, clear derived shadow, and reject further constraints from that input. Explicit ranges on streams also defer solving until EOF so callback and file candidates have identical complete lengths. Regular-file preloading and unset selective configuration retain immediate solving.
- **Early target exit**: Before the normal-exit/selective-flush hook publishes pending candidates, finish unread stdin data only when the pipe reports `POLLHUP`, including bytes already buffered by stdio. Preserve the `FILE * -> inputIoMutex() -> runtimeMutex()` order. Never wait for an open writer or publish a partial candidate when EOF is unknown.

### 2. Integrating Selective State Inside Stage 2.0 Lock Ordering
- **Choice**: Guard `SelectiveInput` internal buffers, resolved intervals, and selective counters strictly with Stage 2.0's existing `runtimeMutex()` already held around `_sym_make_symbolic`, `_sym_notify_call`, `_sym_push_path_constraint`, and `getc`/`fgetc` offset updates. Maintain the invariant that **`FILE *` lock (`FileStreamLock`) -> `inputIoMutex()` -> `runtimeMutex()`** is never inverted, no blocking OS or `FILE *` calls execute inside `runtimeMutex()`, and `mmap64_symbolized` preserves its Stage 2.0 `off + i` indexing.

### 3. Selective Env Forwarding, Hop-by-Hop Shadow Probes & Synchronized Rebuild
- **Choice**:
  - **Orchestration Forwarding**: In `named_experiment/run_named_afl_symcc.sh`'s `start_all()`, forward optional `SYMCC_SELECTIVE_MODE`, `SYMCC_SELECTIVE_RESPONSE_INDEX`, `SYMCC_SYMBOLIC_RANGES`, and `SYMCC_SELECTIVE_STATS_FILE` into `helper_env` only when set (so unset invocations preserve exact default arguments verified by `test_named_producer_execution.sh`).
  - **Shadow Probes**: Keep `patch/fuzz/bind9`'s 10-file contract intact (`test/test_named_patch_split.sh`). Inside the existing 3 patched files (`resolver_afl_symcc_orchestrator.c`, `resolver_afl_symcc_mutator_server.c`, `lib/dns/dispatch.c`), add weak-linked `_sym_read_memory` checks gated strictly behind `getenv("NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE")`:
    1. Hop 1 (`orchestrator.c` after `read_request_bytes`): count symbolic bytes in `request[0..length)` and inside each `transcript.responses[i]`.
    2. Hop 2 (`mutator_server.c` after `build_dns_response`): count symbolic bytes in `response_buf[0..response_len)`.
    3. Hop 3 (`dispatch.c` in `udp_dispatch_response` when `source == disp->mgr->udpresphook`): count symbolic bytes in `region->base[0..region->length)`.
    Keep `NAMED_RESOLVER_AFL_SYMCC_MARK_SYMBOLIC` disabled by default (`unset`) during Phase 2 closure tests so `stdin` remains the sole true symbolic source.
  - **Hop 4 RDATA Probe & Rebuild**: Implement `test/bind9_rdata_shadow_probe.c` (compiled to `.so` for `LD_PRELOAD` diagnostic runs) to intercept `dns_rdata_fromwire` (`isc_buffer_t *source`) and `dns_db_addrdataset` (`dns_rdataset_t *addedrdataset`), inspect `_sym_read_memory`, and log `SHADOW_PROBE hop=dns_rdata_fromwire ...`. Before relying on `LD_PRELOAD`, inspect `v9.20.22-symcc/lib/dns/.libs/libdns*.so` with `readelf -r` to confirm `dns_rdata_fromwire` calls go through PLT; fallback: if intra-DSO calls bypass PLT, place the gated weak `_sym_read_memory` probe inside `lib/dns/dispatch.c` or a test-only probe wrapper without permanently expanding `patch/fuzz/bind9` file count. Re-sync `patch/fuzz/bind9` and rebuild `v9.20.22-symcc` against the updated selective runtime and probes.
- **Alternative Considered**: Adding an 11th patched file (`lib/dns/rdata.c`) inside `patch/fuzz/bind9`. Rejected to preserve `test/test_named_patch_split.sh`'s 10-file variant-switch contract unless `LD_PRELOAD` PLT interposition proves unavailable.

### 4. Curated DST1 Verification Suite & Quantitative Go/No-Go Protocol
- **Choice**:
  - Build a reproducible curated corpus of `>= 5` real DST1 seeds (generated via `gen_input` / `DST1Mutator` and checked by `DST1Mutator::validatePoisonEligible`):
    1. `a_aaaa_answer`: direct A/AAAA answer RDATA + TTL.
    2. `cname_dname_chain`: CNAME/DNAME target name RDATA chain.
    3. `ns_glue_bailiwick`: Authority NS + Additional A glue crossing/matching zone Bailiwick.
    4. `compression_pointer`: DNS name compression pointer (`0xC0xx`) inside Answer/Authority owner or RDATA.
    5. `negative_nxdomain_nodata_soa`: NXDOMAIN / NODATA with Authority SOA negative TTL RDATA.
  - Implement `test/test_bind9_selective_symbolic_closure.sh` (pure C++/shell/`jq`, enforcing strict per-step timeouts, subreaper/PID-group cleanup, size/file caps, and zero fake stubs) verifying all 7 stages:
    1. `stdin` DST1 ingestion in SymCC `named` (`SYMCC_SELECTIVE_MODE=dst1_response_rdata` / `dst1_response_sections`).
    2. Shadow arrival across `orchestrator` -> `mutator_server` -> `udpresphook` -> `dns_rdata_fromwire` (`symbolic_bytes > 0`).
    3. Real QSYM/Z3 candidate generation (`[INFO] New testcase:` + output file presence).
    4. Strict `DST1Mutator::validatePoisonEligible` pass on generated candidates.
    5. Concrete `BIND9` replay via `v9.20.22-afl/bin/named/.libs/named` + `afl-showmap -e` showing new edge coverage (`diff_edges > 0`) or changed `ORACLE_SUMMARY` / response / cache state vs baseline seed.
    6. `symcc_fuzzing_helper --require-poison-eligible` copying valid candidates to `exp_symcc/queue` and `master/queue`.
    7. Real `afl-fuzz -M master -F <helper_symcc_queue>` run confirming `corpus_imported >= 1` and `sync:foreign_0` queue entry matching solved candidate SHA-256.
  - **Controlled Micro-Benchmark & Go/No-Go Gate**:
    - Part A (Full vs Selective): Run all curated seeds under Full SymCC, `dst1_response_rdata`, and `dst1_response_sections` (90s per-seed cap); record symbolic bytes, wall ms, solver time us, timeout rate, `validatePoisonEligible` pass rate, and new edges.
    - Part B (Equal-CPU Micro-Comparison): Run a bounded 180s total CPU-core-time micro-benchmark comparing Selective SymCC + AFL+DST1 (accounting for both AFL core time and helper/Z3 CPU time inside the 180s budget) vs pure AFL+DST1 (`afl_only`) initialized with identical seed corpus and `PRODUCER_RANDOM_SEED`.
    - Emit `phase2_go_no_go.json` + `docs/Phase2GoNoGoReport.md` evaluating:
      - **Go (`GO_PHASE3_DIRECTION_A`)** iff ALL hold:
        1. `shadow_reach_rate >= 0.80` (`>= 4/5` curated seeds show `_sym_read_memory != NULL` at RDATA consumer);
        2. `selective_mean_wall_sec <= 15.0` AND `selective_timeout_rate < 0.20`;
        3. `>= 2` distinct seed classes produce `validatePoisonEligible` solved DST1 candidates that yield concrete BIND9 edge/state changes AND pass live `afl-fuzz -F` import (`sync:foreign_0`);
        4. Equal-CPU micro-benchmark shows non-zero net unique coverage or oracle/semantic frontier discovery beyond pure AFL+DST1.
      - **No-Go (`NOGO_PHASE4_DIRECTION_B`)** if ANY fails (shadow lost on `> 20%` of seeds, or selective solving times out `>= 20%` / `> 15s` mean without valid branch-changing candidates, or zero equal-CPU net gain).

### 5. `gen_input` Selective Upgrade & Dead-Path Removal
- **Choice**:
  - Remove `ThreePhaseGenerator.{h,cpp}`, `PlaceholderEngine.{h,cpp}`, `ConstraintManager.{h,cpp}`, `InputPrefix.{h,cpp}`, and `SymCCIntegration.{h,cpp}` from `gen_input/include/`, `gen_input/src/`, and `gen_input/xmake.lua`, and drop `add_packages("z3")` / `add_links("z3")` from `gen_input` and `gen_input_lib` (zero remaining callers exist outside those 5 pairs). Keep `--three-phase` flag parsing in `gen_input/src/main.cpp` failing closed with exit status 1 and the exact message checked by `test/test_gen_input_three_phase_fail_closed.sh`.
  - Extend `geninput::SymCCRunner::run` (`gen_input/include/SymCCRunner.h`, `src/SymCCRunner.cpp`) with optional `SymbolicRanges` parameter mapped to `SYMCC_SYMBOLIC_RANGES` in the child environment, and update `FormatAwareGenerator` so `FreezeDNSHeaderQuestion=true` computes `[QuestionEnd, PacketSize)` for the reference DNS packet and passes it to `SymCCRunner::run`, keeping `applySemanticFreeze` as a defensive post-check invariant verifier rather than post-hoc clobbering.

## Risks / Trade-offs

- **Risk**: `BIND9`'s `print_stats_and_exit()` exits via `_exit(0)`, skipping C++ static destructors and `atexit()`, which would drop deferred `SYMCC_SELECTIVE_STATS_FILE` output. -> **Mitigation**: Update stats incrementally via atomic write/flush inside `SelectiveInput` and expose weak `_sym_flush_selective_stats()` called before `_exit(0)` in `orchestrator.c`.
- **Risk**: `LD_PRELOAD` interposition on `dns_rdata_fromwire` may not intercept intra-`libdns.so` calls if BIND9 links with `-Bsymbolic` or local hidden symbols. -> **Mitigation**: Verify relocation symbols via `readelf -r` on built `libdns*.so`; if intra-DSO calls bypass PLT, use the fallback diagnostic hook at the `lib/dns/dispatch.c` / `dns_message_parse` boundary to inspect parsed `dns_rdataset_t` / `dns_rdata_t` memory directly.
- **Risk**: Independent `named -A ...` smoke runs without live `afl-fuzz`/`helper` orchestration may still exercise different symbolic paths than full persistence/stdin mode. -> **Mitigation**: Explicitly drive both standalone `stdin` closure checks (`test_bind9_selective_symbolic_closure.sh`) and real `afl-fuzz -F` + `symcc_fuzzing_helper` end-to-end validation with curated DST1 inputs.
- **Risk**: Real `BIND9` `isc_mem` pools, task dispatchers, or complex `dns_name_fromwire` / `dns_rdata_fromwire` branches may genuinely lose shadow or trigger Z3 timeouts even under selective RDATA marking. -> **Mitigation**: Treated as primary empirical data for the Phase 2 Go/No-Go gate, not hidden; hop-by-hop probes isolate fixable plumbing faults from fundamental solver/pool limits, cleanly triggering `NOGO_PHASE4_DIRECTION_B` if needed.

## Migration / Verification Plan

1. **Runtime Selective Symbolization**: Implement `SelectiveInput`, concrete/symbolic split (honoring Stage 2.0 lock order and `mmap64` offset accuracy), and `_exit(0)`-safe telemetry in `runtime/`; verify `xmake` (`simple` & `qsym`) builds cleanly and `test/test_runtime_selective_symbolization.sh`, `test/test_runtime_thread_safety.sh`, and `test/test_symcc_real_feedback.sh` pass.
2. **`gen_input` Upgrade & Cleanup**: Wire `SYMCC_SYMBOLIC_RANGES` in `SymCCRunner`/`FormatAwareGenerator`, delete 5 dead three-phase pairs + Z3 dep, verify `xmake build` + `ldd` (no `libz3` on `gen_input`) + `test_dns_format`, `test_dst1_mutator`, `test_gen_input_three_phase_fail_closed.sh`, `test_dst1_mutator_smoke.sh`, `test_dst1_structured_splice.sh`.
3. **Orchestration Forwarding, Shadow Probes & Synced Rebuild**: Forward `SYMCC_SELECTIVE_*` in `run_named_afl_symcc.sh`, add gated probes + `test/bind9_rdata_shadow_probe.c`, resync & rebuild `v9.20.22-symcc`, and verify linkage, 10-file parity, `test_named_patch_split.sh`, `test_named_producer_execution.sh`, and `test_symcc_afl_coverage_baseline.sh`.
4. **7-Stage Closure & Go/No-Go Benchmark**: Build `>= 5`-class DST1 seed suite, run `test_bind9_selective_symbolic_closure.sh` and Full-vs-Selective + 180s equal-CPU micro-benchmarks, emit `phase2_go_no_go.json` + `docs/Phase2GoNoGoReport.md`, run full C++ (17/17 `dnslab_core`) & shell regression suite, and update `openspec/ROADMAP.md`.
