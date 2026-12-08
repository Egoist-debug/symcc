# Proposal

## Why

当前宿主机 `BIND9` 编译必需依赖（`libuv1-dev 1.51.0`、`liburcu-dev 0.15.6`、`libtool 2.5.4`、`libssl-dev`、`libz3-dev`、`llvm-21-dev`）已验证安装就绪（`libnghttp2-dev` 与 `libjemalloc-dev` 未安装，可在 `configure` 阶段按需适配）。但在实施阶段 2 主线 `symcc-selective-dns-closure` 的选择性符号化改造与 Go/No-Go 验证之前，代码库中已识别出五项独立的前置技术隐患——若不先隔离解决，它们将在真实 `BIND9` 诊断中引入多线程数据竞争、POSIX 未定义行为、动态库错配或虚假回流计数，从而干扰后续因果判断：

1. **`runtime/` 子模块分离头指针、多线程竞争及 `mmap64` 偏移错误**：`runtime/` 子模块（`Egoist-debug/symcc-rt`）当前处于分离头指针 `b8a9939`；`RuntimeCommon.cpp` 中的 `g_return_value` / `g_function_arguments` 为进程级全局变量而非 `thread_local`，且 `g_shadow_pages`、`allocatedExpressions`、`expressionRegions`、`LibcWrappers.cpp`（`inputFileDescriptor` / `inputOffset`）及 QSYM/simple solver 与 `g_call_stack_manager` 均无锁保护，而真实 `BIND9`（`named`）至少同时运行 `request_injector_thread` 与 `named_g_mainloop` 两个受插桩线程；此外 `LibcWrappers.cpp:142-148` 的 `mmap64_symbolized` 在计算偏移前提前更新了 `inputOffset`。
2. **`patch/{fuzz,cache}/bind9` 中的多线程 `setenv`/`getenv` 竞争**：`resolver_afl_symcc_orchestrator.c` 的 `execute_transcript_case()` 仍在 `request_injector_thread` 上逐样本落盘 `/tmp` 并调用 `setenv`/`unsetenv`，同时 `named_g_mainloop` 上的 `mutator_server.c` 与 `dispatch.c` 并发调用 `getenv()`，形成 POSIX 多线程未定义行为与额外 I/O 开销，即便内存态 `memory_responses` 已具有更高优先级。
3. **`LD_LIBRARY_PATH` 污染与 SymCC `named` 缺少 `-n` 调度约束**：`named_experiment/run_named_afl_symcc.sh` 向 `helper_env` 传入 AFL 侧 `LD_LIBRARY_PATH`（使 SymCC `named` 存在误加载未插桩 AFL `libdns.so` 的风险），且未对 SymCC `named` 及 `helper_target_csv` 传入 `-n`（`NAMED_CPU_COUNT`），`stop_all()` 的 `pkill -f` 匹配模式也未兼容 `-n` 参数。
4. **`util/symcc_fuzzing_cpp` 静默吞掉队列复制失败**：`AflConfig::copy_to_afl_queue`（`src/afl.cpp:347-351`）与 `process_new_testcase`（`src/main.cpp:1103-1114`）在复制候选至 AFL 队列或 SymCC `queue` 失败时静默忽略错误并仍计入 `TestcaseResult::New` / `copied`。
5. **SymCC 工具链与 `BIND9 v9.20.22` 目标树未就绪**：`build/linux/x86_64/release/` 尚未编译 `symcc`、`sym++`、`libsymcc.so`、`libsymcc-rt.so` 与 `gen_input`，`experiments/subjects/bind9/v9.20.22{,-afl,-symcc}` 亦未按 `experiments/resolvers.lock.json`（`v9.20.22`，提交 `e6099075cd523b9715839000a28d32dae6640956`）与 `patch/fuzz/bind9` 完成拉取与同步构建。

## What Changes

- **稳定 `runtime/` 子模块并实现多线程安全与 `mmap64` 修复**：
  - 在 `/home/egoist/dev/symcc/runtime/` 从 `b8a9939` 检出/创建本地 `dev` 分支。
  - 将 `RuntimeCommon.cpp` 中的 `g_return_value` 与 `g_function_arguments` 改为 `thread_local`，在 `Shadow.h` / `Shadow.cpp` 新增无锁原子快路径 `g_has_symbolic_shadow` 与 `std::recursive_mutex` 同步原语，保护 `g_shadow_pages`、`allocatedExpressions`、`expressionRegions`、`LibcWrappers` 输入状态及 `qsym` / `simple` 后端全局状态（同时保证阻塞系统调用 `read` / `fread` / `open` 位于锁外），并修复 `mmap64_symbolized` 字节偏移递增错误。
- **消除 `patch/{fuzz,cache}/bind9` 中的多线程 `setenv` 竞争**：
  - 在 `patch/{fuzz,cache}/bind9/bin/named/resolver_afl_symcc_mutator_server.c` 中引入 `memory_response_override` 标记，使 `execute_transcript_case()` 在调用 `set_responses` / `clear_responses` 时显式接管响应源（即使 `response_count == 0` 也不回退读取环境变量），并在 `resolver_afl_symcc_orchestrator.c` 中移除逐样本 `/tmp` 落盘及 `setenv` / `unsetenv` 调用，同时保留非 `DST1` 请求对 `NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*` 的兼容以及 `test_named_patch_split.sh` 的 10 文件映射契约。
- **修复 `symcc_fuzzing_helper` 库路径隔离、队列复制完整性与编排脚本**：
  - 在 `util/symcc_fuzzing_cpp/src/symcc.cpp` 中支持可选环境变量 `SYMCC_TARGET_LD_LIBRARY_PATH` 仅作用于 SymCC 子进程（未设置时保持现有继承行为以兼容 `test_symcc_afl_coverage_baseline.sh`）；修正 `include/afl.hpp`、`src/afl.cpp` 与 `src/main.cpp` 中的队列复制失败处理，确保失败时显式报错且不虚报 `New` / `copied`。
  - 在 `named_experiment/run_named_afl_symcc.sh` 中新增兼容 stub 测试的 `symcc_ld_library_path()`、向 `helper_env` 注入 `SYMCC_TARGET_LD_LIBRARY_PATH`、为 SymCC `named` 与 `helper_target_csv` 传入确定性 `-n` 参数、放宽 `stop_all()` 的 `pkill -f` 匹配并按 `configure --help` / `pkg-config` 适配可选 `doh`/`jemalloc` 配置项。
- **构建 SymCC 工具链与同步 `BIND9 v9.20.22` 双目标树并做具体 DST1 冒烟验证**：
  - 通过 `xmake` 编译全套 SymCC 工具链，拉取锁定 `bind9` `v9.20.22` 并构建同步的 `v9.20.22-afl` 与 `v9.20.22-symcc` 二进制，校验 `ldd` / `readelf -d`（确认链接 `libsymcc-rt.so` 与 SymCC 版 `libdns` / `libisc`）及源码/ELF SHA-256，并在真实 `DST1` 样本上验证两端无竞争冒烟运行。

### Out of Scope（留待 `symcc-selective-dns-closure`）

- `runtime/` 中的 `SYMCC_SYMBOLIC_RANGES` / `SYMCC_SELECTIVE_MODE` 真选择性符号化及具体/符号分离改造（本变更落地后通过 `openspec-update-change` 协调 `symcc-selective-dns-closure` 衔接）。
- `gen_input` 停用三阶段死代码删除及 `FormatAwareGenerator` 区间升级。
- `libdns` RDATA 消费点跨层 shadow 探针、7 阶段闭环全链路验证与阶段 2 Go/No-Go 对比评测。

## Capabilities

### New Capabilities
- `symcc-runtime-thread-safety`: 规范 `runtime/` 子模块分支稳定、线程本地参数/返回值隔离、原子具体态快路径、递归互斥保护共享 shadow/表达式/GC/solver 状态以及 `mmap64` 偏移修正。
- `bind9-thread-safe-patch-and-synced-build`: 消除 `patch/{fuzz,cache}/bind9` 运行时 `setenv`/`getenv` 多线程未定义行为与 `/tmp` 写盘，确保同步构建的 `BIND9 v9.20.22` AFL/SymCC 二进制正确链接并完成 `DST1` 具体冒烟验证。
- `symcc-helper-library-isolation-and-queue-integrity`: 在 `symcc_fuzzing_helper` 与 `run_named_afl_symcc.sh` 中隔离 SymCC 与 AFL 动态库路径、统一单核 `-n` 调度、诚实暴露队列复制失败并适配宿主可选编译特性。

### Modified Capabilities
- （无：现有 `openspec/specs/` 中已归档的 4 项 Phase 1 规范不发生变更）

## Impact

- **`runtime/` 子模块（`symcc-rt`）**：`/home/egoist/dev/symcc/runtime/{include/Shadow.h,src/Shadow.cpp,src/RuntimeCommon.cpp,src/GarbageCollection.cpp,src/LibcWrappers.cpp,src/backends/qsym/Runtime.cpp,src/backends/simple/Runtime.cpp}`（分支 `dev`）。
- **`BIND9` Patch**：`/home/egoist/dev/symcc/patch/{fuzz,cache}/bind9/bin/named/{resolver_afl_symcc_orchestrator.c,resolver_afl_symcc_mutator_server.c}`。
- **Helper 与实验编排**：`/home/egoist/dev/symcc/util/symcc_fuzzing_cpp/{include/afl.hpp,src/symcc.cpp,src/afl.cpp,src/main.cpp}`、`/home/egoist/dev/symcc/named_experiment/run_named_afl_symcc.sh`。
- **测试与目标树**：新增 `/home/egoist/dev/symcc/test/test_runtime_thread_safety.sh`，扩展 `/home/egoist/dev/symcc/test/test_symcc_afl_coverage_baseline.sh`，物化并构建 `/home/egoist/dev/symcc/experiments/subjects/bind9/v9.20.22{,-afl,-symcc}`。
