# Proposal

## Why

第一阶段 `migrate-dns-diff-to-cpp` 已完成纯 C++17（`dnslab_core` / `dnslabctl`）架构收敛；随后归档的阶段 2.0 [`2026-12-07-harden-bind9-symcc-prerequisites`](../2026-12-07-harden-bind9-symcc-prerequisites/proposal.md)（`runtime` `dev@cd911ef`、`symcc` `paper@f08fc77`）已完成宿主机 `BIND9` 依赖配置、`runtime/` 多线程安全与 `FileStreamLock -> inputIoMutex() -> runtimeMutex()` 锁序、`SYM(mmap64)` 偏移修复、`patch/{fuzz,cache}/bind9` 无竞态内存注入、`symcc_fuzzing_helper` 双队列/位图原子提交与 `SYMCC_TARGET_LD_LIBRARY_PATH` 隔离，以及锁定提交 `e6099075cd523b9715839000a28d32dae6640956` 的 `BIND9 v9.20.22-{afl,symcc}` 同步编译与 `DST1` 冒烟验证。

在此干净可信的运行基线之上，决定阶段 3（方向 A 论文冲刺）与阶段 4（方向 B 保底框架）的关键技术缺口聚焦为以下三项净新增工作：

1. **`runtime/` 与 `gen_input` 缺少真选择性符号化**：当前 `symcc-rt` 仍对 `stdin` / `SYMCC_INPUT_FILE` 全字节无差别符号化；`gen_input` 中的 `FreezeDNSHeaderQuestion` 仅在求解后覆写头部与问题字节，Z3 仍将求解预算消耗在无意义的 DST1 头、长度字段、报文头与配置解析分支上。此外 `resolver_afl_symcc_orchestrator.c` 的 `print_stats_and_exit()` 使用 `_exit(0)` 退出会跳过 C++ 析构函数与 `atexit()`，选择性统计遥测必须具备 `_exit(0)` 安全落盘机制。
2. **缺少受控门控的跨层 Shadow 诊断与真实 `BIND9` 七阶段符号闭环实证**：目前尚未验证真实 `named` 上 `stdin DST1 -> udpresphook memcpy -> libdns dns_rdata_fromwire (_sym_read_memory != NULL) -> QSYM/Z3 反解 -> validatePoisonEligible -> 具体分支/缓存改变 -> afl-fuzz -F 导入` 的完整闭环，也缺少编排脚本对可选 `SYMCC_SELECTIVE_*` / `SYMCC_SYMBOLIC_RANGES` 环境变量的透传与同步重编验证，以及 Full vs Selective 与同 CPU 预算对比纯 AFL+DST1 的定量 Go/No-Go 依据。
3. **`gen_input/` 仍残留永久停用的三阶段死代码**：长期禁用的三阶段语法挖掘模块及未实际使用的 `z3` 链接依赖仍未清理。

在启动后续大规模实验前，需先完成真选择性符号化、门控逐跳探测、真实 `BIND9` 闭环实证、死路径清理，并产出可证伪的量化 Go/No-Go 裁决报告。

## What Changes

- **运行时真选择性符号化与源头区间联动（`runtime/` 与 `gen_input/`）**：
  - 在 `runtime/`（同时覆盖 `qsym` 与 `simple` 后端）新增显式字节区间符号化（`SYMCC_SYMBOLIC_RANGES`）与 DST1 感知自动选择性符号化（`SYMCC_SELECTIVE_MODE` = `dst1_response_rdata` | `dst1_response_sections` | `dst1_response_full`，配合 `SYMCC_SELECTIVE_RESPONSE_INDEX`），并在阶段 2.0 既有 `FileStreamLock -> inputIoMutex() -> runtimeMutex()` 锁序与精确 `mmap64` 偏移语义下接入，不破坏既有单线程与并发安全不变量。
  - 将“全量具体字节记录”（保证 `EnhancedQsymSolver::pushInputByte` 保存完整输入以便 `saveValues()` 写出字节合法的 DST1/DNS 候选）与“选择性符号表达式创建”（仅对命中区间调用 `createRead(offset)`，其余偏移 shadow 为 `nullptr`）彻底解耦，并全面覆盖 `read`/`fread`/`fgets`/`getc`/`fgetc`/`mmap64`。
  - 增加 `_exit(0)` 安全的 opt-in 选择性统计输出（`SYMCC_SELECTIVE_STATS_FILE` / `SYMCC_SELECTIVE_DEBUG`，采用增量原子落盘与 `_exit(0)` 前弱符号 `_sym_flush_selective_stats()` 刷新钩子，未设置时 stderr 保持静默）。
  - 升级 `gen_input/src/FormatAwareGenerator.cpp` 与 `SymCCRunner.cpp`，在开启 `FreezeDNSHeaderQuestion` 时直接通过 `SYMCC_SYMBOLIC_RANGES` 下发可变负载区间，替代仅靠事后字节覆写的设计。
- **选择性参数透传、门控跨层 Shadow 探针与同步重编**：
  - 在 [run_named_afl_symcc.sh](file:///home/egoist/dev/symcc/named_experiment/run_named_afl_symcc.sh) 的 `helper_env` 中透传可选 `SYMCC_SELECTIVE_MODE`、`SYMCC_SELECTIVE_RESPONSE_INDEX`、`SYMCC_SYMBOLIC_RANGES`、`SYMCC_SELECTIVE_STATS_FILE`（未设置时保持默认行为不变）。
  - 在 [patch/fuzz/bind9](file:///home/egoist/dev/symcc/patch/fuzz/bind9) 既有 3 个文件（`resolver_afl_symcc_orchestrator.c`、`resolver_afl_symcc_mutator_server.c`、`lib/dns/dispatch.c`）中加入受 `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1` 门控的零开销逐跳 shadow 探针及 `_exit(0)` 前弱符号统计 flush 调用（并保持 `patch/cache/bind9/` 与 `test/test_named_patch_split.sh` 10 文件映射契约完整），同时新增独立的 `libdns` RDATA 消费点探针（`test/bind9_rdata_shadow_probe.c` 针对 `dns_rdata_fromwire` / `dns_db_addrdataset`，经 `readelf -r` PLT 核验并带回退方案），随后同步重编 `v9.20.22-symcc` 并复核链接隔离与 SHA-256。
- **真实 `BIND9` 七阶段符号闭环验证与定量 Go/No-Go 门禁**：
  - 构建不少于 5 类真实 `validatePoisonEligible` DST1 种子集（覆盖 `A/AAAA`、`CNAME/DNAME`、`NS+Glue/Bailiwick`、DNS 压缩指针及 `NXDOMAIN/NODATA/SOA` 负缓存响应）。
  - 实现纯 C++/Shell/`jq` 端到端闭环验证套具（`test/test_bind9_selective_symbolic_closure.sh`），实证 `stdin DST1 -> udpresphook memcpy -> dns_rdata_fromwire (_sym_read_memory != NULL) -> QSYM/Z3 求解 -> validatePoisonEligible -> 具体 afl-showmap 边覆盖或响应/缓存改变 -> 真实 afl-fuzz -F 导入（sync:foreign_0 + SHA-256 一致）`。
  - 在锁定同步构建的 `BIND9 v9.20.22` 上执行 Full vs Selective SymCC 受控对比以及同 CPU 核时预算（180s 总核时预算，含 helper/Z3 消耗）下 Selective SymCC + AFL vs 纯 AFL+DST1 的微型实测，生成机读 `phase2_go_no_go.json` 与 `docs/Phase2GoNoGoReport.md`，按严格可证伪阈值给出 `GO_PHASE3_DIRECTION_A` 或 `NOGO_PHASE4_DIRECTION_B` 裁决并同步更新 `openspec/ROADMAP.md`。
- **清理 `gen_input` 停用三阶段死代码**：
  - **BREAKING（内部废弃模块移除）**：删除 `gen_input/` 中已永久停用的三阶段语法挖掘文件对（`ThreePhaseGenerator.{h,cpp}`、`PlaceholderEngine.{h,cpp}`、`ConstraintManager.{h,cpp}`、`InputPrefix.{h,cpp}`、`SymCCIntegration.{h,cpp}`）并移除 `gen_input` / `gen_input_lib` 中未实际使用的 `z3` 链接依赖；保留 `gen_input/src/main.cpp` 中 `--three-phase` 的显式 fail-closed 报错拒绝（确保 `test/test_gen_input_three_phase_fail_closed.sh` 持续通过）。

### Out of Scope（留待阶段 3 或阶段 4）

- 在 `named_experiment/run_named_afl_symcc.sh` 中接入周期性在线 `follow-diff` 与 `semantic_frontier_manifest.json` 实时回流（属于阶段 3 方向 A）。
- 多轮长预算 5 变体消融矩阵实验及 ResolverFuzz / ResolFuzz 第三方基线同环境复跑（属于阶段 3 方向 A）。
- 扩充 `cache_analysis.cpp` 负缓存/多 RR 投影并构建带真值 DNS 基准与三类偏差测量（仅当阶段 2 触发 No-Go 时进入阶段 4 方向 B）。
- 修改 `compiler/` LLVM IR 插桩 Pass（除非真实 `BIND9` 实证明确暴露具体 IR 插桩缺陷并另行确认）。

## Capabilities

### New Capabilities
- `runtime-selective-symbolization`: 在 `runtime/`（`qsym` 与 `simple` 后端）中提供基于显式偏移区间（`SYMCC_SYMBOLIC_RANGES`）与 DST1 结构感知（`SYMCC_SELECTIVE_MODE` / `SYMCC_SELECTIVE_RESPONSE_INDEX`）的真选择性符号化、输入字节保真分离、`_exit(0)` 安全统计遥测及 `gen_input` 源头区间联动，同时保持既有线程安全锁序与 `mmap64` 偏移语义。
- `bind9-synchronized-symbolic-runtime`: 在阶段 2.0 同步锁定基线与库隔离之上，提供 `run_named_afl_symcc.sh` 对选择性符号化环境变量的透传、零开销门控的跨层 RDATA shadow 诊断探针及探针/选择性运行时重编同步校验。
- `bind9-symbolic-closure-and-gate`: 建立覆盖 5 类以上真实 `DST1` 语义种子的 `BIND9` 七阶段符号闭环自动化实证、Full-vs-Selective 与同 CPU 核时预算对比微基准，以及可证伪的量化 Go/No-Go 门禁与裁决报告契约。
- `gen-input-dead-path-cleanup`: 移除 `gen_input/` 中长期停用的三阶段语法挖掘死代码与冗余 Z3 依赖，同时保持 `--three-phase` fail-closed 拒绝契约与现役 DST1 变异/生成消费方完整可用。

### Modified Capabilities
- （无：现有 [openspec/specs/](../../../specs) 中的 7 项主规范——阶段 1 的 4 项与阶段 2.0 已归档同步的 3 项——均不发生破坏性修改）

## Impact

- **`runtime/` 子模块（`symcc-rt`，基于 `dev@cd911ef`）**：`/home/egoist/dev/symcc/runtime/{include,src,xmake.lua}`（新增 `SelectiveInput.{h,cpp}`，修改 `Config.{h,cpp}`、`RuntimeCommon.{h,cpp}`、`LibcWrappers.cpp`、`backends/{qsym,simple}/Runtime.cpp`、`xmake.lua`）。
- **`BIND9` Patch 与实验脚本**：`/home/egoist/dev/symcc/patch/fuzz/bind9/`（仅限既有 3 个探测点文件：`resolver_afl_symcc_orchestrator.c`、`resolver_afl_symcc_mutator_server.c`、`lib/dns/dispatch.c`；视需要保持 `patch/cache/bind9/` 兼容且不破坏 `test_named_patch_split.sh` 10 文件契约）、`/home/egoist/dev/symcc/named_experiment/run_named_afl_symcc.sh`（补充可选 `SYMCC_SELECTIVE_*` 透传），以及基于锁定 `e6099075...` 的 `v9.20.22-symcc` 同步重编。
- **`gen_input` 与核心构建**：`/home/egoist/dev/symcc/gen_input/{include,src,xmake.lua}`（`SymCCRunner`、`FormatAwareGenerator` 及移除 5 对三阶段死代码文件与 unused Z3 链接依赖）。
- **测试与阶段裁决产物**：`/home/egoist/dev/symcc/test/{test_runtime_selective_symbolization.sh,bind9_rdata_shadow_probe.c,test_bind9_selective_symbolic_closure.sh}`、`/home/egoist/dev/symcc/docs/Phase2GoNoGoReport.md`、`openspec/ROADMAP.md`。
- **构建与前置基线**：宿主依赖（`libuv1-dev`、`liburcu-dev`、`libcap-dev`、`llvm-21-dev`、`libz3-dev`、`libssl-dev`、`afl-clang-fast`/`afl-fuzz`、`xmake`、`jq`）及阶段 2.0 多线程安全、`memory_response_override`、`SYMCC_TARGET_LD_LIBRARY_PATH` 与锁定 `v9.20.22` 双目标基线均已就绪。
