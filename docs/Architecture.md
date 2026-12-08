# 系统架构（Architecture）

本文档说明本仓库从 **SymCC 编译期插桩与选择性运行时** 到 **BIND9 进程内有状态 Fuzzing Producer**，再到 **六解析器同步差分重放与论文就绪审计** 的整体架构与边界划分。

## 1. 端到端数据流总览

```mermaid
flowchart LR
    subgraph L1["1. 编译器与选择性运行时"]
        Compiler["compiler/ (LLVM Pass libsymcc.so)"]
        Runtime["runtime/ (symcc-rt: 多线程安全 + SelectiveInput + QSYM/Z3)"]
        Compiler --> Runtime
    end

    subgraph L2["2. 输入生成与 BIND9 Producer"]
        GenInput["gen_input/ (DST1/DNS 语料生成 + libafl_dst1_mutator.so)"]
        PatchFuzz["patch/fuzz/bind9 (memory_response_override + udpresphook)"]
        AFL["AFL++ Persistent Master (v9.20.22-afl)"]
        Helper["util/symcc_fuzzing_cpp (symcc_fuzzing_helper)"]
        SymNamed["BIND9 SymCC Target (v9.20.22-symcc)"]

        GenInput -->|"stable_transcript_corpus"| AFL
        GenInput -->|"libafl_dst1_mutator.so"| AFL
        PatchFuzz --> AFL
        PatchFuzz --> SymNamed
        Runtime --> SymNamed
        AFL -->|"afl_out/master/queue"| Helper
        Helper -->|"SYMCC_TARGET_LD_LIBRARY_PATH + SYMCC_SELECTIVE_MODE"| SymNamed
        SymNamed -->|"新解候选 -> validatePoisonEligible"| Helper
        Helper -->|"exp_symcc/queue -> afl-fuzz -F"| AFL
    end

    subgraph L3["3. 六解析器差分重放与审计 (dnslab_core / dnslabctl)"]
        Follow["follow-diff / follow-diff-window / campaign-close"]
        BindCache["BIND9 cache 模式 (patch/cache/bind9)"]
        UnboundCache["Unbound cache 模式 (patch/cache/unbound)"]
        NativeHarness["原生 POSIX Harness (dnsmasq / smartdns / maradns / knot-resolver)"]
        Analysis["cache_analysis + oracle + triage + reporting"]
        Audit["campaign-matrix + aggregation + publication-audit"]

        AFL -->|"DST1 队列"| Follow
        Follow --> BindCache
        Follow --> UnboundCache
        Follow --> NativeHarness
        BindCache --> Analysis
        UnboundCache --> Analysis
        NativeHarness --> Analysis
        Analysis --> Audit
        Analysis -.->|"semantic_frontier_manifest.json"| Helper
    end
```

---

## 2. 四层架构职责与关键不变量

### 2.1 编译插桩与选择性符号运行时（`compiler/` + `runtime/`）

- **`compiler/`**：LLVM IR 符号化插桩 Pass，产出 `libsymcc.so` 及 `symcc`/`sym++` 包装脚本。
- **`runtime/`（`symcc-rt` 子模块 `dev` 分支）**：
  - **多线程安全与锁序**：采用 `thread_local` 参数/返回值槽位、`g_has_symbolic_shadow` 原子快路径，以及严格锁序 `FileStreamLock -> inputIoMutex() -> runtimeMutex()`，阻塞型 I/O 在锁外完成，避免 `BIND9` 多线程工作池死锁或数据竞争。
  - **精确输入偏移与 `mmap64`**：修复 `mmap64_symbolized` 的 `off + i` 偏移映射，保证文件映射读与 `read`/`fread`/`fgets`/`getc`/`fgetc` 共享一致的字节偏移语义。
  - **真选择性符号化（`SelectiveInput`）**：将“全量具体字节入库（保障 QSYM `saveValues()` 写出字节完整的 DST1/DNS 文件）”与“按需创建符号表达式（仅在命中区间调用 `createRead(offset)`，其余字节 shadow 为 `nullptr`）”解耦。
    - 显式偏移模式：`SYMCC_SYMBOLIC_RANGES`（支持 `start:end`、`start-end`、单偏移 CSV，fail-closed 校验）。
    - DST1 结构感知模式：`SYMCC_SELECTIVE_MODE` = `dst1_response_rdata` | `dst1_response_sections` | `dst1_response_full`，配合 `SYMCC_SELECTIVE_RESPONSE_INDEX`。
    - 流式 `stdin` 在选择性模式下缓冲求解直至 EOF，避免发布截断候选；非法 DST1 自动清空符号影子。
    - `_exit(0)` 安全统计落盘：`SYMCC_SELECTIVE_STATS_FILE` + 弱符号 `_sym_flush_selective_stats()`。
  - **可配置求解器超时**：`SYMCC_SOLVER_TIMEOUT_MS`（`1..600000`）用于阻断 `BIND9` `isc_halfsiphash24`/`isc_siphash24` 名称哈希分支导致的单查询 10s+ 停滞。

### 2.2 输入建模与 BIND9 Producer（`gen_input/` + `util/symcc_fuzzing_cpp/` + `patch/fuzz/bind9/` + `named_experiment/`）

- **统一输入模型（`DST1` transcript）**：封装 `client_query`、`upstream_response_seq` 与 `post_check_query`，确保 AFL++、SymCC 与多解析器重放使用完全一致的二进制样本格式。
- **`gen_input/`**：
  - 提供格式感知语料生成（`dns`、`dns-response`、`dns-poison-response`、`dns-stateful-transcript`、`dns-header-question`、`tlv`），在 `FreezeDNSHeaderQuestion` 下直接向 `SymCCRunner` 传递 `SYMCC_SYMBOLIC_RANGES`。
  - 构建 AFL++ 自定义变异共享库 `libafl_dst1_mutator.so`（含 `DST1Mutator::validatePoisonEligible` 结构合法性门禁）。
  - 停用的三阶段语法挖掘死代码及冗余 Z3 依赖已移除，`--three-phase` 按 fail-closed 显式拒绝。
- **`patch/fuzz/bind9/`**：
  - 将 `resolver_afl_symcc_orchestrator.c`、`resolver_afl_symcc_mutator_server.c` 与 `lib/dns/dispatch.c`（`udpresphook`）编入 `BIND9 v9.20.22`。
  - 通过 `memory_response_override` 在进程内存中直接向 `udpresphook` 传递上游响应字节，消除运行时 `setenv`/`unsetenv` 多线程未定义行为与 `/tmp` 写盘开销，并保证符号影子零损耗穿越至 `dns_rdata_fromwire` 与 `dns_db_addrdataset`。
  - 提供零开销门控探针 `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1`（默认关闭）。
- **`util/symcc_fuzzing_cpp/`（`symcc_fuzzing_helper`）**：
  - 纯 C++17 实现，负责轮询 AFL++ 队列、调用 SymCC 目标、通过 `--require-poison-eligible` 过滤候选、利用 `afl-showmap` 合并覆盖率并写入 `exp_symcc/queue` 供 `afl-fuzz -F` 实时导入。
  - 通过 `SYMCC_TARGET_LD_LIBRARY_PATH` 隔离 SymCC 目标共享库与 `afl-showmap` / AFL 目标共享库路径，避免跨构建库串链；队列复制失败严格报错而非静默推进位图。
  - 支持 `SYMCC_HIGH_VALUE_MANIFEST` 与 `SYMCC_SEMANTIC_FRONTIER_MANIFEST` 优先级队列调度。
- **`named_experiment/run_named_afl_symcc.sh`**：
  - 仅承担 producer 编排（同步补丁、构建 `v9.20.22-{afl,symcc}`、生成/过滤种子、启动/监控/停止 AFL++ 与 helper、记录 `producer_seed_provenance.json` 与 `producer_execution_manifest.json`）。

### 2.3 六解析器差分重放、分析与审计（`dnslab_core/` + `patch/cache/` + `experiments/` + `scripts/`）

- **纯 C++17 单一权威（`dnslab_core` / `dnslabctl`）**：
  - 仓库已完全去 Python 化，所有重放、缓存解析、Oracle 汇总、分诊聚类、报告生成、多轮统计与论文就绪审计均由 `dnslabctl` 持有。
  - `unbound_experiment/run_unbound_afl_symcc.sh` 仅保留薄兼容转发层。
- **六解析器适配分层**：
  - **源码级 cache 补丁（`patch/cache/`）**：`bind9`（`v9.20.22`）与 `unbound`（`release-1.24.2`）。
  - **原生外部 POSIX Replay Harness（`dnslab_core/src/native_replay_harness.cpp`）**：`dnsmasq`（`v2.92`）、`smartdns`（`Release47.1`）、`maradns`（`deadwood-3.3.02`，配合 `LD_PRELOAD` shim）、`knot-resolver`（`v6.2.0`）。
- **跨端语义比较与证据契约**：
  - 缓存比较（`cache_analysis.cpp`）基于类型感知共同正 RR 投影（`A/AAAA/NS/CNAME/DNAME/PTR/TXT`），要求共同初态一致并拒绝将缺失/不可观测状态伪造成空缓存。
  - 论文审计（`publication_audit.cpp`）执行规范三变体（`full_stack` / `afl_only` / `no_mutator`）、`execution_mode` 隔离、严格 `PRODUCER_RANDOM_SEED` 校验、Artifact SHA-256 与统计量重算、单评审人 case study 裁决校验。详见 [`DNSPoisonEvidenceContract.md`](DNSPoisonEvidenceContract.md)。

### 2.4 OpenSpec 规范与阶段治理（`openspec/`）

- `openspec/specs/` 记录当前系统已落地的 11 项行为规范。
- `openspec/ROADMAP.md` 统筹四阶段研究推进与 Go/No-Go 门禁状态（当前阶段 2 已判定 `GO_PHASE3_DIRECTION_A` 并归档，下一阶段为阶段 3 `direction-a-frontier-hybrid-paper`）。
