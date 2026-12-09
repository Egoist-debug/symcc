# 系统架构（Architecture — `paper/selective-dse`）

本文档说明 `paper/selective-dse` 分支从 **SymCC 编译期插桩与选择性运行时**、**`-F` 隔离式混合 Producer**、**7 目标统一 `.patch` / Harness 基准评测**到 **`dnslab_core` 非参数统计汇总**的端到端架构与边界划分。

> 详细使用步骤、命令示例与多程序适配指南见 [`docs/SelectiveDSEUsageGuide.md`](SelectiveDSEUsageGuide.md)。

## 1. 端到端数据流总览

```mermaid
flowchart LR
    subgraph L1["1. 编译器与选择性运行时"]
        Compiler["compiler/ (LLVM Pass libsymcc.so)"]
        Runtime["runtime/ (symcc-rt: 多线程安全 + SelectiveInput + start: + QSYM/Z3)"]
        Compiler --> Runtime
    end

    subgraph L2["2. 7 目标统一适配层"]
        Patches["experiments/benchmarks/patches/ (BIND9 / Unbound GNU patch)"]
        Harnesses["experiments/benchmarks/harnesses/ (dnsmasq / c-ares / libpcap / libpng / zlib)"]
        Lock["experiments/benchmarks/benchmarks.lock.json (SHA-256 锁定)"]
        Lock --> Patches
        Lock --> Harnesses
    end

    subgraph L3["3. 2 核等墙钟混合 Producer"]
        AFL["AFL++ Master (-V wall, AFL_OLD_CHILD_SYNC=1, -F stage)"]
        Helper["util/symcc_fuzzing_cpp (--foreign-sync-only + 独立 --symcc-dir)"]
        SymTarget["SymCC Target (SYMCC_TARGET_LD_LIBRARY_PATH + TIMEOUT 解耦)"]
        Stage["symcc_stage/queue (.tmp -> 原子 rename)"]

        Runtime --> SymTarget
        Patches --> AFL
        Patches --> SymTarget
        Harnesses --> AFL
        Harnesses --> SymTarget
        AFL -->|"afl_out/master/queue"| Helper
        Helper -->|"SYMCC_SELECTIVE_MODE / SYMCC_SYMBOLIC_RANGES + 500ms"| SymTarget
        SymTarget -->|"新解候选"| Helper
        Helper --> Stage
        Stage -->|"只读 -F 实时同步"| AFL
    end

    subgraph L4["4. 去噪评分与非参数统计"]
        Showmap["3 次独立 afl-showmap -e -C 交集去噪 + timeseries.tsv"]
        Stats["dnslab_core / dnslabctl equal-wall-aggregate (Mann-Whitney U + A12)"]
        AFL --> Showmap
        Showmap --> Stats
    end
```

---

## 2. 四层架构职责与关键不变量

### 2.1 编译插桩与选择性符号运行时（`compiler/` + `runtime/`）

- **`compiler/`**：LLVM IR 符号化插桩 Pass，产出 `libsymcc.so` 及 `symcc`/`sym++` 包装脚本。
- **`runtime/`（`symcc-rt` 子模块 `paper/selective-dse` 分支）**：
  - **多线程安全与锁序**：`thread_local` 参数/返回值槽位、`g_has_symbolic_shadow` 原子快路径，以及严格锁序 `FileStreamLock -> inputIoMutex() -> runtimeMutex()`，阻塞型 I/O 在锁外执行，避免多线程解析器（如 BIND9）死锁或竞争。
  - **统一字节偏移语义**：修复 `mmap64_symbolized` 的 `off + i` 偏移映射，保证 `read`/`fread`/`fgets`/`getc`/`fgetc`/`mmap64` 偏移完全一致。
  - **真选择性符号化（`SelectiveInput`）**：将“全量具体字节入库（确保 QSYM `saveValues()` 写出完整协议包）”与“按需创建符号表达式（仅在选中偏移调用 `createRead(offset)`，未选中头部/封装帧 shadow 为 `nullptr`）”彻底解耦：
    - 通用区间模式：`SYMCC_SYMBOLIC_RANGES` 支持 `start:end`、`start-end`、`N` 与开放尾区间 **`start:`**（自动覆盖变长输入从 `start` 至 EOF 的全部载荷）；
    - 结构感知模式：`SYMCC_SELECTIVE_MODE` 支持 `dst1_response_rdata`、`dst1_response_sections`、`dst1_response_full`、`all` 及显式别名 `full`；
    - 流式 `stdin` 在选择性模式下缓冲至 EOF 再求解，非法 DST1 清空符号影子；
    - `_exit(0)` 安全统计落盘：`SYMCC_SELECTIVE_STATS_FILE` + 弱符号 `_sym_flush_selective_stats()`。
  - **可配置求解器超时**：`SYMCC_SOLVER_TIMEOUT_MS`（`1..600000`，推荐 `500`）阻断加密哈希分支（如 BIND9 `isc_halfsiphash24`/`isc_siphash24`）引发的单查询 10s+ 停滞。

### 2.2 统一源码补丁与三类目标适配（`experiments/benchmarks/` + `gen_input/` + `patch/`）

- **统一 GNU `patch` 锁定工作流**：需改动上游源码的目标（`bind9`、`unbound`）以标准 unified diff 存放在 `experiments/benchmarks/patches/<target>/` 并用 SHA-256 锁定在 `benchmarks.lock.json`；构建与 `--verify-only` 时均经由 `git archive HEAD | tar` 解压干净源码后按序应用。
- **三类程序适配模式**：
  - 模式 A（纯解析库：`c-ares`、`libpcap`、`libpng`、`zlib`）：薄 C harness + `stdin_driver_main.c` + `SYMCC_SYMBOLIC_RANGES=<prefix>:`；
  - 模式 B（单进程去 Socket 服务：`dnsmasq`）：外部 harness 直接初始化 `daemon` 状态调用核心解析入口；
  - 模式 C（完整有状态服务：`bind9`、`unbound`）：`DST1` 容器 + 进程内无拷贝覆写（BIND9 `memory_response_override`）或回环接收回调影子重注入（Unbound `libworker_handle_service_reply`）+ `SYMCC_SELECTIVE_MODE=dst1_response_sections`。
- **`gen_input/`**：提供 `DST1` / DNS 格式感知语料生成与 AFL++ 自定义变异器 `libafl_dst1_mutator.so`（含 `DST1Mutator::validatePoisonEligible`）。

### 2.3 隔离式混合 Producer 与等墙钟编排（`util/symcc_fuzzing_cpp/` + `scripts/`）

- **`util/symcc_fuzzing_cpp/`（`symcc_fuzzing_helper`）**：
  - 支持 `--foreign-sync-only` 与独立 `--symcc-dir`，通过 `.tmp_<pid>_<seq>` -> 原子 `rename()` 将候选发布至外部 staging 目录，供 `afl-fuzz -F` 无污染导入；
  - 通过 `SYMCC_TARGET_LD_LIBRARY_PATH` 与 `SYMCC_TARGET_REPLY_TIMEOUT_MS` 隔离 SymCC 目标子进程与内部快速 `afl-showmap` 的共享库与超时；
  - 队列复制失败严格报错，禁止提前提交覆盖率位图。
- **`scripts/run_equal_wall_benchmark.sh` & `scripts/run_server_24h_campaigns.sh`**：
  - 全部实验臂（`afl_pp` / `afl_cmplog` / `afl_dst1_mutator` / `full_symcc_afl` / `selective_symcc_afl`）严格按 2 核等墙钟运行，使用 `/usr/bin/time -v` 记录双进程 CPU 秒与内存峰值；
  - 统一使用 `afl-fuzz -V <wall>` 与 `AFL_OLD_CHILD_SYNC=1` 绕过 AFL++ 5.03c futex `AFL_FINAL_SYNC` 竞态缺陷；
  - 对最终合并语料执行 3 次独立 `afl-showmap -e -C` 取交集，彻底去除并发调度噪声，并按需周期导出严格单调的 `timeseries.tsv`。

### 2.4 非参数统计与审计（`dnslab_core/`）

- **`statistics.cpp`**：提供双边 Mann-Whitney U 检验（小样本精确 DP + 含并列与连续性校正的正态近似）及 Vargha-Delaney $\hat{A}_{12}$ 效应量。
- **`aggregation.cpp`（`dnslabctl equal-wall-aggregate`）**：汇总多轮 `run_result.json` 与 `timeseries.tsv`，校验 `wall_sec` 对齐、透传不可用第三方基线的 fail-closed 状态，并保留 `publication-audit` 与缓存语义分析单测支持。
