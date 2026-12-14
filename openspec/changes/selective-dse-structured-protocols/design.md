# Design

## Context

动机、论文章节映射与范围切分见 [`proposal.md`](proposal.md) 与已收敛的苏格拉底论文规划 [`paper-plan.md`](paper-plan.md)。本变更运行在独立小论文分支 **`paper/selective-dse`** 上（保持 `dev` 分支干净供后续大论文使用），当前已验证的代码与环境约束如下：

1. **已就绪底座**：线程安全与选择性符号化的 `runtime/`（`SYMCC_SYMBOLIC_RANGES`、`SYMCC_SELECTIVE_MODE`、`SYMCC_SOLVER_TIMEOUT_MS`）、无竞态 `memory_response_override` 的同步 `BIND9 v9.20.22-{afl,symcc}`、纯 C++17 `dnslab_core` / `dnslabctl`，以及阶段 2 实证通过的同模式 3 轮交集去噪 `afl-showmap -e -C` 评估协议（5/5 阴性对照噪声=0）。
2. **源码实查确认的 4 项关键工程改造点**：
   - `runtime/src/Config.cpp:103-127` 中 `parseSymbolicRanges()` 当前调用 `parseStrictSizeT(tok.substr(colonPos + 1))` 拒绝右端留空的开放尾区间 `start:`；
   - `named_experiment/runtime/named.conf` 硬编码 `55301`/`55300`，导致并发 AFL master / secondary / SymCC helper 存在 `SO_REUSEPORT` 端口争用；
   - `named_experiment/run_named_afl_symcc.sh` 中 `helper_env` 继承了 AFL 的 `REPLY_TIMEOUT_MS=80`（SymCC 实测需 `5000ms`），且未用 `symcc_fuzzing_helper --foreign-sync-only` + `afl-fuzz -M master -F <helper_symcc_queue>`（加 `AFL_SYNC_TIME=1` / `AFL_FINAL_SYNC=1`）实现规范外源导入；
   - `dnslab_core/src/statistics.cpp` 尚缺两样本非参数显著性检验（Mann-Whitney U 双侧 *p*-value 与 Vargha-Delaney $\hat{A}_{12}$）与 `timeseries.tsv` 覆盖收敛曲线导出。
3. **计算资源策略**：当前开发机为 4 核 / 7.5 GB RAM，**本地负责全部代码实现、单测、回归及多目标 5 分钟冒烟前置门禁**；**正式 2 核 × 24h × `repeat=3`（或 5）长跑实验将迁移至多核服务器执行**，因此所有实验驱动脚本必须完全参数化且一键可移植。

## Goals / Non-Goals

**Goals:**

- 以最小增量改造补齐 `runtime/` 开放尾区间 `start:`、每 worker 端口/超时隔离、`-F` 规范外源同步、子进程树 CPU 计量以及 `dnslab_core` 非参数统计与时间序列导出，且保持所有阶段 1 / 2.0 / 2 存量回归测试零破坏。
- 使等墙钟实验具备可核验的每轮指纹、CPU 亲和性和采样开销计量，并利用共享 repeat seed 追加配对随机化检验与逐区组差值。
- 为 Full/Selective SymCC 增加 legacy/optimized Producer profile，支持在同一 seed 区组内执行 2×2 消融。
- 对 LLVM `freeze` 与 signed/unsigned min/max 保留符号语义，并在严格基准构建中拒绝其余会具体化输入相关值的 IR。
- 建立覆盖 **2 款真实 DNS 解析器（`BIND9 v9.20.22` + 第二款锁定解析器 `Unbound release-1.24.2` 或 `dnsmasq v2.92`）+ 4 个 FuzzBench/OSS-Fuzz 目标（`c-ares`、`libpcap`、`libpng` 与高吞吐反例 `zlib`）** 的双层通用评测套件，并纳入 `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++` 及第三方 `ResolverFuzz`/`ResolFuzz` 对照。
- 严格执行 **文献补读 + 本地 4 核 5 分钟冒烟** 双前置门禁，确保迁移多核服务器执行 24h × `repeat=3` 长跑时不出现编译失败、污点丢失或算力不公。

**Non-Goals:**

- 不在本分支实现或运行在线跨解析器差分前沿守护进程（`frontier_watcher`）、`no_frontier` 变体或 6 解析器差分重放（保留给 `dev` 分支大论文）。
- 不修改既有 `cpp-publication-audit` 3 变体主规范，不修改 `compiler/` LLVM IR 插桩 Pass。
- 不伪造任何无法在宿主机/锁定版本上干净运行的第三方基线指标（坚持 fail-closed 记录诊断原因）。

## Decisions

### D1：`runtime/` 开放尾区间 `start:` 语法扩展（零代码适配变长载荷协议/格式）

- **决策**：
  - 在 `runtime/src/Config.cpp` 的 `parseSymbolicRanges()` 中，当遇到 `colonPos != npos` 且 `colonPos + 1 == tok.size()`（即形如 `12:`、`40:`、`33:`、`2:`）时，校验左端 `start` 为合法非负整数（拒绝 `:12`、`:`、负数与非法字符），生成 `ByteRange{start, std::numeric_limits<size_t>::max()}`。
  - 在 `runtime/src/SelectiveInput.cpp` 中，确保 `containsOffset()`、`addMergedInterval()`、区间求交及统计输出 `sumIntervalLengths()` / `resolvedIntervals_` 对 `end == SIZE_MAX` 按实际已读字节长度（`ingestedBytes`）安全截断，杜绝整数溢出。
  - 典型零代码配置：`c-ares`（DNS 12B 头部后 `12:`）、`libpcap`（24B 全局头 + 16B 包头后 `40:`）、`libpng`（8B 魔数 + 25B IHDR 后 `33:`）、`zlib`（2B zlib 头部后 `2:`）。
- **备选方案与权衡**：为每个 FuzzBench/OSS-Fuzz 库编写独立格式解析器虽然更精细，但违背“低适配成本通用原则”且增加审稿人对人工开销的质疑；开放尾区间 `start:` 仅需约 15–25 行通用代码即可覆盖绝大多数“固定前导头 + 变长载荷”协议/格式。

### D2：每 Worker 端口/超时隔离与 `--foreign-sync-only` + AFL++ `-F` 同步

```mermaid
flowchart LR
    subgraph Greybox["Pure Greybox Arm (2 Cores x T)"]
        AM1["AFL++ Master (Port BASE+1, REPLY_TIMEOUT_MS=80)"]
        AS1["AFL++ Secondary (Port BASE+3, REPLY_TIMEOUT_MS=80)"]
        AM1 <-->|"AFL sync"| AS1
    end
    subgraph Hybrid["Hybrid Selective Arm (2 Cores x T)"]
        AM2["AFL++ Master (-F helper_queue, Port BASE+1, 80ms)"]
        SH["symcc_fuzzing_helper (--foreign-sync-only, Port BASE+5, 5000ms, 500ms Z3 cap)"]
        AM2 -->|"master/queue"| SH
        SH -->|"exp_symcc/queue -> sync:foreign_0"| AM2
    end
```

- **决策**：
  1. 将 `named_experiment/runtime/named.conf` 模板化为 `__LISTEN_PORT__` 与 `__FORWARD_PORT__`（缺省回落 `55301`/`55300`）。`run_named_afl_symcc.sh` 按 `WORKER_PORT_BASE`（默认 `55300`，支持按 run 槽位步进偏移）为 `master`（`BASE+1`/`BASE`）、`secondary`（`BASE+3`/`BASE+2`）与 `symcc_helper`（`BASE+5`/`BASE+4`）各自渲染独立 `named.conf`，彻底消除 `SO_REUSEPORT` 争用。
  2. 解耦 `SYMCC_REPLY_TIMEOUT_MS`（默认 `5000`）与 `REPLY_TIMEOUT_MS`（`80`），在 `poison-stateful.env` 中为 `ENABLE_SYMCC=1` 默认配置 `SYMCC_SELECTIVE_MODE=dst1_response_sections` 与 `SYMCC_SOLVER_TIMEOUT_MS=500`；当变体为 `full_sym_baseline` 时显式设置 `SYMCC_SELECTIVE_MODE=full`（仅取消选择性区间限制，保持相同的 `SYMCC_SOLVER_TIMEOUT_MS=500` 以公平隔离选择性收益）。
  3. 在 `util/symcc_fuzzing_cpp` 增加 `--foreign-sync-only`：启用后仅将合法新边候选写入 `$HELPER_RUN_ROOT/$HELPER_RUN_NAME/queue` 供 `afl-fuzz -M master -F <dir>`（加 `AFL_SYNC_TIME=1`、`AFL_FINAL_SYNC=1`）规范导入为 `sync:foreign_0`，不再向 `master/queue` 直接落盘 `,symcc` 文件；未传 `--foreign-sync-only` 时保留既有行为以 100% 兼容 `test_symcc_real_feedback.sh` 等存量测试。
  4. 所有启动 worker 经 `/usr/bin/time -f '%U %S %e'` 记录子进程树 `user_sec + sys_sec` 与墙钟耗时，汇总写入 `producer_execution_manifest.json`（不启动任何在线 `frontier_watcher`）。

### D3：2 核同墙钟经典公平协议（QSYM/SymCC 标准）与参数化迁移

- **决策**：
  - 全部对比组严格使用 **2 核同墙钟（Equal-Cores Equal-Wall）**：
    - 纯灰盒组（`AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`）：`1` 个 `afl-fuzz -M master` + `1` 个 `afl-fuzz -S secondary`（**2 核 × $T$**）；其中 `AFL++ CmpLog` 在 `master`（或双核之一）启用 `-c <target_cmplog>` 标准 CmpLog 推荐配置；
    - 混合执行组（`Full SymCC + AFL++`、`Selective SymCC + AFL++`）：`1` 个 `afl-fuzz -M master -F <helper_queue>` + `1` 个 `symcc_fuzzing_helper --foreign-sync-only`（**2 核 × $T$**）；
    - 第三方基线组（`ResolverFuzz` / `ResolFuzz` / 可选 `SymQEMU`）：按 2 核上限（`taskset` / CPU quota）运行相同时长 $T$。
  - **两档参数化时长**：
    - 本地 4 核冒烟门禁档：`WALL_SEC=300`（5 分钟）`REPEAT_COUNT=1`；
    - 服务器论文正式档：`WALL_SEC=86400`（24h）`REPEAT_COUNT=3`（服务器核数充足时一键调至 `REPEAT_COUNT=5`）。
  - **统一去噪后评估**：所有对比组最终与周期采样语料统一送入同一 concrete AFL 目标二进制，执行 3 轮交集去噪 `afl-showmap -e -C -q -i` 统计唯一稳定边、独占边集合 `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` 及合法有效种子数。

### D4：第二款真实 DNS 解析器与 FuzzBench/OSS-Fuzz 目标接入

- **第二款真实 DNS 解析器选型策略**：
  - 优先采用仓库已锁定且具备字节保真响应注入层的 **`Unbound release-1.24.2`**（已有 `patch/cache/unbound/smallapp/unbound_afl_symcc_mutator_server.c` 与 `unbound_experiment/`），或在本地 5 分钟冒烟阶段并行验证 **`dnsmasq v2.92`**（单体单线程 C 实现，极易 `symcc` 编译插桩且无多线程开销）——在冒烟前置门禁确认至少 1 款非 `BIND9` 真实 DNS 解析器完整跑通 `AFL++` / `AFL++ CmpLog` / `Full SymCC` / `Selective SymCC`（优先 `Unbound`，若 `dnsmasq` 同步通过亦可保留）。
- **FuzzBench / OSS-Fuzz 结构化目标（4 个）**：
  - `c-ares`（轻量 DNS 线格式解析库，`SYMCC_SYMBOLIC_RANGES="12:"`）
  - `libpcap`（网络包/pcap 文件解析，`SYMCC_SYMBOLIC_RANGES="40:"`）
  - `libpng`（结构化 chunk/魔数/CRC 格式，`SYMCC_SYMBOLIC_RANGES="33:"`）
  - `zlib`（高吞吐低结构约束反例边界，`SYMCC_SYMBOLIC_RANGES="2:"`）
  - 所有目标统一锁死提交 SHA、初始种子语料 SHA-256 与编译脚本于 `experiments/benchmarks/benchmarks.lock.json`，分别产出 `afl`、`cmplog`、`symcc` 三套目标二进制。

### D5：`dnslab_core` 非参数统计与时间序列导出

- 在 `dnslab_core/src/statistics.cpp` 实现两样本双侧 Mann-Whitney U *p*-value（小样本无并列用精确 DP，含并列或大样本用并列修正+连续性校正正态近似）与 Vargha-Delaney $\hat{A}_{12} = (R_1/n_1 - (n_1+1)/2)/n_2$，用 SciPy/R 黄金参考向量在 `dnslab_core/test/` 做单元测试；`n < 3` 或缺失观测严格返回 `null`/`NA`。
- 新增周期覆盖快照采样器，汇总每组 `elapsed_sec`、`mean_stable_edges`、`ci95_lower`、`ci95_upper`、`valid_corpus_size`、`corpus_imported` 至 `timeseries.tsv`，直接支撑论文 Fig. 3 / Fig. 4 收敛曲线绘图。

### D6：双前置门禁、RQ4 独占深层分支解剖与证据账本

1. **前置门禁 A（文献补读）**：整理 6 篇混合/选择性符号执行代表作（SymCC [USENIX'20]、QSYM [USENIX'18]、SymQEMU [NDSS'21]、Fuzzolic [ISSTA'21]、Driller [NDSS'16]、Pangolin [S&P'20]）的对比要点笔记（`docs/SelectiveDSELiteratureNotes.md`），定稿论文 Table 1 四维矩阵（`源码覆盖反馈`、`路径约束求解`、`结构保真选择性符号化`、`进程内无 socket 注入`）。
2. **前置门禁 B（本地 4 核 5 分钟冒烟）**：在本地完成全部新增目标与基线编译后，逐一执行 5 分钟冒烟，验证 `SYMCC_SELECTIVE_STATS_FILE` 中非零符号字节且未选前导头字节保持 100% 一致、AFL `-F` 正常导入 `sync:foreign_0`，产出 `smoke_pregate_report.json` 后方可启动服务器 24h × 3 长跑。
3. **RQ4 独占深层分支剖析与溯源账本**：从 RQ2/RQ3 语料提取 `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` 独占边对应的最小输入，反查 `llvm-cov` / `afl-showmap` / GDB 映射至具体源码文件、函数与条件谓词，整理 3–5 个代表性案例写入 Table 5，最终生成 `docs/PaperEvidenceLedger.md` 与 `docs/Phase3PaperDataReport.md` 绑定每张表/图到 SHA-256 与再生命令。

### D7：等墙钟运行完整性与可恢复性

- 每轮在启动前生成规范化 `run_manifest.json`，记录实验臂、目标、重复编号、共享随机种子、预算、选择性/solver 参数、Producer profile、benchmark lock、二进制与种子语料摘要、仓库 revision 和运行器摘要。
- `--reuse-completed` 仅在结果状态完整且指纹匹配时复用。缺少清单或清单不匹配的旧轮次移入 `stale_runs/` 保留后重跑。RQ1 汇总同样按其完整配置指纹验证。
- campaign 为并行 slot 分配互不重叠的两 CPU affinity 集合，子进程继承该 affinity。时间序列去噪采样分别记 worker CPU 与采样评分 CPU，并输出总 CPU。
- 报告与逐轮结果保留独立样本 Mann–Whitney 兼容字段，同时按 repeat/seed 匹配计算逐区组差值与双侧 sign-flip randomization test。缺少共同 seed 的旧数据明确标记不可配对。
- helper 记录累计求解 query 数、solver 耗时、执行与候选生成/暂存计数。QSYM 未输出 SAT/UNSAT/timeout 结果码时，这些计数保持 `null`，结果明确标记 backend 未提供。

### D8：Producer 2×2 消融与 LLVM IR 语义门禁

- 将 fast bitmap、batch filtering、edge-only filtering 与 SymCC queue expansion 作为一个明确标注的 optimized profile。legacy profile 关闭这四项。Full/Selective 两种符号模式均可选择任一 profile，并由 campaign 选项形成共享 seed 的 2×2 矩阵。
- 对 `freeze` 直接传播输入符号表达式。对 `llvm.umin/umax/smin/smax` 生成与具体运算一致的比较和选择符号表达式，并将选择谓词加入路径约束。
- 增加严格 LLVM IR 模式，遇到其余未知指令或未知 intrinsic 时以非零构建失败退出并带上操作和函数名。基准/冒烟构建启用严格模式，单测验证 unsupported IR 会被拒绝。

## Risks / Trade-offs

- **[Risk] 某新增 FuzzBench 目标（如 `libpng`）包含 CRC 校验或动态 chunk 偏移，单靠 `33:` 可能在 CRC 校验分支上消耗大量求解预算** → **Mitigation**：本地 5 分钟冒烟门禁会第一时间暴露 `SYMCC_SOLVER_TIMEOUT_MS=500` 下的求解表现与覆盖率增益；同时与 `AFL++ CmpLog` / `Full SymCC` 在同一初始种子集上公平对照，真实记录有效率与吞吐权衡（若某目标出现特殊阻塞也在 Discussion 中如实分析）。
- **[Risk] 第二款真实 DNS 解析器（`Unbound`）与 `BIND9` 内部线程/事件循环差异可能导致 SymCC 编译或运行时兼容问题** → **Mitigation**：冒烟门禁将 `Unbound` 与单线程轻量的 `dnsmasq` 列为双候选；若 `Unbound` 出现不可控第三方库插桩阻塞，可无缝以 `dnsmasq` 作为第二款真实 DNS 解析器，保证 RQ2 跨解析器验证 100% 落地。
- **[Risk] 第三方工具（ResolverFuzz / ResolFuzz / SymQEMU）依赖特定内核或容器环境，在宿主机或服务器上可能局部不兼容** → **Mitigation**：通过 `experiments/benchmarks/benchmarks.lock.json` 锁定版本并在本地冒烟阶段验证可达性；能稳定运行的工具严格纳入 2 核同墙钟对照，确实无法兼容的工具按 fail-closed 记录 `unavailable_upstream_artifact` 与环境日志，绝不伪造数据。
- **[Risk] 24h 长跑后期高速 `AFL++ CmpLog` 在部分目标上可能缩小与 `Selective SymCC` 的总边覆盖差距** → **Mitigation**：同时产出 `timeseries.tsv`（评估早中期收敛速度/AUC）与独占边集合 `Selective \ (Greybox ∪ CmpLog ∪ Mutator)`（证明选择性符号执行持续触达启发式探索无法进入的深层分支），并由 RQ4 代码案例给出定性佐证。

## Migration Plan

1. **阶段 1（前置文献门禁 + 通用核心开发，本地 4 核）**：完成 6 篇核心文献整理；落地 `runtime/` `start:` 支持、producer 端口/超时隔离与 `--foreign-sync-only` + `-F` 同步、`dnslab_core` 非参数统计与 `timeseries.tsv`，跑通全套单测与回归。
2. **阶段 2（本地 4 核多目标构建与 5 分钟冒烟门禁）**：构建锁定版本的第二 DNS 解析器、`c-ares`/`libpcap`/`libpng`/`zlib` 及基线（`AFL++ CmpLog`、`ResolverFuzz`/`ResolFuzz`），全部通过 5 分钟冒烟并产出 `smoke_pregate_report.json`。
3. **阶段 3（RQ1 确定性敏感性 + 多核服务器 RQ2/RQ3 24h × 3 正式长跑）**：先跑完 RQ1 超时敏感性扫描，再在多核服务器按统一脚本跑满 RQ2（双 DNS 解析器）与 RQ3（4 开源库）的 2 核 × 24h × `repeat=3` 矩阵。
4. **阶段 4（RQ4 独占深层分支解剖 + 证据账本冻结）**：汇总统计表与收敛图，完成 3–5 个独占分支代码案例剖析，冻结 `docs/PaperEvidenceLedger.md` 与 `docs/Phase3PaperDataReport.md`，更新 `openspec/ROADMAP.md` 并跑通全仓回归。
5. **回滚与分支隔离**：全部小论文改动严格隔离在 `paper/selective-dse` 分支，`dev` 分支保持阶段 2 归档洁净状态；不覆写阶段 2 冻结报告 `docs/phase2_go_no_go.json` 与 `docs/Phase2GoNoGoReport.md`。
