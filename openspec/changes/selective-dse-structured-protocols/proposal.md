# Proposal

## Why

阶段 2 变更 [`2026-12-08-symcc-selective-dns-closure`](../archive/2026-12-08-symcc-selective-dns-closure/proposal.md) 已在锁定同步基线 `BIND9 v9.20.22` 上完成七阶段符号闭环与可证伪 Go/No-Go 裁决（`GO_PHASE3_DIRECTION_A`）：真选择性符号化加 `SYMCC_SOLVER_TIMEOUT_MS=500` 超时治理将 RDATA 污点到达率从全量 SymCC 的 `0/5` 提升至 `5/5`（100%）、符号字节削减 `57.5%`、合法候选产出提升 `5.0×`、并在 180 核秒等 CPU 预算下净胜纯 AFL+DST1 `+200` 去噪稳定唯一边（含 `208` 条 SymCC 独占边）。

经苏格拉底式论文规划（详见 [`paper-plan.md`](paper-plan.md)）明确聚焦后，本变更专用于 **`paper/selective-dse` 分支上的 CCF-B 论文实验与数据源构建**——核心主张为：**选择性动态符号执行在真实解析器实现或实际网络协议实现下，通过聚焦需变异求解的结构化载荷字段（解决动态符号执行中的路径阻塞与结构化载荷破坏问题），在求解效率上优于全量符号执行，在深层分支覆盖上优于灰盒/规则模糊测试**（在线跨解析器差分前沿反馈与 6 解析器差分重放划归大论文后续扩展，不纳入本篇主实验）。

为完整支撑论文 §1–§6 及 RQ1–RQ4 的机器可校验实验数据，当前代码库与实验底座存在五项明确缺口：

1. **`runtime/` 显式区间语法缺少开放尾区间 `start:` 支持**：[Config.cpp](../../../runtime/src/Config.cpp#L103-L127) 当前 `SYMCC_SYMBOLIC_RANGES` 要求显式结束偏移 `start:end`，无法用单参数“跳过固定前导头直至 EOF”（如 `c-ares` `12:`、`libpcap` `40:`、`libpng` `33:`、`zlib` `2:`）零代码泛化到变长载荷开源基准库。
2. **Producer 编排存在端口争用、SymCC 回复超时耦合与外源队列同步缺口**：[run_named_afl_symcc.sh](../../../named_experiment/run_named_afl_symcc.sh) 中 AFL master / secondary 与 SymCC helper 仍共享 `55301/55300` 端口；`helper_env` 继承了 AFL 的 `REPLY_TIMEOUT_MS=80`（而 SymCC 需独立 `SYMCC_REPLY_TIMEOUT_MS=5000`）；`symcc_fuzzing_helper` 缺少 `--foreign-sync-only` 配合 `afl-fuzz -M master -F <helper_symcc_queue>` + `AFL_SYNC_TIME=1` / `AFL_FINAL_SYNC=1` 实现真实 `sync:foreign_0` 实时导入，也缺少 2 核同墙钟子进程树 CPU 计量。
3. **`dnslab_core` 缺少非参数显著性检验与时间序列收敛快照**：尚缺 Mann-Whitney U 双侧 *p*-value、Vargha-Delaney $\hat{A}_{12}$ 效应量与覆盖率随时间增长的 `timeseries.tsv` 导出能力。
4. **缺少跨解析器与跨开源基准目标的公平 2 核 × 24h 实验矩阵与强基线**：除 `BIND9 v9.20.22` 外，需纳入第二款真实 DNS 解析器（`Unbound release-1.24.2` 或 `dnsmasq v2.92`）、FuzzBench / OSS-Fuzz 结构化目标（`c-ares`、`libpcap`、`libpng`）与高吞吐反例边界（`zlib`），并齐备 `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++` 及第三方 `ResolverFuzz`/`ResolFuzz` 对照。
5. **缺少前置准入门禁与全章节证据溯源账本**：需在多核服务器 24h × 3 轮长跑前先完成“6 篇混合/选择性符号执行文献补读”与“本地 4 核多目标 5 分钟污点冒烟”双前置门禁，最终沉淀 RQ4 独占深层分支案例剖析与 `docs/PaperEvidenceLedger.md`。

## What Changes

### 论文 §1–§6 与实验数据总映射（基于已确认的 [`paper-plan.md`](paper-plan.md)）

| 论文章节 | 核心定位与主张 | 所需图表与定量数据 | 权威数据来源 |
| --- | --- | --- | --- |
| **§1 Introduction** | 三元缺口（黑盒语法盲于源码私有分支 / 灰盒启发式变异难解深层约束 / 全量符号执行低效且破坏结构）+ 阶段 2 A+B 实证钩子 + RQ1–RQ4 | 阶段 2 `0/5→5/5` RDATA 到达与 `+200` 去噪稳定边组合钩子 | 阶段 2 [`phase2_go_no_go.json`](../../../docs/phase2_go_no_go.json) |
| **§2 Background & Related Work** | DNS 协议与 DNS 模糊测试背景 + 混合执行与选择性符号化两条通用主线 | **Table 1（四维特性对比表）**：`源码覆盖反馈`、`路径约束求解`、`结构保真选择性符号化`、`进程内无 socket 注入` | 前置门禁 A（6 篇核心文献补读笔记） |
| **§3 System Design & Methodology** | 通用层（选择性运行时 `start:` + 超时治理 + AFL++ `-F`）vs 薄型目标适配层；2 核同墙钟公平评测协议 | **Fig. 1（双层架构图）** + 通用/适配清单与目标区间参数表 | `runtime/`、`util/symcc_fuzzing_cpp/`、`named_experiment/` |
| **§4.2 RQ1：选择性机制与超时敏感性** | 验证真选择性符号化（`rdata`/`sections`/`response_full`）与 `SYMCC_SOLVER_TIMEOUT_MS` 相比全量 SymCC 的效率与结构保真优势 | **Table 2 & Fig. 2**：污点到达率、符号字节削减、单种子耗时/超时率、合法种子率 + `{100,250,500,1000,10000}` ms 超时敏感性曲线 | 阶段 2 冻结数据 + 阶段 3 超时敏感性扫描产物 |
| **§4.3 RQ2：双真实 DNS 解析器 2 核 × 24h 对比** | 在 `BIND9 v9.20.22` 与第二款锁定 DNS 解析器（`Unbound` / `dnsmasq`）上验证 2 核同墙钟 × 24h × `repeat=3` 深层边覆盖优势 | **Table 3 & Fig. 3**：`AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC`、`Selective SymCC`、`ResolverFuzz`/`ResolFuzz` 的去噪唯一边、独占边、有效种子数、执行时间、95% CI、Mann-Whitney U *p* / $\hat{A}_{12}$ 与时间收敛曲线 | 阶段 3 双 DNS 解析器 2 核 × 24h × 3 跑测与 `dnslabctl` 统计 |
| **§4.4 RQ3：FuzzBench/OSS-Fuzz 泛化与反例边界** | 验证“跳过固定前导头 `start:`”在跨协议/结构化二进制解析库上的通用性，并如实检验高吞吐简单解析器边界 | **Table 4 & Fig. 4**：`c-ares`（`12:`）、`libpcap`（`40:`）、`libpng`（`33:`）与反例 `zlib`（`2:`）上 2 核 × 24h × `repeat=3` 对比（`AFL++`、`AFL++ CmpLog`、`Full SymCC`、`Selective SymCC`，可选 `SymQEMU`） | 阶段 3 开源基准套件统一去噪评测 |
| **§4.5 RQ4：独占深层路径案例剖析** | 验证选择性 SymCC 独占触达的代码路径确实位于高危解析/校验攻击面而非无关分支 | **Table 5**：3–5 个纯灰盒/`CmpLog`/规则未触达、仅选择性 SymCC 进入的具体分支代码位置、路径约束与触发样本剖析 | 阶段 3 `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` 独占语料解剖 |
| **§5 Discussion & §6 Conclusion** | 文献对话、“粒度甜点区原则”、跨协议迁移指南、三维 Threats to Validity 与收紧边界的结论 | `a_aaaa_answer` `rdata` vs `sections` 机理剖析 + 全文 SHA-256 证据溯源账本 | `docs/PaperEvidenceLedger.md`、`docs/Phase3PaperDataReport.md` |

### 核心工程与实验变更

- **运行时开放尾区间扩展（`runtime/`）**：在 `runtime/src/Config.cpp` 与 `SelectiveInput.cpp` 中扩展 `SYMCC_SYMBOLIC_RANGES` 支持开放尾区间 `start:`（等价 `[start, EOF)`），保持闭/半开区间、单偏移及非法语法 fail-closed 行为完全向后兼容，并补齐回归测试。
- **Producer 端口/超时隔离与 `-F` 规范外源同步（`named_experiment/` 与 `util/symcc_fuzzing_cpp/`）**：参数化 `named.conf` 为每 worker 分配独立端口；解耦 `SYMCC_REPLY_TIMEOUT_MS`（默认 `5000`）与 `REPLY_TIMEOUT_MS`（`80`）；在 `poison-stateful.env` 默认启用 `dst1_response_sections` 与 `SYMCC_SOLVER_TIMEOUT_MS=500`；在 `symcc_fuzzing_helper` 新增 `--foreign-sync-only` 配合 `afl-fuzz -M master -F <helper_symcc_queue>` + `AFL_SYNC_TIME=1` / `AFL_FINAL_SYNC=1` 实现真实 `sync:foreign_0` 导入（保留旧调用向后兼容）；在 `producer_execution_manifest.json` 中记录 2 核同墙钟子进程树 CPU 计量。
- **统计与时间序列能力升级（`dnslab_core/`）**：在 `statistics.cpp` 实现双侧 Mann-Whitney U *p*-value 与 Vargha-Delaney $\hat{A}_{12}$ 效应量；在矩阵/汇总管线增加 `timeseries.tsv` 时间序列快照与 2 核同墙钟多目标汇总（向后兼容既有 3 变体与 `publication-audit` 主规范）。
- **双前置门禁、多目标基准与论文证据账本**：先执行前置门禁 A（6 篇核心文献补读）与前置门禁 B（本地 4 核物化第二 DNS 解析器、`c-ares`/`libpcap`/`libpng`/`zlib` 与 `AFL++ CmpLog`/`ResolverFuzz`/`ResolFuzz` 并完成 5 分钟选择性污点冒烟），随后在多核服务器按 2 核 × 24h × `repeat=3` 跑满 RQ1–RQ4 并冻结 `docs/PaperEvidenceLedger.md` 与 `docs/Phase3PaperDataReport.md`。

### Out of Scope（保留给大论文后续扩展，不纳入本分支）

- 不在本变更中实现或运行在线跨解析器差分前沿守护进程（`frontier_watcher` / `semantic_frontier_manifest.json` 实时回流）或 `no_frontier` 变体。
- 不在本变更中执行 6 解析器同步差分重放与跨端缓存语义矩阵评估，不修改既有 3 变体 `cpp-publication-audit` 主规范。
- 不修改 `compiler/` LLVM IR 插桩 Pass（除非新增目标冒烟明确暴露具体 IR 插桩缺陷并另行确认）。
- 不在本变更中代写最终 LaTeX 论文全文，仅交付经校验冻结的论文全章节数据源、图表原始文件与溯源账本。

## Capabilities

### New Capabilities

- `selective-hybrid-producer-isolation`: 在 `named_experiment/run_named_afl_symcc.sh` 与 `util/symcc_fuzzing_cpp` 间提供每 worker 独立 UDP 端口渲染、`SYMCC_REPLY_TIMEOUT_MS` 独立解耦、`--foreign-sync-only` 配合 AFL++ `-F` 真实外源队列同步，以及 2 核同墙钟子进程树 CPU 计量。
- `structured-protocol-benchmark-suite`: 提供面向真实 DNS 解析器（`BIND9 v9.20.22` + 第二款锁定解析器 `Unbound release-1.24.2` / `dnsmasq v2.92`）、FuzzBench/OSS-Fuzz 结构化库（`c-ares`、`libpcap`、`libpng` + 高吞吐反例 `zlib`）及基线（`AFL++`、`AFL++ CmpLog`、`Full SymCC`、`ResolverFuzz`/`ResolFuzz`）的锁定构建、2 核同墙钟 × 24h × `repeat=3` 参数化执行与统一去噪 `afl-showmap -e -C` 评估套件。
- `paper-evidence-and-branch-dossier`: 建立面向 CCF-B 论文 §1–§6 与 RQ1–RQ4 的双前置准入门禁（混合/选择性文献补读 + 本地 4 核 5 分钟冒烟）、超时敏感性扫描、3–5 个独占深层分支代码剖析与 `docs/PaperEvidenceLedger.md` SHA-256 溯源账本契约。

### Modified Capabilities

- `runtime-selective-symbolization`: 扩展 `SYMCC_SYMBOLIC_RANGES` 语法以支持开放尾区间 `start:`（`[start, input_len)`），零代码适配固定前导头 + 变长载荷的结构化协议与文件格式，同时保持既有闭/半开区间与 fail-closed 行为不变。
- `cpp-dnslabctl-experiment-pipeline`: 扩展 `dnslabctl` 统计与汇总管线以支持双侧 Mann-Whitney U *p*-value、Vargha-Delaney $\hat{A}_{12}$ 效应量、`timeseries.tsv` 收敛曲线导出及 2 核同墙钟多目标对比表，保持既有 3 变体与 `publication-audit` 完全向后兼容。

## Impact

- **`runtime/` 子模块**：`runtime/src/Config.cpp`、`runtime/src/SelectiveInput.cpp` 与 `test/test_runtime_selective_symbolization.sh`（支持 `start:` 开放尾区间）。
- **Producer 与 SymCC Helper**：[named_experiment/run_named_afl_symcc.sh](../../../named_experiment/run_named_afl_symcc.sh)、[named_experiment/profiles/poison-stateful.env](../../../named_experiment/profiles/poison-stateful.env)、[named_experiment/runtime/named.conf](../../../named_experiment/runtime/named.conf)、[util/symcc_fuzzing_cpp/](../../../util/symcc_fuzzing_cpp/)。
- **C++17 统计与实验管线（`dnslab_core`）**：`dnslab_core/{include,src}/`（`statistics.cpp`、`matrix_runner.cpp`、`main.cpp`）及 `dnslab_core/test/` 单元测试。
- **基准套件、脚本与文档**：`experiments/benchmarks/`（第二 DNS 解析器、`c-ares`/`libpcap`/`libpng`/`zlib` 与 `AFL++ CmpLog`/`ResolverFuzz`/`ResolFuzz` 锁定配置与脚本）、`test/`（新增 `start:`、端口隔离、`-F` 同步与统计回归）、`docs/PaperEvidenceLedger.md`、`docs/Phase3PaperDataReport.md`、[openspec/ROADMAP.md](../../ROADMAP.md)。
