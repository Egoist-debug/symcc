# SymCC DNS 差分研究与论文冲刺四阶段路线图

> 文档定位：统筹本仓库（`symcc`）工程收敛、符号执行补齐与论文发表冲刺的 OpenSpec 阶段规划（已随仓库迁移至 `openspec/`）。每个阶段均独立建立 OpenSpec 变更，经用户确认后再进入实施。仓库架构与文档导航见 [`README.md`](../README.md) 与 [`docs/README.md`](../docs/README.md)。

## 总体研究目标与双路径策略

- **主攻方向（方向 A）**：**差分语义前沿驱动的进程内选择性混合模糊测试（Differential-Frontier-Guided In-Process Selective Concolic Fuzzing）**。依托进程内 `udpresphook` 避免网络 socket 阻断符号污点、真选择性符号化控制 SMT 开销，并由跨解析器语义分歧前沿动态引导 SymCC 求解与回流，冲击 CCF-A / B。
- **保底方向（方向 B）**：**面向有状态 DNS 差分测试的基准、偏差测量与语义验证框架**。若真实解析器上的符号求解增益不成立，则将 SymCC 降级为消融中的实证负对照，聚焦系统性测量并消除“缓存表示偏差、Harness 注入保真偏差、预言机混叠与伪独立性偏差”，构建带真值基准并横向重评 ResolverFuzz / ResolFuzz / AFLNet，冲击 CCF-B / C 或评测基准方向。

---

## 四阶段总览

| 阶段 | 当前状态 | OpenSpec 变更名 | 核心目标 | 进入下一阶段的门禁条件 |
| --- | --- | --- | --- | --- |
| 阶段 1 | 已完成并归档 | [`migrate-dns-diff-to-cpp`](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/proposal.md) | 彻底迁移至 C++17（`dnslab_core` / `dnslabctl`），删除全部项目自有 Python 代码与单测，收口三变体与审计契约 | `xmake` 全量编译及 C++ / `jq` 回归通过；仓库自有 `.py` 与生产 `python3` 依赖清零 |
| 阶段 2.0（前置隐患治理） | 已完成并归档 | [`harden-bind9-symcc-prerequisites`](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/proposal.md) | 稳定 `runtime/` 子模块并实现多线程安全与 `mmap64` 偏移修复、消除 `patch/{fuzz,cache}/bind9` `setenv` 竞争、隔离 SymCC/AFL 库路径并修补队列复制错误隐瞒，完成 `BIND9 v9.20.22` 同步构建与 `DST1` 冒烟 | `runtime` 并发/Feedback 回归通过、`test_named_patch_split.sh` / `test_symcc_afl_coverage_baseline.sh` / `test_named_producer_execution.sh` 通过，`v9.20.22-{afl,symcc}` 链接审计与冒烟通过 |
| 阶段 2 | **已完成并归档（裁决 `GO_PHASE3_DIRECTION_A`）** | [`symcc-selective-dns-closure`](changes/archive/2026-12-08-symcc-selective-dns-closure/proposal.md) | 补齐真实 `BIND9` 符号闭环与 `runtime/` 真选择性符号化，执行 Go/No-Go 生死验证 | **Go（进阶段 3）**：4/4 量化门槛在去噪同模式协议与逐候选 SHA-256 闭环下全部通过（5/5 RDATA shadow、8.09s 均值/0% 超时、3 类 47 条候选独立完成 SHA-256 闭环且未变更阴性对照噪声=0、180 核秒净增 `+200` 稳定唯一边 / `+208` SymCC 独占边，见 [`Phase2GoNoGoReport.md`](../docs/Phase2GoNoGoReport.md)） |
| 阶段 3 | **已授权启动（阶段 2 Go 通过）** | 拟定：`direction-a-frontier-hybrid-paper` | 打通在线差分前沿回流闭环，完成独立多轮消融、第三方基线同环境对比与真实缺陷挖掘 | 通过 `dnslabctl publication-audit`（`status=ready`），产出可复现消融表与确认漏洞/语义案例 |
| 阶段 4 | 未触发（阶段 2 已判定 Go） | 拟定：`direction-b-benchmark-bias-paper` | 扩展负缓存/多 RR 语义投影，构建带人工真值的 DNS 缓存基准并重评主流工具与偏差来源 | 完成带真值基准与横向对比实验，通过 `dnslabctl publication-audit` 与人工复核指标 |

---

## 各阶段详细规划

### 阶段 1：C++ 迁移与全面去 Python 化（已完成并归档）

- **OpenSpec 变更**（已归档）：
  - [提案 proposal.md](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/proposal.md)
  - [设计 design.md](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/design.md)
  - [任务清单 tasks.md](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/tasks.md)
  - 增量规范：[native-resolver-replay-harnesses](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/specs/native-resolver-replay-harnesses/spec.md)、[cpp-dnslabctl-experiment-pipeline](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/specs/cpp-dnslabctl-experiment-pipeline/spec.md)、[cpp-publication-audit](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/specs/cpp-publication-audit/spec.md)、[python-removal-and-script-migration](changes/archive/2026-12-04-migrate-dns-diff-to-cpp/specs/python-removal-and-script-migration/spec.md)
- **核心交付**：
  1. 提取共享严格 `json_parser`，清除 `follow_diff.cpp` 与 `reporting.cpp` 重复实现及旧 Python 复算命令。
  2. 在 `dnslab_core` 内原生实现 `dnsmasq`、`smartdns`、`maradns`（Deadwood + `LD_PRELOAD` shim）、`knot-resolver` 的 POSIX 重放与 cache dump 驱动。
  3. 补全 `dnslabctl` 全量实验管线、shell 辅助子命令及精简收口版 `publication-audit`（规范 3 变体 `full_stack` / `afl_only` / `no_mutator`、`execution_mode` 隔离、严格 seed 校验与去重、`v2` 摘要、单评审人 case study 裁决）。
  4. 迁移矩阵配置至 `experiments/matrices/*.json`，将全部 `test/*.py` 转为 `dnslab_core/test/` C++ 测试目标，将生产脚本、CI 与 `test/*.sh` 迁移至 `dnslabctl` + `jq`，删除 `tools/dns_diff/`、`tools/*replay*.py` 与 `test/*.py`。

---

### 阶段 2.0：前置隐患治理与同步基线构建（已完成并归档）

- **OpenSpec 变更**（已归档）：
  - [提案 proposal.md](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/proposal.md)
  - [设计 design.md](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/design.md)
  - [任务清单 tasks.md](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/tasks.md)
  - 增量规范：[symcc-runtime-thread-safety](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/specs/symcc-runtime-thread-safety/spec.md)、[bind9-thread-safe-patch-and-synced-build](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/specs/bind9-thread-safe-patch-and-synced-build/spec.md)、[symcc-helper-library-isolation-and-queue-integrity](changes/archive/2026-12-07-harden-bind9-symcc-prerequisites/specs/symcc-helper-library-isolation-and-queue-integrity/spec.md)
- **核心交付**：
  1. 稳定 `runtime/` 子模块本地 `dev` 分支，实现多线程安全（`thread_local` 参数/返回值、`g_has_symbolic_shadow` 原子快路径、`FileStreamLock -> inputIoMutex() -> runtimeMutex()` 与阻塞 I/O 锁外分离）并修复 `mmap64_symbolized` 偏移错误。
  2. 在 `patch/{fuzz,cache}/bind9` 中通过 `memory_response_override` 消除 `execute_transcript_case()` 运行时 `setenv`/`unsetenv` 多线程未定义行为与 `/tmp` 写盘开销。
  3. 修复 `symcc_fuzzing_helper` 队列复制失败静默吞错、覆盖率提前提交与 SymCC/AFL `LD_LIBRARY_PATH` 隔离，加固 `named_experiment/run_named_afl_symcc.sh` 单核 `-n` 调度、进程清理与可选配置探测，完成锁定提交 `e6099075cd523b9715839000a28d32dae6640956` 的 `BIND9 v9.20.22` 同步构建、链接审计与 `DST1` 具体冒烟验证。
  4. 本前置变更已完成并归档，作为阶段 2 主变更 [`symcc-selective-dns-closure`](changes/archive/2026-12-08-symcc-selective-dns-closure/proposal.md) 的直接基线。

---

### 阶段 2：符号执行缺口补齐与 Go/No-Go 门禁（已完成并归档，裁决 `GO_PHASE3_DIRECTION_A`）

- **OpenSpec 变更**（已归档）：
  - [提案 proposal.md](changes/archive/2026-12-08-symcc-selective-dns-closure/proposal.md)
  - [设计 design.md](changes/archive/2026-12-08-symcc-selective-dns-closure/design.md)
  - [任务清单 tasks.md](changes/archive/2026-12-08-symcc-selective-dns-closure/tasks.md)
  - 增量规范：[runtime-selective-symbolization](changes/archive/2026-12-08-symcc-selective-dns-closure/specs/runtime-selective-symbolization/spec.md)、[bind9-synchronized-symbolic-runtime](changes/archive/2026-12-08-symcc-selective-dns-closure/specs/bind9-synchronized-symbolic-runtime/spec.md)、[bind9-symbolic-closure-and-gate](changes/archive/2026-12-08-symcc-selective-dns-closure/specs/bind9-symbolic-closure-and-gate/spec.md)、[gen-input-dead-path-cleanup](changes/archive/2026-12-08-symcc-selective-dns-closure/specs/gen-input-dead-path-cleanup/spec.md)
  - **裁决报告**：[Phase2GoNoGoReport.md](../docs/Phase2GoNoGoReport.md)、[phase2_go_no_go.json](../docs/phase2_go_no_go.json)

- **核心交付与实证结论（裁决：`GO_PHASE3_DIRECTION_A`）**：
  1. **真选择性符号化与求解超时治理**：在 `runtime/` 实现 `SYMCC_SYMBOLIC_RANGES`、`SYMCC_SELECTIVE_MODE`（`dst1_response_rdata` / `dst1_response_sections` / `dst1_response_full`）、`_exit(0)` 安全统计落盘与可配置 `SYMCC_SOLVER_TIMEOUT_MS`（消除 `BIND9` `isc_halfsiphash24/isc_siphash24` 名称哈希分支 10s×2 阻塞），并在 `gen_input` 接入源头区间下发及清理 5 对停用三阶段死代码与冗余 Z3 链接依赖。
  2. **真实 `BIND9 v9.20.22` 七阶段符号闭环**：在 5 类精选 `DST1` 种子上实证 5/5（100%）无损贯通 `stdin -> udpresphook -> dns_rdata_fromwire -> dns_db_addrdataset`；采用同模式 `inter(3x) \ union(5x)` 稳定边协议验证 5/5 未变更种子阴性对照噪声严格为 `0`，并按候选 SHA-256 串联验证 3 个不同种子类别共 47 条 `sync:foreign_0` 候选独立走完 `validatePoisonEligible -> 稳定新边(+80~+111)/预言机变化 -> 实时 afl-fuzz -F 导入` 全链路。
  3. **Full vs Selective 受控对比**：Full SymCC 因耗尽客户端查询解析窗口仅实现 0/5 上游 RDATA 到达与 7.61% 合法通过率（均值 13.66s）；`dst1_response_sections` 将符号字节削减 57.5%、平均耗时降至 8.09s（提速 40.8%、0% 超时）、合法候选产出提升 5.0×（476/1322 = 36.01%）。
  4. **180 核秒等 CPU 预算微基准**：Selective SymCC + AFL（2 核 × 90s，实测总 CPU `76.63s <= 180s`，实时导入 41 条候选）在统一 3 轮交集去噪 `afl-showmap -e -C` 评估上超出纯 AFL+DST1（1 核 × 180s）**`+200` 净稳定唯一边**（`3,723` vs `3,523`，实时 `edges_found` `+159`），并挖掘 **`208` 条来自 `exp_symcc/queue` 的纯 AFL 未触达独占边**（对比 Arm A 仅 11 条）；全部 4/4 量化门槛满足，正式批准进入 **阶段 3（方向 A）**。

---

### 阶段 3：方向 A 论文冲刺（阶段 2 Go 通过后启动）

- **论文定位**：差分语义前沿驱动的进程内选择性混合模糊测试（针对有状态 DNS 解析器缓存语义缺陷）。
- **核心工作内容**：
  1. **打通在线差分语义前沿闭环**：在 `named_experiment/run_named_afl_symcc.sh` 中随 producer 同步拉起周期性（或增量式）`dnslabctl follow-diff-once` + `report`，持续刷新 `semantic_frontier_manifest.json`，驱动 `symcc_fuzzing_helper` 优先/升档求解跨解析器语义分歧前沿样本并实时回流 AFL++ 队列。
  2. **完善对比配置与同总预算消融**：在 `dnslabctl campaign-matrix` 规范化落地独立多轮消融矩阵，严格按**同一总 CPU 核时预算**（把 `helper` / Z3 消耗计入总预算）独立启动 producer 对比：
     - `full_stack`（选择性 SymCC + 差分前沿调度 + DST1 mutator）
     - `no_frontier`（选择性 SymCC 但无差分前沿引导，即普通覆盖率引导 SymCC）
     - `full_sym_baseline`（全量非选择性 SymCC，证明选择性符号化的加速收益）
     - `afl_only`（AFL++ + DST1 mutator，无 SymCC）
     - `no_mutator`（关闭 DST1 mutator）
  3. **第三方最近邻基线同环境对比**：在受控本地 DNS 环境下按锁定版本/配置复跑 **ResolverFuzz** 与 **ResolFuzz**（若 **BGF-DR** 无可用公开 artifact 则在相关工作中如实列明边界），在同初始条件与同资源预算下比较状态覆盖深度、有效差异候选与单位时间发现效率。
  4. **6 解析器长预算跑测与漏洞确权**：执行 6 解析器（BIND9、Unbound、MaraDNS/Deadwood、dnsmasq、SmartDNS、Knot Resolver）多轮长时生成与同步重放，完成人工精筛与复现，形成可公开验证的真值案例与漏洞披露材料，并通过 `dnslabctl publication-audit`（`status=ready`）。

---

### 阶段 4：方向 B 保底分支（仅当阶段 2 No-Go 时启动）

- **论文定位**：面向有状态 DNS 差分测试的偏差剖析、带真值语义基准与系统重评（对标 USENIX Security 2026 *FirmReBugger* 基准评估范式与 2026 arXiv *Adaptive Budget Allocation* 实证反思范式）。
- **核心工作内容**：
  1. **扩充缓存与语义投影观测深度**：拓展 `cache_analysis.cpp` 支持负缓存（NXDOMAIN / NODATA / SOA）、更多主流 RR 类型（MX / SRV / CAA / HTTPS 等）及非平凡 TTL/信任等级约束的统一跨端语义投影。
  2. **建立公开带真值 DNS 缓存语义评测基准**：收集历史 DNS 缓存投毒、污染与解析器不一致 CVE，配齐 RFC 边界阴性对照（等价表示、合法策略差异、正常拒绝、不可比较故障用例），为每个基准条目绑定独立 `oracle` 与人工核验真值。
  3. **三类实验偏差量化与横向重评**：在统一可控上游与语义预言机下横向评测本框架与 ResolverFuzz、ResolFuzz、AFLNet，并加入 SymCC 作为“为何编译期混合执行在真实递归 DNS 解析器中受阻/收益有限”的严谨实证剖析，量化对比：
     - 缓存表示偏差造成的伪差异率；
     - Harness 静默改写报文导致的注入失真率；
     - 单 BIND9 producer 同步重放与多目标独立生成在可比性、人工审计成本与 secondary-only 路径漏检上的权衡。
  4. **审计与复现包冻结**：通过 `dnslabctl publication-audit` 并产出完整可一键重放的论文评估工件。

---

## OpenSpec 执行纪律

1. 每个阶段严格遵循 `openspec-propose -> 用户审阅确认 -> openspec-apply-change -> verify -> archive` 流程。
2. 阶段 1（`migrate-dns-diff-to-cpp`）、阶段 2.0（`harden-bind9-symcc-prerequisites`）与阶段 2 主变更（`symcc-selective-dns-closure`，裁决 `GO_PHASE3_DIRECTION_A`）均已完成并归档；不得跳过前置门禁直接修改后续阶段代码或启动未批准的大规模实验。
3. 阶段 2 已裁决 `GO_PHASE3_DIRECTION_A` 并归档，下一步为创建阶段 3（方向 A：`direction-a-frontier-hybrid-paper`）OpenSpec 提案并提交用户审阅确认。
