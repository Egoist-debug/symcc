# 文档导航（Documentation Hub）

本目录是 `symcc`（`paper/selective-dse` 分支）的统一文档中心，按**现行核心文档**、**模块与实验专题**、**OpenSpec 规范管理**与**上游 SymCC 参考**四层组织。

## 1. 现行核心文档

| 文档 | 内容与职责 | 适用场景 |
| --- | --- | --- |
| [`SelectiveDSEUsageGuide.md`](SelectiveDSEUsageGuide.md) | **主使用手册**：核心代码实现逻辑、统一 `.patch` 工作流、全部命令速查与多程序适配指南 | 日常使用、复现实验与接入新目标 |
| [`README.md`](../README.md) | 项目总览、目录导航与快速上手 | 仓库首页入口 |
| [`Architecture.md`](Architecture.md) | 端到端系统架构、组件边界、数据流与隔离机制 | 理解整体设计与模块职责 |
| [`SelectiveDSELiteratureNotes.md`](SelectiveDSELiteratureNotes.md) | 选择性 DSE / 混合模糊测试 / DNS 解析器相关文献定位（Pre-Gate A） | 论文 Related Work 与设计动机溯源 |
| [`Phase2GoNoGoReport.md`](Phase2GoNoGoReport.md) | 阶段 2（`symcc-selective-dns-closure`）实证裁决报告（`GO_PHASE3_DIRECTION_A`）及 [`phase2_go_no_go.json`](phase2_go_no_go.json) | 阶段 2 冻结证据与 RQ1 粒度基线 |
| [`ThirdPartyControlledComparisonReport.md`](ThirdPartyControlledComparisonReport.md) | 三套第三方容器基线（`SymQEMU` / `ResolverFuzz` / `ResolFuzz`）与 5 套内部臂完整受控对照试点实证报告及 [`third_party_pilot_report.json`](../experiments/benchmarks/third_party_pilot_report.json) | RQ2/RQ3 外部基线对照数据与服务器 24h×3 复现入口 |
| [`ExperimentDesignAndImplementationAudit.md`](ExperimentDesignAndImplementationAudit.md) | 已完成 Release 实验的设计改进建议、统计口径核查，以及会影响结果的脚本与指标问题 | 修复实验计量、恢复一致性与 Producer 消融前的依据 |
| [`Testing.md`](Testing.md) | `xmake` 构建、17 项 C++ 单测、运行时/Producer/BIND9 回归与 CI 清单 | 开发自测与合入验证 |
| [`DNSPoisonEvidenceContract.md`](DNSPoisonEvidenceContract.md) | 跨解析器缓存语义比较与 `publication-audit` 审计契约 | `dnslab_core` 审计与语义契约参考 |

## 2. 模块与实验专题文档

| 文档 | 覆盖模块 |
| --- | --- |
| [`experiments/README.md`](../experiments/README.md) | 7 目标基准锁定（`benchmarks.lock.json`）、统一 `.patch` 目录、种子集、Pre-Gate B 报告与 `scripts/` 驱动 |
| [`util/symcc_fuzzing_cpp/README.md`](../util/symcc_fuzzing_cpp/README.md) | C++17 `symcc_fuzzing_helper` 构建、`--foreign-sync-only`、库路径与超时隔离 |
| [`dnslab_core/README.md`](../dnslab_core/README.md) | C++17 核心库与 `dnslabctl` 子命令参考（含 `equal-wall-aggregate`） |
| [`gen_input/README_ZH.md`](../gen_input/README_ZH.md) / [`gen_input/README.md`](../gen_input/README.md) | `gen_input` 格式感知语料生成与 `libafl_dst1_mutator.so` |
| [`named_experiment/StatefulDNSExperiment.md`](../named_experiment/StatefulDNSExperiment.md) | BIND9 `v9.20.22` producer 独立编排与模板化配置说明 |
| [`patch/PATCH_LAYOUT.md`](../patch/PATCH_LAYOUT.md) | 受管 `patch/fuzz` 与 `patch/cache` 目录布局与同步约定 |
| [`test/fixtures/cache_semantics/README.md`](../test/fixtures/cache_semantics/README.md) | 缓存语义分析单元测试离线 fixture 约定 |

## 3. OpenSpec 规范驱动项目管理（`openspec/`）

- **总体路线图**：[`openspec/ROADMAP.md`](../openspec/ROADMAP.md)
- **当前活跃变更**：[`openspec/changes/selective-dse-structured-protocols/`](../openspec/changes/selective-dse-structured-protocols/)（含 `proposal.md`、`design.md`、`paper-plan.md`、`tasks.md`）
- **活体行为规范**：[`openspec/specs/`](../openspec/specs/)
- **已归档变更历史**：[`openspec/changes/archive/`](../openspec/changes/archive/)
- **校验命令**：`openspec list --json`、`openspec validate --all`

## 4. 上游 SymCC 参考文档

保留上游 SymCC 参考路径（其中 `Configuration.txt` 与 `Testing.txt` 已同步本分支选择性运行时选项与回归说明）：

- [`upstream/SymCC-README.md`](upstream/SymCC-README.md)：上游 EURECOM-S3 SymCC 原版 README
- [`Configuration.txt`](Configuration.txt)：SymCC 编译期与运行期环境变量清单（含 `SYMCC_SYMBOLIC_RANGES` 开放尾区间 `start:`、`SYMCC_SELECTIVE_MODE` 与 `SYMCC_SOLVER_TIMEOUT_MS`）
- [`Fuzzing.txt`](Fuzzing.txt)：SymCC 与 AFL 混合模糊测试基础原理
- [`C++.txt`](C++.txt)：SymCC 编译 C++ 目标与 `libc++` 插桩说明
- [`32-bit.txt`](32-bit.txt)：64 位宿主机编译 32 位目标说明
- [`Testing.txt`](Testing.txt)：LLVM `lit`/FileCheck 与核心回归入口说明
