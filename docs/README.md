# 文档导航（Documentation Hub）

本目录是 `symcc` 仓库的统一文档中心，按**现行核心文档**、**模块专题文档**、**OpenSpec 规范管理**、**上游 SymCC 参考**与**历史归档**五层组织。

## 1. 现行核心文档

| 文档 | 内容与职责 | 适用场景 |
| --- | --- | --- |
| [`README.md`](../README.md) | 项目总览、目录导航、快速构建与核心工作流 | 首次上手与日常入口 |
| [`Architecture.md`](Architecture.md) | 端到端系统架构、组件边界、数据流与库/补丁隔离设计 | 理解系统设计与模块职责 |
| [`DNSPoisonEvidenceContract.md`](DNSPoisonEvidenceContract.md) | Publication-facing 证据语义、跨端缓存比较、统计与 `publication-audit` 单一权威契约 | 实验统计口径、审计门禁与论文写作 |
| [`Testing.md`](Testing.md) | `xmake` 构建、17 项 C++ 单测、运行时/BIND9 七阶段符号闭环、DNS 回归与 CI 清单 | 开发自测与合入验证 |
| [`Phase2GoNoGoReport.md`](Phase2GoNoGoReport.md) | 阶段 2（`symcc-selective-dns-closure`）实证裁决报告（`GO_PHASE3_DIRECTION_A`）及 [`phase2_go_no_go.json`](phase2_go_no_go.json) | 阶段 2 证据溯源与阶段 3 决策依据 |

## 2. 模块与实验专题文档

| 文档 | 覆盖模块 |
| --- | --- |
| [`dnslab_core/README.md`](../dnslab_core/README.md) | C++17 核心库与 `dnslabctl` 全部子命令分组参考 |
| [`gen_input/README_ZH.md`](../gen_input/README_ZH.md) / [`gen_input/README.md`](../gen_input/README.md) | `gen_input` 格式感知语料生成、`libafl_dst1_mutator.so` 与源头选择性区间下发 |
| [`util/symcc_fuzzing_cpp/README.md`](../util/symcc_fuzzing_cpp/README.md) | C++ `symcc_fuzzing_helper` 构建、库路径隔离与前沿调度参数 |
| [`named_experiment/StatefulDNSExperiment.md`](../named_experiment/StatefulDNSExperiment.md) | BIND9 `poison-stateful` 实验线完整执行手册与环境变量说明 |
| [`unbound_experiment/README.md`](../unbound_experiment/README.md) | `run_unbound_afl_symcc.sh` 薄兼容外壳边界说明 |
| [`patch/PATCH_LAYOUT.md`](../patch/PATCH_LAYOUT.md) | `patch/fuzz` 与 `patch/cache` 补丁布局、同步约定与 6 解析器适配边界 |
| [`experiments/README.md`](../experiments/README.md) | 6 解析器源码冻结、消融矩阵配置、`scripts/` 套件与审计命令 |
| [`test/fixtures/cache_semantics/README.md`](../test/fixtures/cache_semantics/README.md) | 跨解析器共同缓存语义离线回归 fixture 约定 |

## 3. OpenSpec 规范驱动项目管理（`openspec/`）

项目规划、变更提案与活体行为规范已统一纳入仓库根目录下的 [`openspec/`](../openspec/) 管理：

- **总体路线图**：[`openspec/ROADMAP.md`](../openspec/ROADMAP.md)
- **配置文件**：[`openspec/config.yaml`](../openspec/config.yaml)
- **活体行为规范（11 项）**：[`openspec/specs/`](../openspec/specs/)
  - 阶段 1：`cpp-dnslabctl-experiment-pipeline`、`cpp-publication-audit`、`native-resolver-replay-harnesses`、`python-removal-and-script-migration`
  - 阶段 2.0：`symcc-runtime-thread-safety`、`bind9-thread-safe-patch-and-synced-build`、`symcc-helper-library-isolation-and-queue-integrity`
  - 阶段 2：`runtime-selective-symbolization`、`bind9-synchronized-symbolic-runtime`、`bind9-symbolic-closure-and-gate`、`gen-input-dead-path-cleanup`
- **已归档变更记录**：[`openspec/changes/archive/`](../openspec/changes/archive/)
- **校验命令**（在仓库根目录执行）：`openspec list --json`、`openspec validate --all`

## 4. 上游 SymCC 参考文档

保留与上游 SymCC 兼容的路径，便于引用 `compiler/` 与 `runtime/` 原始机制（其中 `Configuration.txt` 与 `Testing.txt` 已补充本仓库的选择性运行时配置与 DNS 回归说明）：

- [`upstream/SymCC-README.md`](upstream/SymCC-README.md)：上游 EURECOM-S3 SymCC 原版 README
- [`Configuration.txt`](Configuration.txt)：SymCC 编译期与运行期环境变量清单（含阶段 2 新增选择性符号化与求解超时选项）
- [`Fuzzing.txt`](Fuzzing.txt)：SymCC 与 AFL 混合模糊测试基础原理
- [`C++.txt`](C++.txt)：SymCC 编译 C++ 目标与 `libc++` 插桩说明
- [`32-bit.txt`](32-bit.txt)：64 位宿主机编译 32 位目标说明
- [`Testing.txt`](Testing.txt)：LLVM `lit`/FileCheck 与 DNS 回归入口说明

## 5. 历史归档（只读溯源）

- [`archive/README.md`](archive/README.md)：归档索引，包含去 Python 化前的早期实验快照与草稿（[`archive/pre-cpp-migration/`](archive/pre-cpp-migration/)）。
