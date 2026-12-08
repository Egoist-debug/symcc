# 历史文档归档说明（Archive）

> **定位声明**：本目录保留 2026-03 至 2026-09 期间去 Python 化前的历史规划、旧版 Python/双后端实验快照与论文草稿，仅供溯源与历史数据核查。**不再作为现行工程规范、操作指南或论文正式口径使用。**

## 现行权威替代入口

| 历史主题 | 现行权威入口 |
| --- | --- |
| 阶段路线图与任务管理 | [`openspec/ROADMAP.md`](../../openspec/ROADMAP.md) 与 [`openspec/specs/`](../../openspec/specs/) |
| 架构总览与目录导航 | [`README.md`](../../README.md)、[`docs/README.md`](../README.md)、[`docs/Architecture.md`](../Architecture.md) |
| 证据语义与论文审计契约 | [`docs/DNSPoisonEvidenceContract.md`](../DNSPoisonEvidenceContract.md) |
| 阶段 2 Go/No-Go 实证裁决 | [`docs/Phase2GoNoGoReport.md`](../Phase2GoNoGoReport.md) 与 [`docs/phase2_go_no_go.json`](../phase2_go_no_go.json) |
| 构建、单测与回归验证 | [`docs/Testing.md`](../Testing.md) |

---

## 归档内容：[`pre-cpp-migration/`](pre-cpp-migration/)（2026-03 ~ 2026-09）

对应阶段 1（`migrate-dns-diff-to-cpp`）全面去 Python 化与 C++17 `dnslabctl` 收敛之前的历史材料：

- **历史计划与进度审计**：
  - `DNSPoisonFuzzingPlan.md`、`DNSPoisonFuzzingChecklist.md`、`DNSPoisonPlanStatus.md`
  - `DNSPoisonPaperMaterialStatus.md`（保留供 `dnslab_core_input_model_and_matrix_test` 历史真实性断言回归）
- **历史草稿**：
  - `DNSPoisonPaperResultsDraft.md`、`DNSPoisonRQ5PaperSectionDraft.md`
- **历史 RQ1 / RQ3 / RQ4 / RQ5 快照与 TSV 汇总**：
  - `DNSPoisonRQ1Snapshot.md`、`RQ1InputModel*.tsv`
  - `DNSPoisonRQ3*MultiSample.md`、`RQ3GateContrast20260813.md`、`RQ3*.tsv`
  - `RQ4Fingerprint20260813.md`
  - `DNSPoisonRQ5*.md`、`RQ5*.tsv`

> 注意：这些快照基于早期双后端（Python `tools/dns_diff/` + 早期 C++ `dnslabctl`）及四变体标签时代产出，且对应原始实验运行目录未随仓库提交；不得直接与阶段 2 后的纯 C++17 / 选择性 SymCC 正式实验结果混用。
