# `dnslab_core` 与 `dnslabctl`

`dnslab_core` 是本仓库的纯 C++17 核心静态库，`dnslabctl` 是其唯一官方 CLI 入口，统一承担 **6 解析器源码锁定与构建、原生 POSIX 重放、跨端缓存语义分析、分诊聚类、消融矩阵运行、多轮置信区间聚合及 `publication-audit`**。

> 契约规范见 [`docs/DNSPoisonEvidenceContract.md`](../docs/DNSPoisonEvidenceContract.md)，系统定位见 [`docs/Architecture.md`](../docs/Architecture.md)。

---

## 目录结构

- `include/dnslab_core/` & `src/`
  - `json_parser.{hpp,cpp}`：共享严格 JSON 解析器（单一实现）
  - `transcript.{hpp,cpp}`：`DST1` transcript 解析与校验
  - `evidence_contract.{hpp,cpp}`：`SampleMeta`、`AggregationKey`、`BaselineCompareKey`、`SeedProvenance`、`StateFingerprint` 与可比性判定
  - `cache_analysis.{hpp,cpp}`：BIND9 / Unbound / dnsmasq / SmartDNS / MaraDNS / Knot 缓存转储解析与共同正 RR 投影比较
  - `oracle.{hpp,cpp}` & `replay_failure.{hpp,cpp}`：Oracle 日志解析、发送事实与失败归因桶
  - `native_replay_harness.{hpp,cpp}`：`dnsmasq`、`smartdns`、`maradns`（Deadwood + `LD_PRELOAD` shim）、`knot-resolver` 原生 POSIX 重放与 cache dump
  - `concrete_adapters.{hpp,cpp}` & `resolver_lock.{hpp,cpp}` & `target_ops.{hpp,cpp}`：6 解析器版本锁定、源码准备、补丁导出与同步重放驱动
  - `follow_diff.{hpp,cpp}` & `reporting.{hpp,cpp}`：队列跟随、窗口闭环（`campaign-close`）、triage/campaign 报告、case study 导出与 `semantic_frontier_manifest.json`
  - `statistics.{hpp,cpp}`、`aggregation.{hpp,cpp}`、`matrix_runner.{hpp,cpp}`、`input_model_eval.{hpp,cpp}`：多轮 Student-t CI95 统计、多解析器汇总、规范三变体消融矩阵与 RQ1 输入模型评测
  - `publication_audit.{hpp,cpp}`：论文就绪审计门禁（变体、执行身份、随机种子去重、SHA-256 防漂移、统计重算、单评审人裁决）
  - `main.cpp`：`dnslabctl` 命令分发入口
- `test/`：17 个独立 C++ 单元测试目标

---

## 构建与单元测试

在仓库根目录执行：

```bash
xmake f -c -m release -y
xmake build dnslabctl
xmake build -g tests
```

产物位于 `build/linux/x86_64/release/dnslabctl`。运行全部 17 项 `dnslab_core` 单元测试：

```bash
for t in \
  dnslab_core_json_parser_test \
  dnslab_core_transcript_test \
  dnslab_core_contract_test \
  dnslab_core_lock_test \
  dnslab_core_reporting_test \
  dnslab_core_oracle_test \
  dnslab_core_concrete_adapters_test \
  dnslab_core_cache_analysis_test \
  dnslab_core_experiment_config_test \
  dnslab_core_replay_failure_test \
  dnslab_core_native_replay_harness_test \
  dnslab_core_statistics_test \
  dnslab_core_triage_and_cache_test \
  dnslab_core_aggregation_test \
  dnslab_core_input_model_and_matrix_test \
  dnslab_core_publication_audit_test \
  dnslabctl_batch_secondary_test
do
  xmake run "$t"
done
```

---

## `dnslabctl` 子命令分组速查

使用 `./build/linux/x86_64/release/dnslabctl --help` 查看完整帮助。按职责分为七组：

| 分类 | 子命令 |
| --- | --- |
| **源码锁定与目标构建** | `lock-generate`、`lock-resolved-tag`、`prepare-subject`、`prepare-subjects`、`export-patch`、`adapter-list`、`adapter-build` |
| **单样本 / 批量重放与缓存观测** | `fetch`、`dump-cache`、`parse-cache`、`adapter-dump-cache`、`adapter-replay`、`replay-diff-cache`、`sync-replay`、`batch-sync-replay` |
| **DST1 样本与 Oracle 辅助** | `transcript-validate`、`transcript-summary`、`sample-id`、`oracle-parse` |
| **队列跟随与实验闭环** | `follow-diff`、`follow-diff-once`、`follow-diff-window`、`campaign-close`、`triage`、`triage-report`、`report`、`campaign-report`、`case-study-export`、`evidence-bundle` |
| **矩阵、统计与跨解析器汇总** | `campaign-matrix`、`campaign-aggregate`、`resolver-matrix-aggregate`、`rq3-snapshot`、`resolver-capability-report`、`replay-matrix-manifest`、`batch-summary-rollup`、`input-model-eval` |
| **Producer Shell 协同辅助** | `queue-snapshot-digest`、`producer-manifest`、`live-seed-sync`、`frontier-sync` |
| **论文就绪审计门禁** | `publication-audit` |
