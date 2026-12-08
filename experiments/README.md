# `experiments` 目录约定与运行指南

本目录承载 6 个 DNS 递归解析器的源码版本锁定、消融矩阵配置以及本地实验运行产物（`subjects/`、`runs/`、`results/` 均在 `.gitignore` 中排除提交）。

## 1. 锁定解析器清单（`resolvers.manifest.tsv` / `resolvers.lock.json`）

| Resolver | 锁定 Tag | 接入模式 | 补丁目录 |
| --- | --- | --- | --- |
| `bind9` | `v9.20.22` | Producer + Cache/Oracle | `patch/fuzz/bind9`、`patch/cache/bind9` |
| `unbound` | `release-1.24.2` | Cache/Oracle 源码补丁 | `patch/cache/unbound` |
| `dnsmasq` | `v2.92` | `dnslab_core` 原生 POSIX Harness | 无（`none`） |
| `smartdns` | `Release47.1` | `dnslab_core` 原生 POSIX Harness | 无（`none`） |
| `maradns` | `deadwood-3.3.02` | `dnslab_core` 原生 POSIX Harness + `LD_PRELOAD` shim | 无（`none`） |
| `knot-resolver` | `v6.2.0` | `dnslab_core` 原生 POSIX Harness | 无（`none`） |

## 2. 目录布局

- `resolvers.manifest.tsv`：6 解析器仓库地址、目标 tag 与候选 tag 声明
- `resolvers.lock.json`：由 `dnslabctl lock-generate` 生成的权威锁定清单（含精确 commit SHA）
- `matrices/*.json`：规范三变体（`full_stack` / `afl_only` / `no_mutator`）消融矩阵配置：
  - `poison_stateful_longbudget_matrix.json`（`bind9_vs_unbound`）
  - `poison_stateful_dnsmasq_matrix.json`（`bind9_vs_dnsmasq`）
  - `poison_stateful_smartdns_matrix.json`（`bind9_vs_smartdns`）
  - `poison_stateful_maradns_matrix.json`（`bind9_vs_maradns`）
  - `poison_stateful_knot_matrix.json`（`bind9_vs_knot-resolver`）
- `subjects/<resolver>/<tag>/`（本地生成，不入库）：源码冻结树与 `-build` / `-afl` / `-symcc` 构建树
- `runs/<timestamp>/`（本地生成，不入库）：单次 `batch-sync-replay` 产物（`summary.json`、`ablation_matrix.tsv`、`cluster_counts.tsv`、`repro_rate.tsv`、`oracle_audit.tsv`、`oracle_reliability.json`、`failure_taxonomy.tsv`、`exclusion_summary.tsv`、`cluster.tsv`、`case_studies/`、`evidence_bundle.json`）
- `results/`（本地生成，不入库）：`scripts/` 批量实验套件默认输出目录（可用 `RESULT_ROOT_BASE` 覆盖）

---

## 3. 常用 `dnslabctl` 命令

以下均在仓库根目录执行（先构建 `xmake build dnslabctl`）：

### 3.1 锁定与准备目标源码

```bash
./build/linux/x86_64/release/dnslabctl lock-generate \
  --manifest experiments/resolvers.manifest.tsv \
  --output experiments/resolvers.lock.json

./build/linux/x86_64/release/dnslabctl lock-resolved-tag --resolver bind9
./build/linux/x86_64/release/dnslabctl prepare-subjects
./build/linux/x86_64/release/dnslabctl adapter-list
./build/linux/x86_64/release/dnslabctl export-patch --resolver bind9 --purpose cache
```

### 3.2 构建外部解析器与单样本 / 批量同步重放

```bash
# 构建外部解析器（示例）
./build/linux/x86_64/release/dnslabctl adapter-build --resolver dnsmasq       --build-root experiments/subjects/dnsmasq/v2.92-build
./build/linux/x86_64/release/dnslabctl adapter-build --resolver smartdns      --build-root experiments/subjects/smartdns/Release47.1-build
./build/linux/x86_64/release/dnslabctl adapter-build --resolver maradns       --build-root experiments/subjects/maradns/deadwood-3.3.02-build
./build/linux/x86_64/release/dnslabctl adapter-build --resolver knot-resolver --build-root experiments/subjects/knot-resolver/v6.2.0-build

# 单解析器 cache dump
./build/linux/x86_64/release/dnslabctl adapter-dump-cache \
  --resolver dnsmasq \
  --build-root experiments/subjects/dnsmasq/v2.92-build \
  --run-root experiments/runs/<timestamp>/dnsmasq_dump \
  --sample <dst1-sample>

# BIND9 vs secondary 同步重放（Unbound 或任一外部解析器）
./build/linux/x86_64/release/dnslabctl sync-replay \
  --sample <dst1-sample> \
  --run-root experiments/runs/<timestamp>/sync_replay \
  --bind9-build-root experiments/subjects/bind9/v9.20.22-afl \
  --secondary-resolver dnsmasq \
  --secondary-build-root experiments/subjects/dnsmasq/v2.92-build

# 批量同步重放与完整证据包生成
./build/linux/x86_64/release/dnslabctl batch-sync-replay \
  --sample-dir <stable-corpus-dir> \
  --run-root experiments/runs/<timestamp> \
  --bind9-build-root experiments/subjects/bind9/v9.20.22-afl \
  --secondary-resolver knot-resolver \
  --secondary-build-root experiments/subjects/knot-resolver/v6.2.0-build
```

### 3.3 消融矩阵、跨解析器汇总与论文就绪审计

```bash
# 单解析器规范三变体消融矩阵
./build/linux/x86_64/release/dnslabctl campaign-matrix \
  --matrix-file experiments/matrices/poison_stateful_knot_matrix.json \
  --budget-sec 3600 \
  --repeat 5 \
  --work-root experiments/results/matrix_runs/knot

# 多解析器矩阵汇总
./build/linux/x86_64/release/dnslabctl resolver-matrix-aggregate \
  --matrix-root experiments/results/matrix_runs/unbound \
  --matrix-root experiments/results/matrix_runs/dnsmasq \
  --matrix-root experiments/results/matrix_runs/smartdns \
  --matrix-root experiments/results/matrix_runs/maradns \
  --matrix-root experiments/results/matrix_runs/knot \
  --output-dir experiments/results/matrix_runs/_resolver_summary

# 论文就绪审计（只有 status=ready 才可进入正式表格）
./build/linux/x86_64/release/dnslabctl publication-audit \
  --matrix-root experiments/results/matrix_runs/unbound \
  --minimum-runs 5 \
  --minimum-case-studies 2
```

### 3.4 批量实验脚本（`scripts/`）

`scripts/` 提供基于纯 C++ `dnslabctl` 与 `jq` 的批量编排脚本（默认写入 `experiments/results/<suite>/<timestamp>/`，可通过 `RESULT_ROOT_BASE` 覆盖）：

- `scripts/run_real_resolver_replay_matrix.sh`：多解析器单样本重放矩阵（产物：`matrix.tsv`、`manifest.json`、`logs/*.log`）
- `scripts/run_real_campaign_matrix_multi_resolver.sh` / `scripts/run_real_campaign_matrix_multi_resolver_dnslabctl.sh`：5 组解析器消融矩阵批量执行与 `_resolver_summary/` 汇总
- `scripts/run_real_full_stack_multi_resolver_dnslabctl.sh`：多解析器 `full_stack` 批量重放
- `scripts/run_real_rq3_multi_resolver_ablation.sh`：RQ3 多解析器消融套件
- `scripts/run_bind9_resolver_experiment_suite.sh` / `run_bind9_rq3_long_suite.sh` / `run_bind9_full_long_suite.sh`：BIND9 长时实验套件

汇总能力报告命令示例：

```bash
./build/linux/x86_64/release/dnslabctl resolver-capability-report \
  --replay-matrix-dir experiments/results/real_resolver_replay_matrix/<timestamp> \
  --matrix-batch-dir experiments/results/real_campaign_matrix_batch/<timestamp> \
  --output-dir experiments/results/real_campaign_matrix_batch/<timestamp>/_resolver_capability
```

对应冒烟回归：

```bash
bash test/test_real_resolver_replay_matrix.sh
bash test/test_real_campaign_matrix_multi_resolver.sh
```
