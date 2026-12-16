# `experiments` 基准锁定与实验运行指南（`paper/selective-dse`）

本目录集中管理 `paper/selective-dse` 分支的 **7 个结构化协议与 DNS 解析器基准**、**统一源码补丁**、**3 个锁定第三方基线**以及本地实验运行产物（`subjects/`、`runs/`、`results/` 均在 `.gitignore` 中排除入库）。

> 完整命令速查、核心实现逻辑与多程序适配指南见 [`docs/SelectiveDSEUsageGuide.md`](../docs/SelectiveDSEUsageGuide.md)。

---

## 1. 7 目标基准清单（`experiments/benchmarks/benchmarks.lock.json`）

| 目标 | 锁定 Tag | 分组 | 输入格式 | 选择性策略 | 适配方式 |
| --- | --- | --- | --- | --- | --- |
| `bind9` | `v9.20.22` | `rq1_rq2` | `dst1_transcript` | `SYMCC_SELECTIVE_MODE=dst1_response_sections` | 1 个统一 `.patch` |
| `unbound` | `release-1.24.2` | `rq2` | `dst1_transcript` | `SYMCC_SELECTIVE_MODE=dst1_response_sections` | 2 个统一 `.patch` |
| `dnsmasq` | `v2.92` | `rq2_fallback` | `raw_dns_wire` | `SYMCC_SYMBOLIC_RANGES=12:` | 外部 harness（`dnsmasq_fuzz.c`） |
| `c-ares` | `v1.34.4` | `rq3`（快速饱和/低收益对照） | `raw_dns_wire` | `SYMCC_SYMBOLIC_RANGES=12:` | 上游 harness + `stdin_driver_main.c`（AFL 持久模式） |
| `libpcap` | `libpcap-1.10.5` | `rq3` | `pcap_file` | `SYMCC_SYMBOLIC_RANGES=20:24,40:` | 外部 harness（`libpcap_fuzz.c`，AFL 持久模式 `fmemopen`） |
| `libpng` | `v1.6.45` | `rq3` | `png_file` | `SYMCC_SYMBOLIC_RANGES=24:29,33:` | 外部 harness（`libpng_fuzz.c` + `stdin_driver_main.c`，AFL 持久模式） |
| `zlib` | `v1.3.1` | `rq3_counterexample` | `zlib_stream` | `SYMCC_SYMBOLIC_RANGES=2:` | 外部 harness（`zlib_fuzz.c` + `stdin_driver_main.c`，AFL 持久模式） |

每个目标均构建 3 套二进制：`afl`、`cmplog`、`symcc`（共 21 个 ELF），输出在本地 `experiments/subjects/<target>/`。

> **RQ3 角色说明**：`c-ares` 的无状态 DNS 解析器表面较小，AFL++ 在约 20 分钟内即可饱和至 ~1,285 条稳定边，且混合符号执行几乎无独有边；因此在 RQ3 评估中将其明确定位为**快速饱和/低收益对照**（与高吞吐压缩反例 `zlib` 共同界定选择性 DSE 的适用边界），而多字段协议解析收益重点由 `libpcap`（`20:24,40:`）和 `libpng`（`24:29,33:`）承担。

---

## 2. 目录布局

- `benchmarks/benchmarks.lock.json`：7 目标 commit SHA、统一 `.patch` SHA-256、种子集 SHA-256、选择性配置与三套构建配方权威锁文件
- `benchmarks/baselines.lock.json`：3 个第三方基线（`ResolverFuzz`、`ResolFuzz`、`SymQEMU`）上游仓库、commit 与前置条件锁文件
- `benchmarks/patches/`：统一 GNU `patch` 目录（`bind9/`、`unbound/`），通过 `git archive HEAD` + `patch -p1 --batch --forward --no-backup-if-mismatch` 洁净应用
- `benchmarks/harnesses/`：独立 C harness（`stdin_driver_main.c`、`dnsmasq_fuzz.c`、`libpcap_fuzz.c`、`libpng_fuzz.c`、`zlib_fuzz.c`、`generate_benchmark_seeds.c`）
- `benchmarks/seeds/<target>/`：全部 7 目标的锁定最小多样化种子集
- `benchmarks/smoke_pregate_report.json`：Pre-Gate B 7/7 目标端到端冒烟验证固化报告
- `benchmarks/third_party_pilot_report.json`：三套第三方容器基线（`SymQEMU`、`ResolverFuzz`、`ResolFuzz`）与 5 套内部实验臂完整受控对照试点结果固化 JSON（完整分析报告见 [`docs/ThirdPartyControlledComparisonReport.md`](../docs/ThirdPartyControlledComparisonReport.md)）
- `resolvers.lock.json`：兼容 `named_experiment/` 与 `dnslab_core` 单元测试的解析器锁定清单
- `subjects/`、`runs/`、`results/`（本地生成，不入库）：拉取的源码/构建树、临时运行目录与 RQ1/RQ2/RQ3 统计结果

---

## 3. 核心脚本一览（`scripts/`）

| 脚本 | 职责 | 常用命令 |
| --- | --- | --- |
| `scripts/build_structured_benchmarks.sh` | 拉取锁定源码、校验 `.patch` & 种子 SHA-256、构建或校验 21 个二进制 | `bash scripts/build_structured_benchmarks.sh --verify-only` |
| `scripts/run_smoke_pregate.sh` | Pre-Gate B 7 目标端到端冒烟（选择性污点 + 0 头部篡改 + 实时 `-F` 导入） | `bash scripts/run_smoke_pregate.sh --reuse-passed` |
| `scripts/run_rq1_solver_timeout_sensitivity.sh` | RQ1 BIND9 求解器超时敏感性扫描（`{100,250,500,1000,10000}` ms）与 4 档粒度对照 | `bash scripts/run_rq1_solver_timeout_sensitivity.sh --reuse-completed` |
| `scripts/run_equal_wall_benchmark.sh` | 单次 2 核等墙钟公平基准（5 套内部臂 + `--arm symqemu_afl`、`AFL_OLD_CHILD_SYNC=1`、3 次交集去噪） | `bash scripts/run_equal_wall_benchmark.sh --target libpng --arm selective_symcc_afl --wall-sec 600 --output-dir ...` |
| `scripts/run_server_24h_campaigns.sh` | 多核服务器 RQ2 / RQ3 24h × 3 批量并行编排与自动 `equal-wall-aggregate` 统计汇总（支持 `--include-third-party` 纳入已就绪容器基线） | `bash scripts/run_server_24h_campaigns.sh --suite rq2 --parallel-slots 8 --include-third-party --reuse-completed` |
| `scripts/run_third_party_baseline.sh` | 第三方基线（`SymQEMU` / `ResolverFuzz` / `ResolFuzz`）探测、容器/目标镜像构建、受控等墙钟运行与单语料对照，输出 `equal-wall-aggregate` 兼容产物 | `bash scripts/run_third_party_baseline.sh --baseline all --mode probe --output-dir ...` |
