# SymCC Selective DSE — 面向结构化协议解析器与 DNS 解析器的选择性混合符号执行

本分支（`paper/selective-dse`）基于上游 [SymCC](docs/upstream/SymCC-README.md) 构建面向**结构化协议解析器与有状态 DNS 解析器**的**选择性混合符号执行（Selective Concolic Execution）**研究与实验平台：

- **运行时字节级 / 结构级选择性符号化（`runtime/`）**：在保持完整具体输入落盘的前提下，通过 `SYMCC_SYMBOLIC_RANGES`（支持 `start:end`、`start-end`、`N` 与开放尾区间 **`start:`**）及 DST1 响应结构感知模式 `SYMCC_SELECTIVE_MODE`（`dst1_response_sections` / `dst1_response_rdata` / `dst1_response_full` / `all` / `full`），仅符号化高价值载荷区间并冻结协议魔数、帧头与固定字段；配合 `SYMCC_SOLVER_TIMEOUT_MS=500` 消除加密哈希分支（如 BIND9 `isc_halfsiphash24`/`isc_siphash24`）的长尾求解阻塞。
- **隔离式混合 Producer（`util/symcc_fuzzing_cpp/`）**：纯 C++17 `symcc_fuzzing_helper` 支持 `--foreign-sync-only`、独立 `--symcc-dir`、`.tmp -> rename` 原子发布、隔离 `SYMCC_TARGET_LD_LIBRARY_PATH` 与 `SYMCC_TARGET_REPLY_TIMEOUT_MS`，配合 `afl-fuzz -F`（`AFL_OLD_CHILD_SYNC=1`）实现零污染实时队列回流。
- **7 目标统一补丁基准与 2 核等墙钟公平评测（`experiments/benchmarks/` + `scripts/`）**：覆盖 `BIND9`、`Unbound`、`dnsmasq`、`c-ares`、`libpcap`、`libpng`、`zlib` 共 7 个锁定目标 × 3 套工具链（`afl` / `cmplog` / `symcc`，21 个 ELF），采用统一 GNU `patch` + SHA-256 锁定工作流、2 核等墙钟 CPU 计量、3 次交集 `afl-showmap -e -C` 去噪边覆盖，以及 `dnslabctl equal-wall-aggregate` 非参数统计（Mann-Whitney U + Vargha-Delaney $\hat{A}_{12}$）。

> **快速上手与完整适配手册**：请直接阅读 [**`docs/SelectiveDSEUsageGuide.md`**](docs/SelectiveDSEUsageGuide.md)。
>
> **分支说明**：本分支专注 Selective DSE 论文研究与基准评测；旧版六解析器有状态差分缓存投毒实验线完整保留在 `dev` 分支。

---

## 仓库目录结构

| 路径 | 职责与定位 | 对应文档 |
| --- | --- | --- |
| `compiler/` | SymCC LLVM IR 符号化 Pass 与 `symcc` / `sym++` 包装脚本 | [`docs/upstream/SymCC-README.md`](docs/upstream/SymCC-README.md) |
| `runtime/` | `symcc-rt` 子模块（多线程安全、选择性符号化、`start:` 尾区间、QSYM/Z3 超时治理） | [`docs/Configuration.txt`](docs/Configuration.txt) |
| `util/symcc_fuzzing_cpp/` | 纯 C++17 `symcc_fuzzing_helper`（`--foreign-sync-only`、库/超时隔离、原子 staging） | [`util/symcc_fuzzing_cpp/README.md`](util/symcc_fuzzing_cpp/README.md) |
| `gen_input/` | `DST1` / DNS 格式感知语料生成与 AFL++ 自定义变异器 `libafl_dst1_mutator.so` | [`gen_input/README_ZH.md`](gen_input/README_ZH.md) |
| `dnslab_core/` | 纯 C++17 核心库与 `dnslabctl` CLI（非参数统计、`equal-wall-aggregate`、缓存分析与审计） | [`dnslab_core/README.md`](dnslab_core/README.md) |
| `experiments/` | 7 目标锁定清单（`benchmarks.lock.json`）、统一 `.patch`、外部 harness、种子集与 Pre-Gate B 报告 | [`experiments/README.md`](experiments/README.md) |
| `scripts/` | 6 个核心实验脚本（构建/校验、Pre-Gate B 冒烟、RQ1、单次等墙钟、服务器 24h RQ2/RQ3、第三方基线探测） | [`docs/SelectiveDSEUsageGuide.md`](docs/SelectiveDSEUsageGuide.md) |
| `named_experiment/` | BIND9 `v9.20.22` 模板化配置与独立 producer 编排 | [`named_experiment/StatefulDNSExperiment.md`](named_experiment/StatefulDNSExperiment.md) |
| `patch/` | 受管 BIND9 / Unbound 补丁源码树（与 `test_resolver_cache_patch_layout.sh` 契约一致） | [`patch/PATCH_LAYOUT.md`](patch/PATCH_LAYOUT.md) |
| `test/` | 运行时选择性符号化、多线程安全、`-F` 隔离、BIND9 符号闭环、变异器与上游 `lit` 套件 | [`docs/Testing.md`](docs/Testing.md) |
| `docs/` | 使用手册、系统架构、文献笔记、阶段 2 裁决报告、测试与配置参考 | [`docs/README.md`](docs/README.md) |
| `openspec/` | OpenSpec 规范驱动项目管理（`selective-dse-structured-protocols` 变更、路线图与活体规范） | [`openspec/ROADMAP.md`](openspec/ROADMAP.md) |

---

## 快速开始

### 1. 构建核心工具链（`xmake`）

```bash
git submodule update --init --recursive

xmake f -c -m release --backend=qsym -y
xmake build SymCC SymCCRuntime_shared SymCCRuntime_static
xmake build symcc_fuzzing_helper dnslabctl gen_input afl_dst1_mutator
```

### 2. 构建 / 校验 7 目标基准（21 个二进制）

```bash
# 拉取锁定 commit、校验统一 .patch 与种子 SHA-256，并构建 afl / cmplog / symcc 三套二进制
bash scripts/build_structured_benchmarks.sh

# 零编译快速完整性审计
bash scripts/build_structured_benchmarks.sh --verify-only
```

### 3. 运行核心冒烟与实验

```bash
# Pre-Gate B：7 目标端到端选择性污点 + 0 头部篡改 + 实时 -F 导入冒烟
bash scripts/run_smoke_pregate.sh --reuse-passed

# RQ1：BIND9 求解器超时敏感性扫描（{100, 250, 500, 1000, 10000} ms）与 4 档粒度对照
bash scripts/run_rq1_solver_timeout_sensitivity.sh --reuse-completed

# RQ2 / RQ3：多核服务器 24h × 3 独立重复等墙钟实验（每槽位占 2 核）
bash scripts/run_server_24h_campaigns.sh --suite rq2 --wall-sec 86400 --repeats 3 --parallel-slots 8 --reuse-completed
bash scripts/run_server_24h_campaigns.sh --suite rq3 --wall-sec 86400 --repeats 3 --parallel-slots 8 --reuse-completed
```

### 4. 运行核心回归验证

```bash
# 17 项 dnslab_core C++ 单元测试
xmake build -g tests
xmake test

# 运行时、Producer 隔离与补丁布局回归
bash test/test_runtime_selective_symbolization.sh
bash test/test_symcc_foreign_sync_only.sh
bash test/test_resolver_cache_patch_layout.sh
bash test/test_publication_readiness_audit.sh
```

---

## 文档导航

- **使用手册与多程序适配指南（推荐首读）**：[`docs/SelectiveDSEUsageGuide.md`](docs/SelectiveDSEUsageGuide.md)
- **文档总索引**：[`docs/README.md`](docs/README.md)
- **系统架构与数据流**：[`docs/Architecture.md`](docs/Architecture.md)
- **文献调研与相关工作定位**：[`docs/SelectiveDSELiteratureNotes.md`](docs/SelectiveDSELiteratureNotes.md)
- **阶段 2 Go/No-Go 门禁报告（冻结基线）**：[`docs/Phase2GoNoGoReport.md`](docs/Phase2GoNoGoReport.md)（[`docs/phase2_go_no_go.json`](docs/phase2_go_no_go.json)）
- **构建、测试与 CI 指南**：[`docs/Testing.md`](docs/Testing.md)
- **上游 SymCC 原版说明**：[`docs/upstream/SymCC-README.md`](docs/upstream/SymCC-README.md)（许可证见 [`LICENSE`](LICENSE)）
