# SymCC DNS Lab — 选择性混合符号执行与多解析器有状态差分测试平台

本仓库基于上游 [SymCC](docs/upstream/SymCC-README.md)（编译器插桩式混合符号执行 + `runtime/` QSYM/Z3 运行时），构建了一套纯 C++17 的 **DNS 递归解析器有状态模糊测试与多解析器同步差分测试平台**：

- **选择性符号执行（Selective Concolic Execution）**：在 `runtime/`（`symcc-rt` `dev` 分支）中实现多线程安全、精确 `mmap64` 偏移追踪、显式字节区间（`SYMCC_SYMBOLIC_RANGES`）与 DST1 响应结构感知自动选择性符号化（`SYMCC_SELECTIVE_MODE` = `dst1_response_rdata` / `dst1_response_sections` / `dst1_response_full`），并支持可配置求解器超时（`SYMCC_SOLVER_TIMEOUT_MS`）消除 DNS 名称哈希分支阻塞。
- **BIND9 进程内有状态 Producer**：以锁定版本的 `BIND9 v9.20.22` 为单一变异源，通过 `DST1` transcript（`client_query` + `upstream_response_seq` + `post_check_query`）、无竞态内存响应注入（`memory_response_override` + `udpresphook`）、AFL++ 自定义变异器（`libafl_dst1_mutator.so`）与 C++ `symcc_fuzzing_helper` 协同探索状态空间。
- **六解析器同步差分重放与论文就绪审计**：纯 C++17 `dnslab_core` / `dnslabctl` 统一驱动 `BIND9`、`Unbound`、`dnsmasq`、`SmartDNS`、`MaraDNS (Deadwood)` 与 `Knot Resolver` 的源码冻结、补丁隔离、同步重放、跨端共同缓存语义投影、故障归因、多轮统计置信区间计算与 `publication-audit`。

> **当前研究进展**：OpenSpec 阶段 1（全面去 Python 化与 C++17 `dnslabctl` 迁移）、阶段 2.0（多线程安全与同步基线治理）及阶段 2（真选择性符号化与真实 BIND9 七阶段符号闭环）均已完成并归档；阶段 2 门禁裁决为 **`GO_PHASE3_DIRECTION_A`**（4/4 量化门槛通过），详见 [`docs/Phase2GoNoGoReport.md`](docs/Phase2GoNoGoReport.md) 与 [`openspec/ROADMAP.md`](openspec/ROADMAP.md)。

---

## 仓库目录结构

| 路径 | 职责与定位 | 对应文档 |
| --- | --- | --- |
| `compiler/` | SymCC LLVM IR 符号化 Pass 与 `symcc` / `sym++` 包装脚本 | [`docs/upstream/SymCC-README.md`](docs/upstream/SymCC-README.md) |
| `runtime/` | `symcc-rt` 子模块（多线程安全、选择性符号化、QSYM/Simple 后端） | [`docs/Configuration.txt`](docs/Configuration.txt) |
| `dnslab_core/` | 纯 C++17 核心库与 `dnslabctl` CLI（42 个子命令、原生 replay、缓存分析、审计） | [`dnslab_core/README.md`](dnslab_core/README.md) |
| `gen_input/` | `DST1` / DNS 语法感知语料生成器与 AFL++ 自定义变异器 `libafl_dst1_mutator.so` | [`gen_input/README_ZH.md`](gen_input/README_ZH.md) / [`gen_input/README.md`](gen_input/README.md) |
| `util/symcc_fuzzing_cpp/` | C++ `symcc_fuzzing_helper`（库路径隔离、前沿队列调度、覆盖率合并） | [`util/symcc_fuzzing_cpp/README.md`](util/symcc_fuzzing_cpp/README.md) |
| `patch/` | 按用途与解析器分层的受管补丁（`patch/fuzz/bind9`、`patch/cache/{bind9,unbound}`） | [`patch/PATCH_LAYOUT.md`](patch/PATCH_LAYOUT.md) |
| `named_experiment/` | BIND9 producer 编排脚本（`run_named_afl_symcc.sh`）与 `poison-stateful` profile | [`named_experiment/StatefulDNSExperiment.md`](named_experiment/StatefulDNSExperiment.md) |
| `unbound_experiment/` | `dnslabctl` 薄兼容转发外壳与 Unbound 模板 | [`unbound_experiment/README.md`](unbound_experiment/README.md) |
| `experiments/` | 6 解析器版本锁定（`resolvers.lock.json`）、消融矩阵配置（`matrices/*.json`）与运行产物 | [`experiments/README.md`](experiments/README.md) |
| `scripts/` | 批量多解析器 replay / 消融矩阵 / 长时实验套件驱动脚本 | [`experiments/README.md`](experiments/README.md) |
| `test/` | Shell 回归套件、BIND9 七阶段符号闭环测试与缓存语义 fixture | [`docs/Testing.md`](docs/Testing.md) |
| `docs/` | 仓库架构、证据契约、测试指南、阶段裁决报告、上游参考与历史归档 | [`docs/README.md`](docs/README.md) |
| `openspec/` | OpenSpec 规范驱动项目管理（路线图、11 份活体规范、归档变更历史） | [`openspec/ROADMAP.md`](openspec/ROADMAP.md) |

---

## 快速开始

### 1. 环境依赖（Ubuntu 24.04+）

- **核心 C++ / 差分工具链**：`xmake`、C++17 编译器（`clang`/`g++`）、`nlohmann-json3-dev`、`libssl-dev`、`libcli11-dev`、`uuid-dev`、`jq`
- **SymCC 符号执行与 Fuzzing 依赖**：`llvm` / `clang` 开发包（如 LLVM 21）、`libz3-dev`、`afl++`（`afl-clang-fast`、`afl-fuzz`、`afl-showmap`）
- **BIND9 源码构建依赖**（运行真实 producer/replay 时需要）：`libuv1-dev`、`liburcu-dev`、`libcap-dev`、`pkg-config`、`autoconf`、`automake`、`libtool`

拉取子模块：

```bash
git submodule update --init --recursive
```

### 2. 使用 `xmake` 构建核心组件

```bash
# 配置构建（自动探测系统 LLVM；可通过 --backend=qsym|simple 切换运行时后端）
xmake f -c -m release --backend=qsym -y

# 构建 SymCC 编译器 Pass 与运行时
xmake build SymCC SymCCRuntime_shared SymCCRuntime_static

# 构建 DNS 差分工具链、生成器、AFL 变异器与 SymCC helper
xmake build dnslabctl gen_input afl_dst1_mutator symcc_fuzzing_helper
```

产物位于 `build/linux/x86_64/release/`（包含 `symcc`、`sym++`、`libsymcc.so`、`libsymcc-rt.so`、`dnslabctl`、`gen_input`、`libafl_dst1_mutator.so`、`symcc_fuzzing_helper`）。

### 3. 运行核心回归验证

```bash
# 编译并运行全部 17 个 dnslab_core C++ 单元测试
xmake build -g tests
bash -c 'for t in $(xmake show -l targets | tr " " "\n" | grep -E "^(dnslab_core_.*_test|dnslabctl_batch_secondary_test)$"); do xmake run "$t"; done'

# 运行关键架构、补丁布局与运行时选择性符号化回归
bash test/test_resolver_cache_patch_layout.sh
bash test/test_named_patch_split.sh
bash test/test_runtime_thread_safety.sh
bash test/test_runtime_selective_symbolization.sh
bash test/test_publication_readiness_audit.sh
```

完整测试清单（含 CI 回归链、真实 `BIND9` 七阶段符号闭环与上游 `lit` 检查）见 [`docs/Testing.md`](docs/Testing.md)。

---

## 核心工作流一览

### A. BIND9 选择性 SymCC + AFL++ Producer

```bash
export FUZZ_PROFILE=poison-stateful
. named_experiment/profiles/poison-stateful.env

# 构建同步 BIND9 (AFL + SymCC) 并准备稳定 DST1 种子
named_experiment/run_named_afl_symcc.sh prepare

# 启用 DST1 响应选择性符号化与 500ms 求解超时启动实验
SYMCC_SELECTIVE_MODE=dst1_response_sections \
SYMCC_SOLVER_TIMEOUT_MS=500 \
named_experiment/run_named_afl_symcc.sh run 180
```

详细操作与环境变量见 [`named_experiment/StatefulDNSExperiment.md`](named_experiment/StatefulDNSExperiment.md)。

### B. 多解析器同步差分、消融矩阵与论文就绪审计

```bash
# 准备锁定版本源码并构建目标解析器
./build/linux/x86_64/release/dnslabctl prepare-subjects
./build/linux/x86_64/release/dnslabctl adapter-list

# 对单次 producer 运行执行正式闭环（follow-diff-window -> triage-report -> campaign-report）
./build/linux/x86_64/release/dnslabctl campaign-close --budget-sec 3600

# 执行消融矩阵并对矩阵产物执行论文就绪审计
./build/linux/x86_64/release/dnslabctl campaign-matrix \
  --matrix-file experiments/matrices/poison_stateful_longbudget_matrix.json \
  --budget-sec 3600 --repeat 5 --work-root experiments/matrix_runs/unbound

./build/linux/x86_64/release/dnslabctl publication-audit \
  --matrix-root experiments/matrix_runs/unbound \
  --minimum-runs 5 --minimum-case-studies 2
```

更多命令见 [`dnslab_core/README.md`](dnslab_core/README.md) 与 [`experiments/README.md`](experiments/README.md)。

---

## 文档与项目管理导航

- **文档总索引**：[`docs/README.md`](docs/README.md)
- **系统架构与数据流**：[`docs/Architecture.md`](docs/Architecture.md)
- **证据语义与审计契约（单一权威）**：[`docs/DNSPoisonEvidenceContract.md`](docs/DNSPoisonEvidenceContract.md)
- **构建、测试与 CI 指南**：[`docs/Testing.md`](docs/Testing.md)
- **阶段 2 Go/No-Go 门禁报告**：[`docs/Phase2GoNoGoReport.md`](docs/Phase2GoNoGoReport.md)（机读数据：[`docs/phase2_go_no_go.json`](docs/phase2_go_no_go.json)）
- **OpenSpec 项目路线图与规范**：[`openspec/ROADMAP.md`](openspec/ROADMAP.md)、[`openspec/specs/`](openspec/specs/)
- **上游 SymCC 原版说明**：[`docs/upstream/SymCC-README.md`](docs/upstream/SymCC-README.md)（许可证见 [`LICENSE`](LICENSE)）
