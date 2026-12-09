# BIND9 Stateful DNS 缓存投毒实验流程

本文档对应 `FUZZ_PROFILE=poison-stateful` 的 BIND9 producer 实验线（锁定基线 `BIND9 v9.20.22`），说明如何运行 **AFL++ Persistent Mode + `libafl_dst1_mutator.so` + 选择性 SymCC（`symcc_fuzzing_helper`）** 并接入纯 C++17 `dnslabctl` 的多解析器同步差分闭环。

> 完整 Selective DSE 使用手册与多目标等墙钟编排见 [`docs/SelectiveDSEUsageGuide.md`](../docs/SelectiveDSEUsageGuide.md)；架构总览见 [`docs/Architecture.md`](../docs/Architecture.md)，阶段 2 实证结果见 [`docs/Phase2GoNoGoReport.md`](../docs/Phase2GoNoGoReport.md)。

---

## 1. 设计与模块分工

- **统一输入模型（`DST1` transcript）**：每条输入封装 `client_query`、`upstream_response_seq` 与 `post_check_query`，供 AFL++、SymCC helper 与六解析器差分重放共用。
- **进程内无竞态注入（`patch/fuzz/bind9`）**：orchestrator 通过内存对象 `memory_response_override` 向 `udpresphook` 直传上游响应字节，消除多线程 `setenv`/`unsetenv` 未定义行为与 `/tmp` 写盘开销，并保障 SymCC 符号影子无损贯通至 `dns_rdata_fromwire` 与 `dns_db_addrdataset`。
- **真选择性符号化与超时治理（`runtime/`）**：通过 `SYMCC_SELECTIVE_MODE`（推荐 `dst1_response_sections` 或 `dst1_response_rdata`）仅符号化目标上游响应区间，结合 `SYMCC_SOLVER_TIMEOUT_MS`（推荐 `500`）阻断 `BIND9` `isc_halfsiphash24`/`isc_siphash24` 名称哈希分支的长尾停滞。
- **严格 Producer-Only 边界**：`named_experiment/run_named_afl_symcc.sh` 仅负责补丁同步、同步构建 `v9.20.22-{afl,symcc}`、种子生成/筛选、启动/监控/停止 producer，并记录 `producer_seed_provenance.json` 与 `producer_execution_manifest.json`；差分跟随、缓存分析、分诊聚类与正式闭环统一由 C++ `dnslabctl` 持有。

---

## 2. 一次性环境准备

在仓库根目录执行：

```bash
export FUZZ_PROFILE=poison-stateful
. named_experiment/profiles/poison-stateful.env
```

常用可覆盖环境变量（在 `source` 之前导出或命令前缀传入）：

| 环境变量 | 作用与说明 |
| --- | --- |
| `PATCH_VARIANT` | `fuzz`（producer 默认）或 `cache`（差分/dump-cache 显式指定；兼容旧值 `diff` -> `cache`） |
| `ENABLE_DST1_MUTATOR` / `DST1_MUTATOR_ONLY` | 启用 `build/linux/x86_64/release/libafl_dst1_mutator.so`（`poison-stateful` 默认开启） |
| `ENABLE_SYMCC` / `ENABLE_SECONDARY` | 控制是否启动 `symcc_fuzzing_helper` 与 AFL secondary 实例（消融实验开关） |
| `SYMCC_SELECTIVE_MODE` | 透传至 helper/SymCC：`dst1_response_sections`（阶段 2 实证推荐）、`dst1_response_rdata`、`dst1_response_full`、`all` 或 `full` |
| `SYMCC_SELECTIVE_RESPONSE_INDEX` | 可选 0-based 上游响应索引 CSV（限制符号化的响应序号） |
| `SYMCC_SYMBOLIC_RANGES` | 可选显式字节区间 CSV（如 `start:end`、`start-end`、`N` 或开放尾区间 `start:`） |
| `SYMCC_SOLVER_TIMEOUT_MS` | 可选单查询 Z3 求解超时毫秒数（`1..600000`，阶段 2 推荐 `500`） |
| `SYMCC_SELECTIVE_STATS_FILE` | 可选选择性符号化统计落盘路径（`_exit(0)` 安全刷新） |
| `PRODUCER_RANDOM_SEED` | 显式十进制随机种子（`0..9223372036854775807`；缺省自动生成并写入 manifest） |
| `AFL_TIMEOUT_MS` / `REPLY_TIMEOUT_MS` | AFL 单次执行超时与内部响应等待窗口 |
| `NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS` | AFL persistent 循环迭代次数（默认 `100000`） |
| `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE` | 设为 `1` 开启零开销门控逐跳 shadow 诊断探针（日常压测保持关闭） |
| `WORK_DIR` / `RESET_OUTPUT` | 运行产物目录（默认 `named_experiment/work`）与启动前是否重置 `afl_out`（默认 `1`） |

> **库路径隔离**：脚本自动通过 `SYMCC_TARGET_LD_LIBRARY_PATH` 向 `symcc_fuzzing_helper` 隔离注入 `v9.20.22-symcc` 的共享库目录，防止 `afl-showmap` 与 SymCC 目标发生跨构建库串链。

---

## 3. 标准执行流程

### 3.1 构建与种子准备

```bash
# 方式一：分步执行
named_experiment/run_named_afl_symcc.sh build
named_experiment/run_named_afl_symcc.sh gen-seeds
named_experiment/run_named_afl_symcc.sh filter-seeds

# 方式二：一键串行执行 build -> gen-seeds(按需) -> filter-seeds
named_experiment/run_named_afl_symcc.sh prepare
```

- `build`：同步 `patch/${PATCH_VARIANT}/bind9` 至 `experiments/subjects/bind9/v9.20.22-{afl,symcc}`，构建 `symcc_fuzzing_helper`、AFL 持久模式 `named` 与 SymCC `named`。
- `gen-seeds`：使用 `gen_input` 生成 `query_corpus`、`response_corpus`（`dns-poison-response --hybrid`）与 `transcript_corpus`（`dns-stateful-transcript`）。
- `filter-seeds`：筛选满足 `Transcript cases: 1`、`Oracle parse_ok: 1`、`Oracle resolver_fetch_started: 1`、`Oracle response_accepted: 1`、`Oracle second_query_hit: 1` 的稳定样本至 `stable_transcript_corpus`。

### 3.2 启动、观测与停止

```bash
# 限时运行（例如 180 秒，结束后自动输出状态并清理进程组）
SYMCC_SELECTIVE_MODE=dst1_response_sections \
SYMCC_SOLVER_TIMEOUT_MS=500 \
named_experiment/run_named_afl_symcc.sh run 180

# 或手动控制生命周期
SYMCC_SELECTIVE_MODE=dst1_response_sections \
SYMCC_SOLVER_TIMEOUT_MS=500 \
named_experiment/run_named_afl_symcc.sh start

named_experiment/run_named_afl_symcc.sh status
named_experiment/run_named_afl_symcc.sh stop
```

单样本干净实例 cache dump：

```bash
named_experiment/run_named_afl_symcc.sh dump-cache <dst1-sample> [输出文件]
```

---

## 4. 目录与关键产物说明（默认 `WORK_DIR=named_experiment/work`）

- `query_corpus/`、`response_corpus/`、`transcript_corpus/`、`stable_transcript_corpus/`：各阶段语料与最终 AFL 输入种子目录
- `afl_out/`：AFL++ `master/queue`、可选 `secondary/queue` 与 `symcc` helper 输出队列
- `logs/`：AFL master/secondary 与 `symcc_fuzzing_helper` 日志
- `producer_seed_provenance.json`：种子来源、cold-start 与 `sha256-relative-path-size-content-v2` 快照摘要
- `producer_execution_manifest.json`：`execution_mode=independent_producer_generation`、组件 PID、命令摘要与 `PRODUCER_RANDOM_SEED`

---

## 5. 正式差分闭环口径（Frozen）

实验队列进入多解析器差分评估与论文统计时，**唯一正式闭环入口**为 C++ `dnslabctl campaign-close`：

```bash
# C++ dnslabctl 入口（持有严格 deadline）
./build/linux/x86_64/release/dnslabctl campaign-close --budget-sec 3600
```

- **deadline owner**：固定在 C++ `dnslabctl campaign-close`，不由外层 shell `timeout` 接管。
- **闭环成功口径**：`follow-diff-window -> triage-report -> campaign-report` 三阶段全部成功，进程退出码为 `0`，且 `WORK_DIR/campaign_close.summary.json` 显示 `status=success`。
- **BIND9 Replay 隔离**：differential 重放实例必须使用独立运行目录与非竞争端口，严禁与运行中的 producer 共享 `WORK_DIR` 或 `55300/55301` 端口。
- **Oracle 代理边界**：`Oracle response_accepted`、`Oracle second_query_hit`、`Oracle cache_entry_created` 属于外部代理信号，不能单独等价为“恶意缓存条目或漏洞已证实”；跨端语义差异须以 `dnslabctl` 的共同正 RR 缓存投影与 `publication-audit` 为准（见 [`docs/DNSPoisonEvidenceContract.md`](../docs/DNSPoisonEvidenceContract.md)）。

---

## 6. 常用消融开关示例

```bash
# 关闭 SymCC（对应规范变体 afl_only，仍保留 DST1 mutator）
ENABLE_SYMCC=0 named_experiment/run_named_afl_symcc.sh run 180

# 关闭 DST1 mutator（对应规范变体 no_mutator）
ENABLE_DST1_MUTATOR=0 named_experiment/run_named_afl_symcc.sh run 180
```

更多多目标等墙钟实验与服务器 24h 编排见 [`experiments/README.md`](../experiments/README.md) 与 [`docs/SelectiveDSEUsageGuide.md`](../docs/SelectiveDSEUsageGuide.md)。
