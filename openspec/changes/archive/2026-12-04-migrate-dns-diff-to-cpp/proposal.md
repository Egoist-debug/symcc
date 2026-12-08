# Proposal

## Why

当前 `/home/egoist/dev/symcc` 同时维护两套平行的 DNS 差分测试与实验分析实现：`dnslab_core`（约 12.8k 行 C++17）与 `tools/dns_diff` 及外围 replay harness（约 15.6k 行 Python 源码与约 2k 行 Python 单测）。双轨并存造成了严重的代码重复（例如 `follow_diff.cpp` 与 `reporting.cpp` 各自内嵌 JSON 解析器、Python/C++ 双后端需要长期对齐）、C++ 适配器在运行时反复拉起 Python 子进程带来额外开销，同时遗留了尚未闭合的第二批迁移缺陷（`no_cache_delta` 与 `full_stack` 生成等价性未并表、`publication-audit` 的 seed 数值与数字字符串校验边界、`resolver_matrix_aggregate` TSV 表头筛选新增分组列等）。在推进符号执行闭环（第 2 步）与方向 A 论文冲刺（第 3 步）之前，必须先消除仓库内项目 Python 代码，收敛为以 `dnslab_core` / `dnslabctl` 为单一真源的纯 C++ 基础设施。

## What Changes

- **原生 C++ 解析器重放 Harness**：在 `dnslab_core` 中用 C++17 + POSIX Socket 原生实现 `dnsmasq`、`smartdns`、`maradns`（Deadwood，含 `LD_PRELOAD` 沙箱 shim）与 `knot-resolver` 的重放与缓存观测驱动，直接替换 `concrete_adapters.cpp` 对 Python `*_replay_harness.py` 的子进程调用。
- **公共 JSON 解析与 `dnslabctl` 命令补全**：抽取共享 `dnslab::json::parse` 移除 `follow_diff.cpp` 与 `reporting.cpp` 中的重复解析器；修正 `reporting.cpp` 中仍指向 `python3 -m tools.dns_diff.cli` 的复算命令；在 `dnslabctl` 中补全 `follow-diff`、`triage [--rewrite]`、`triage-report`、`parse-cache`、`replay-diff-cache`、`dump-cache`、`fetch`、`input-model-eval`、`campaign-aggregate`、`campaign-matrix`、`resolver-matrix-aggregate`、`rq3-snapshot`、`resolver-capability-report`，以及供 shell 生产脚本调用的辅助子命令（`queue-snapshot-digest`、`producer-manifest`、`frontier-sync`）。
- **精简版 C++ `publication-audit` 与三变体规范化**：在 C++ 实现 `dnslabctl publication-audit`，收口核心科学严谨性检查：规范 3 变体生成契约（`full_stack`、`afl_only`、`no_mutator`，将历史 `no_cache_delta` 仅保留为旧批次兼容非独立生成标签）、独立轮次门槛（`>= 5`）、`execution_mode` 区分（`independent_producer_generation` 与 `shared_queue_replay`）、严格 `PRODUCER_RANDOM_SEED` ASCII 十进制范围（`0..9223372036854775807`）与前导零等价去重（`"0007" == 7`）、`v2` 队列摘要（排除 `*.meta.json`）、产物 SHA-256 与字节数校验、严格数值类型统计复算（拒绝布尔与数字字符串）、run 可比性及单评审人 case study 裁决（拒绝占位评审人并跨 run 去重）。
- **迁移矩阵配置并消除生产脚本 / CI 中的 Python 依赖**：将 `tools/dns_diff/config/*.json` 迁移至 `experiments/matrices/*.json` 并统一更新为 3 个规范生成变体；把 `named_experiment/run_named_afl_symcc.sh`、`unbound_experiment/run_unbound_afl_symcc.sh`、`scripts/*.sh`、`scripts/lib/real_experiment_paths.sh` 与 `.github/workflows/dns_diff_regressions.yml` 中的全部内联 `python3` 与 CLI 调用替换为 `dnslabctl`。
- **测试体系迁移至 C++ 与 `jq`**：将全部 12 份 `test/*.py` 单元测试改写并集成到 `dnslab_core/test/` 与 `dnslab_core/xmake.lua`；将保留的 `test/*.sh` 脚本从 `python3` 断言迁移至 `dnslabctl` 与 `jq`，删除仅服务 Python 或双后端对比的废弃测试。
- **BREAKING（内部工具链与文件移除）**：删除 `tools/dns_diff/`（全部 25 个 `.py` 文件）、`tools/dns_replay_support.py`、`tools/{dnsmasq,smartdns,maradns,knot_resolver}_replay_harness.py`、`test/*.py`（12 个文件），以及用于 Python/C++ 双后端对照的命令与开关（`resolver-backend-matrix-compare`、`DNS_DIFF_REPLAY_BACKEND`、`DNS_DIFF_CLI_BACKEND`）。仅保留根 `xmake.lua` 中针对上游 SymCC `lit` 工具链测试的外部工具回退引用及上游 `runtime/` 子模块内的第三方脚本。

### Out of Scope（留待后续 OpenSpec 阶段）

- `runtime/` 中的 DST1 偏移区间选择性符号化改造（属于第 2 步 OpenSpec 变更）。
- 真实 `BIND9`（`named`）上的端到端 RDATA shadow 传播与分支求解验证（属于第 2 步 Go/No-Go 验证）。
- 将在线 `follow-diff` 循环实时接入 `run_named_afl_symcc.sh` 以形成持续差分前沿回流（属于第 3 步方向 A 冲刺）。
- 多轮长期 fuzzing 与论文主表正式实验运行及第三方基线（ResolverFuzz / ResolFuzz）同环境复跑（属于第 3 或第 4 步）。

## Capabilities

### New Capabilities
- `native-resolver-replay-harnesses`: 在 `dnslab_core` 内通过原生 C++17 与 POSIX 网络/进程接口实现 DNS 报文校验、可控上游交互及 `dnsmasq`、`smartdns`、`maradns`（Deadwood）、`knot-resolver` 的无 Python 同步重放与缓存状态观测。
- `cpp-dnslabctl-experiment-pipeline`: 由 `dnslabctl` 统一提供完整的 DNS 差分实验执行、队列追踪、triage、统计置信区间、多矩阵聚合、输入模型评估、快照导出及 shell 辅助子命令能力，消除多语言契约分叉。
- `cpp-publication-audit`: 在 `dnslabctl` 中提供单真源的实验审计门禁，强制执行三变体规范契约、`execution_mode` 隔离、严格 `PRODUCER_RANDOM_SEED` 数值归一化、v2 队列摘要、SHA-256 完整性及单评审人 case study 裁决规则。
- `python-removal-and-script-migration`: 清理仓库自有 Python 源码与单测，清除生产编排脚本、CI 工作流与 shell 回归中的 `python3` 依赖，完成矩阵配置迁移并收敛测试体系至 C++ 测试目标与 `jq`。

### Modified Capabilities
- （无：当前 `openspec/specs/` 为空，所有能力均为本次新增规范）

## Impact

- **C++ 核心与构建**：`/home/egoist/dev/symcc/dnslab_core/{include,src,test,xmake.lua}`、`/home/egoist/dev/symcc/xmake.lua`
- **待移除 Python 与旧配置**：`/home/egoist/dev/symcc/tools/dns_diff/`、`/home/egoist/dev/symcc/tools/*replay*.py`、`/home/egoist/dev/symcc/test/*.py`
- **新配置与实验脚本**：`/home/egoist/dev/symcc/experiments/matrices/*.json`、`/home/egoist/dev/symcc/experiments/README.md`、`/home/egoist/dev/symcc/named_experiment/run_named_afl_symcc.sh`、`/home/egoist/dev/symcc/unbound_experiment/run_unbound_afl_symcc.sh`、`/home/egoist/dev/symcc/scripts/*.sh`
- **CI 与回归**：`/home/egoist/dev/symcc/.github/workflows/dns_diff_regressions.yml`、`/home/egoist/dev/symcc/test/*.sh`
- **外部工具要求**：开发与测试环境依赖 `xmake`、C++17 编译器（`clang++` / `g++`）、`cc`（用于按需编译 Deadwood `LD_PRELOAD` 沙箱 shim）以及 `jq`（用于 shell 集成测试 JSON 断言）。
