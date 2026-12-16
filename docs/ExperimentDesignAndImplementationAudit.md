# 实验设计与实现核查

本记录汇总已完成实验支持的后续优化方向，并核对实验脚本、统计汇总和 Producer 实现中可能影响结果的代码问题。结论区分已从源码或落盘产物确认的问题、尚未通过消融验证的设计选择，以及仍需复测的数据差异。

## 核查范围

- RQ1 Release：`exp-rq1-rq2-6h-20261213` 中的超时扫描与粒度比较。
- RQ2 Release：BIND9 和 Unbound 各 5 个实验臂，6 小时、3 次重复，共 30 轮。
- RQ3 Release：`exp-rq3-partial-3h-20261214` 中 c-ares 的 12/12 轮和 libpcap 的 9/12 轮，3 小时、3 次重复。
- 当前 ARM64 RQ3 运行保存在 `experiments/results/rq3_arm64/`，硬件、编译目标和执行环境与上述 x86_64 Release 不同，未纳入数值比较。
- 证据包括 Release 原始包、机器可读汇总、`scripts/`、`util/symcc_fuzzing_cpp/src/`、`dnslab_core/src/` 和测试脚本。

Release 附件已通过各自 `SHA256SUMS.txt` 校验。RQ2 的 Solver 时间异常另外用原始 `symcc_sync/stats` 和对应 `run_result.json` 核对。

## 已确认、会影响实验解释或重跑结果的问题

| 优先级 | 问题 | 代码或产物证据 | 对实验的影响 | 建议修复 |
|---|---|---|---|---|
| P0 | RQ2 的 `solver_time_sec` 在 `run_result.json` 中恒为 0 | [`run_equal_wall_benchmark.sh`](../scripts/run_equal_wall_benchmark.sh) 从 `helper.log` 搜索 `"solving_time"`。但 [`symcc.cpp`](../util/symcc_fuzzing_cpp/src/symcc.cpp) 在子进程内解析求解耗时，helper 将累计值写入 `symcc_sync/stats`。BIND9 Selective r1 的原始 stats 记录了累计求解时间 `1,294,041 ms`，同一轮 `run_result.json` 却记录 `0.000 s`。 | 论文表和 RQ2 汇总无法比较 Full/Selective 的实际求解耗时，任何依赖该字段的效率结论均不成立。 | 让 helper 在退出前原子写入独立机器可读结果，包含尝试数、成功数、失败数、超时数、求解 CPU/墙钟时间和产出数。runner 从该文件读取并校验，缺失时写 `null` 或将轮次标记为数据不完整，不能回填 0。 |
| P0 | `--reuse-completed` 只检查 `run_result.json` 是否存在 | [`run_server_24h_campaigns.sh`](../scripts/run_server_24h_campaigns.sh) 没有比对该文件中的 wall time、seed、solver timeout、binary/seed hash、运行器参数或 Git commit。RQ1 的 `--reuse-completed` 只检查对应 summary 文件是否存在。 | 更改预算、代码或目标版本后，旧轮次仍可能被当作新配置的完成结果，导致不同实验条件进入同一汇总。 | 为每轮生成规范化配置清单和配置 SHA-256。恢复时逐项核对配置、二进制、种子、脚本和主仓库/子模块 commit。任何字段不符都重新运行或移至独立 campaign 目录。 |
| P1 | 运行期间的覆盖采样开销不计入 `total_cpu_sec` | [`run_equal_wall_benchmark.sh`](../scripts/run_equal_wall_benchmark.sh) 用 `/usr/bin/time` 计量 AFL 与 helper 两个 worker。每次时间序列采样时，campaign 父脚本另行复制语料并运行三次 `afl-showmap`，该进程不在 `master.time` 或 `worker2.time` 的计量范围内。 | 有采样的轮次会额外消耗 CPU 并与 fuzzing 抢资源，报告的 CPU 秒低估实验总消耗。采样间隔和语料大小还会令不同 arm 的干扰程度不同。 | 将采样进程纳入同一 CPU 配额和 CPU 计量，或在独立同配置复现实验中测量采样开销。汇总同时报告 worker CPU、采样 CPU、总 CPU。 |
| P1 | “2 核同墙钟”由运行两个 worker 实现，没有代码层 CPU 配额或亲和性约束 | [`run_equal_wall_benchmark.sh`](../scripts/run_equal_wall_benchmark.sh) 启动两个 worker，但没有设置 `taskset`、cpuset 或 cgroup `cpu.max`。`--parallel-slots` 只控制同时启动的轮次数量。 | 这提供了相近的并行 worker 数和墙钟时间，不保证每轮获得完全相同的 CPU 时间。BIND9 自身线程、host 争用及并发 slot 都可能改变实际算力。 | 用 cgroup v2 为每个 arm 固定 CPU quota，并记录 throttled time、CPU pressure、CPU 秒和主机负载。采样工作计入同一配额。资源不足时串行排队，不通过超额并发“填满”矩阵。 |
| P1 | 同一 repeat 的随机种子跨 arm 复用，但汇总使用独立样本 Mann–Whitney 检验 | [`run_server_24h_campaigns.sh`](../scripts/run_server_24h_campaigns.sh) 对每个 repeat 固定 `seed = 1337 + repeat × 101`，所有 arm 都使用相同 repeat seed。统计引擎 [`aggregation.cpp`](../dnslab_core/src/aggregation.cpp) 按两组独立样本调用 Mann–Whitney U。 | 实验设计实际形成按 seed 配对/分块的结果，当前检验没有利用配对关系。每组 n=3 时，两侧精确检验的最小 p 值为 0.1，因此当前样本量不可能达到 0.05 显著性阈值。 | 保留共同 seed 作为配对区组，采用配对随机化检验或相应的配对方法，并报告每个 seed 的 arm 间差值。增加重复数，预先指定主比较和多重比较处理。不能把边集合相交去噪次数当作独立 fuzzing 重复。 |
| P1 | RQ1 超时扫描是每个设置各跑 5 个不同种子类各一次，不是每设置的独立重复 | [`run_rq1_solver_timeout_sensitivity.sh`](../scripts/run_rq1_solver_timeout_sensitivity.sh) 对五个 seed class 各运行一次。随机种子固定为 11，timeout 依 `{100,250,500,1000,10000}` 升序执行。 | timeout 效果与 seed class 和执行先后顺序混合，无法估计同一 seed 上的随机波动。五类 seed 不代表一个 timeout 设置下有 5 次同分布独立重复。 | 以 seed class × 随机种子为区组，每个区组运行全部 timeout。区组内随机化设置顺序，保留逐轮原始结果，按配对差值分析。 |
| P1 | ARM64 LLVM 21 存在未被 QSYM 符号化的 IR | 本次 ARM64 构建在 c-ares、zlib、libpng 中报告 `freeze` 及 `umin/umax/smin/smax` 等 LLVM IR 被具体化。原始 SymCC 运行方式允许具体执行继续，实验冒烟检查不测量输入相关表达式是否在这些指令处断链。 | 覆盖仍是实际执行结果，但这些路径的符号探索能力可能不足。该现象不阻止按原始 SymCC fallback 方式运行，结果应注明检查状态。 | 保留 strict IR 作为独立诊断与编译器回归测试。只有运行时证据表明不支持的操作位于核心 fuzz 路径并影响研究结论时，再实现针对性符号语义。 |

## 功能已经实现，但其效果没有被单独验证

| 功能 | 核查结果 | 下一步实验 |
|---|---|---|
| `--fast-afl-bitmap` | 有实现并由等墙钟脚本启用。 | 对照队列逐文件 `afl-showmap` 同步和 live `fuzz_bitmap` 同步，测量同步延迟、helper CPU 和漏检候选。 |
| `--batch-filter-outputs` | 有批量去重、`afl-showmap -C` 和分治筛选实现，并在 Full/Selective 两臂都启用。 | 检查批次合并逻辑后做候选回放等价性测试，再通过单因素或析因消融量化其对 CPU、候选漏检和新增边的作用。 |
| `--edge-only-filter` | 有实现，过滤 hitcount-only 变化，只保留新边候选。最终主要覆盖指标也是边集合。 | 与保留 AFL hitcount novelty 的配置对照，检查新边收益之外是否减少了可继续变异的高频或状态演化输入。 |
| `--expand-symcc-queue --max-expand-depth` | 有实现并启用。BIND9 Selective r1 的 helper stats 记录了 262 次 expansion。 | 当前 Full 与 Selective 都启用，无法归因。至少对 Full/Selective 各跑“关闭/开启 expansion”，报告深度分布、每层候选到达率、求解时间和新增边。 |
| `--foreign-sync-only` 与 AFL `-F` | 有实时导入测试和 Release 原始证据。 | 保留现有 SHA-256 闭环审计，并把候选从生成、验证、staging、导入到实际执行/新增覆盖的阶段指标纳入每轮 JSON。 |

这些功能具备代码和基本集成测试，不应描述为“未实现”。问题在于正式 RQ2/RQ3 同时打开多项 Producer 优化，缺少析因对照，故不能把 Release 中的整体变化归因于 Selective 策略或某个 helper 参数。现有 `test_symcc_foreign_sync_only.sh` 主要验证隔离队列与实时导入，没有证明四个性能选项的实验效果。

## 已完成实验支持的优化方向

### 改进符号区域选择

BIND9 的 `response_sections` 机制实验优于全输入与 RDATA-only 两端，说明只减少符号字节不是充分目标。下一轮在 BIND9 和已补齐的 libpcap 上做字段级消融，按字段/区域逐项开放符号化，报告：

- 符号字节与约束数。
- 有效候选和候选到达目标解析阶段的比例。
- 每 CPU 分钟新增稳定边。
- 选择性方案相对 AFL/CmpLog 并集的独有边及源码分支位置。

c-ares Release 三轮覆盖与 AFL++ 基本相当且 Selective 没有独有边，可作为低收益对照。zlib 保留为负向边界，检验系统能否识别“符号执行不值得投入”的目标。

### 采用候选价值感知调度

现有 helper 主要以候选是否有新边决定是否进入 staging。建议收集候选的生成代价、有效性、分支深度、输入类别、导入延迟和实际执行结果，再比较基于这些信号的排序策略。首先用离线回放判断排序是否能在相同候选与相同 CPU 下提高单位预算覆盖，随后才部署在线调度，避免把调度和候选生成变化混在一起。

BIND9 运行应额外按语义阶段分桶，例如 query 是否保真、响应是否被接受、cache 是否创建。只有 AFL++ 未覆盖的分支或可复现语义状态变化才计入深层能力分析。

### 重新设计超时扫描

Release RQ1 扫描中 250 ms 得到 926 条新增边，墙钟平均 7.8 秒。10,000 ms 出现 93.03 秒最大单种子耗时，覆盖 914 条边。论文目录中的另一份 RQ1 表来自后续重测，数字不同，故先保留两套数据并完成来源核验，再进行配对多随机种子复测。不要把旧表和 Release 表拼接。

之后可比较静态 250/500/1,000 ms 与按种子进展分配的自适应预算。自适应策略要和静态策略使用相同 CPU 总预算，并报告预算转移到哪些输入、超时查询数和新增覆盖。

### 补齐基准和缺陷结果

先补完 libpcap Selective 组，再完成 libpng、zlib 的全臂重复。覆盖率之外加入可复现的已知缺陷或 ground-truth 缺陷触发结果，至少报告 bug 到达率、触发延迟和各臂独有触发案例。这样才能判断独有边是否提升缺陷检测能力。

## 推荐的实现顺序

1. 修复 solver time 落盘和 run manifest 校验，恢复时拒绝配置不匹配的 run。
2. 修复资源计量，将采样器纳入 CPU 配额和用量记录。
3. 将重复设计明确为配对区组，加入多随机种子和运行顺序随机化，增加重复数。
4. 完成 helper 四项性能开关的消融，优先做 Full/Selective × 优化流水线开关的 2×2 实验，再拆分单个开关。
5. 将 unsupported IR 检查作为诊断报告，并先确认相关操作是否位于 ARM64 fuzz 输入的实际执行路径。
6. 完成 RQ3 后再根据低收益目标、源码独有边和缺陷触发证据调整区域策略或调度算法。

## 本轮代码实现状态

2026-12-14 已在 `paper/selective-dse` 上实现并验证以下实验完整性修复。Release 原始结果没有回写或重新解释，修复后的实验需要生成新的 run。

- SymCC helper 现在原子写出累计机器可读指标。runner 从 helper 指标读取求解时间、solver query 数和候选生成/暂存计数，缺失或包含中断执行时将完整求解耗时输出为 `null` 并标注 `incomplete`。收到停止信号时，正在运行的子进程组会被终止，并单独计作 interrupted execution。当前 QSYM `[STAT] SMT` 日志不包含 SAT/UNSAT/timeout 结果，因此对应结果计数保留为 `null` 并标注 `not_emitted_by_qsym_backend`。
- 等墙钟轮次新增配置指纹、二进制和种子摘要、随机种子、CPU 集合、Producer profile 和严格 IR 证明摘要。恢复逻辑只复用清单与结果指纹都匹配的轮次，旧轮次隔离保存。
- RQ1 的 timeout 与 seed class 顺序采用由 seed 派生的可复现随机排序，并写入扫描结果和复用指纹。
- AFL worker 和 `afl-showmap` 评分进程固定到每个 slot 分配的 CPU 集合。结果分别记录 worker、时间序列采样、最终评分和总 CPU 秒。
- `dnslabctl` 保留 Mann–Whitney 输出，并追加按 repeat/seed 匹配的区组差值与双侧 sign-flip 随机化检验。
- Full/Selective SymCC 新增 legacy/optimized Producer profile，campaign 支持共享 seed 的 2×2 Producer 消融。
- SymCC pass 传播 `freeze`、signed/unsigned min/max 与 LLVM 三路比较 intrinsic 的符号表达式。严格 IR 模式保留为独立诊断与编译器回归测试。常规 benchmark build 沿用具体 fallback，smoke 和 run manifest 将未执行的严格检查记录为 `not_run`，不再填入零 unsupported IR。
- libpng 使用锁定的 read-only fixed-point fuzz profile，保留 PNG read API、fixed-point 支持与 pHYs chunk 解析，关闭写入、浮点 arithmetic/API 和 inch-conversion convenience API。该 profile 避免将 QSYM 后端不支持的浮点运算混入解码目标，三个实验臂使用同一配置，并由生成的 `pnglibconf.h` 校验。
- 当前 ARM64/LLVM 21 环境下，strict IR 检查会因 Unbound 的 `sldns_str2wire_loc_buf` 浮点运算拒绝构建。该检查不再作为常规 benchmark build 或 campaign 的前置条件。常规构建沿用 SymCC 的具体 fallback，并在 smoke 报告中记录 strict IR 检查为 `not_run`。Unbound 保持在 RQ2 默认目标中，浮点符号支持仅在确认该路径对当前 fuzz 输入和研究结论重要后再评估。
- 本轮尝试关闭 strict IR 后，Unbound 构建越过 strict 检查，但 Clang 21 AArch64 在带 SymCC pass 的 `-O1` / `-O2` 编译中于 LLVM `InstCombinePass` 崩溃，位置为 `services/mesh.c` 的 `mesh_send_reply`。同一文件由普通 Clang `-O2` 编译成功，SymCC pass 在 `-O0` 下编译成功。这个编译器/优化流水线问题仍会阻止当前 ARM64 Unbound 二进制生成，需与 strict IR 门禁分开追踪。

strict IR 测试继续用于编译器诊断与回归。常规正式构建不启用该门禁，smoke 和 campaign 仍校验二进制摘要、种子、符号化字节、候选回流与覆盖结果。后续正式长跑使用新 campaign 目录，以免与旧指纹混合。旧 Release 结果继续按原始 SymCC fallback 配置解释。

## 证据位置

- Release `exp-rq1-rq2-6h-20261213`：`rq1_results.tar.gz`、`rq2_summary_and_metrics.tar.gz`、`rq2_bind9_raw.tar.zst`、`rq2_unbound_raw.tar.zst` 和 `rq2_bind9_pre_opt_ablation_raw.tar.zst`。
- Release `exp-rq3-partial-3h-20261214`：`rq3_partial_metrics_and_logs.tar.gz`、`rq3_c-ares_raw.tar.zst` 和 `rq3_libpcap_completed_raw.tar.zst`。
- 仓库内 RQ1 后续重测表：[`selective-dse-paper/data/rq1_timeout.tsv`](../selective-dse-paper/data/rq1_timeout.tsv)。
- 阶段 2 原始证据和历史指标：[`Phase2GoNoGoReport.md`](Phase2GoNoGoReport.md) 与 [`phase2_go_no_go.json`](phase2_go_no_go.json)。
- 当前 ARM64 campaign：`experiments/results/rq3_arm64/`，属于本地忽略产物，完成后应独立归档并注明 ARM64/LLVM 21 环境。

Release 原始包已校验其 `SHA256SUMS.txt`。临时解包副本位于 `/tmp/symcc_release_data/` 和 `/tmp/symcc_release_analysis/`，不属于仓库交付物。
