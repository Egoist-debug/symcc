# Tasks

## 1. 前置门禁 A：混合/选择性符号执行文献补读（论文 §2，Table 1）

- [x] 1.1 系统整理 6 篇混合/选择性动态符号执行核心代表作（`SymCC` [USENIX Sec'20]、`QSYM` [USENIX Sec'18]、`SymQEMU` [NDSS'21]、`Fuzzolic` [ISSTA'21]、`Driller` [NDSS'16]、`Pangolin` [IEEE S&P'20]）以及 DNS 领域基线（`ResolverFuzz` [USENIX Sec'24]、`ResolFuzz` [ESORICS'23]、`BGF-DR` [*C&S*'26]）的技术假设与局限，沉淀为 `docs/SelectiveDSELiteratureNotes.md` 并冻结论文 Table 1 四维特性对比表（`源码覆盖反馈`、`路径约束求解`、`结构保真选择性符号化`、`进程内无 socket 注入`）；验证所有条目均含可核验发表出处与机制对照依据。

## 2. 运行时开放尾区间 `start:` 与 Producer 隔离 / `-F` 同步加固

- [x] 2.1 在 `runtime/src/Config.cpp` 与 `runtime/src/SelectiveInput.cpp` 中扩展 `SYMCC_SYMBOLIC_RANGES` 支持开放尾区间 `start:`（`[start, EOF)`，按实际已读字节长度安全截断且无整数溢出），对空左端（如 `:12`、`:`）与非法语法维持 fail-closed 报错；补充正向与负向回归用例至 `test/test_runtime_selective_symbolization.sh`，验证重新编译 `libsymcc-rt.so` 后 `bash test/test_runtime_selective_symbolization.sh` 与 `bash test/test_runtime_thread_safety.sh` 全部通过。
- [x] 2.2 参数化 `named_experiment/runtime/named.conf`（`__LISTEN_PORT__`/`__FORWARD_PORT__`），在 `named_experiment/run_named_afl_symcc.sh` 中为 AFL master、AFL secondary 与 SymCC helper 渲染独立端口配置；解耦 `SYMCC_REPLY_TIMEOUT_MS`（默认 `5000`）与 `REPLY_TIMEOUT_MS`（`80`），在 `named_experiment/profiles/poison-stateful.env` 默认配置 `SYMCC_SELECTIVE_MODE=dst1_response_sections` 与 `SYMCC_SOLVER_TIMEOUT_MS=500`，并支持 `SYMCC_SELECTIVE_MODE=full` 显式对照开关；新增 `test/test_named_worker_port_isolation.sh` 并验证其与 `bash test/test_named_producer_execution.sh` 通过。
- [x] 2.3 在 `util/symcc_fuzzing_cpp` 新增 `--foreign-sync-only`（仅写 `<helper_run_root>/<helper_run_name>/queue`，未传参保持向后兼容），在 `run_named_afl_symcc.sh` 中启用 `afl-fuzz -M master -F <helper_symcc_queue>`、`AFL_SYNC_TIME=1`、`AFL_FINAL_SYNC=1` 以及 2 核同墙钟子进程树 CPU 计量（写入 `producer_execution_manifest.json`）；验证 `xmake b symcc_fuzzing_helper`、新增 `test/test_symcc_foreign_sync_only.sh` 及既有 `test/test_symcc_real_feedback.sh`、`test/test_symcc_afl_coverage_baseline.sh` 全绿。
- [x] 2.4 在等墙钟 runner 中加入 `legacy` / `optimized` Producer profile，分别控制 fast bitmap、batch filtering、edge-only filtering 与 SymCC queue expansion；增加 RQ2/RQ3 `--include-producer-ablation` 选项，将 Full/Selective × profile 四组按相同 target/repeat/seed/预算配对执行，并以脚本回归验证四个开关和 run manifest 一致。

## 3. `dnslab_core` 非参数统计与时间序列导出

- [x] 3.1 在 `dnslab_core/src/statistics.cpp` 实现两样本双侧 Mann-Whitney U *p*-value（小样本无并列精确 DP + 并列/大样本连续性校正正态近似）与 Vargha-Delaney $\hat{A}_{12}$ 效应量（`n < 3` 或缺失值严格输出 `null`/`NA`），输出至 `statistical_tests.json` 与 `delta_vs_baseline.tsv`，并在 `dnslab_core/test/` 增加对标黄金统计向量的 C++ 单元测试；运行 `xmake b dnslabctl` 与 `xmake test` 验证全部 C++ 单测通过。
- [x] 3.2 在 `dnslab_core` 汇总管线中新增周期去噪覆盖采样导出 `timeseries.tsv` 及 2 核同墙钟多目标汇总表（保持既有 3 变体与 `publication-audit` 向后兼容）；验证 `dnslab_core_input_model_and_matrix_test` 与 `bash test/test_publication_readiness_audit.sh` 通过，且模拟多轮数据生成的 `timeseries.tsv` 时间戳单调递增、统计字段合法。
- [x] 3.3 为 SymCC helper 原子写出机器可读累计指标，runner 正确记录 solver query 数、solver time 和候选生成/暂存计数；缺失指标使用 `null` 并标记 incomplete，QSYM 未输出的 SAT/UNSAT/timeout 计数使用 `null` 并标记 unavailable，不得写成 `0`。补充 helper/runner 终止路径回归测试。
- [x] 3.4 为 RQ2/RQ3 每轮生成配置与二进制/种子/锁文件/revision 指纹；只有完整且指纹匹配的 run 才能恢复。配置不符或旧格式轮次移入 `stale_runs/` 后重跑。RQ1 timeout summary 使用同类指纹校验。
- [x] 3.5 为每个 campaign slot 分配互斥的两个 CPU affinity，记录实际 CPU 集合；时间序列语料复制与 `afl-showmap` 周期评分 CPU 单独计量，最终评分也单独计量并汇总至 `total_measured_cpu_sec`。
- [x] 3.6 汇总器按 `repeat_index` 与 `random_seed` 匹配 arm，输出逐区组差值、配对数和双侧 exact/sign-flip randomization *p*-value；保留现有 Mann–Whitney 字段，测试不匹配和缺失 seed 的情形。
- [x] 3.7 RQ1 对同一 timeout 组共享五类 seed class 和随机种子，采用可复现随机顺序运行 timeout 阈值与 seed class；在结果中记录顺序与 randomization policy，并将其纳入复用指纹。

## 4. 前置门禁 B：多目标构建与本地 4 核 5 分钟冒烟验证

- [x] 4.1 创建 `experiments/benchmarks/benchmarks.lock.json` 与一键构建/预检脚本 `scripts/build_structured_benchmarks.sh`，锁定并分别构建 `AFL++`、`AFL++ CmpLog`、`SymCC` 三套二进制：覆盖 `BIND9 v9.20.22`、第二款真实 DNS 解析器（优先 `Unbound release-1.24.2`，并备选验证 `dnsmasq v2.92`）、3 个 FuzzBench/OSS-Fuzz 结构化目标（`c-ares` `12:`、`libpcap` `40:`、`libpng` `33:`）以及高吞吐反例目标（`zlib` `2:`）；验证全部源码 commit SHA 与初始种子 SHA-256 锁定一致且二进制链接无误。
- [x] 4.2 准备第三方基线（`ResolverFuzz` [USENIX Sec'24]、`ResolFuzz` [ESORICS'23]，及可选 `SymQEMU`）锁定配置与受控本地运行适配器（不可兼容者按 fail-closed 记录诊断日志），并在本地 4 核上对所有目标与可运行基线执行 **5 分钟选择性污点与覆盖冒烟**；验证产出 `smoke_pregate_report.json` 证实每个目标在配置 `start:` / `dst1_*` 区间内产生非零符号字节、未选前导头字节 100% 保持原样且 AFL `-F` 正常导入 `sync:foreign_0`。
- [ ] 4.3 在 compiler pass 中为 `freeze` 与 signed/unsigned min/max intrinsic 保留符号表达式并传播路径约束；新增可复现 IR fixture，验证输入影响分支约束。增加严格模式，对未支持指令/intrinsic 输出函数和操作并使构建失败；冒烟预检记录 unsupported IR 数量并对严格构建失败 fail-closed。

## 5. 论文 RQ1 敏感性扫描与 RQ2 双真实 DNS 解析器 24h 长跑（Tables 2–3, Figs. 2–3）

- [x] 5.1 在 `BIND9 v9.20.22` 上执行 RQ1 求解器超时敏感性扫描（`SYMCC_SOLVER_TIMEOUT_MS` ∈ `{100, 250, 500, 1000, 10000}` ms，覆盖 5 类精选 `DST1` 种子与同模式去噪 $C_3 \setminus B_5$ 协议），联合阶段 2 冻结报告 `docs/phase2_go_no_go.json` 产出 `rq1/rq1_solver_timeout_sensitivity.{json,tsv}` 与多粒度对照表；验证未变更种子阴性对照噪声严格为 `0`。
- [ ] 5.2 在多核服务器上执行 RQ2 双真实 DNS 解析器（`BIND9 v9.20.22` + 已通过冒烟的第二款解析器 `Unbound`/`dnsmasq`）的 **2 核同墙钟 × 24h × `repeat=3`**（核数充足时可配 `repeat=5`）等算力长跑矩阵，对照 `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++` 及可运行的 `ResolverFuzz`/`ResolFuzz`；验证 `rq2/summary.{json,tsv}`、`rq2/statistical_tests.json` 与 `rq2/timeseries.tsv` 包含去噪唯一边、独占边、有效种子数、执行时间、95% CI 与 Mann-Whitney U / $\hat{A}_{12}$。

## 6. 论文 RQ3 FuzzBench / OSS-Fuzz 泛化与反例边界 24h 长跑（Table 4, Fig. 4）

- [ ] 6.1 在多核服务器上对 `c-ares`（`12:`）、`libpcap`（`40:`）、`libpng`（`33:`）与高吞吐反例 `zlib`（`2:`）执行统一 **2 核同墙钟 × 24h × `repeat=3`** 对比（`AFL++`、`AFL++ CmpLog`、`Full SymCC + AFL++`、`Selective SymCC + AFL++`，可选 `SymQEMU`）；验证 `rq3/summary.{json,tsv}`、`rq3/statistical_tests.json` 与 `rq3/timeseries.tsv` 完整记录 4 个目标的去噪边覆盖、独占边、有效种子数、求解耗时及 `zlib` 反例边界数据。

## 7. 论文 RQ4 独占深层分支解剖、证据账本冻结与全仓集成验收（Table 5）

- [ ] 7.1 从 RQ2 与 RQ3 语料提取去重后的 `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` 独占边集合，利用 `afl-showmap` / `llvm-cov` / GDB 定位并人工剖析 `>= 3`（目标 3–5 个）代表性独占深层分支案例（记录候选 SHA-256、源码文件与函数行号、触发路径约束与高危解析/校验相关性），产出 `rq4/exclusive_branch_case_studies.md` 与 Table 5 原始表；验证每个案例均可通过单条命令在 concrete 目标二进制上稳定复现。
- [ ] 7.2 生成论文全章节溯源总账本 `docs/PaperEvidenceLedger.md` 与实验总报告 `docs/Phase3PaperDataReport.md`（将 §1–§6、Table 1–5、Fig. 1–4 逐项绑定至文件绝对路径、SHA-256 摘要与再生命令），更新 `openspec/ROADMAP.md` 说明 `paper/selective-dse` 小论文分支与 `dev` 大论文主线状态，并跑通全仓库集成回归（`xmake test`、全量既定与新增 `test/*.sh`、零仓库自有 `.py` 检查）；验证所有链接、SHA-256 与回归测试全部通过。

## Workflow follow-up

- 审阅并确认本变更（`selective-dse-structured-protocols`）后，在 `paper/selective-dse` 分支上显式触发 `openspec-apply-change` 分阶段实施（先在本地 4 核完成 Group 1–4 双前置门禁，再迁至多核服务器执行 Group 5–6 的 24h × 3 长跑，最后完成 Group 7 冻结账本）。
- 全部任务验收完成后，执行 `openspec-archive-change` 归档变更并同步主规范。
