# Phase 3 Paper Plan & INSIGHT Collection (OpenSpec Managed)

> 管理说明：本文件作为小论文分支 `paper/selective-dse` 上 OpenSpec 变更 `selective-dse-structured-protocols` 内的论文规划单一权威记录，逐章沉淀经作者确认的 `Chapter Summary`、`INSIGHT` 与实验设计收敛结论，并已同步对齐至 `proposal.md`、`design.md`、`specs/` 与 `tasks.md`。

## Paper Configuration Record (Confirmed)

| Parameter | Value |
| --- | --- |
| **Topic** | 面向结构化网络协议（以真实生产级递归 DNS 解析器 `BIND9` 为主验证目标）的进程内选择性动态符号执行 |
| **Target Tier & Constraints** | 目标 **CCF-B**；算力限于单台 **4 核 / 7.5 GB RAM** 宿主机；目前尚无已确认 0-day 漏洞 |
| **Scope Boundary** | **选项 A（聚焦主线）**：本篇论文聚焦**选择性动态符号执行机制本身**；在线跨解析器差分前沿反馈（`frontier_watcher`）归入大论文后续优化，不纳入本篇主实验预算 |
| **Structure Preference** | 安全会议实证系统论文结构（Introduction → Background & Related Work → System Design & Methodology → Evaluation → Discussion & Threats → Conclusion） |
| **Literature Readiness** | DNS 解析器差分测试线基本了解；选择性/定向混合模糊测试（SymCC / QSYM / 约束裁剪）待系统补齐 |
| **Operational Mode** | `academic-paper` (`plan` mode, Socratic) |

---

## Accumulated INSIGHT Collection

### `[INSIGHT: thesis_statement]`
- **Core Thesis**: 选择性动态符号执行在真实解析器实现或实际的网络协议实现下，通过聚焦需变异求解的字段（跳过封装/无关区域与难解瓶颈），在分支覆盖率上优于灰盒测试，在求解效率上优于全符号执行。
- **Thesis Type**: comparative + causal (mechanistic)
- **Scope of Applicability**: 具备明确帧/载荷字段边界的结构化有状态网络协议实现（以真实生产级递归 DNS 解析器 `BIND9` 为主验证目标，提炼面向结构化网络协议的一般性选择性符号化原则；在线跨解析器差分前沿反馈归入大论文后续工作）。

---

## Confirmed Chapter Summaries

### Chapter 1: Introduction (Confirmed)

- **Core Purpose**: 建立“虽然 DNS 等网络协议有统一 RFC 规范，但不同软件仓库在 RDATA 等深层解析逻辑上实现差异巨大，现有工具覆盖率与效率均受限”的问题紧迫性，引出面向结构化网络协议的选择性动态符号执行核心主张与 4 个实证 RQ。
- **Core Argument**: 黑盒语法测试无法感知目标源码的私有分支；灰盒变异测试虽有源码边覆盖反馈，但依赖随机/规则变异“碰运气”，难以直接求解具体实现中深层条件分支的精确路径约束；全量编译期动态符号执行（如原版 SymCC/QSYM）对完整输入无差别符号化，不仅求解效率低且易破坏报文结构。因此，在真实解析器实现上通过聚焦关键载荷字段的选择性动态符号执行，可同时在求解效率上优于全量符号执行、在深层分支覆盖上优于灰盒模糊测试。
- **Supporting Evidence**:
  1. 阶段 2 Full vs Selective 实证反差（`BIND9 v9.20.22` 上 `0/5` vs `5/5` RDATA 污点到达、符号字节削减 `57.5%`、合法候选提升 `5.0×`、`isc_halfsiphash24` 10s 阻塞定位与 500ms 修复）；
  2. 阶段 2 180 核秒等 CPU 预算反差（执行次数 `-52.1%` 仍净胜 `+200` 去噪稳定边、挖出 `208` 条纯 AFL 未触达独占边）；
  3. 阶段 3 计划补齐的 4 个 RQ 实证数据：RQ1 选择性 vs 全量及粒度/超时敏感性、RQ2 等 CPU 核时对比灰盒/规则变异、RQ3 跨目标通用性验证（FuzzBench/OSS-Fuzz 结构化目标与第三方工具对比）、RQ4 选择性符号执行独占深层分支的机理与案例剖析（多解析器差分重放已明确剥离至大论文）。
- **Potential Risks**: 作者自评最难写好、最易被审稿人追问的是**项目实现的必要性解释**（为何必须对真实多线程协议服务端进行进程内选择性符号化插桩，而非停留在轻量语法变异）。
- **Expected Word Count**: ~1,100 words（CCF-B 双栏约 1.5 页）
- **User Confirmed**: Yes

```markdown
[INSIGHT: introduction_summary]
引言确立“黑盒语法盲于源码私有分支 + 灰盒变异无法精确求解深层路径约束 + 全量编译期符号执行低效且破坏结构”三元缺口，沿用“编译期符号执行提速后在真实多线程协议服务端撞上全量污点与哈希阻塞墙”的技术时机叙事，以阶段 2 实证反差 A+B 作为组合钩子，并把“实现必要性解释”作为首攻防线。
```

### Chapter 2: Background & Related Work (Confirmed)

- **Core Purpose**: 交代有状态 DNS 解析与 DNS 模糊测试背景（作为通用方法的主验证领域），梳理“编译期混合模糊测试”与“面向结构化输入的选择性符号化/约束裁剪”两条相关工作主线，建立 4 维特性对比矩阵以确立本文定位。
- **Core Argument**: 现有混合执行与结构化协议测试尚未在真实网络协议实现上实现真正互补：全量编译期动态符号执行（如 SymCC/QSYM）的“整包无差别符号化”假设极易破坏输入结构并被封装/哈希约束拖垮；而黑盒语法或纯灰盒协议模糊测试仅靠变异维持结构，难以穿透具体代码仓库内部深层条件分支。
- **Supporting Evidence**:
  1. **Background（领域背景）**：DNS 有状态解析/缓存机制与 DNS 解析器模糊测试代表工作（ResolverFuzz [USENIX Sec'24]、ResolFuzz [ESORICS'23]、BGF-DR [*C&S*'26]、AFLNet）；
  2. **Related Work 主线 1（混合模糊测试与编译期动态符号执行）**：Driller、QSYM、SymCC、SymQEMU、Fuzzolic、Pangolin 等（**待补读清单**，作者自评当前文献覆盖度 `6/10`）；
  3. **Related Work 主线 2（面向结构化输入/协议的选择性符号化与约束裁剪）** + 4 维方法能力对比表（`源码覆盖反馈`、`路径约束求解`、`结构保真选择性符号化`、`进程内无 socket 注入`）。
- **Potential Risks**: 混合符号执行与选择性符号化方向文献覆盖目前为 `6/10`，定稿前需针对性补扫该脉络近 5 年代表工作，避免审稿人质疑遗漏近邻选择性/增量符号执行论文；同时严格避免以“前人未找到漏洞”立论，保持机制性缺口口径。
- **Expected Word Count**: ~1,200 words（Background ~450 + Related Work & 对比表 ~750）
- **User Confirmed**: Yes

```markdown
[INSIGHT: literature_review_summary]
第 2 章以 Background 交代 DNS 协议与 DNS 模糊测试领域背景，Related Work 聚焦“编译期混合执行”与“结构化选择性符号化/约束裁剪”两条通用主线，锚定“全量符号化破坏结构且低效 vs 变异保结构但难解深层分支”的机制缺口，并用四维能力矩阵（源码覆盖反馈、路径约束求解、结构保真选择性符号化、进程内无 socket 注入）凸显本文位置；同时将混合符号执行脉络列为显式文献补读项（当前覆盖自评 6/10）。
```

### Chapter 3: System Design & Experimental Methodology (Confirmed)

- **Core Purpose**: 界定“通用选择性动态符号执行与 AFL++ `-F` 混合层”与“薄型目标适配层”边界，辩护编译期+运行时机制选择，确立“真实 `BIND9` 服务端 + FuzzBench/OSS-Fuzz 结构化目标”的评测方法论（不含多解析器差分重放）。
- **Core Argument**: 将“具体输入字节完整保真”与“按协议/格式 RFC 区间选择性建立符号表达式”在运行时解耦，配合编译期插桩高吞吐、可配置单查询超时拦截难解路径及 AFL++ `-F` 混合反馈回流，构成一套通用、低适配成本的选择性混合模糊测试架构；面对具体网络服务端（如 `BIND9`），仅需薄层进程内注入与格式校验适配即可打通深层 RDATA 分支。
- **Supporting Evidence**:
  1. **通用层（协议无关）**：`runtime/` 线程安全选择性符号化（`SYMCC_SYMBOLIC_RANGES`、具体字节保真与符号表达解耦、`SYMCC_SOLVER_TIMEOUT_MS` 运行时超时治理）+ `symcc_fuzzing_helper`（`--foreign-sync-only` + AFL++ `-F` 同步回流）；
  2. **适配层（目标相关）**：`BIND9`（及扩展 DNS 解析器 `Unbound`/`dnsmasq`）进程内注入（`udpresphook` + `memory_response_override`）、结构偏移提取（`SYMCC_SELECTIVE_MODE`）与合法性门禁（`validatePoisonEligible`）；面向 FuzzBench/OSS-Fuzz 目标仅需依据 RFC/格式规范指定参数区间；
  3. **严谨评估铁律**：同模式 3 轮交集去噪 `afl-showmap -e -C`（阴性对照噪声=0）、严格 2 核同墙钟等算力协议、统计置信区间与非参数检验。
- **Potential Risks**: ① 依赖目标源码可编译插桩与轻度源码改造（开源仓库可行，闭源受限）；② 需按 RFC/格式规范手工指定符号化区间参数，存在“保格式完整 vs 遗漏非选区头部缺陷”的精度-完备性权衡；③ 需在 24h 长跑中严格保证各对照组的 2 核同墙钟算力公平性。
- **Expected Word Count**: ~2,000 words（System Design ~1,400 + Experimental Methodology ~600）
- **User Confirmed**: Yes

```markdown
[INSIGHT: methodology_summary]
第 3 章确立“通用运行时选择性符号执行 + AFL++ -F 混合层”与“薄型目标适配层（进程内注入/格式区间参数）”双层架构；放弃高耦合的静态函数黑名单与开销高昂的二进制翻译，选择编译期 SymCC + 运行时区间/超时控制；并正式将多解析器差分测试重放移出本篇论文，转为“真实 DNS 解析器（BIND9 + 扩展解析器）+ FuzzBench/OSS-Fuzz 结构化基准集”的双轨通用性评测。
```

### Chapter 4: Evaluation & Detailed Experimental Design (Confirmed)

- **Core Purpose**: 以严格 2 核同墙钟等算力协议（QSYM/SymCC 经典方案，24h × `repeat=3`，换多核服务器可扩展至 `repeat=5`，本地 4 核先跑 180s 冒烟验收），全面量化回答 RQ1–RQ4，证明选择性动态符号执行在求解效率上优于全量符号执行、在深层分支覆盖上优于灰盒/规则/第三方工具，并如实界定适用边界。
- **Core Argument**: 在同等 2 核 × 24h 预算下，真选择性动态符号执行在真实多线程 DNS 解析器（`BIND9 v9.20.22` + 第二款锁定解析器如 `Unbound release-1.24.2` / `dnsmasq v2.92`）与结构化开源库（`c-ares`、`libpcap`、`libpng`）上均显著提升有效种子产出与深层边覆盖（超越 `AFL++`、`AFL++ CmpLog`、`AFL++ + Mutator`、`Full SymCC` 及第三方工具 `ResolverFuzz`/`ResolFuzz`），同时在 `zlib` 等高吞吐简单解析器上如实刻画收益衰减边界。
- **Supporting Evidence**:
  1. **RQ1（机制有效性与敏感性 — Table 2 & Fig. 2）**：`BIND9` 上 `Full` vs 多粒度 Selective（`rdata`/`sections`/`response_full`）的污点到达率、符号字节削减、单种子求解耗时/超时率、合法种子率（复用并扩展阶段 2 实证）+ `SYMCC_SOLVER_TIMEOUT_MS` ∈ `{100, 250, 500, 1000, 10000}` ms 敏感性曲线；
  2. **RQ2（真实 DNS 解析器等算力长跑 — Table 3 & Fig. 3）**：在 `BIND9 v9.20.22` 与扩展 DNS 解析器（`Unbound` / `dnsmasq`）上，按 **方案 1（每组 2 核 × 24h × `repeat=3`，服务器可扩展至 `repeat=5`）** 对比 `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++` 以及第三方基线 `ResolverFuzz`/`ResolFuzz`，统一报告去噪稳定唯一边、独占边、有效种子数、执行时间、95% CI、Mann-Whitney U *p*-value / $\hat{A}_{12}$ 与时间收敛曲线；
  3. **RQ3（FuzzBench / OSS-Fuzz 泛化与反例边界 — Table 4 & Fig. 4）**：在 `c-ares`、`libpcap`、`libpng`（结构化载荷）及 `zlib`（高吞吐低约束反例边界）上按同 2 核 × 24h 协议对比 `AFL++`、`AFL++ CmpLog`、`Full SymCC + AFL++`、`Selective SymCC + AFL++`（可选 `SymQEMU`），检验跨协议/格式通用性；
  4. **RQ4（独占深层路径机理案例剖析 — Table 5）**：人工解剖 3–5 个纯灰盒/规则变异未触达、仅选择性 SymCC 到达的具体代码分支、路径约束与输入样本，并将“为何过细粒度 `rdata` 在部分种子上产出反低于 `sections`”留作第 5 章深挖焦点。
- **Potential Risks**: 作者直觉评估 RQ1、RQ2 把握高，**RQ3（多目标泛化 + 第三方工具对齐）与 RQ4（独占深层分支的实质安全/机理价值）不确定性最高**；需先在本地 4 核跑短时冒烟验证每个新增目标（第二 DNS 解析器、`c-ares`/`libpcap`/`libpng`/`zlib`、第三方基线）编译与污点贯通，再上多核服务器跑满 24h × 3 轮。
- **Expected Word Count**: ~2,800 words（含 4 张核心表 + 3 张核心图）
- **User Confirmed**: Yes

```markdown
[INSIGHT: results_summary]
第 4 章敲定“2 核同墙钟 × 24h × repeat=3（换多核服务器执行，本地先跑短时冒烟）”的 QSYM/SymCC 经典公平实验协议；主实验扩展为 BIND9 + 第二款真实 DNS 解析器（Unbound/dnsmasq），泛化实验覆盖 c-ares/libpcap/libpng 及高吞吐反例 zlib，对照组齐备 AFL++、AFL++ CmpLog、AFL+++Mutator、Full SymCC、Selective SymCC 与 ResolverFuzz/ResolFuzz，形成 4 表 3 图的紧凑顶会/CCF-B 实证体系。
```

### Chapter 5: Discussion & Threats to Validity (Confirmed)

- **Core Purpose**: 将第 4 章实证数字升华为面向结构化协议的选择性符号化一般性规律（尤其是粒度甜点区机制），与前人文献对话，给出跨协议工程落地指南，并诚实披露内部/外部/构造有效性威胁及未来工作。
- **Core Argument**: 实验结果一方面印证了“高吞吐简单解析器可由轻量灰盒胜任”的前人判断，另一方面直接修正了全量编译期符号执行在真实多线程协议服务端上的隐含假设（0/5 RDATA 到达、SipHash 长尾阻塞）；选择性符号化的本质是在吞吐量与约束精度间寻找粒度甜点区——砍掉外层帧封装与前置无关阶段，同时保留载荷节内承载条件分支的元数据与数据字段。
- **Supporting Evidence**:
  1. 粒度甜点区实证对比：`a_aaaa_answer` 上过细 `rdata`（20B 纯数值载荷 → 0 约束 / 0 候选）vs `sections`（保留段内 Type/Class/TTL/标签等分支承载字段 → 121 合法候选）；
  2. 工程迁移原则：① 去 socket 进程内注入或对 socket 符号化以防污点断链；② 依 RFC 谨慎选取符号化粒度并配合单查询超时治理；
  3. 三维有效性威胁与辩护：内部（随机种子与超时参数）、外部（源码可编译、RFC 区间参数化、简单高吞吐解析器收益边界）、构造（沿用领域通用前提“覆盖率提升显著提高潜在缺陷发现概率，跨多程序验证避免单目标偶然性”，并由 RQ4 聚焦高危解析路径佐证）；
  4. 未来工作（自然衔接大论文）：① 自动区间推断；② 在线跨解析器差分语义前沿反馈。
- **Potential Risks**: 审稿人可能聚焦“无高危 0-day CVE 时覆盖率能否充分证明安全价值”以及“手工 RFC 区间参数的可扩展性”，需在正文中以多程序实证 + RQ4 攻击面代码解剖稳妥回应。
- **Expected Word Count**: ~1,100 words
- **User Confirmed**: Yes

```markdown
[INSIGHT: discussion_summary]
第 5 章以“印证简单解析器灰盒优势 + 修正真实协议服务端全量 SymCC 隐含假设”展开文献对话，提炼出“粒度甜点区原则”（去除外层封装/前置噪声，保留载荷节内承载条件分支的元数据与数据字段而非盲目追小），给出“去 socket/符号化 socket + 合理粒度”工程建议，完整覆盖内/外/构造三维有效性威胁，并以“自动区间推断 + 在线跨解析器差分语义前沿反馈”自然衔接到大论文后续研究。
```

### Chapter 6: Conclusion (Confirmed)

- **Core Purpose**: 精准总结选择性动态符号执行针对“路径阻塞”与“结构化载荷破坏”两类痛点的实证结论，不引入新证据、不越界宣称，收束全篇并呼应未来方向。
- **Core Argument**: 面向结构化网络协议与解析实现，采用聚焦关键字段的选择性动态符号执行策略，能够有效解决动态符号执行中的路径阻塞与结构化载荷破坏问题，从而在求解效率与深层分支覆盖上兼顾结构完整与路径穿透能力。
- **Supporting Evidence**:
  1. 回顾第 1–4 章对 RQ1–RQ4 的核心实证结论（不新增未验证主张）；
  2. 突出读者最应记住的核心认知：选择性动态符号执行在真实结构化协议/解析程序上的实证有效性；
  3. 简要收束未来展望（自动区间推断与在线差分语义前沿反馈，自然衔接大论文）。
- **Potential Risks**: 严守范围边界，避免表述为“首次将符号执行引入网络协议”或“一举解决全部协议求解难题”；作者当前对整体贡献清晰度自评 `7/10`。
- **Expected Word Count**: ~450 words
- **User Confirmed**: Yes

```markdown
[INSIGHT: conclusion_summary]
第 6 章收紧结论边界至“解决动态符号执行路径阻塞与破坏结构化载荷的问题”，以“选择性动态符号执行的实证有效性”作为读者核心记忆点，不越界夸大宣称（作者当前贡献清晰度自评 7/10）。
```

---

## Step 2.5: Contribution Sharpening (Open Questions Carried into Step 3)

- **Status**: 作者在 Step 2.5 明确回复“这些都暂不确定”，按规范不代填 `[INSIGHT: contribution_claim]`，以下三项开放问题原样带入 Step 3 与后续实验复盘：
  1. `L5-W1`（开放问题）：十年之后，引用你这篇论文的人会说它确立了什么？
  2. `L5-W2`（开放问题）：如果把你这篇论文从现有文献里拿掉，这个领域究竟缺失了什么？
  3. `L5-W3`（开放问题）：如果你的这篇论文成功发表，谁会因为读了它而做出不一样的决定？

---

## Step 3: Argument Stress Test (Completed & Converged)

| Sub-Argument | Mapped Chapters / RQs | Final Rating | Stress-Test Resolution |
| --- | --- | :---: | --- |
| **SA1**: 选择性符号化 + 超时治理在真实 `BIND9` 上求解效率与 RDATA 到达显著优于全量 SymCC | §1, §3, §4 RQ1 | **Strong** | 已有阶段 2 实证支撑；阶段 3 补齐 `SYMCC_SOLVER_TIMEOUT_MS` ∈ `{100,250,500,1000,10000}` ms 敏感性曲线与多粒度剖析 |
| **SA2**: 面向结构化网络协议与开源解析库的一般性原则可低成本泛化 | §2, §3, §4 RQ3 | **Strong** *(with pre-gate)* | 在 `runtime/src/Config.cpp` 扩展 `SYMCC_SYMBOLIC_RANGES` 支持开放尾区间 `start:`（如 `c-ares` `12:`、`libpcap` `40:`、`libpng` `33:`、`zlib` `2:`），仅靠跳过固定前导头参数即可零代码适配变长载荷，且须先通过本地 4 核 5 分钟污点冒烟门禁 |
| **SA3**: 在 2 核 × 24h 等算力长跑下，选择性混合执行深层分支覆盖优于灰盒 / `CmpLog` / 规则变异 / 第三方工具 | §1, §4 RQ2 | **Strong** *(with diagnostic safeguard)* | 作者基于启发式探索瓶颈预期 24h 后优势仍显著；同时保留 `timeseries.tsv` 收敛曲线与独占边集合 `Selective \ Greybox` 作为完备观测维度，并在 `BIND9` 外新增第二款真实 DNS 解析器（`Unbound` / `dnsmasq`）消除单目标偶然性 |
| **SA4**: 无高危 0-day CVE 时，多目标覆盖提升与 RQ4 独占深层攻击面分支剖析仍具备安全价值 | §4 RQ4, §5, §6 | **Moderate** *(acceptable with pre-gates)* | 前置硬门禁：① 24h 服务器长跑前必过本地多目标 5 分钟冒烟验证；② 补齐混合/选择性符号执行文献（SymCC / QSYM / SymQEMU / Fuzzolic / Driller / Pangolin）将文献覆盖自评从 `6/10` 提升至 `8+/10`；RQ4 聚焦高危解析路径代码解剖 |

---

## Final Chapter Plan (Plan Mode Deliverable)

> 结构模式：CCF-B 安全会议实证系统论文（IMRaD 变体，预估总词数 **~8,650 词** / 双栏约 11–12 页；`criteria_binding_unavailable`）

### Chapter 1: Introduction
- **Core Argument**: 针对 `BIND9` 等真实结构化网络协议实现，黑盒语法盲于源码私有分支、灰盒变异依赖启发式“碰运气”难以求解精确路径约束、全量编译期动态符号执行效率低下且破坏结构；聚焦关键载荷字段的选择性动态符号执行可同时实现求解效率优于全量符号执行、深层分支覆盖优于灰盒模糊测试。
- **Supporting Evidence**:
  1. 阶段 2 `BIND9 v9.20.22` Full vs Selective 实证（`0/5` vs `5/5` RDATA 到达、符号字节 `-57.5%`、合法候选 `5.0×`、SipHash 10s 阻塞定位与 500ms 修复）；
  2. 阶段 2 180 核秒等 CPU 实证（执行次数 `-52.1%` 仍净胜 `+200` 去噪稳定边 / `208` 独占边）；
  3. 阶段 3 RQ1–RQ4 完整实验规划（机制敏感性、双 DNS 解析器 24h 等算力对比、FuzzBench/OSS-Fuzz 泛化与 `zlib` 边界、独占深层分支案例）。
- **Counter-arguments**: 为何必须大费周章对真实多线程协议服务端做源码选择性插桩（实现必要性），而非直接使用轻量语法变异器。
- **Response to Counter-arguments**: 规则变异无法感知不同代码仓库内部私有解析条件分支（Refute + 阶段 2 实证钩子 A+B 组合拳开篇直接证明）。
- **Argument Strength**: **Strong**
- **Estimated Word Count**: ~1,100 words

### Chapter 2: Background & Related Work
- **Core Argument**: 现有编译期混合执行（整包无差别符号化易破坏结构且陷入阻塞）与协议模糊测试（仅靠变异维持结构难以穿透实现深层分支）尚未在真实结构化网络协议实现上实现真正互补。
- **Supporting Evidence**:
  1. Background：有状态 DNS 解析/缓存与 DNS 模糊测试代表工作（ResolverFuzz [USENIX Sec'24]、ResolFuzz [ESORICS'23]、BGF-DR [*C&S*'26]、AFLNet）；
  2. Related Work 主线 1：编译期混合模糊测试与动态符号执行（Driller、QSYM、SymCC、SymQEMU、Fuzzolic、Pangolin — **列为前置补读门禁**）；
  3. Related Work 主线 2：结构化输入选择性符号化与约束裁剪 + Table 1 四维特性对比矩阵（`源码覆盖反馈`、`路径约束求解`、`结构保真选择性符号化`、`进程内无 socket 注入`）。
- **Counter-arguments**: 审稿人质疑遗漏近邻选择性符号执行论文，或误认为前人 DNS 工具已经足够有效。
- **Response to Counter-arguments**: 通过前置文献补读门禁补全混合/选择性脉络，并严守“机制性缺口”口径（不以“前人未找到漏洞”立论，而是用 Table 1 四维空白格精确锚定）。
- **Argument Strength**: **Strong** *(after Literature Pre-Gate)*
- **Estimated Word Count**: ~1,200 words

### Chapter 3: System Design & Experimental Methodology
- **Core Argument**: 将“具体输入字节完整保真”与“按 RFC/格式区间（含开放尾区间 `start:`）选择性建立符号表达式”在运行时解耦，结合编译期高吞吐插桩、可配置单查询超时与 AFL++ `-F` 混合反馈回流，形成通用低适配成本的双层选择性混合模糊测试架构。
- **Supporting Evidence**:
  1. 通用层：`runtime/` 线程安全选择性符号化（`SYMCC_SYMBOLIC_RANGES` 含 `start:`、`SYMCC_SOLVER_TIMEOUT_MS`）+ `symcc_fuzzing_helper --foreign-sync-only` + AFL++ `-F` 外源同步；
  2. 目标适配层：`BIND9`（及扩展 DNS 解析器 `Unbound`/`dnsmasq`）进程内注入（`udpresphook` + `memory_response_override`）、`SYMCC_SELECTIVE_MODE`、`validatePoisonEligible`；开源库仅凭 RFC/格式固定前导头偏移参数 `start:` 接入；
  3. 公平评测规范：2 核同墙钟 × 24h × `repeat=3`（QSYM/SymCC 经典协议）+ 同模式 3 轮交集去噪 `afl-showmap -e -C`（阴性对照噪声=0）。
- **Counter-arguments**: ① 为什么不用静态黑名单跳过哈希函数或用二进制级 SymQEMU/纯 LLM？② 手工指定 RFC 区间是否缺乏泛化性且可能漏检非选区头部？
- **Response to Counter-arguments**: ① 静态黑名单换库即失效、二进制翻译开销高、纯 LLM 成本高（Refute）；② 开放尾区间 `start:` 依公开 RFC 仅需单参数零代码适配，且以多粒度模式权衡精度与完备性并诚实列为局限（Concede and limit）。
- **Argument Strength**: **Strong**
- **Estimated Word Count**: ~2,000 words

### Chapter 4: Evaluation & Detailed Experimental Design
- **Core Argument**: 在严格 2 核同墙钟 × 24h × `repeat=3`（多核服务器执行，可扩展至 `repeat=5`）公平协议下，选择性动态符号执行在真实 DNS 解析器（`BIND9` + 扩展解析器 `Unbound`/`dnsmasq`）与结构化开源基准（`c-ares`/`libpcap`/`libpng`）上在求解效率与深层分支覆盖上显著优于全量 SymCC、灰盒/`CmpLog`/规则变异及第三方工具，并在高吞吐低约束解析器（`zlib`）上如实呈现收益边界。
- **Supporting Evidence**:
  1. **RQ1（Table 2 & Fig. 2）**：`BIND9` Full vs 多粒度 Selective（`rdata`/`sections`/`response_full`）污点到达、符号字节、耗时/超时与合法种子率 + `SYMCC_SOLVER_TIMEOUT_MS` ∈ `{100,250,500,1000,10000}` ms 敏感性曲线；
  2. **RQ2（Table 3 & Fig. 3）**：`BIND9 v9.20.22` + 扩展 DNS 解析器（`Unbound release-1.24.2` / `dnsmasq v2.92`）2 核 × 24h × `repeat=3` 等算力长跑，对比 `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++`、`ResolverFuzz`/`ResolFuzz`，汇报去噪唯一边、独占边、有效种子、执行时间、95% CI、Mann-Whitney U *p* / $\hat{A}_{12}$ 与时间收敛曲线；
  3. **RQ3（Table 4 & Fig. 4）**：FuzzBench/OSS-Fuzz 目标 `c-ares`（`12:`）、`libpcap`（`40:`）、`libpng`（`33:`）及反例边界 `zlib`（`2:`），同 2 核 × 24h 协议对比 `AFL++`、`AFL++ CmpLog`、`Full SymCC`、`Selective SymCC`（可选 `SymQEMU`）；
  4. **RQ4（Table 5）**：3–5 个纯灰盒/规则未触达、仅选择性 SymCC 独占进入的深层解析/边界校验分支案例剖析。
- **Counter-arguments**: 单核 vs 双核算力不公、随机性波动、高速 `AFL++ CmpLog` 在 24h 后期追平总边数、或某新增目标收益不显著。
- **Response to Counter-arguments**: 统一 2 核同墙钟（纯灰盒开 master+secondary）+ `repeat>=3` + Mann-Whitney U / $\hat{A}_{12}$ + 时间序列收敛曲线与独占边集合 `Selective \ Greybox`；启动 24h 服务器实验前先过本地 4 核 5 分钟污点冒烟前置门禁；反例 `zlib` 如实保留分析。
- **Argument Strength**: **Strong** *(once local smoke pre-gate and server runs execute)*
- **Estimated Word Count**: ~2,800 words

### Chapter 5: Discussion & Threats to Validity
- **Core Argument**: 选择性符号化并非粒度越细越好，而是在吞吐量与约束丰富度间寻找“粒度甜点区”（去除外层帧封装与前置无关阶段，保留载荷节内承载条件分支的元数据与数据字段）；实验同时印证简单高吞吐解析器的灰盒优势并修正全量编译期符号执行在真实协议服务端上的隐含假设。
- **Supporting Evidence**:
  1. `a_aaaa_answer` 粒度反差剖析（`rdata` 20B 数值字节 → 0 约束 / 0 候选 vs `sections` → 121 有效候选）；
  2. 跨协议迁移实践指南（去 socket/符号化 socket + 依 RFC 选粒度 + 超时治理）；
  3. 内/外/构造三维有效性威胁剖析与衔接大论文的未来方向（自动区间推断 + 在线跨解析器差分语义前沿反馈）。
- **Counter-arguments**: 尚未发现高危 0-day CVE，仅靠覆盖率提升是否足以证明安全价值？
- **Response to Counter-arguments**: 沿用模糊测试领域共识（提高覆盖率显著提高潜在缺陷发现概率，跨多解析器与多开源库验证避免单程序偶然性），辅以 RQ4 聚焦高危解析路径攻击面的代码剖析（Concede and limit + Reframe）。
- **Argument Strength**: **Moderate** *(honest boundary, standard for CCF-B)*
- **Estimated Word Count**: ~1,100 words

### Chapter 6: Conclusion
- **Core Argument**: 面向结构化网络协议与解析实现，采用聚焦关键载荷字段的选择性动态符号执行策略可有效解决动态符号执行中的路径阻塞与结构化载荷破坏问题，在求解效率与深层分支覆盖上展现出实证有效性。
- **Supporting Evidence**:
  1. 严格回溯第 1–4 章 RQ1–RQ4 的量化实证与案例结论（绝不引入新证据）；
  2. 明确划清方法边界并收束至自动区间推断与在线差分语义前沿反馈展望。
- **Counter-arguments**: 过度宣称“首次解决网络协议符号执行难题”。
- **Response to Counter-arguments**: 严格将宣称范围收敛至“路径阻塞”与“结构化载荷破坏”两类已验证痛点（Concede and limit）。
- **Argument Strength**: **Strong**
- **Estimated Word Count**: ~450 words

---

## Finalized Phase 3 Experimental Design Blueprint (Ready to Sync into OpenSpec)

### Mandatory Pre-Gates (Must Pass Before 24h Server Runs)
1. **Literature Pre-Gate**: 精读并整理 6 篇混合/选择性符号执行代表作（SymCC [USENIX'20]、QSYM [USENIX'18]、SymQEMU [NDSS'21]、Fuzzolic [ISSTA'21]、Driller [NDSS'16]、Pangolin [S&P'20]），补齐 Table 1 引用依据（将文献自评从 `6/10` 提升至 `8+/10`）。
2. **Engineering & Local 4-Core Smoke Pre-Gate**:
   - `runtime/src/Config.cpp` + `SelectiveInput.cpp` 新增 `SYMCC_SYMBOLIC_RANGES` 开放尾区间 `start:` 语法支持及回归测试；
   - `named_experiment/run_named_afl_symcc.sh` + `symcc_fuzzing_helper` 落地每 worker 独立端口、独立 `SYMCC_REPLY_TIMEOUT_MS=5000`、`--foreign-sync-only` + AFL++ `-F` 同步与双核同墙钟树 CPU 计量（**移除本篇不用的在线 `frontier_watcher` 负担**）；
   - 本地 4 核对扩展 DNS 解析器（`Unbound release-1.24.2` / `dnsmasq v2.92`）、FuzzBench/OSS-Fuzz 目标（`c-ares` `12:`、`libpcap` `40:`、`libpng` `33:`、`zlib` `2:`）与基线（`AFL++ CmpLog`、`ResolverFuzz`/`ResolFuzz`）执行编译与 5 分钟选择性污点/覆盖冒烟验收。

### Execution Matrix (Server-Ready Parameterized Protocol)
| RQ | 目标集合 | 对照变体 / 基线 | 公平预算协议 | 核心产出图表 |
| --- | --- | --- | --- | --- |
| **RQ1** | `BIND9 v9.20.22`（5 类精选 `DST1` 种子） | `Full` vs `dst1_response_rdata` / `sections` / `full`；超时 ∈ `{100,250,500,1000,10000}` ms | 受控确定性单种子基准（复用并扩展阶段 2 协议，阴性噪声=0） | Table 2 & Fig. 2 |
| **RQ2** | `BIND9 v9.20.22` + 第二款真实 DNS 解析器（`Unbound` / `dnsmasq`） | `AFL++`、`AFL++ CmpLog`、`AFL++ + DST1 Mutator`、`Full SymCC + AFL++`、`Selective SymCC + AFL++`、`ResolverFuzz`/`ResolFuzz` | **每组 2 核同墙钟 × 24h × `repeat=3`**（多核服务器可扩展至 `repeat=5`；本地冒烟 `180s`） | Table 3 & Fig. 3 |
| **RQ3** | FuzzBench/OSS-Fuzz：`c-ares`（`12:`）、`libpcap`（`40:`）、`libpng`（`33:`）+ 反例 `zlib`（`2:`） | `AFL++`、`AFL++ CmpLog`、`Full SymCC + AFL++`、`Selective SymCC + AFL++`（可选 `SymQEMU`） | **每组 2 核同墙钟 × 24h × `repeat=3`**（统一去噪 `afl-showmap` + 95% CI + Mann-Whitney U / $\hat{A}_{12}$） | Table 4 & Fig. 4 |
| **RQ4** | `BIND9` + 扩展解析器 + 开源库独占边语料 | `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` 独占路径集合 | 人工解剖 3–5 个代表性高危解析/校验分支及触发输入约束 | Table 5 |

---

## Chapter Progress Tracker

- [x] Step 0 & Step 1: Research Readiness & Thesis Crystallization (`[INSIGHT: thesis_statement]`)
- [x] Chapter 1: Introduction (Confirmed)
- [x] Chapter 2: Background & Related Work (Confirmed)
- [x] Chapter 3: System Design & Experimental Methodology (Confirmed)
- [x] Chapter 4: Evaluation & Expected Results (Confirmed)
- [x] Chapter 5: Discussion & Threats to Validity (Confirmed)
- [x] Chapter 6: Conclusion (Confirmed)
- [x] Step 2.5: Contribution Sharpening (3 open questions preserved verbatim without fabrication)
- [x] Step 3: Argument Stress Test (Completed — 0 Weak sub-arguments)
- [x] Sync finalized Option A experimental design into OpenSpec `selective-dse-structured-protocols` (`proposal.md` / `design.md` / `specs/` / `tasks.md`) on branch `paper/selective-dse`
