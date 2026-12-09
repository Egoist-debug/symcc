# 选择性动态符号执行与 DNS 解析器模糊测试文献笔记（Pre-Gate A & 论文 Table 1 冻结稿）

> **定位与用途**：本文件对应 OpenSpec 变更 `selective-dse-structured-protocols` 的 **前置门禁 A（Task 1.1）**，服务于 CCF-B 论文 **§2 Background & Related Work** 与 **Table 1（四维特性对比表）**。所有条目均包含可核验的发表出处、技术假设、机制局限与本文对照依据，严格遵守“机制性缺口（mechanistic gap）”口径。
>
> **文献核验勘误注记**：规划初稿中曾将 `Fuzzolic` 简记为 `[ISSTA'21]`；经核验，Borzacchiello、Coppa、Demetrescu 关于 `FUZZOLIC` 的正式论文发表于 ***Computers & Security*, Vol. 108, Article 102368 (2021)**（DOI: `10.1016/j.cose.2021.102368`），其配套符号表达式模糊求解论文 *Fuzzing Symbolic Expressions* 发表于 **ICSE '21**（DOI: `10.1109/ICSE43902.2021.00071`）。本文档与后续论文统一采用核验后的准确出处。

---

## 1. 论文 Table 1 冻结稿：四维特性对比矩阵

> **对比口径**：严格围绕本论文四项机制维度——① **源码覆盖反馈**（编译期/源码级边覆盖引导）；② **路径约束求解**（基于符号/混合执行或约束求解器显式求解深层分支谓词）；③ **结构保真选择性符号化**（具体字节完整保真 + 仅对关键结构化载荷区间符号化以避免帧破坏与前置哈希/封装阻塞）；④ **进程内无 socket 注入**（绕开真实网络栈/多进程 socket 边界以维持符号污点连续性与单机高吞吐）。
>
> **符号定义**：`✓` = 原生完整支持；`△` = 部分支持（需人工外挂、仅作用于二进制/字段级启发式或依赖外部网络/双进程同步）；`✗` = 不支持。

| 方法 / 工具 | 发表出处 | 分类主线 | 源码覆盖反馈 | 路径约束求解 | 结构保真选择性符号化 | 进程内无 socket 注入 | 机制定位与核验依据 |
| --- | --- | --- | :---: | :---: | :---: | :---: | --- |
| **AFL++ / CmpLog** | USENIX WOOT'20 | 灰盒模糊测试 | ✓ | △ | ✗ | △ | 编译期覆盖反馈 + 比较指令日志（CmpLog）启发式值替换；无 SMT 路径约束求解，面向协议服务端需额外 Harness 改造 |
| **AFLNet** | IEEE ICST'20 | 状态协议灰盒 | ✓ | ✗ | ✗ | ✗ | 编译期源码覆盖 + 响应码状态机反馈；无路径约束求解；通过真实 TCP/UDP socket 与服务端通信，无法穿透深层条件谓词 |
| **ResolFuzz** | ESORICS'23 | DNS 领域基线 | ✗ | ✗ | ✗ | ✗ | 黑盒规则变异 + 跨解析器差分比较；无源码覆盖反馈与路径约束求解；依赖真实网络交互 |
| **ResolverFuzz** | USENIX Sec'24 | DNS 领域基线 | ✗ | ✗ | ✗ | ✗ | 基于 PCFG 概率上下文无关文法的受约束查询-响应黑盒差分模糊测试；无源码覆盖与 SMT 求解，依赖外部网络交互 |
| **BGF-DR** | *C&S*'26 (Vol. 162) | DNS 领域基线 | ✓ | ✗ | ✗ | △ | 面向递归 DNS 解析器的双向灰盒模糊测试（兼顾入站查询与出站解析路径反馈）；依赖变异而非路径约束求解，无选择性符号化 |
| **Driller** | NDSS'16 | 混合执行 | △ | ✓ | △ | ✗ | 灰盒（AFL）+ 解释式符号执行（angr/VEX）；“选择性”指仅在 AFL 卡住时按需唤醒符号执行，而非字节区间结构保真；面向文件/stdin 二进制，无网络服务端进程内注入 |
| **QSYM** | USENIX Sec'18 | 混合执行 | △ | ✓ | ✗ | ✗ | Intel Pin 动态二进制插桩 + 乐观求解 + 基本块裁剪；整包输入无差别符号化，DBI 解释/翻译开销显著，非面向多线程协议服务端进程内注入 |
| **Pangolin** | IEEE S&P'20 | 混合执行 | △ | ✓ | ✗ | ✗ | 基于多面体路径抽象（polyhedral path abstraction）的增量混合模糊测试，跨步保留约束状态优化求解与采样；仍以整包输入符号化为主，无面向协议帧的字段保真选择性符号化 |
| **SymCC** | USENIX Sec'20 | 编译期符号执行 | ✓ | ✓ | ✗ | ✗ | LLVM 编译期直接将符号追踪编译进目标二进制，与 AFL 协同；默认对 `stdin`/`SYMCC_INPUT_FILE` 全量字节符号化，在真实协议服务端易触发封装破坏与哈希阻塞 |
| **SymQEMU** | NDSS'21 | 二进制编译期符号执行 | △ | ✓ | ✗ | ✗ | 基于 QEMU TCG IR 的无源码二进制编译期符号执行；仅具二进制级覆盖反馈且存在 TCG 翻译开销；默认整包符号化，无协议帧结构保真选择性符号化 |
| **FUZZOLIC** | *C&S*'21 / ICSE'21 | 混合/近似求解 | △ | ✓ | ✗ | ✗ | 基于 QEMU 的混合执行 + Fuzzy-Sat 轻量级近似模糊求解器（缓解 Z3 求解耗时）；面向二进制且整包符号化，不区分协议外层帧与载荷字段，无多线程服务端进程内注入 |
| **Intriguer** | ACM CCS'19 | 字段级混合执行 | △ | ✓ | △ | ✗ | 利用指令级污点推断输入字段边界并做字段级约束求解（减少无关字节约束）；但字段识别面向单进程文件解析且易受复杂协议状态/封装影响，未将具体字节保真与 RFC 载荷区间在编译期运行时显式解耦，无进程内无 socket 注入 |
| **SymSan** | USENIX Sec'22 | 高效编译期符号执行 | ✓ | ✓ | ✗ | ✗ | 将混合执行建模为 LLVM DFSan 动态数据流分析，大幅压缩表达式时间与空间开销；未提供面向结构化协议帧的具体字节保真选择性符号化与进程内无 socket 响应注入 |
| **本文方法（Selective SymCC + AFL++）** | 本文 | 选择性编译期混合执行 | **✓** | **✓** | **✓** | **✓** | LLVM 编译期高吞吐插桩 + 线程安全运行时具体字节保真/按区间（`dst1_*` / `start:`）选择性符号化 + 单查询 Z3 超时治理 + 进程内无 socket 注入 + AFL++ `-F` 外源同步 |

> **表注（写进 §2 时直接引用）**：
> 1. `AFL++ / CmpLog` 在“路径约束求解”列记 `△` 是因为 CmpLog 通过记录单条比较/字符串函数操作数做启发式值替换，能解决直接魔数比较，但无法求解跨多分支、多字节算术/位运算/长度联动的路径约束。
> 2. `Driller` 在“结构保真选择性符号化”列记 `△` 是为了显式澄清术语歧义：Driller 原文标题中的 *Selective Symbolic Execution* 指 **执行时机上的选择性（仅当 AFL 停滞时才调用符号执行）**，而本文的 *Structure-Preserving Selective Symbolization* 指 **输入字节空间与协议结构上的选择性（全量具体字节入库保真，仅对指定 RFC 载荷区间赋予符号表达式）**，二者正交互补。
> 3. `Intriguer` 记 `△` 是因为其通过动态污点自动划分字段并在字段粒度求解，但依赖动态二进制插桩与自动字段推断假设，对多线程协议服务端与嵌套封装（如 `DST1` + DNS 报文 + RDATA 压缩指针）难以保证外层结构 100% 字节不变。

---

## 2. 混合与选择性动态符号执行核心代表作精读（6 篇主线 + 3 篇近邻）

### 2.1 Driller（NDSS '16）
- **完整出处**：Nick Stephens, John Grosen, Christopher Salls, Andrew Dutcher, Ruoyu Wang, Jacopo Corbetta, Yan Shoshitaishvili, Christopher Kruegel, Giovanni Vigna. *"Driller: Augmenting Fuzzing Through Selective Symbolic Execution."* Proceedings of the Network and Distributed System Security Symposium (**NDSS 2016**), San Diego, CA, USA, 2016.
- **核心机制与假设**：
  - 将程序执行空间划分为“通用隔间（compartments）”与“狭窄检查关卡（magic values / checksums）”。
  - 以廉价的 AFL 灰盒变异为主引擎，仅当 AFL 在一段时间内无法产生新覆盖（陷入停滞）时，“选择性地”调用基于 `angr` 的符号执行追踪现有队列输入并翻转未探索分支，再将求解样本回灌 AFL。
- **技术局限与本文对照**：
  1. **性能瓶颈**：底层依赖 Python/VEX 解释式符号执行（`angr`），单次追踪速度比原生代码慢 3–4 个数量级，难以扩展到 `BIND9` 等百万行级多线程协议服务端。
  2. **“选择性”的语义局限**：仅解决“何时启动符号执行”（时间/调度选择性），启动后仍对整个输入流无差别符号化，无法避免结构化报文外层封装被破坏或陷入前置哈希/协议头约束。
  3. **目标前提**：主要针对 DARPA CGC 单进程短输入二进制，缺乏面向真实多线程网络协议服务端的进程内无 socket 注入与并发安全运行时。

### 2.2 QSYM（USENIX Security '18）
- **完整出处**：Insu Yun, Sangho Lee, Meng Xu, Yeongjin Jang, Taesoo Kim. *"QSYM: A Practical Concolic Execution Engine Tailored for Hybrid Fuzzing."* Proceedings of the 27th USENIX Security Symposium (**USENIX Security '18**), pp. 745–761, Baltimore, MD, USA, 2018.
- **核心机制与假设**：
  - 放弃重量级符号 IR 解释，改用 Intel Pin 动态二进制插桩（DBI）将符号模拟紧耦合到原生执行；
  - 提出面向混合模糊测试的实用化松弛策略：**乐观求解（optimistic solving）**（在完整路径前缀不可解或超时时仅求解当前分支约束）与 **基本块裁剪（basic block pruning）**（按执行次数指数级跳过高频循环基本块）；
  - 通过直接复用 AFL 共享队列形成异步混合循环，确立了 **2 核同墙钟（1 AFL + 1 Concolic vs 2 AFL）** 的经典混合模糊测试公平评测协议。
- **技术局限与本文对照**：
  1. **DBI 开销与并发受限**：依赖 Intel Pin 运行时二进制插桩，在大型多线程服务端上带来显著翻译开销且难与复杂服务端信号/线程模型稳定共存。
  2. **整包符号化与固定求解超时缺陷**：默认将整个输入文件全字节符号化；其上游求解器硬编码 `kSolverTimeout = 10000 ms`（且遇到 `z3::unknown` 时乐观重试使单次阻塞翻倍至 ~20s），在本项目阶段 2 `BIND9 v9.20.22` 实测中因 `dns_name_hash()` 调用 `isc_halfsiphash24` 导致全量 SymCC/QSYM 运行时 RDATA 到达率为 `0/5`、单查询卡死 10–20s。
  3. **与本文关系**：本文直接继承 QSYM 的核心混合思想、基本块裁剪与 2 核同墙钟评测协议，但在编译期插桩（SymCC）底座上补齐了 **线程安全运行时**、**结构保真选择性符号化** 与 **可配置 `SYMCC_SOLVER_TIMEOUT_MS` 超时治理**。

### 2.3 Pangolin（IEEE S&P '20）
- **完整出处**：Heqing Huang, Peisen Yao, Rongxin Wu, Qingkai Shi, Charles Zhang. *"Pangolin: Incremental Hybrid Fuzzing with Polyhedral Path Abstraction."* Proceedings of the 41st IEEE Symposium on Security and Privacy (**IEEE S&P 2020**), pp. 1613–1627, 2020.
- **核心机制与假设**：
  - 指出传统混合执行（如 QSYM/Driller）把每次约束求解的中间知识丢弃，后续随机变异会频繁破坏已满足的路径前置条件；
  - 提出 **增量混合模糊测试** 与 **多面体路径抽象（polyhedral path abstraction）**：利用线性/区间约束抽象保留此前探索的解空间区域，在该约束多面体内引导后续变异与采样，提高在满足前置约束前提下发现更深分支的概率。
- **技术局限与本文对照**：
  1. **抽象表示与结构化协议错配**：多面体抽象擅长刻画连续数值或简单线性算术解空间，但难以表达变长 TLV/DNS 压缩指针/节计数/域名标签等离散结构化帧边界约束。
  2. **仍从全量输入出发**：Pangolin 聚焦“求解之后如何在抽象解空间内做增量变异”，而本文聚焦“求解之前如何按协议字段边界做具体字节保真与选择性符号化”，防止外层帧被破坏与前置哈希阻塞；二者解决的问题阶段不同且可正交叠加。

### 2.4 SymCC（USENIX Security '20）
- **完整出处**：Sebastian Poeplau, Aurélien Francillon. *"Symbolic Execution with SymCC: Don't Interpret, Compile!"* Proceedings of the 29th USENIX Security Symposium (**USENIX Security '20**), pp. 181–198, 2020.
- **核心机制与假设**：
  - 颠覆解释式与 DBI 式符号执行范式，利用 LLVM Pass 在编译期直接向 IR 注入符号追踪调用（`_sym_*`），将原生执行与符号传播编译到同一份目标机器码中，配合 QSYM 后端与 `symcc_fuzzing_helper` 协同 AFL，实现相较 QSYM 平均约 12× 的执行加速。
- **技术局限与本文对照（本项目阶段 2 实证直接修正其三项隐含假设）**：
  1. **单线程文件批处理假设**：上游 `symcc-rt` 的参数传递缓冲区（`g_function_arguments`/`g_return_value`）、影子页表与 QSYM 单例均非线程安全，直接运行于 `BIND9` 多线程 `named` 事件循环会导致内存损坏与竞态崩溃（需线程安全运行时加固）。
  2. **整包无差别符号化假设**：上游 `LibcWrappers` 对 `stdin` / `SYMCC_INPUT_FILE` 读入的所有字节一律标记符号；在结构化协议封装（如 `DST1` + DNS 报文）中，这会同时引发 **外层封装/ID/查询字段破坏**（合法率骤降）与 **前置无关阶段路径阻塞**（全量 SymCC 在 `BIND9` 上 0/5 到达 `dns_rdata_fromwire`）。
  3. **长尾不可解哈希阻塞假设**：直接继承 QSYM `10000 ms` 固定超时，缺乏按需可配置的 `SYMCC_SOLVER_TIMEOUT_MS` 治理机制，遇到解析器内部加密哈希表（`isc_halfsiphash24`）即出现 10–20s 级单查询卡死。

### 2.5 SymQEMU（NDSS '21）
- **完整出处**：Sebastian Poeplau, Aurélien Francillon. *"SymQEMU: Compilation-based symbolic execution for binaries."* Proceedings of the Network and Distributed System Security Symposium (**NDSS 2021**), 2021.
- **核心机制与假设**：
  - 将 SymCC 的编译期思想迁移到无源码二进制场景：在 QEMU 动态二进制翻译将机器码转为 TCG IR 之后、生成宿主机代码之前插入符号辅助调用，复用 SymCC 运行时后端，显著快于基于 Intel Pin 的 QSYM，且无需目标源码。
- **技术局限与本文对照**：
  1. **翻译开销与源码信息缺失**：相比直接编译期插桩的 SymCC，SymQEMU 仍承担 QEMU TCG 动态翻译、内存模拟开销且丢失高层源码类型/函数结构信息，在多线程协议服务端上吞吐显著低于原生 LLVM 插桩。
  2. **同样的全量符号化与网络边界瓶颈**：默认整包符号化且面向文件/stdin 二进制，未解决结构化协议前导封装保真与进程内无 socket 注入问题。
  3. **定位互补**：SymQEMU 适用于闭源二进制，而本文面向开源真实协议实现（`BIND9`、`Unbound`/`dnsmasq`、`c-ares`/`libpcap`/`libpng`），以源码编译换取极高吞吐与精确进程内注入。

### 2.6 FUZZOLIC（*Computers & Security* '21 & companion ICSE '21）
- **完整出处**：
  - Luca Borzacchiello, Emilio Coppa, Camil Demetrescu. *"FUZZOLIC: Mixing fuzzing and concolic execution."* ***Computers & Security***, Vol. 108, Article 102368, September 2021. DOI: `10.1016/j.cose.2021.102368`.
  - Companion work: Luca Borzacchiello, Emilio Coppa, Camil Demetrescu. *"Fuzzing Symbolic Expressions."* Proceedings of the 43rd IEEE/ACM International Conference on Software Engineering (**ICSE '21**), pp. 711–722, 2021. DOI: `10.1109/ICSE43902.2021.00071`.
- **核心机制与假设**：
  - 针对混合模糊测试中 SMT 求解器（Z3）成为主要耗时瓶颈的问题，构建基于 QEMU 的混合执行引擎 `FUZZOLIC`，并提出轻量级近似求解器 **Fuzzy-Sat**：将符号约束求解转化为对符号表达式的定向局部模糊/梯度搜索，在毫秒级快速给出可满足近似解，显著降低对重量级 SMT 求解器的依赖。
- **技术局限与本文对照**：
  1. **近似求解 vs 源头降噪**：FUZZOLIC 通过替换/近似后端求解器缓解求解慢的问题，但前端仍基于 QEMU 对完整输入进行无差别符号追踪；在复杂协议服务端中，若前置封装与哈希表路径消耗绝大部分追踪/分支查询，仅替换求解器仍无法防止生成破坏外层帧结构的非法样本。
  2. **与本文互补**：本文从 **源头输入空间（结构保真选择性符号化）** 削减 57.5%+ 无关符号字节并保持外层帧 100% 字节不变，配合 `SYMCC_SOLVER_TIMEOUT_MS=500` 直接在 Z3 层拦截不可解加密哈希长尾；理论上可与 Fuzzy-Sat 类近似后端正交结合。

### 2.7 近邻补充工作（提升 Related Work 覆盖度至 8+/10）

1. **Intriguer（ACM CCS '19）**
   - **出处**：Mingi Cho, Seoyoung Kim, Taekyoung Kwon. *"Intriguer: Field-Level Constraint Solving for Hybrid Fuzzing."* Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security (**CCS '19**), pp. 515–530, 2019.
   - **机制与对照**：通过指令级动态污点追踪自动识别输入中的多字节字段并在“字段级”求解约束以规避逐字节爆炸。与本文差异在于：Intriguer 依赖动态二进制插桩与启发式字段恢复，无法像编译期运行时显式区间（`SYMCC_SYMBOLIC_RANGES` / `SYMCC_SELECTIVE_MODE`）那样强保证协议外层封装与状态上下文 100% 具体保真，也不涉及真实多线程网络服务端的进程内无 socket 注入。
2. **SymSan（USENIX Security '22）**
   - **出处**：Ju Chen, Wookhyun Han, Mingjun Yin, Haochen Zeng, Chengyu Song, Byoungyoung Lee, Heng Yin, Insik Shin. *"SYMSAN: Time and Space Efficient Concolic Execution via Dynamic Data-flow Analysis."* Proceedings of the 31st USENIX Security Symposium (**USENIX Security '22**), pp. 2531–2548, 2022.
   - **机制与对照**：将混合执行重构为基于 LLVM DFSan 的高效动态数据流分析（AST 压缩编码 + 内存高效影子表示），相比 SymCC 大幅降低符号传播的时空开销。其核心优化在于“传播引擎更快更省内存”，但默认仍对完整输入传播符号污点，未解决结构化协议报文保真选择性符号化、哈希长尾超时治理与真实协议服务端无 socket 注入；本文的选择性符号化策略同样可迁移到 SymSan 底座。
3. **Jigsaw（IEEE S&P '22）**
   - **出处**：Ju Chen, Jinghan Wang, Chengyu Song, Heng Yin. *"Jigsaw: Efficient and Scalable Path Constraints Fuzzing."* Proceedings of the 43rd IEEE Symposium on Security and Privacy (**IEEE S&P '22**), pp. 18–35, 2022.
   - **机制与对照**：针对路径约束求解瓶颈，采用“将路径约束编译成原生字节码/函数后做高速模糊求解”的策略，与 FUZZOLIC 的 Fuzzy-Sat 类似，属于 **求解器加速层** 优化，与本文 **输入结构保真选择性符号化层** 正交。

---

## 3. DNS 解析器模糊测试与状态协议基线（3 篇 DNS + 1 篇通用状态协议）

### 3.1 ResolFuzz（ESORICS '23）
- **完整出处**：Jonas Bushart, Christian Rossow. *"ResolFuzz: Differential Fuzzing of DNS Resolvers."* Proceedings of the 28th European Symposium on Research in Computer Security (**ESORICS 2023**), Lecture Notes in Computer Science, Vol. 14344, pp. 429–448, Springer, 2023.
- **核心机制与假设**：
  - 面向递归 DNS 解析器的早期系统化差分模糊测试框架，采用基于协议规则的变异策略构造查询/响应并在多款解析器间做黑盒差分比较，重点发现响应不一致、放大攻击（如 PowerDNS Recursor）与自维持 DoS 缺陷。
- **机制局限与本文对照**：
  - 无目标源码覆盖反馈、无路径约束求解、依赖真实网络交互；规则变异虽然维持基本 DNS 语法合法性，但盲于单个解析器仓库（如 `BIND9` `dns_rdata_fromwire`）内部深层私有条件分支。

### 3.2 ResolverFuzz（USENIX Security '24）
- **完整出处**：Qifan Zhang, Xuesong Bai, Xiang Li, Haixin Duan, Qi Li, Zhou Li. *"ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing."* Proceedings of the 33rd USENIX Security Symposium (**USENIX Security '24**), pp. 253–270, Philadelphia, PA, USA, 2024. *(Distinguished Paper Award & Internet Defense Prize)*.
- **核心机制与假设**：
  - 针对递归 DNS 解析器“非崩溃逻辑缺陷（缓存投毒、资源耗尽等）”，设计受约束的查询-响应状态模糊测试框架：使用概率上下文无关文法（PCFG）生成结构合规的查询与权威响应序列，并结合跨解析器差分预言机检测 23 个真实漏洞。
- **机制局限与本文对照**：
  - 依然属于 **黑盒文法驱动** 范式：缺乏源码边覆盖反馈与路径约束求解能力，无法感知特定实现（如 `BIND9` / `Unbound`）内部针对复杂 RDATA 字段、指针偏移、特定记录标志位组合的深层分支条件；且通过真实网络栈驱动解析器，吞吐与深层分支穿透能力受限。

### 3.3 BGF-DR（*Computers & Security* '26）
- **完整出处**：Jie Ying, Jun Li, Ruoxi Chen, Hongxin Su, Tiantian Zhu. *"BGF-DR: Bidirectional Greybox Fuzzing for DNS Resolver Vulnerability Discovery."* ***Computers & Security***, Vol. 162, Article 104809, March 2026. DOI: `10.1016/j.cose.2025.104809`.
- **核心机制与假设**：
  - 指出递归 DNS 解析器同时兼具“服务端（接收入站客户端查询）”与“客户端（向上游权威发起出站递归解析并维护有状态缓存）”双向角色；
  - 设计 **双向灰盒模糊测试** 框架，同时利用入站查询与出站响应路径的代码覆盖反馈驱动状态化变异，有效弥补纯黑盒 DNS 模糊器对源码分支不可见的不足。
- **机制局限与本文对照**：
  - 虽引入源码覆盖反馈（较 `ResolverFuzz`/`ResolFuzz` 迈出关键一步），但仍完全依赖灰盒启发式/规则变异，不包含路径约束求解或选择性动态符号执行；面对多字节联动条件、精确字段值/标志组合或深层解析状态守卫时，仍受限于随机变异的“碰运气”瓶颈。

### 3.4 AFLNet（IEEE ICST '20 — 状态协议灰盒参照背景）
- **完整出处**：Van-Thuan Pham, Marcel Böhme, Abhik Roychoudhury. *"AFLNet: A Greybox Fuzzer for Network Protocols."* Proceedings of the 13th IEEE International Conference on Software Testing, Verification and Validation (**ICST 2020**), pp. 460–465, 2020.
- **核心机制与假设**：
  - 首个结合代码覆盖与协议状态机覆盖（通过服务端响应码推断状态）的灰盒网络协议模糊测试器，以真实抓包消息序列为种子，通过真实 socket 循环回放变异。
- **机制局限与本文对照**：
  - 既无路径约束求解，又受限于真实网络 socket I/O 边界（一旦直接对接符号执行会在系统调用边界发生污点断链）；为本文 §2 Background 阐明“为何必须引入进程内无 socket 注入与选择性符号化”提供直接参照。

---

## 4. 对论文 §2（Background & Related Work）的直接写作映射

1. **三元机制性缺口（严禁使用“前人未找到漏洞”立论）**：
   - **缺口一（黑盒文法/规则 DNS 工具：`ResolFuzz`、`ResolverFuzz`）**：保结构但盲于源码私有分支（Table 1 前两列均为 `✗`）。
   - **缺口二（源码灰盒/双向灰盒协议工具：`AFL++ / CmpLog`、`AFLNet`、`BGF-DR`）**：具备源码边覆盖，但缺乏 SMT 路径约束求解，难以精准穿透复杂多条件深层解析分支（Table 1 第 2 列为 `✗`/`△`）。
   - **缺口三（通用混合/编译期符号执行：`Driller`、`QSYM`、`Pangolin`、`SymCC`、`SymQEMU`、`FUZZOLIC`、`SymSan`）**：具备路径约束求解，但默认整包无差别符号化且面向单进程文件输入，在真实多线程结构化协议服务端上同时撞上 **外层帧结构破坏**、**前置无关阶段/加密哈希路径阻塞** 与 **网络 socket 污点断链** 三重壁垒（Table 1 后两列均为 `✗`/`△`）。
2. **术语精准区隔（回应审稿人预期追问）**：
   - 明确区分 `Driller` 的“调度时机选择性（when to invoke concolic）”与本文的“结构保真字节空间选择性（which payload ranges to symbolize while keeping concrete bytes byte-complete）”；
   - 明确区分 `FUZZOLIC`/`Jigsaw` 的“后端求解加速”、`SymSan` 的“数据流传播加速”与本文的“前端源头输入空间选择性裁剪 + 单查询超时治理”，说明本文工作与上述优化正交互补。
3. **自评文献覆盖度跃迁**：
   - 本笔记覆盖 **6 篇核心混合/编译期符号执行代表作 + 3 篇近邻字段/数据流/约束模糊代表作 + 3 篇最新 DNS 模糊测试基线 + 1 篇经典状态协议灰盒基线**（共 13 篇可核验顶会/核心期刊文献，横跨 2016–2026），满足前置门禁 A（将文献覆盖自评从 `6/10` 提升至 `8+/10`）要求。
