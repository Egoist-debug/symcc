# 面向结构化协议的选择性动态符号执行有效种子生成概率数学建模

> **文档定位**：从概率论、约束投影与排队动力学角度，严格建模“结构保真选择性动态符号执行（Structure-Preserving Selective DSE）”生成**结构合法、覆盖新增且被灰盒模糊器采纳的有效种子**的概率机制；首先系统检视本文初稿与原始代表论文中的既有数学建模，再构建面向字节区间选择掩码 $S$ 的统一概率理论模型，并用已完成的 BIND9（`arm64_20261216`）实测数据进行参数标定与定量验证。

---

## 1. 本文初稿与原始论文的数学建模检视

在构造本文模型前，先核查 **本文论文初稿**（`selective-dse-paper/sections/{03_design,05_discussion}.tex`）与 **6 篇直接相关的原始经典论文** 是否已有可复用的数学框架，以及它们各自缺少的关键维度：

| 文献 / 出处 | 已有数学建模形式 | 可直接借鉴的建模思想 | 对本文问题的缺口（为何不能直接套用） |
| :--- | :--- | :--- | :--- |
| **本文初稿** (`03_design.tex`, `05_discussion.tex`) | 输入字节序列 $x=(x_0,\dots,x_{L-1})$ 与选区子集 $S \subseteq [0,L)$；三轮交集去噪 $C_3 = \bigcap_{r=1}^3 \mathrm{Edges}_ {r}$ 与增量 $\Delta_{\text{stable}} = C_3 \setminus B_5$ | 已建立 concrete-symbolic 解耦符号约定；在 §5 定性提出“粒度甜点区（Framing Preservation vs. Branch-Predicate Density）” | 尚未将“有效种子生成概率”“粒度甜点区最优化”以及“双核混合排队空转”写成严格概率与优化定理 |
| **S2E** (Chipounov et al., ASPLOS'11 / TOCS'12) | **执行一致性模型（Execution Consistency Models）**：形式化符号域与具体域切换时的具体化（concretization）约束关系（Strict vs. Relaxed Consistency） | 首次将“选择性符号执行”形式化为受控具体化投影：用具体值固定非关键子系统，换取状态空间可控 | 聚焦系统栈模块边界（OS/驱动/库）的调用级具体化，未建立字节级掩码 $S$ 到协议合法性概率 $\mathbb{P}(\mathcal{V}(x')=1)$ 的显式映射 |
| **PSE** (Geldenhuys et al., ISSTA'12; Filieri et al., ICSE'13) | **概率符号执行（Probabilistic Symbolic Execution）**：利用模型计数（#SAT）定义路径概率 $P(\pi) = \lvert\mathrm{Sol}(pc_\pi)\rvert / \lvert\mathcal{X}\rvert$ | 将分支/路径满足概率表达为解空间测度比，奠定条件约束概率化基础 | 假设完整精确求解与已知输入先验分布，不涉及混合模糊测试中的乐观求解松弛、单查询超时截断与帧结构破坏 |
| **QSYM** (Yun et al., USENIX Sec'18) | **乐观求解（Optimistic Solving）**：当完整路径合取 $PC(\pi) = \bigwedge_{i=1}^k c_i$ 不可解或超时，松弛为局部尾部约束 $\neg c_k$ 单独求解 | 直接刻画了 SymCC/QSYM 后端真实求解行为——这也是全量符号化破坏外层协议帧的根本数学机制 | 仅给出松弛策略定义，未分析乐观求解在省略前缀约束 $c_{\text{frame}}$ 时导致协议合法率崩塌的量化代价 |
| **DigFuzz** (Zhao et al., NDSS'19) | **蒙特卡洛路径概率优先级**（ $MCP^3$ ）：将灰盒变异视作随机采样，沿路径分支乘积估计路径命中概率 $P_{\text{fuzz}}(\pi)=\prod_i p_i$，按 $1-P_{\text{fuzz}}(\pi)$ 调度最难路径给符号执行 | 建立“灰盒难达概率”与“混合调度”之间的概率桥梁 | 聚焦**调度侧**（挑选哪条路径交给 concolic），假设进入 concolic 后的整包输入本身已合理符号化，不建模输入空间裁剪 $S$ |
| **SymCC** (Poeplau & Francillon, USENIX Sec'20) | 编译期 IR 插桩语义与符号传播规则（`_sym_*` 运行时映射） | 给出编译期原生执行 + 符号传播的系统抽象与时间开销优势 | 偏重编译系统实现，论文未建立有效种子概率或字节选区最优化的数学模型 |
| **Pangolin** (Huang et al., IEEE S&P'20) | **多面体路径抽象（Polyhedral Path Abstraction）**：将线性路径约束抽象为凸多面体 $\widehat{pc}(\pi) = \lbrace x \mid Ax \le b \rbrace$，用 Dikin Walk 在多面体内近均匀采样 $x \sim \mathcal{P}(\widehat{pc})$ 以提升满足前置约束的概率 | 展示如何通过保留合法解空间几何结构来提高有效样本采样概率 | 聚焦**求解之后**的线性多面体增量采样，难以刻画变长 TLV / DNS 压缩指针 / 节计数等离散帧边界，且前端仍为全量符号化 |

**核心理论定位**：上述经典模型分别刻画了“系统调用边界具体化（S2E）”“路径解空间测度（PSE）”“单分支乐观松弛（QSYM）”“调度优先级（DigFuzz）”与“求解后多面体采样（Pangolin）”，但均未建立“前端输入字节选区 $S$ + 乐观求解 + 哈希超时截断 $\tau$ 到协议有效种子概率 $P_{\text{valid}}(S,\tau)$ 与双核混合覆盖产出”的闭环概率模型。下文补齐这一理论主线。

---

## 2. 形式化定义与结构化输入空间三层剖分

设目标程序 $P$ 的单次输入为定长或变长字节序列 $x = (x_0, x_1, \dots, x_{L-1}) \in \mathcal{X} = \Sigma^L$（其中 $\Sigma = \lbrace 0,\dots,255 \rbrace$）。给定一条具体种子 $x^{(0)} \in \mathcal{X}$，其在 $P$ 上的具体执行轨迹经过条件分支序列 $\pi(x^{(0)}) = (b_1, b_2, \dots, b_M)$，对应路径谓词 $c_1(x), c_2(x), \dots, c_M(x)$（均在 $x^{(0)}$ 上取值为真）。

### 定义 1（结构化协议输入字节的三层语义剖分）

对于具备外层封装与嵌套载荷的协议输入（如 `DST1` + DNS、PCAP、PNG），将索引集 $[0, L) = \lbrace 0, \dots, L-1 \rbrace$ 剖分为三个互斥语义层：

$$
[0, L) = F \sqcup M_{\text{meta}} \sqcup D_{\text{leaf}}
$$

- $F$（**外层封装与协议固定帧头层**）：如 `DST1` 容器头、客户端查询段、外层魔数与长度封装、或 DNS 固定头中的事务 ID/QR/QDCOUNT；改变 $F$ 中字节极易破坏传输封装或触发前置校验拒收，且部分字段在解析前即进入加密哈希查找。
- $M_{\text{meta}}$（**载荷层结构与控制元数据**）：如 DNS Response Sections 中的域名标签、压缩指针标记、RR `TYPE` / `CLASS` / `TTL` / `RDLENGTH`、EDNS OPT 与 DNSSEC 记录元字段；该层密集驱动解析状态机、Bailiwick 校验、缓存准入与 DNSSEC 分支谓词。
- $D_{\text{leaf}}$（**叶子数据载荷层**）：如纯数值型 IPv4/IPv6 `A`/`AAAA` RDATA 字节；在多数解析路径中仅作定长拷贝入缓存，分支谓词依赖密度极低。

### 定义 2（具体-符号解耦与约束投影）

给定选择掩码 $S \subseteq [0, L)$ 与其补集 $\bar{S} = [0, L) \setminus S$，将任意输入分解为 $x = (x_S, x_{\bar{S}})$。本文运行时对所有字节保留完整具体缓冲，仅对 $i \in S$ 绑定符号变量，对 $i \notin S$ 固定为具体值 $x^{(0)}_ {\bar{S}}$。由此诱导出每个分支谓词的**选区投影**：

$$
c_j^{(S)}(x_S) := c_j\left(x_S, x^{(0)}_{\bar{S}}\right)
$$

记分支 $b_j$ 实际依赖的输入字节索引集合为 $\mathrm{dep}(b_j) \subseteq [0, L)$，则分支 $b_j$ 在选区 $S$ 下**符号可见（触发求解器查询）**的指示变量为：

$$
\alpha_j(S) := \mathbf{1}\big[\mathrm{dep}(b_j) \cap S \neq \emptyset\big] \in \lbrace 0, 1 \rbrace
$$

据此将轨迹 $\pi(x^{(0)})$ 上的分支集合划分为三类：

- $\mathcal{B}_ {F}$：外层封装与前置语法拒收守卫分支（取反后必然破坏外层帧）；
- $\mathcal{B}_ {H}$：依赖难解加密哈希/单向函数（如 BIND9 内部 `dns_name_hash` → `isc_halfsiphash24`）的分支；
- $\mathcal{B}_ {P}$：深层载荷解析与协议状态机目标分支（如 `dns_rdata_fromwire`、压缩指针展开、DNSSEC/NSEC3/缓存准入逻辑）。

在选区 $S$ 下产生的活跃求解查询数分别为 $N_F(S) = \sum_{j \in \mathcal{B}_ {F}} \alpha_j(S)$、 $N_H(S) = \sum_{j \in \mathcal{B}_ {H}} \alpha_j(S)$、 $N_P(S) = \sum_{j \in \mathcal{B}_ {P}} \alpha_j(S)$，总查询数 $Q(S) = N_F(S) + N_H(S) + N_P(S)$。

### 定义 3（两层协议合法性谓词）

定义候选样本 $x' \in \mathcal{X}$ 的结构合法性指示函数为外层封装合法性与内层协议语义合法性的乘积：

$$
\mathcal{V}(x') = \mathcal{V}_{\text{frame}}(x'_F) \cdot \mathcal{V}_{\text{sem}}(x') \in \lbrace 0, 1 \rbrace
$$

其中 $\mathcal{V}_ {\text{frame}}$ 仅依赖外层封装字节 $F$（如 `DST1` 魔数、保留字节、段长和与总长一致）， $\mathcal{V}_ {\text{sem}}$ 检验 DNS 响应报文可完整解析（节计数、域名标签边界、`RDLENGTH` 与有效载荷边界一致等）。

---

## 3. 有效种子生成概率的四阶段条件概率链（核心定理）

在单查询求解超时上限 $\tau$（`SYMCC_SOLVER_TIMEOUT_MS`）与单种子执行预算 $T$（`seed_timeout` / `reply_timeout`）约束下，对轨迹上某目标分支 $b_j$ 进行翻转求解并最终产出一条被 AFL++ 采纳、带来真实新覆盖的合法有效种子 $x'$，等价于四个有序事件相继发生：

$$
E_{\text{eff}}(j) = E_{\text{reach}}(j) \cap E_{\text{sat}}(j) \cap E_{\text{valid}}(j) \cap E_{\text{adopt}}(j)
$$

按链式法则分解为四阶段条件概率乘积：

$$
P_{\text{eff}}(j; S, \tau, T) = \underbrace{\mathbb{P}\big(E_{\text{reach}}(j)\big)}_{\text{Stage 1: Reachability}} \cdot \underbrace{\mathbb{P}\big(E_{\text{sat}}(j) \mid E_{\text{reach}}\big)}_{\text{Stage 2: Solvability}} \cdot \underbrace{\mathbb{P}\big(\mathcal{V}(x')=1 \mid E_{\text{sat}}\big)}_{\text{Stage 3: Validity}} \cdot \underbrace{\mathbb{P}\big(E_{\text{adopt}}(x') \mid \mathcal{V}(x')=1\big)}_{\text{Stage 4: Adoption}}
$$

四项依次对应：① **预算内可达**、② **单查询超时内可解**、③ **协议结构保真**、④ **新边过筛与 AFL 采纳**。下面逐阶段给出显式数学刻画与定理推导。

---

### 阶段 1：预算内可达概率与加密哈希长尾阻塞

到达分支 $b_j$ 之前已消耗的累积墙钟时间为：

$$
T_{\text{prefix}}(j; S, \tau) = t_{\text{trace}}(j; S) + \sum_{k \lt j, \enspace \alpha_k(S) = 1} \min\big(t_{\text{solve}}(b_k), \tau_{\text{eff}}\big)
$$

其中 $t_{\text{trace}}(j; S)$ 为编译期原生与符号传播耗时（随 $\lvert S \rvert$ 单调增）， $\tau_{\text{eff}} = \kappa \tau$ 为单查询最大阻塞时长（在 QSYM 乐观重试机制下，主查询超时后触发一次乐观重试，故 $\kappa \approx 2$）。

对前置查询中落入加密哈希分支的集合 $\mathcal{B}_ {H, k \lt j}(S) = \lbrace k \lt j : k \in \mathcal{B}_ {H}, \enspace \alpha_k(S)=1 \rbrace$，由于密码学哈希（如 SipHash-2-4）在 SMT 比特向量理论下满足 $\mathbb{P}(t_{\text{solve}}(b_k) \gt \tau) \approx 1$，几乎每次查询都打满上限 $\tau_{\text{eff}}$。而普通解析分支耗时 $t_{\text{parse}}$ 服从轻尾分布（BIND9 实测 98%+ 位于 `0.5–45 ms`）。由此得：

#### 命题 1（哈希长尾饥饿与双重截断下界）

设分支 $b_j \in \mathcal{B}_ {P}$ 之前存在 $h_j(S) = \lvert \mathcal{B}_ {H, k \lt j}(S) \rvert$ 个活跃哈希查询与 $n_j(S)$ 个活跃普通查询（均值耗时 $\mu_p \ll \tau$）。若满足

$$
h_j(S) \cdot \kappa \tau + n_j(S) \cdot \mu_p + t_{\text{trace}}(j; S) \gt T
$$

则 $\mathbb{P}(E_{\text{reach}}(j)) \to 0$（即深层载荷代码在预算 $T$ 内概率性不可达）。反之，由马尔可夫不等式，当减少前置符号字节使 $h_j(S) \le h_j(\text{Full})$ 且将 $\tau$ 压缩至 $\tau \ll T / (\kappa h_j(S))$ 时，可达概率满足严格下界：

$$
\mathbb{P}\big(E_{\text{reach}}(j; S, \tau, T)\big) \ge 1 - \frac{t_{\text{trace}}(j; S) + n_j(S)\mu_p + h_j(S)\kappa\tau}{T}
$$

**实证验证（BIND9 RQ1）**：
- 在 `Full`（ $h_j$ 高）+ QSYM 默认 $\tau = 10\text{ s}$（ $\kappa \tau \approx 20\text{ s}$ ）下，单次前置域名哈希查询即可吃光 $T = 5\text{ s}$ 响应窗口，实测 `dns_rdata_fromwire` 到达率 **`0/5 = 0%`**；即使在 `sections` 模式下，当 $\tau$ 升至 `10,000 ms` 时，超时率仍高达 **`20%`（3/15）**、平均墙钟暴涨至 `26.04 s`（最大 `93.02 s`）。
- 切换至 `dst1_response_sections` + $\tau \in [100, 500]\text{ ms}$ 后，超时率降为 **`0%`（0/15）**，平均求解耗时仅 `1.49–2.63 s`，RDATA 到达率恢复 **`5/5 = 100%`**。

---

### 阶段 2：单查询在超时上限内可满足概率（维度缩减 vs 过约束权衡）

在选区 $S$ 下，求解器面对的反转公式为：

$$
\Phi_j^{(S)}(x_S) = \left(\bigwedge_{k \in \mathcal{D}(j)} c_k^{(S)}(x_S)\right) \land \neg c_j^{(S)}(x_S)
$$

（在 QSYM 乐观回退时退化为 $\Phi_{j,\text{opt}}^{(S)}(x_S) = \neg c_j^{(S)}(x_S)$），其超时内可解概率为：

$$
p_{\text{sat}}(j \mid S, \tau) = \mathbb{P}\Big(\mathrm{SAT}\big(\Phi_j^{(S)}\big) \land t_{\text{solve}}\big(\Phi_j^{(S)}\big) \le \tau\Big)
$$

选区缩减（ $S \subsetneq [0, L)$ ）对此概率产生两个方向相反的效应：
1. **求解加速正向效应（降维）**：自由位向量维度由 $8L$ 缩减至 $8\lvert S \rvert$，无关前置子句全部恒真化简（常量折叠），使 $t_{\text{solve}}(\Phi_j^{(S)})$ 显著下降，从而提高 $\mathbb{P}(t_{\text{solve}} \le \tau)$。BIND9 RQ2 实测显示，符号字节减少 `56.6%` 直接带来总 Z3 查询数 `-61.5%`、Z3 总求解时间 **`-73.1%`**（`2,749.9 s → 740.1 s`）。
2. **跨边界耦合负向效应（过约束）**：若分支 $b_j$ 同时强耦合 $S$ 内与 $\bar{S}$ 内字节（例如 $x_i = x_{i'}$ 且 $i \in S, i' \in \bar{S}$），则 $\mathrm{SAT}(\Phi_j^{(S)}) \implies \mathrm{SAT}(\Phi_j^{\text{Full}})$，但反向未必成立，即解空间投影满足 $\mathrm{Sol}(\Phi_j^{(S)}) \subseteq \mathrm{Proj}_ {S}(\mathrm{Sol}(\Phi_j^{\text{Full}}))$。当 $S$ 保留完整载荷节内相关字段（ $M_{\text{meta}} \cup D_{\text{leaf}} \subseteq S$ ）时，绝大多数解析约束完全封闭在 $S$ 内部，此过约束损失可忽略。

---

### 阶段 3：结构合法性保真概率（核心定理 1）

这是选择性符号执行相对全量符号执行产生**数量级有效率跃升**的核心数学机制。

设父种子 $x^{(0)}$ 本身外层封装合法，即 $\mathcal{V}_ {\text{frame}}(x^{(0)}_ {F}) = 1$。考虑一次任意被求解器产出的候选样本 $x'$，其来源分支 $b_j$ 按活跃查询比例随机落入外层封装分支 $\mathcal{B}_ {F}$（概率 $\rho_F(S) = N_F(S) / (N_F(S)+N_P(S))$）或载荷分支 $\mathcal{B}_ {P}$（概率 $1 - \rho_F(S)$）：

**情况 A**：若 $b_j \in \mathcal{B}_ {F}$（外层封装守卫被取反），由于外层封装校验守卫正是 $\mathcal{V}_ {\text{frame}}$ 的必要条件，取反 $\neg c_j$ 生成的解必然违背外层封装：

$$
\mathbb{P}\big(\mathcal{V}_{\text{frame}}(x') = 1 \mid b_j \in \mathcal{B}_F\big) = 0
$$

**情况 B1**：若 $b_j \in \mathcal{B}_ {P}$ 且采用**全量符号化**（ $F \subseteq S$ ），当触发 QSYM 乐观求解（省去前缀约束 $\bigwedge_{k \in \mathcal{B}_ {F}} c_k$）或求解器对自由字节赋值漂移时，任何共享字节或无约束的 $F$ 字节发生翻转都会破坏外层封装，记该失真率为 $\eta_F \in (0, 1)$：

$$
\mathbb{P}\big(\mathcal{V}_{\text{frame}}(x') = 1 \mid b_j \in \mathcal{B}_P, \text{Full}\big) = 1 - \eta_F
$$

**情况 B2**：若 $b_j \in \mathcal{B}_ {P}$ 且采用**帧不交选择性符号化**（ $S \cap F = \emptyset$ ），运行时将 $x'_ {F} \equiv x^{(0)}_ {F}$ 从具体缓冲逐字节原样序列化，故不论后端是否使用非完备的乐观求解，均有确定性不变量：

$$
x'_F = x^{(0)}_F \implies \mathcal{V}_{\text{frame}}(x') = \mathcal{V}_{\text{frame}}(x^{(0)}) = 1
$$

综合上述情况，即可证明核心定理：

#### 定理 1（乐观求解下的零帧失真不变性与有效种子概率增益下界）

设父种子满足 $\mathcal{V}_ {\text{frame}}(x^{(0)}) = 1$。则单次生成候选的协议合法概率为：

$$
p_{\text{valid}}(S) = \mathbb{P}\big(\mathcal{V}(x') = 1 \mid S\big) = \big(1 - \rho_F(S)\big) \cdot \big(1 - \eta_F(S)\big) \cdot p_{\text{sem}}(S)
$$

其中 $p_{\text{sem}}(S) = \mathbb{P}(\mathcal{V}_ {\text{sem}}(x') = 1 \mid \mathcal{V}_ {\text{frame}}(x')=1, b_j \in \mathcal{B}_ {P}, S)$。当选择掩码与外层帧不交（ $S_{\text{sel}} \cap F = \emptyset$ ）时，必有 $\rho_F(S_{\text{sel}}) = 0$ 且 $\eta_F(S_{\text{sel}}) = 0$，从而：

1. 外层封装保真概率严格等于 $1$： $\mathbb{P}(\mathcal{V}_ {\text{frame}}(x') = 1 \mid S_{\text{sel}}) = 1 \gt (1 - \rho_F(\text{Full}))(1 - \eta_F(\text{Full}))$；
2. 相对全量符号化的合法概率倍增因子为：

$$
\mathcal{G}_{\text{valid}} = \frac{p_{\text{valid}}(S_{\text{sel}})}{p_{\text{valid}}(\text{Full})} = \frac{1}{\big(1 - \rho_F(\text{Full})\big)\big(1 - \eta_F(\text{Full})\big)} \cdot \frac{p_{\text{sem}}(S_{\text{sel}})}{p_{\text{sem}}(\text{Full})}
$$

**实证标定（BIND9 RQ1 & RQ2）**：
- **RQ1 有效响应率**：`Full` 为 `7.61%`，`dst1_response_sections` 为 `30.38%–36.01%`，实测倍增因子 $\widehat{\mathcal{G}}_{\text{valid}}$ 约为 **`4.0×–4.7×`**；反推在全量模式下外层封装分支占比与乐观失真导致的综合报废率 $1 - (1-\rho_F)(1-\eta_F)$ 约为 **`75%–79%`**。
- **RQ2 直接产出队列（`symcc_sync/queue`）**：`selective_symcc_afl` 严格 DST1 封装合法率为 **`100.0%`（963/963）**，精确验证定理 1 的确定性不变量 $\mathbb{P}(\mathcal{V}_ {\text{frame}}=1)=1$；而 `full_symcc_afl` 即使经过了覆盖过滤，其 `symcc_sync/queue` 仍有 `5.3%` 的封装损坏样本（`94.7%`），可解析 DNS 响应率也低了 `8.7` 个百分点（`63.6% vs 72.3%`）。

---

### 阶段 4：端到端有效种子漏斗与条件增益

一条合法候选 $x'$ 进入 `symcc_sync/queue`（过筛留存）并最终被 AFL++ 同步采纳（`corpus_imported`），还需通过覆盖率新颖性过滤与 AFL 队列去重：

$$
\hat{P}_{\text{eff}}(S) = \underbrace{\mathbb{P}(\text{Staged} \mid \text{Generated}, S)}_{p_{\text{stage}}(S)} \cdot \underbrace{\mathbb{P}(\text{Imported} \mid \text{Staged}, S)}_{p_{\text{adopt}}(S)}
$$

因为无效外层帧样本至多只能命中极少数早期出错返回边（很快饱和），真正持续产出未探索深层解析边的几乎全来自合法载荷样本，故 $p_{\text{stage}}(S) \propto p_{\text{valid}}(S) \cdot \mathbb{P}(\text{NewEdge} \mid \mathcal{V}=1, S)$。

**BIND9 RQ2 6 小时实测端到端标定**：

| 阶段概率分量 | `full_symcc_afl`（3 轮均值） | `selective_symcc_afl`（3 轮均值） | 实测提升倍数 |
| :--- | :---: | :---: | :---: |
| 生成候选总数 $G$ | `84,693` | `28,242` | `0.33×`（噪声少 3 倍） |
| 过筛留存概率 $p_{\text{stage}} = \text{Staged} / G$ | `195.0 / 84,693 = 0.230%` | `321.0 / 28,242 = 1.137%` | **4.94×** |
| AFL 采纳概率 $p_{\text{adopt}} = \text{Imported} / \text{Staged}$ | `35.7 / 195.0 = 18.31%` | `165.3 / 321.0 = 51.50%` | **2.81×** |
| **端到端有效种子概率** $\hat{P}_ {\text{eff}} = \text{Imported} / G$ | **`0.0421%`** (`4.21×10⁻⁴`) | **`0.5853%`** (`5.85×10⁻³`) | **13.90×** |
| AFL 队列下游放大系数 $\alpha_{\text{amp}}$（后代 / 导入） | `0.67×` (`24.0 / 35.7`) | **`1.50×`** (`247.3 / 165.3`) | **2.24×** |
| 每条生成候选的**期望全队列贡献** $\hat{P}_ {\text{eff}} \cdot (1 + \alpha_{\text{amp}})$ | `7.04 × 10⁻⁴` | **`1.46 × 10⁻²`** | **20.8×** |

> **关键洞见**：虽然 `selective_symcc_afl` 单轮只生成了 `full_symcc_afl` 三分之一的候选，但因为**单条候选成为被 AFL 采纳的有效种子的概率高出 13.9 倍**（考虑 AFL 下游裂变后代后，单条候选的期望全队列贡献高出 **20.8 倍**），最终反而向 AFL 输送了 **4.6 倍** 的导入种子与 **10.3 倍** 的下游后代，贡献了全队列 **`25.6%`** 的 `+cov` 新边种子（对比 `full` 仅 `4.3%`）。

---

## 4. “粒度甜点区”的约束最优化模型（为何并非选区越小越好）

为了回答论文 §5 的核心理论问题——“为什么缩减到 `dst1_response_rdata` 反而退化，而存在一个最优中间粒度 $S^{\ast}$？”——定义单次种子执行下，选区 $S$ 与超时 $\tau$ 的**期望有效新边种子产出** $Y(S, \tau)$ 及**单位时间有效种子产出率** $\lambda_{\text{eff}}(S, \tau)$：

$$
Y(S, \tau) = \sum_{j \in \mathcal{B}_P} \alpha_j(S) \cdot \mathbb{P}\big(E_{\text{reach}}(j; S, \tau, T)\big) \cdot p_{\text{sat}}(j \mid S, \tau) \cdot p_{\text{valid}}(j \mid S) \cdot p_{\text{novel}}(j)
$$

$$
\lambda_{\text{eff}}(S, \tau) = \frac{Y(S, \tau)}{\mathbb{E}[W(S, \tau)]}
$$

定义选区 $S$ 在载荷解析阶段的**分支谓词覆盖势（Branch-Bearing Predicate Density）**为 $\mu(S) := \sum_{j \in \mathcal{B}_ {P}} \alpha_j(S)$。观察两股互相抗衡的单调力：

1. 随着 $S$ 扩大（ $D_{\text{leaf}} \subset M_{\text{meta}} \cup D_{\text{leaf}} \subset H_{\text{dns}} \cup M_{\text{meta}} \cup D_{\text{leaf}} \subset [0,L)$ ）：
   - 分支可见势 $\mu(S)$ **单调非降**： $\mu(D_{\text{leaf}}) \ll \mu(M_{\text{meta}} \cup D_{\text{leaf}}) \le \mu(H_{\text{dns}} \cup M_{\text{meta}} \cup D_{\text{leaf}}) \approx \mu(\text{Full})$；
   - 结构保真与效率因子 $\Phi_{\text{eff}}(S, \tau) := \bar{P}_ {\text{reach}}(S,\tau) \cdot p_{\text{valid}}(S) / \mathbb{E}[W(S,\tau)]$ 在跨越封装边界 $F$ 时**断崖式下跌**（ $\rho_F, N_H$ 骤增）。

#### 定理 2（粒度甜点区最优条件）

在三层语义剖分 $[0,L) = F \sqcup M_{\text{meta}} \sqcup D_{\text{leaf}}$ 下，若 $F$ 中字节仅触发封装/哈希分支（不增加 $\mathcal{B}_ {P}$ 覆盖势），而 $M_{\text{meta}}$ 承载绝大多数载荷条件谓词（ $\mu(M_{\text{meta}} \cup D_{\text{leaf}}) \gg \mu(D_{\text{leaf}})$ ），则产出率目标 $\lambda_{\text{eff}}(S, \tau)$ 关于 $S$ 呈**单峰（非单调）形态**：

- **过细端**（ $S = D_{\text{leaf}}$，`rdata`）：虽然 $\rho_F = 0$，但对定长数值型记录（如 `A`/`AAAA` 20B IP 地址）， $\forall j \in \mathcal{B}_ {P}, \enspace \mathrm{dep}(b_j) \cap D_{\text{leaf}} = \emptyset \implies \mu(D_{\text{leaf}}) = 0 \implies Y(D_{\text{leaf}}, \tau) = 0$（求解器“饿死”）；
- **过粗端**（ $S \supseteq F$，`full`）： $\mu(S)$ 已达上限，但引入 $N_F(S) \gt 0, \enspace N_H(S) \gt 0$ 使 $p_{\text{valid}}$ 骤降 4× 以上且 $\mathbb{E}[W]$ 暴涨， $\lambda_{\text{eff}}$ 严重劣化；
- **理论甜点区**（ $S^{\ast} = M_{\text{meta}} \cup D_{\text{leaf}}$，`sections`）：同时满足**帧不交性**（ $S^{\ast} \cap F = \emptyset$ ）与**元字段完备性**（ $M_{\text{meta}} \subseteq S^{\ast}$ ），位于帕累托最优前沿。

### 边界层 $H_{\text{dns}}$ 的精细预测（解释 `dst1_response_full` vs `dst1_response_sections`）

将 DNS 响应的 12 字节固定头进一步拆分为 $H_{\text{dns}} = H_{\text{match}} \sqcup H_{\text{flag}}$：
- $H_{\text{match}}$（TXID、QR、QDCOUNT）：属于强匹配/封装守卫，变异它们几乎必然被解析器丢弃（降低 $p_{\text{valid}}$）；
- $H_{\text{flag}}$（RCODE、AA、TC、AD、CD）：驱动响应语义分支（如截断重试、权威/DNSSEC 认证状态机、NXDOMAIN/SERVFAIL 负缓存）。

我们的模型**直接解释了 BIND9 RQ1 实测的细微差异**：
- `dst1_response_full`（包含 $H_{\text{dns}}$）相比 `dst1_response_sections`（不含 $H_{\text{dns}}$），因引入 $H_{\text{flag}}$ 使稳定新增边从 `4,328` 增至 **`4,602`（+274）**，但同时因引入 $H_{\text{match}}$ 使有效响应率从 **`30.38%`** 降至 `24.60%`、墙钟从 `7.60 s` 增至 `8.51 s`。
- **可检验的理论新预测**：若在后续工作中采用更精细的字段级掩码 $S^{\star\star} = H_{\text{flag}} \cup M_{\text{meta}} \cup D_{\text{leaf}}$（冻结 TXID/QR/QDCOUNT，仅开放 Flags/RCODE 与 Sections），理论上将同时获得 `response_full` 的 `+274` 边覆盖增益与 `response_sections` 的 `30%+` 合法率。

---

## 5. 双核混合系统排队动力学模型（解释 6h 实测反差与 P1 联合臂破局机制）

单种子模型解释了为什么 `selective_symcc_afl` 碾压 `full_symcc_afl`，但要解释“为何 2 核 6h 等墙钟下 `selective_symcc_afl` 总边数（`5,444`）仍低于 2 核 `afl_dst1_mutator`（`5,952`）”，必须把模型从单种子提升到 **2 核耦合动力学与排队系统**。

### 5.1 种子喂料率与 Core 2 “快求解饥饿悖论”

设 Core 1（AFL++）发现新队列种子的瞬时速率为 $q_{\text{AFL}}(t) = \mathrm{d}Q_{\text{AFL}}/\mathrm{d}t$（受覆盖探索的幂律衰减规律支配， $q_{\text{AFL}}(t) \propto t^{-\beta}, \enspace \beta \in (0.5, 1)$ ），其在总时长 $W$ 内的平均速率记为 $\bar{q}_ {\text{AFL}}$；队列中满足选择性符号化前置格式条件（通过 `wire_eligible` 与 `section_eligible` 门禁）的比例为 $p_{\text{elig}}(\text{AFL})$。则进入 Core 2（SymCC）的有效种子到达率为：

$$
\lambda_{\text{feed}}(t) = p_{\text{elig}}(\text{AFL}) \cdot q_{\text{AFL}}(t)
$$

Core 2 的服务速率为 $\mu_{\text{sym}}(S, \tau) = 1 / \mathbb{E}[W(S, \tau)]$。由排队论（G/G/1 模型），在总墙钟 $W$ 内 Core 2 的平均算力利用率为：

$$
\rho_2(S, \tau) = \min\left(1, \frac{\bar{\lambda}_{\text{feed}}}{\mu_{\text{sym}}(S, \tau)}\right) = \min\Big(1, p_{\text{elig}}(\text{AFL}) \cdot \bar{q}_{\text{AFL}} \cdot \mathbb{E}[W(S, \tau)]\Big)
$$

#### 命题 2（高速选择性求解的算力饥饿悖论）

在静态 1+1 核分配下，选择性符号化大幅缩短单种子求解时间 $\mathbb{E}[W(S,\tau)]$（使服务率 $\mu_{\text{sym}}$ 暴涨 `3.7×`），若同时配套的是普通无结构 AFL（ $p_{\text{elig}}$ 低且后期 $q_{\text{AFL}}(t)$ 衰减），则系统迅速跌入欠载饥饿区（ $\rho_2 \ll 1$ ），导致 Core 2 大量算力闲置（闲置比例 $1 - \rho_2$）。

**BIND9 6 小时实测精确印证**：
- 普通 AFL 喂料中每轮有 `587` 个 `wire_ineligible` + `170` 个 `section_ineligible`，实测 $\hat{p}_ {\text{elig}}(\text{plain AFL})$ 约为 **`0.62`**；
- `79%–90%` 的选择性 SymCC 留存种子在前 1 小时即产出完毕，前 2 小时完成 `90%–95%`；
- 全 6 小时 Core 2 实测 CPU 利用率 $\hat{\rho}_ {2} = 4,511 / 21,600 = 0.209$（`20.9%`），即 **`79.1%` 的 Core 2 算力在静态 1+1 架构下完全空转**。这直接导致 `selective_symcc_afl` 在 `2h → 6h` 仅增 `+117` 边（而 2 核 `afl_dst1_mutator` 同期增 `+239` 边）。

### 5.2 耦合总覆盖产出方程与 P1 联合臂破局预测

将 2 核系统的总去噪覆盖近似表达为“有效 AFL 执行贡献 + SymCC 导入与下游裂变独占贡献”：

$$
\Delta E_{\text{hybrid}}(W) \approx f_{\text{AFL}}\Big(\underbrace{\big[1 + \gamma_{\text{opp}}(1 - \rho_2)\big] \cdot r_{\text{AFL}} \cdot W}_{\text{Effective AFL Executions}}\Big) + \underbrace{\big(1 + \alpha_{\text{amp}}(S)\big)}_{\text{Lineage Amp. } (2.50\times)} \cdot \underbrace{\Big(p_{\text{elig}}(\text{AFL}) \cdot Q_{\text{AFL}}(W) \cdot \bar{Y}_{\text{import}}(S,\tau)\Big)}_{\text{Imported Valid SymCC Seeds}} \cdot \bar{g}_{\text{excl}}
$$

其中：
- 第一项括号内为**有效 AFL 总执行量**： $r_{\text{AFL}}$ 为单核 AFL 吞吐与结构变异质量（替换为 `afl_dst1_mutator` 可将单核有效吞吐提升约 `+27%` 且显著抬高 $p_{\text{elig}}$）， $\gamma_{\text{opp}} \in [0, 1]$ 为 **`opportunistic_worker2` 空闲核动态回流系数**（当前实验中关闭， $\gamma_{\text{opp}} = 0$ ）；
- 第二项为 **SymCC 导入及其下游 AFL 裂变后代带来的独占边增量**： $1 + \alpha_{\text{amp}}(S) = 2.50\times$ 为实测血统放大倍数， $\bar{g}_ {\text{excl}}$ 为单条血统种子平均独占边贡献。

由该方程可直接推导出 **P1 优化方案的数学必然性**：
1. **引入 `selective_symcc_afl_mutator`（组合自研 `afl_dst1_mutator` + `selective_symcc_afl`）**：同时提升 $r_{\text{AFL}}$、 $p_{\text{elig}}$ 与结构多样性（把 `mutator` 的 `34.5%` 压缩指针 / `34.3%` NS 区段 / `12` RCODE 与 `selective` 的 `100%` 封装保真 / `12.0%` DNSSEC / `25.6%` `+cov` 血统撬动结合）。
2. **激活空闲核算力回收**（ $\gamma_{\text{opp}} \to 1$ ）：在不违背 2 核等墙钟公平性的前提下，当 SymCC 队列为空时自动将 Core 2 剩余 **`79.1%`** 的闲置时间片切换给带 `dst1_mutator` 的副 AFL，使有效 AFL 算力从 `1.0` 核跃升至 **`~1.79` 核**，同时保留 `100%` 的选择性符号执行深层约束求解能力。此时联合系统在总覆盖率上具备严格超越纯 2 核 `afl_dst1_mutator` 的理论基础。

---

## 6. 已并入论文 §3 / §5 的 LaTeX 数学表述索引

> 以下精简模块已并入论文仓库 `selective-dse-paper`（提交 `9543fd5`：`sections/03_design.tex` §3.2 末尾 `\label{sec:design-prob-model}` 与 `sections/05_discussion.tex` §5.1 粒度甜点区）：

```latex
\paragraph{Analytical Model of Valid-Seed Probability.}
Partition input offsets $[0,L) = F \sqcup M_{\text{meta}} \sqcup D_{\text{leaf}}$ into outer framing bytes $F$, payload metadata $M_{\text{meta}}$, and leaf data $D_{\text{leaf}}$, and factor structural validity as $\mathcal{V}(x') = \mathcal{V}_{\text{frame}}(x'_F)\cdot\mathcal{V}_{\text{sem}}(x')$. Along concrete trace $\pi(x^{(0)})$, let $\alpha_j(S) = \mathbb{I}[\mathrm{dep}(b_j)\cap S \neq \emptyset]$ indicate whether branch $b_j$ is symbolically active, and let $\rho_F(S) = N_F(S)/(N_F(S)+N_P(S))$ denote the fraction of queries targeting framing guards. For any candidate $x'$ emitted from a framing-valid parent ($\mathcal{V}_{\text{frame}}(x^{(0)})=1$),
\begin{equation}
  p_{\text{valid}}(S) = \mathbb{P}(\mathcal{V}(x')=1 \mid S)
  = \big(1-\rho_F(S)\big)\big(1-\eta_F(S)\big)\,p_{\text{sem}}(S),
\end{equation}
where $\eta_F(S)$ captures framing corruption induced by QSYM's optimistic relaxation when prefix constraints are dropped. Under concrete--symbolic decoupling with $S \cap F = \emptyset$, unselected bytes serialize verbatim ($x'_F \equiv x^{(0)}_F$), enforcing $\rho_F(S)=\eta_F(S)=0$ and guaranteeing $\mathcal{V}_{\text{frame}}(x')\equiv 1$ deterministically even under optimistic solving. Conversely, expected novel valid yield per seed,
\begin{equation}
  Y(S,\tau) = \sum_{j\in\mathcal{B}_P} \alpha_j(S)\,
  \mathbb{P}\!\big(T_{\text{prefix}}(j;S,\tau)\le T\big)\,
  p_{\text{sat}}(j\mid S,\tau)\,p_{\text{valid}}(j\mid S)\,p_{\text{novel}}(j),
\end{equation}
reveals why an interior \emph{granularity sweet spot} $S^* = M_{\text{meta}} \cup D_{\text{leaf}}$ dominates both extremes: whole-input symbolization ($S\supseteq F$) collapses reachability via pre-payload hash stalls ($\tau_{\text{eff}} \approx 2\tau$) and framing waste ($\rho_F, \eta_F > 0$), whereas leaf-only taint ($S = D_{\text{leaf}}$) drives branch-bearing density $\sum_{j\in\mathcal{B}_P}\alpha_j(S)\to 0$ on value-opaque payloads.
```

---

## 7. 参考文献索引（模型对照出处）

1. V. Chipounov, V. Kuznetsov, G. Candea, *"S2E: A Platform for In-Vivo Multi-Path Analysis of Software Systems,"* ASPLOS '11 / ACM TOCS '12.
2. J. Geldenhuys, M. B. Dwyer, W. Visser, *"Probabilistic Symbolic Execution,"* ISSTA '12.
3. I. Yun, S. Lee, M. Xu, Y. Jang, T. Kim, *"QSYM: A Practical Concolic Execution Engine Tailored for Hybrid Fuzzing,"* USENIX Security '18.
4. L. Zhao, Y. Duan, H. Yin, J. Xuan, *"Send Hardest Problems My Way: Probabilistic Path Prioritization for Hybrid Fuzzing (DigFuzz),"* NDSS '19.
5. S. Poeplau, A. Francillon, *"Symbolic Execution with SymCC: Don't Interpret, Compile!,"* USENIX Security '20.
6. H. Huang, P. Yao, R. Wu, Q. Shi, C. Zhang, *"Pangolin: Incremental Hybrid Fuzzing with Polyhedral Path Abstraction,"* IEEE S&P '20.
