# RQ2（ARM64 `arm64_20261216`）完整双目标实验数据记录与 Unbound 瓶颈根因及代码改进评估

> **记录时间**：2026-12-20（UTC `2026-12-21`）  
> **数据目录**：`experiments/results/arm64_20261216/rq2/`（`summary.tsv`、`delta_vs_baseline.tsv`、`statistical_tests.json`、`timeseries.tsv`、`exclusive/` 及全部 30 轮 `run_result.json` / `afl_out` / `symcc_sync`）  
> **衔接文档**：`docs/BIND9_ARM64_ExperimentDataRecord.md`（此前记录了 RQ1 与 BIND9 15 轮数据；本文档补齐 Unbound 15 轮与 RQ2 全部 30/30 轮官方汇总，并给出 Unbound 瓶颈的代码级取证与改进可行性评估）  
> **评测协议**：2 核严格等墙钟（`6h = 21,600s`）× `repeat = 3` × `5 arms` × `2 targets`（共 30 轮，全部 `status=ok`），`cgroup v2` 精确计费，离线 3 次重放交集去噪 `afl-showmap -e -C`；第三方容器基线 `resolverfuzz` / `resolfuzz` 诚实标记为 `unavailable_upstream_artifact`。

---

## 1. RQ2 双目标完整实验结果汇总（30 / 30 轮）

### 1.1 主覆盖率、置信区间、并集独占与 AUC

| Target | Arm | 3 轮去噪稳定边 (`r1 / r2 / r3`) | Mean ± SD | 95% CI | 3 轮并集 / 3 轮交集 | 单轮独占均值 / 臂并集独占 | 均值 AUC | `max_depth` 均值 | 实时→去噪抖动差 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **BIND9** | **`afl_dst1_mutator`** | `6016 / 5952 / 5922` | **`5,963.3 ± 48.0`** | `[5844.1, 6082.6]` | **`6,258` / `5,669`** | **`150.3`** / **`255`** | **`5,748.3`** | `23.0` | `-1,275` (`17.6%`) |
| (`total_edges` | `afl_cmplog` | `5804 / 5822 / 5518` | `5,714.7 ± 170.6` | `[5290.9, 6138.4]` | `6,053` / `5,312` | `35.3` / `102` | `5,499.1` | `24.7` | `-1,338` (`19.0%`) |
| `= 89,622`) | `afl_pp` | `5594 / 5759 / 5656` | `5,669.7 ± 83.3` | `[5462.6, 5876.7]` | `5,931` / `5,401` | `3.7` / `10` | `5,497.8` | `20.0` | `-619` (`9.8%`) |
| | `selective_symcc_afl` | `5646 / 5442 / 5444` | `5,510.7 ± 117.2` | `[5219.5, 5801.8]` | `5,900` / `5,144` | `9.3` / `28` | `5,351.7` | `19.7` | `-638` (`10.4%`) |
| | `full_symcc_afl` | `5332 / 5433 / 5562` | `5,442.3 ± 115.3` | `[5155.9, 5728.7]` | `5,719` / `5,214` | `4.3` / `10` | `5,237.5` | `25.7` | `-566` (`9.4%`) |
| **Unbound** | **`afl_dst1_mutator`** | `3199 / 3175 / 3155` | **`3,176.3 ± 22.0`** | `[3121.6, 3231.1]` | **`3,269` / `3,093`** | **`24.3`** / `53` | **`3,072.6`** | `24.3` | `-84` (`2.6%`) |
| (`est. total` | `afl_cmplog` | `3096 / 3074 / 3137` | `3,102.3 ± 32.0` | `[3022.9, 3181.8]` | `3,147` / `3,058` | `0.0` / `0` | `3,017.8` | `13.7` | `-53` (`1.7%`) |
| `≈ 28,154`) | `afl_pp` | `3145 / 2992 / 3103` | `3,080.0 ± 79.1` | `[2883.6, 3276.4]` | `3,194` / `2,910` | `11.7` / `34` | `3,008.6` | `23.7` | `-88` (`2.8%`) |
| | `full_symcc_afl` | `2918 / 2940 / 3230` | `3,029.3 ± 174.1` | `[2596.7, 3461.9]` | `3,253` / `2,887` | `21.7` / **`59`** | `2,898.7` | `32.7` | `-81` (`2.6%`) |
| | `selective_symcc_afl` | `2927 / 2938 / 2916` | `2,927.0 ± 11.0` | `[2899.7, 2954.3]` | `2,956` / `2,902` | `0.0` / `0` | `2,904.0` | **`38.0`** | `-85` (`2.8%`) |

> **稳定性说明**：30 轮全部 `0` 崩溃；Unbound 仅在 `afl_pp/r1`、`full_symcc_afl/r3`、`selective_symcc_afl/r2` 各出现 `1` 次 AFL 挂起。Unbound 实时→去噪抖动差仅 `1.7%–2.8%`（BIND9 为 `9.4%–19.0%`），表明 `unbound-fuzzme` 具有极高重放确定性。

### 1.2 时间演进曲线（中位数去噪边）

| Target / Arm | `15m` | `30m` | `1h` | `2h` | `3h` | `4h` | `5h` | `6h` | `1h→6h` 增量 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **BIND9** `afl_dst1_mutator` | **5,221** | **5,324** | **5,496** | **5,713** | **5,804** | **5,838** | **5,953** | **5,952** | `+456` |
| **BIND9** `afl_cmplog` | `4,821` | `5,033` | `5,250` | `5,449` | `5,653` | `5,709` | `5,777` | `5,804` | `+554` |
| **BIND9** `afl_pp` | `4,920` | `5,156` | `5,304` | `5,434` | `5,470` | `5,617` | `5,648` | `5,656` | `+352` |
| **BIND9** `selective_symcc_afl` | `4,781` | `4,924` | `5,214` | `5,327` | `5,349` | `5,387` | `5,415` | `5,444` | `+230` |
| **BIND9** `full_symcc_afl` | `4,753` | `4,850` | `4,985` | `5,199` | `5,268` | `5,373` | `5,405` | `5,433` | `+448` |
| **Unbound** `afl_dst1_mutator` | `2,831` | **2,920** | **2,946** | `2,984` | `2,997` | **3,154** | **3,163** | **3,175** | `+229` |
| **Unbound** `afl_cmplog` | `2,774` | `2,867` | `2,895` | **3,064** | **3,070** | `3,079` | `3,079` | `3,096` | `+201` |
| **Unbound** `afl_pp` | **2,866** | `2,891` | `2,944` | `2,971` | `2,973` | `2,983` | `3,108` | `3,103` | `+159` |
| **Unbound** `selective_symcc_afl` | `2,753` | `2,796` | `2,865` | `2,925` | `2,929` | `2,931` | `2,932` | `2,927` | `+62` |
| **Unbound** `full_symcc_afl` | `2,766` | `2,792` | `2,820` | `2,908` | `2,912` | `2,914` | `2,918` | `2,940` | `+120` |

**Unbound 单轮关键阶跃窗口**（15 分钟窗口内 `≥ +40` 边）：
- `afl_dst1_mutator/r2`：`15m→30m` 跳升 `+198` 边（`2831 → 3029`）
- `afl_cmplog/r1`：`60m→75m` 跳升 `+161` 边（`2895 → 3056`）
- `afl_dst1_mutator/r1`：`180m→195m` 跳升 `+208` 边（`2948 → 3156`）
- `afl_pp/r1`：`270m→285m` 跳升 `+170` 边（`2950 → 3120`）
- `full_symcc_afl/r3`：`330m→345m` 跳升 **`+256` 边**（`2960 → 3216`，最终 `3230`）；而在前 `300m`（5h），`selective_symcc_afl` 中位数与均值 AUC（`2904.0` vs `2898.7`）均略高于 `full_symcc_afl`。

### 1.3 两两统计检验与效应量（`n = 3`）

| Target | 对比组合（`Candidate` vs `Baseline`） | $\Delta_{\text{mean}}$ | $\Delta_{\text{med}}$ | Exact MWU $p$ | Exact Sign-Flip $p$ | Cliff's $\delta$ | Vargha-Delaney $\hat{A}_{12}$ |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **BIND9** | `selective_symcc_afl` vs `full_symcc_afl` | **`+68.3`** | `+11.0` | `0.400` | `0.750` | **`+0.556`** | **`0.778`** (large) |
| | `selective_symcc_afl` vs `afl_pp` | `-159.0` | `-212.0` | `0.200` | `0.500` | `-0.778` | `0.111` (large) |
| | `selective_symcc_afl` vs `afl_cmplog` | `-204.0` | `-360.0` | `0.200` | `0.250` | `-0.778` | `0.111` (large) |
| | `selective_symcc_afl` vs `afl_dst1_mutator` | `-452.7` | `-508.0` | `0.100` | `0.250` | `-1.000` | `0.000` (large) |
| | **`afl_dst1_mutator` vs `afl_pp`** | **`+293.7`** | **`+296.0`** | `0.100` | `0.250` | **`+1.000`** | **`1.000`** (large) |
| | **`afl_dst1_mutator` vs `afl_cmplog`** | **`+248.7`** | **`+148.0`** | `0.100` | `0.250` | **`+1.000`** | **`1.000`** (large) |
| **Unbound** | `selective_symcc_afl` vs `full_symcc_afl` | `-102.3` | `-13.0` | `0.400` | `0.750` | `-0.556` | `0.222` (large) |
| | `selective_symcc_afl` vs `afl_pp` | `-153.0` | `-176.0` | `0.100` | `0.250` | `-1.000` | `0.000` (large) |
| | `selective_symcc_afl` vs `afl_cmplog` | `-175.3` | `-169.0` | `0.100` | `0.250` | `-1.000` | `0.000` (large) |
| | `selective_symcc_afl` vs `afl_dst1_mutator` | `-249.3` | `-248.0` | `0.100` | `0.250` | `-1.000` | `0.000` (large) |
| | `full_symcc_afl` vs `afl_pp` | `-50.7` | `-163.0` | `0.700` | `0.750` | `-0.333` | `0.333` (medium) |
| | **`afl_dst1_mutator` vs `afl_pp`** | **`+96.3`** | **`+72.0`** | `0.100` | `0.250` | **`+1.000`** | **`1.000`** (large) |
| | **`afl_dst1_mutator` vs `afl_cmplog`** | **`+74.0`** | **`+79.0`** | `0.100` | `0.250` | **`+1.000`** | **`1.000`** (large) |

### 1.4 集合互补性与并集分解

- **BIND9（15 轮全并集 = `6,475` 边）**：
  - `selective \ full = +238` 边（反向 `+57`），并集净胜 `+181`（`5,900 vs 5,719`）。
  - `selective \ greybox(pp∪cmplog∪mut) = +30` 边（严格独占 `28` 边），`symcc(full∪sel) \ greybox3 = +40` 边。
  - `mutator \ (pp∪cmplog) = +332` 边（反向 `+177`）；`mutator ∪ selective = 6,335`（超单臂最高 `+77`）。
- **Unbound（15 轮全并集 = `3,369` 边）**：
  - `selective \ greybox3 = 0` 边（`selective \ (pp∪cmplog) = 10`）；`full \ greybox3 = 59` 边（按轮次命中分布：`1/3` 轮 `53` 边、`2/3` 轮 `6` 边、`3/3` 轮 `0` 边，主要来自 `r3` 突破平台 B 后的尾部探索）。
  - `mutator \ (pp∪cmplog) = +86` 边（反向 `+41`）。
  - Unbound 3 轮并集 Jaccard：`afl_dst1_mutator` 与 `afl_pp`/`afl_cmplog`/`full_symcc_afl` 为 `0.953–0.959`，与 `selective_symcc_afl` 为 `0.903`（主要反映后者未能跨越平台 B）。

### 1.5 SymCC 求解漏斗与 AFL 血统 DAG（BIND9 vs Unbound，3 轮均值）

| 指标 | BIND9 `full` | BIND9 `selective` | BIND9 对比 | Unbound `full` | Unbound `selective` | Unbound 对比 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| SymCC 执行次数（成功 / 失败） | `1,245` (`1245 / 0`) | `1,374` (`1373 / 0.7`) | `0.05%` 失败 | `913` (`824 / 88.3`) | `939` (`849 / 89.3`) | **`~9.6%` 均超时 (`exit=124`)** |
| 单轮 Z3 求解耗时（已刷盘均值） | `2,749.9 s` | **`740.1 s`** | **`-73.1%` (`3.72×`)** | `6,144.5 s` | **`4,896.6 s`** | **`-20.3%`** |
| 单轮 Z3 查询总数（均值） | `250,164` | **`96,332`** | **`-61.5%`** | `197,980` | **`136,307`** | **`-31.2%`** |
| 单次查询平均耗时 (`ms/query`) | `10.99 ms` | **`7.67 ms`** | `-30.2%` | `31.04 ms` | `35.92 ms` | **为 BIND9 的 `4.7×`** |
| 单轮生成候选总数 (`generated`) | `84,693` | `28,242` | `-66.7%` | `76,128` | `44,779` | `-41.2%` |
| 覆盖过滤后留存队列 (`staged`) | `195.0` | **`321.0`** | **`+64.6%`** | `84.7` | `65.0` | `-23.2%` |
| 留存率 (`staged / generated`) | `0.23%` | **`1.14%`** | **`4.96×`** | `0.111%` | **`0.145%`** | **`1.31×`** |
| AFL 实际导入 (`foreign_sync`) | `35.7` | **`165.3`** | **`4.63×`** | `30.3` | `28.3` | `0.93×` |
| AFL 采纳率 (`imported / staged`) | `18.3%` | **`51.5%`** | **`2.81×`** | `35.8%` | **`43.6%`** | **`1.22×`** |
| **端到端有效率 (`imported / generated`)** | `0.042%` | **`0.585%`** | **`13.9×`** | `0.040%` | **`0.063%`** | **`1.59×`** |
| 队列回扩次数 (`symcc_queue_expansions`) | `195` (`3/3`) | `319` (`3/3`) | 消化充分 | **`0`** (`0/3`) | `18.7` (`仅 r3=56`) | **5/6 轮未跑完 1 遍队列** |
| 直接导入中 `+cov` 比例 | `90.5%` | **`95.8%`** | 高效 | `85.7%` | **`96.5%`** | 高效 |
| 下游变异后代 / 放大系数 | `24.0` (`0.67×`) | **`247.3`** (`1.50×`) | `10.3×` | `162.7` (`5.06×`) | `97.7` (`3.53×`) | 均显著放大 |
| **SymCC 血统占全队列 `+cov` 比例** | `4.3%` | **`25.6%`** | **`5.95×`** | `20.9%` | `19.7%` | 均贡献 ~20% |
| **AFL 导入时间分布（`≤1h` / `>1h`）** | 大部在前 2h | 大部在前 2h | 持续供种 | **`100% / 0%`** (`91/0`) | **`100% / 0%`** (`85/0`) | **第 2–6h 供种归零** |

### 1.6 Unbound 协议合法性与 DNS 语义深度（按 `DST1Transcript.h` 精确解析）

**Unbound 最终语料库 `final_corpus/`（3 轮汇总）**：

| Arm | 种子总数 / 中位大小 | 严格 DST1 (`rsv=0`) | 可解析 DNS 响应率 | `AN>0` / `NS>0` / `AR>0` | 压缩指针 (`Ptr`) | EDNS (`OPT`) | DNSSEC RR | RCODE / 总 RR（常见） |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`afl_dst1_mutator`** | `8,395` / `356 B` | **`82.0%`** (`86.8%` 宽松) | **`72.3%`** | `74.1% / 63.0% / 88.5%` | **`56.6%`** | **`12.0%`** | `23.9%` | `16` / **`380`** (**`22`**) |
| `afl_pp` | `7,987` / `328 B` | `81.9%` | `67.1%` | `92.1% / 62.1% / 87.0%` | `4.6%` | `2.3%` | `19.0%` | `16` / `331` (`20`) |
| `selective_symcc_afl` | `4,010` / `328 B` | `80.5%` | `66.0%` | `85.1% / 62.7% / 77.4%` | `3.8%` | `2.6%` | `16.7%` | `16` / `251` (`19`) |
| `full_symcc_afl` | `3,760` / `328 B` | `83.2%` | `64.7%` | `80.5% / 61.9% / 84.9%` | `3.5%` | `2.2%` | `17.7%` | `16` / `232` (`20`) |
| `afl_cmplog` | `7,705` / `328 B` | `68.0%` | `63.3%` | `78.7% / 64.0% / 76.8%` | `9.8%` | `2.6%` | **`33.2%`** | `16` / `332` (`21`) |

**SymCC 直接产出 `symcc_sync/queue/`（BIND9 vs Unbound，3 轮汇总）**：

| Target / Arm | 直接产出总数 | 严格 DST1 合法率 | 可解析 DNS 响应率 | 压缩指针 (`Ptr`) | EDNS (`OPT`) | DNSSEC RR | RCODE / 总 RR（常见） |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **BIND9** `full_symcc_afl` | `585` | `94.7%` | `63.6%` | `2.0%` | `0.0%` | `2.2%` | `3` / `66` (`16`) |
| **BIND9** **`selective_symcc_afl`** | **`963`** | **`100.0%`** | **`72.3%`** | **`11.0%`** (`5.5×`) | **`6.7%`** | **`12.0%`** (`5.5×`) | **`5`** / **`100`** (**`22`**) |
| **Unbound** `full_symcc_afl` | `254` | `90.6%` | `37.0%` | `14.9%` | `11.7%` | `21.3%` | `6` / `19` (`14`) |
| **Unbound** **`selective_symcc_afl`** | `195` | **`100.0%`** | **`64.6%`** (**`1.75×`**) | `10.3%` | `7.1%` | **`32.5%`** | `6` / **`31`** (**`16`**) |

### 1.7 CPU 利用率与吞吐效率（`cgroup v2`，2 核 × 6h = `43,200s` CPU 上限）

| Target | Arm | AFL 执行均值 | Core 1 / Core 2 CPU (`s`) | 2 核总 CPU 利用率 | 每百万次执行边产出 | 每千秒 CPU 边产出 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **BIND9** | `afl_dst1_mutator` | `26.10 M` | `8,201 / 9,033` | `41.2%` | `229.7` | `347.2` |
| | `afl_cmplog` | `17.39 M` | `7,611 / 5,161` | `30.8%` | `333.9` | **`450.3`** |
| | `afl_pp` | `20.54 M` | `7,760 / 5,380` | `31.7%` | `276.6` | `432.5` |
| | `selective_symcc_afl` | `11.80 M` | `8,583 / 4,511` (**Core2 仅 20.9%**) | `30.9%` | **`468.7`** | `420.9` |
| | `full_symcc_afl` | `12.50 M` | `8,084 / 8,341` | `38.6%` | `436.1` | `331.4` |
| **Unbound** | `afl_dst1_mutator` | `44.03 M` | `20,007 / 19,821` | `93.2%` | `72.1` | **`78.9`** |
| | `afl_cmplog` | `39.40 M` | `20,020 / 19,921` | `93.4%` | `78.7` | `76.9` |
| | `afl_pp` | **`47.92 M`** | `19,874 / 20,226` | `93.8%` | `64.3` | `76.0` |
| | `full_symcc_afl` | `22.66 M` | `19,926 / 20,916` | `95.0%` | **`133.7`** | `73.8` |
| | `selective_symcc_afl` | `24.55 M` | `20,166 / 20,395` (**Core2 满载 94.4%**) | `94.3%` | `119.2` | `71.8` |

---

## 2. Unbound 瓶颈的代码级根因取证分析

与 BIND9“选择性求解极快、反而导致 Core 2 空闲 `79.1%`”截然相反，Unbound 的 SymCC Core 2 利用率高达 **`94.4%–96.8%`**，但有效导入在第 1 小时后彻底停摆。通过源码静态审计、目标文件重定位统计（`objdump -r`）、超时存档复测与单字节消融，精确定位出 **5 大叠加根因**：

### 根因 1（最核心）：`util/storage/lookup3.c` 被 SymCC 全量插桩 + `msgparse` 无条件哈希相等分支 → 表达式 DAG 爆炸与 Z3 哈希求逆

- **代码定位**：
  - `experiments/subjects/unbound/release-1.24.2-symcc/util/data/dname.c:311`（`dname_pkt_hash`）逐 label 对 DNS 域名调用 `hashlittle()`；
  - `util/data/msgparse.c:172–232`（`pkt_hash_rrset`、`rrset_parse_equals`、`msgparse_hashtable_lookup`）在**每条 RR 解析时无条件**计算 Bob Jenkins `lookup3` 哈希（`mix(a,b,c)` + `final(a,b,c)`，十余轮 32 位非线性的 `XOR`/`SUB`/`ADD`/`ROT` 混合），并直接执行：
    ```c
    // util/data/msgparse.c:217 & 230
    if (p->hash == h && p->dname_len == dnamelen && p->type == type && ...)
    struct rrset_parse* p = msg->hashtable[h & (PARSE_TABLE_SIZE-1)];
    ```
  - `iterator/iter_scrub.c:164, 278, 1062` 与 `services/cache/dns.c:150, 294, 796` 进一步重复调用 `pkt_hash_rrset` / `rrset_key_hash` / `query_info_hash`。
- **二进制实证**：`objdump -r` 显示 `unbound-fuzzme` 静态链接编译后，仅 `lookup3.o` 就包含 **`1,416` 处 `_sym_*` 插桩重定位**与 **`122` 处 `_sym_push_path_constraint`**；`msgparse.o`、`dname.o`、`iter_scrub.o`、`dns.o` 分别有 `6,065`、`3,731`、`3,856`、`6,893` 处 `_sym_*` 重定位。
- **对比 BIND9 为何未中招**：BIND9 的 `lib/dns/message.c:1000` 采用懒哈希策略（`if (msg->counts[DNS_SECTION_QUESTION] > 1) isc_hashmap_create(...)`），常规小报文根本不走 SipHash 哈希表；且 RR 比较不以符号化 `p->hash == h` 作为前置约束分支。
- **直接后果**：
  - Unbound 的平均 Z3 单查询耗时高达 **`35.92 ms/query`**（`selective`）与 `31.04 ms/query`（`full`），是 BIND9 `selective`（`7.67 ms/query`）的 **`4.7×`**；
  - 更反直觉的是，Unbound `selective` 单查询比 `full` 更慢（`35.9 vs 31.0 ms/q`），正是因为 `dst1_response_sections` 剔除了廉价线性约束所在的 12B DNS 头部，留下来的 RR 节区字节全部直灌 `dname_pkt_hash → hashlittle → p->hash == h`！

### 根因 2：缺少单种子总求解预算 + 默认 `90s` 硬超时造成 **37% Core 2 超时黑洞**与队列饥饿

- **代码定位**：
  - SymCC 运行时**已经实现**优雅止损参数 `SYMCC_MAX_TOTAL_SOLVER_TIME_MS`（`runtime/src/Config.cpp:328–337`、`runtime/src/backends/qsym/Runtime.cpp:161–163`），耗尽后停止求解但继续完成具体执行并刷盘；
  - `util/symcc_fuzzing_cpp/src/symcc.cpp:118–132` 亦支持 `SYMCC_RUN_TIMEOUT_SEC`，但默认高达 **`90s`**；
  - `scripts/run_equal_wall_benchmark.sh` 未配置上述两个参数。
- **实证数据**：
  - `symcc_sync/hangs/` 存档样本复测表明：这批在 SymCC 下触发 `exit=124` 的种子在 AFL 下仅需 **`25–63 ms`**，且多数为 `response_accepted=1, cache_entry_created=1` 的优质合法种子，并非程序死循环；
  - Unbound `full` / `selective` 3 轮分别触发 **`265` 次 / `268` 次 `90s` 硬超时**（每轮均值 **`88.3` / `89.3` 次 × 90s ≈ `8,000s`，白白吞掉 6h 墙钟的 37%**）；
  - 这 268 次超时在 `selective` 累计消耗 ~`24,000s` CPU 仅产出 **`7` 个 staged 种子**（`0.026` 个/超时），且 `SIGTERM/SIGKILL` 跳过 `atexit(_sym_flush_selective_stats)` 导致 `r1` 多达 `206/856` 次执行缺失求解耗时统计；
  - 结果单次 SymCC 执行均值飙至 **`23.1–24.3s`**（BIND9 `selective` 的 **`7.3×`**），6 小时仅跑 `856–982` 个种子，5/6 轮未跑完 1 遍 AFL 队列（`symcc_queue_expansions = 0`），**第 2–6 小时 AFL 导入数归零**。

### 根因 3：Unbound Harness 内部超时/重试参数未针对 SymCC 放宽 + 非持久模式启停开销

- **代码定位**（`experiments/benchmarks/patches/unbound/0001-unbound-1.24.2-fuzzme-harness.patch`）：
  - `configure_ctx()`（lines 962–967）在 AFL 与 SymCC 下均硬编码：`outbound-msg-retry: 1`、`max-sent-count: 4`、`max-query-restarts: 4`、`infra-cache-max-rtt: 150`（150ms）、`jostle-timeout: 50`（50ms）；
  - 对比 `scripts/run_equal_wall_benchmark.sh:663–665`：BIND9 显式设置了 `SYMCC_TARGET_REPLY_TIMEOUT_MS=5000`，而 Unbound 走 `else` 分支未传任何超时放宽参数；
  - SymCC 执行 `libworker_handle_service_reply` 轻易耗时数秒，超过 `150ms` RTT 上限后可能触发 Unbound 重试与 `post_check_query` 缓存未命中时的二次回源，叠加 `0002` patch 无条件重注入同一符号化响应，将单种子符号执行成本放大 `2×–4×`；
  - 此外，SymCC 非持久模式每次执行都执行完整 `ub_ctx_create()` + `pthread_create(mutator_server_thread)` + `ub_ctx_delete()`，且 `mutator_server_thread` 的 `SO_RCVTIMEO = 200ms` 会在每次 `mutator_server_stop()` 时阻塞等待 `pthread_join`。

### 根因 4：Loopback UDP 污点重注入使 Unbound `full_symcc_afl` 实质退化为“半选择性模式”

- **代码定位**（`experiments/benchmarks/patches/unbound/0002-unbound-1.24.2-symcc-shadow-reinject-and-localzone.patch`）：
  - Unbound 通过 loopback UDP 与 `mutator_server_thread` 通信（内核态 `sendto/recvfrom` 剥离所有 SymCC 影子内存），`0002` patch 仅在 `libworker_handle_service_reply()` 中调用 `unbound_afl_symcc_reinject_shadow_reply(wire_buf + 2, src + 2, len - 2)` 恢复响应报文污点；
  - 因此即便在 `full_symcc_afl` 中，DST1 封装头、`client_query` 与 `post_check_query` 的污点也不会进入 `libunbound` 解析器核心——`full` 与 `selective` 在核心内的实际差异仅剩 10 字节响应头 `[2..12)` 与 Question 回显。这解释了为何 Unbound 上 `selective` 对 `full` 的查询缩减为 `-31.2%`（BIND9 为 `-61.5%`）、求解加速为 `-20.3%`（BIND9 为 `-73.1%`）。

### 根因 5：Unbound `153` 边双峰台阶完全由 `post_check_query` 变异驱动（非响应求解面）

- **全量双峰现象**：Unbound 15 轮严格落入两个互不重叠的区间——**平台 A（`2,916–2,992`，6 轮）**与**平台 B（`3,074–3,230`，9 轮）**，中间 `[2993, 3073]` 为空；`inter(B) \ union(A) = 153` 条边在全部 9/9 平台 B 轮命中、在 0/6 平台 A 轮命中。
- **单字节精确消融铁证**：
  - 取 `full_symcc_afl/r3` 第 333 分钟跃迁种子 `id:001244` 及其同长度（`2566 B`）父种子 `id:001062`（仅 3 字节 `havoc` 差异：响应体 `off=1015, 2077` 与 `post_check_query` QCLASS `off=2564: 0x00→0xff`），经 `afl-showmap -e` 独立复测：
    - 仅改 `post_check_query`（`off=2564`）：`1,753 → 1,802`（**`+118` 新边，`48/48` 门控边命中，100% 复现子种子增益**）；
    - 仅改响应体（`off=1015, 2077`）：`1,753 → 1,753`（**`0` 新边，`0` 门控边命中**）。
  - 交叉验证 `afl_dst1_mutator/r2` 第 29 分钟跃迁种子 `id:000908`：同样是 `post_check_query` 尾部 QTYPE/QCLASS 偏离 `client_query`（`00 01 00 01 → 00 00 01 00`），单种子即命中 **`145 / 153`（`94.8%`）** 核心门控边。
- **统计含义**：由于两个 SymCC 臂在 Unbound 中均不符号化 `post_check_query`，跨台阶概率纯由 AFL 执行次数决定——2 核灰盒臂（`39.4–47.9M` execs）`8/9` 轮跨过（`89%`），1 核 AFL+SymCC（`22.7–24.6M` execs）仅 `full/r3` 靠纯 AFL `havoc` 偶然跨过 `1/6` 轮（`17%`），该单次随机事件直接造成了 `full` 最终均值反超 `selective`（`3029.3 vs 2927.0`）与 `SD=174.1` 的高方差。

---

## 3. 代码可改进性评估与实施路线图

> [!WARNING]
> **当前执行红线**：`arm64_20261216` 的 **RQ3 正在运行中**，`scripts/run_equal_wall_benchmark.sh:209` 会将 `git rev-parse HEAD` 与 `git diff --binary HEAD` 纳入 `run_manifest.json` 指纹。**在 RQ3 全部结束前严禁修改任何已跟踪源码/脚本或产生新的 git commit**；以下改进方案应在 RQ3 结束后统一落地验证。

### 3.1 改进方案评估矩阵

| 优先级 | 改进项 | 目标文件 | 核心改动 | 预期收益 | 工作量 / 风险 | 对比公平性 |
| :---: | :--- | :--- | :--- | :--- | :---: | :--- |
| **P0-A** | **编译器级哈希函数具体化** | `compiler/Pass.cpp` + `scripts/build_structured_benchmarks.sh` | 在 `SymbolizePass::instrumentFunction` 中支持 `SYMCC_CONCRETIZE_FUNCTIONS` 环境变量（跳过指定函数插桩，返回具体值）；Unbound SymCC 构建配置跳过 `hashlittle,hashlittle2,hashword,hashbig` | **根本消除 `lookup3` 表达爆炸与 Z3 哈希求逆**；预期 Unbound `ms/query` 降 `3–4×`（回到 `~8–10ms`），非求解器开销大降，且保留全部 DNS 语义比较 100% 符号化 | ~35 行 C++ / **低风险**（具体哈希桶 + 符号化 key 比较语义完全等价） | **完全公平**：对 `full` 与 `selective` 同等生效，且是 DSE 文献公认的通用优化 |
| **P0-B** | **启用单种子求解总预算 + 调降硬超时** | `scripts/run_equal_wall_benchmark.sh` | 利用运行时已有配置，为混合臂透传 `SYMCC_MAX_TOTAL_SOLVER_TIME_MS=8000` 与 `SYMCC_RUN_TIMEOUT_SEC=20`（并计入 manifest） | **直接消除 37% 的 `90s` 超时黑洞**；优雅止损保证 `atexit` 统计完整与候选落盘；单轮 SymCC 处理种子数提升 `3–5×`，恢复第 2–6h 持续导入与队列回扩 | ~10 行 Shell / **极低风险**（运行时已内建实现） | **完全公平**：`full` 与 `selective` 共享同一预算与超时 |
| **P1-C** | **Unbound Harness SymCC 模式防重试放大 & 快速退出** | `experiments/benchmarks/patches/unbound/0001-*.patch`、`0002-*.patch` | 检测 `SYMCC_INPUT_FILE` / `SYMCC_OUTPUT_DIR` 时：① 将 `infra-cache-max-rtt` 与 `jostle-timeout` 放宽至 `5000ms`（对齐 BIND9），并将 `outbound-msg-retry: 0`、`max-sent-count: 1`；② `reinject_shadow_reply` 仅在每次响应序列首轮注入（避免重试与 `post_check_query` 重复符号化）；③ `mutator_server_thread` `SO_RCVTIMEO` 从 `200ms` 降至 `5ms`（或用唤醒管道） | 消除 SymCC 下因慢求解触发的 `2×–4×` 重复符号化与每次 `~200ms` 线程退出空等 | ~45 行 C / **低风险**（仅作用于 SymCC 进程，不改变 AFL 行为与覆盖面） | **完全公平**：AFL 二进制 SHA-256 不变，可直接复用纯 AFL 基线！ |
| **P1-D** | **联合臂 `selective_symcc_afl_mutator` + `opportunistic_worker2`** | `scripts/run_equal_wall_benchmark.sh`、`scripts/run_server_24h_campaigns.sh` | Core 1 采用 `afl_dst1_mutator`（高吞吐 + 保结构），Core 2 在选择性 SymCC 空闲时动态释放给 companion worker（已规划于 OpenSpec `strengthen-paper-competitiveness-roadmap` P1） | 同时解决 BIND9 Core 2 `79.1%` 空转、两目标普通 AFL 吞吐腰斩与格式破坏，并稳定跨过 Unbound `post_check_query` 153 边台阶 | 已在 OpenSpec P1 设计中 / **中低风险** | 严格遵守 2 核等墙钟 `cgroup v2` 计费 |
| **不建议** | 直接修改 `unbound-fuzzme` 锁定 `post_check_query` | `0001-*.patch` | 强制 `post_check_query == client_query` 以消除 153 边外部台阶 | 可消除单次随机方差，但会改变 AFL 二进制指纹与覆盖语义 | 需重跑全部 Unbound 纯 AFL 9 轮（~27h） | 建议保持 Harness 不变，用 **P1-D** 自然跨过并在论文中给出本文的消融分解 |

### 3.2 综合可行性结论

**结论：完全可以且非常值得改进代码。**
- 瓶颈并非源于选择性符号化理论本身，而是 **3 个明确的工程因素叠加**：① `lookup3` 非线性哈希被无条件符号化插桩；② `SYMCC_MAX_TOTAL_SOLVER_TIME_MS` 已有实现却未启用、默认 `90s` 硬超时吞噬 37% 算力；③ Unbound Harness 未像 BIND9 那样在 SymCC 模式下放宽内部 RTT 超时与避免重复注入。
- 落地 **P0-A + P0-B + P1-C** 后，**不改动任何 AFL 二进制（纯 AFL 9 轮基线可 100% 复用）**，即可预期将 Unbound 单次 SymCC 执行从 `~24s` 压降至 `~2–4s`（`6–10×` 提速）、超时率从 `~10%` 压至 `<1%`，并让 `selective_symcc_afl` 与 **P1-D 联合臂**在 BIND9 和 Unbound 上同时释放完整潜力。
- **验证顺序建议（RQ3 完成后）**：
  1. 先在 `unbound` 的 5 个标准种子 + `symcc_sync/hangs/` 抽样 10 个原超时种子上，做 **P0-A（`lookup3` 具体化）前后**与 **P0-B + P1-C** 的 2 分钟微基准对照（验证 `ms/query`、单种子墙钟、超时数与有效生成数）；
  2. 通过微基准后再重跑 Unbound SymCC 臂 + BIND9/Unbound 的 P1 联合臂 `selective_symcc_afl_mutator`（`opportunistic_worker2=1`）。
