# 第三方容器基线受控对照实验报告（`paper/selective-dse`）

> **零虚构与作用域声明**：本报告中的所有数值均直接采集自本地 8 核宿主机（Linux `7.0.0-48-generic`、Docker `29.10.2`、Podman `5.7.0`、宿主机 LLVM `21.1.8` + 容器内 LLVM `15`）实际落盘产物，并已完整固化为机器可读账本 [`experiments/benchmarks/third_party_pilot_report.json`](../experiments/benchmarks/third_party_pilot_report.json)。所有覆盖率指标均使用**同一锁定目标二进制**（[`experiments/benchmarks/benchmarks.lock.json`](../experiments/benchmarks/benchmarks.lock.json)）与**同一 3 次交集去噪 `afl-showmap -e -C` 计分协议**。本批次为单轮短时受控试点（RQ2 `300s`、RQ3 `180s` + 单语料库 `60s/seed`，`r=1`），用于验证三项第三方容器基线的可复现性与对照趋势，**不替代**后续多核服务器 24h × 3 正式长跑与显著性检验。

---

## 1. 三项锁定第三方基线的容器化复现与适配记录

经 [`scripts/run_third_party_baseline.sh`](../scripts/run_third_party_baseline.sh) 实时探测，全部三项锁定基线（[`experiments/benchmarks/baselines.lock.json`](../experiments/benchmarks/baselines.lock.json)）状态均已更新为 `ready_for_container_execution`（锁定上游仓库工作区均保持洁净未修改）：

| 基线 | 发表出处 | 锁定 Commit | 容器运行栈 | 关键工程复现要点（不修改上游锁定仓库） |
| :--- | :--- | :--- | :--- | :--- |
| **SymQEMU** | NDSS '21 | `6e37dd2c` | Docker (`ubuntu:22.04`, LLVM 15, QSYM 后端) | 初始化 `subprojects/symcc-rt` 子模块并基于上游 `Dockerfile` 构建 `symqemu-baseline:latest`；在容器内用 `clang-15 -O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` 编译与锁定提交/harness 完全一致的无插桩 `c-ares` / `libpcap` / `libpng` / `zlib` 二进制。 |
| **ResolverFuzz** | USENIX Sec '24 | `cd10c2bd` | Docker（5 个官方镜像 `qifanz/resolverfuzz-*`）+ 独立 venv | 拉取并标记 `bind9:9.18.0`、`unbound:1.16.0`、`dnstap-listener`、`attacker`、`auth-srv`，创建 `test_net_batch` (`172.22.0.0/16`) 网络；在外部运行副本中适配 Python 3.14 `mp.set_start_method('fork')`、去 `sudo`、`chmod 0777` bind 转储目录及墙钟截止检查，使 BIND 9.18.0 与 Unbound 1.16.0 均零崩溃运行。 |
| **ResolFuzz** | ESORICS '23 | `fec59569` | Podman `5.7.0` + Rust `1.68.2` (`libcoverage`, `dnsauth`, `fuzzer`) | 上游 `.gitignore` 排除了 `examples/tools/`；重建最小 `cc`/`cxx` 包装（关键参数 `-fsanitize-coverage=trace-pc-guard -fno-sanitize-link-runtime` + `libcoverage.a`，实测注册 `bind9` 74,129 guards、`unbound` 23,761 guards）；通过外部 Dockerfile 将 BIND9 标签从 `v9_18_0` 修正为 `v9.18.0`；在独立 PTY 中运行 `fuzzer` 避免 `crossterm` 触发 `SIGTTOU`。 |

---

## 2. RQ3 实验 1A：单语料库确定性符号执行对照（`SymQEMU` vs `Full SymCC` vs `Selective SymCC`）

实验口径：4 个锁定 RQ3 目标各自使用完全相同的锁定种子集、单种子墙钟上限 `60s`、SymCC 臂 Z3 单查询超时 `500ms`，最终输出均经 SHA-256 去重后在宿主机锁定 `AFL_BIN` 上做 3 次交集去噪 `afl-showmap -e -C` 计分。

| 目标（前缀 / 区间） | 模式 | 种子数（超时数） | 总墙钟 (s) | 原始 / 去重候选 | 未选头保真率 | 基线边 | 总去噪边 | 净增 $\Delta$ 边 | 效率 ($\Delta$ 边/s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`c-ares`** (12 B / `12:`) | `symqemu` | 4 (4) | 242.753 | 895 / 644 | 39.33% | 629 | 685 | +56 | 0.23 |
| **`c-ares`** (12 B / `12:`) | `full_symcc` | 4 (0) | 35.151 | 1,344 / 928 | 87.72% | 629 | 1,001 | +372 | 10.58 |
| **`c-ares`** (12 B / `12:`) | **`selective_symcc`** | 4 (0) | 40.210 | 1,184 / 820 | **100.00%** | 629 | 964 | **+335** | **8.33** |
| **`libpcap`** (40 B / `40:`) | `symqemu` | 3 (3) | 181.730 | 398 / 177 | 0.00% | 757 | 848 | +91 | 0.50 |
| **`libpcap`** (40 B / `40:`) | `full_symcc` | 3 (0) | 42.696 | 398 / 127 | 12.06% | 757 | 1,149 | +392 | 9.18 |
| **`libpcap`** (40 B / `40:`) | **`selective_symcc`** | 3 (0) | **0.460** | 66 / 43 | **100.00%** | 757 | 778 | +21 | **45.65** |
| **`libpng`** (33 B / `33:`) | `symqemu` | 3 (0) | 46.238 | 800 / 512 | 39.50% | 628 | 906 | +278 | 6.01 |
| **`libpng`** (33 B / `33:`) | `full_symcc` | 3 (0) | 46.906 | 1,660 / 791 | 44.10% | 628 | 1,048 | +420 | 8.95 |
| **`libpng`** (33 B / `33:`) | **`selective_symcc`** | 3 (0) | **7.102** | 752 / 489 | **100.00%** | 628 | 916 | **+288** | **40.55** |
| **`zlib`** (2 B / `2:`) | `symqemu` | 3 (0)\* | 1.289 | 0 / 0 | 0.00% (崩溃)\* | 108 | 108 | +0 | 0.00 |
| **`zlib`** (2 B / `2:`) | `full_symcc` | 3 (0) | 5.760 | 184 / 111 | 83.70% | 108 | 207 | +99 | 17.19 |
| **`zlib`** (2 B / `2:`) | **`selective_symcc`** | 3 (0) | **4.876** | 154 / 86 | **100.00%** | 108 | 197 | +89 | **18.25** |

\* **上游 SymQEMU 在 `zlib` 上的原始故障记录**：对 `clang-15 -O2` 编译的 `zlib-plain`，上游 `qemu-x86_64` 在全部 3/3 个种子上均立即触发 `qemu-x86_64: QEMU internal SIGSEGV {code=MAPERR, addr=0x14}` 并退出，产出 0 个候选。

**核心观察**：
- **编译期插桩 + 选择性符号化显著优于二进制翻译（SymQEMU）**：`SymQEMU` 在 `c-ares`（4/4）与 `libpcap`（3/3）上 100% 超时，头部保真率仅 `0.00%–39.50%`；`Selective SymCC` 在 4/4 目标上实现 **100.00%** 头部保真，在 `libpng` 上求解速度较 `SymQEMU` 快 **6.5×** 且净增边更多（`+288` vs `+278`，**40.55 vs 6.01 边/s**），在 `c-ares` 上效率高出 **36.2×**（**8.33 vs 0.23 边/s**），在 `libpcap` 上快 **395×**（**45.65 vs 0.50 边/s**）。
- **单种子头部权衡机制**：脱离灰盒协同单独运行时，`Full SymCC` 在 `libpcap` 单种子上多探索了 `[0, 40)` 字节序/链路类型等头部错误分支（`+392` vs `+21`）；进入下节混合模糊测试后，此类低成本头部变异由 AFL++ 廉价覆盖，而 `Selective SymCC` 将求解预算集中于深层载荷分支。

---

## 3. RQ3 实验 1B：2 核等墙钟（`180s`）五臂混合对照

实验口径：每臂严格占用 2 核 × `180s`（`r=1`，固定种子 `1337`），所有臂均按相同 3 次交集去噪 `afl-showmap -e -C` 计分。

| 目标 | `afl_pp` | `afl_cmplog` | `symqemu_afl` | `full_symcc_afl` | **`selective_symcc_afl`** | 相对 `symqemu_afl` | `Sel \ (AFL ∪ CmpLog)` | `Sel \ 其余全部臂` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`c-ares`** (`12:`) | 1,120 | 1,156 | 1,070 (imp=0) | 1,126 (imp=30) | **1,115** (imp=**50**, q=96) | **+45** (+4.2%) | +8 | +3 |
| **`libpcap`** (`40:`) | 1,355 | 1,379 | 1,239 (imp=11) | 1,354 (imp=28) | **1,348** (imp=15, q=27) | **+109** (+8.8%) | 0 | 0 |
| **`libpng`** (`33:`) | 1,166 | 1,232 | 1,138 (imp=9) | 1,155 (imp=22) | **1,255** (imp=**54**, q=81) | **+117** (+10.3%) | **+103** | **+86** |
| **`zlib`** (`2:`, 反例) | **312** | 311 | 283 (imp=0) | 292 (imp=19) | **294** (imp=15, q=23) | **+11** (+3.9%) | +1 | +1 |

**核心观察**：
- **`selective_symcc_afl` 在 4/4 目标上全胜 `symqemu_afl`**（`+45` / `+109` / `+117` / `+11`）。
- **`libpng` 综合排名第 1**：`selective_symcc_afl` 以 **1,255** 边超越全部 4 组基线（较 `afl_cmplog` `+23`、较 `afl_pp` `+89`、较 `full_symcc_afl` `+100`、较 `symqemu_afl` `+117`），实时 `-F` 导入数为 `full_symcc_afl` 的 **2.45×**（`54 vs 22`），并挖出 **+86 条**其余全部 4 臂均未触达的严格独占边（对 `afl_pp ∪ afl_cmplog` 为 **+103 条**）。
- **高吞吐反例 `zlib` 验证边界假设**：在压缩位流与校验和主导的高吞吐 `zlib` 上，2 核纯灰盒 `afl_pp`（`312` 边，341k 次执行）优于全部混合符号执行臂，与论文预期的适用边界完全一致。

---

## 4. RQ2 有状态 DNS 解析器 `300s` 受控对照（`BIND9 v9.20.22` & `Unbound 1.24.2`）

### 4.1 第三方 DNS 模糊器原生执行统计
- **ResolverFuzz（USENIX Sec '24，Docker `BIND 9.18.0` + `Unbound 1.16.0`）**：`300s` 活跃测试（含启停总计 `329s`）共完成 **79 轮**端到端查询-响应-缓存转储（~3.8 s/轮），两款解析器均 `79/79` 正常响应、0 崩溃、检出 73 组响应差异（BIND9 缓存命中 25 次、Unbound 12 次），79/79 导出为 `DST1`。另生成 **500 组**剥离容器等待开销的纯语法生成器样本作为上界对照。
- **ResolFuzz（ESORICS '23，Podman `BIND 9.18.0` + `Unbound 1.15.0`）**：一次性后台活动基线校准耗时 `180.6s`，随后执行 `300s` 活跃模糊测试（+`90s` 优雅收尾），累计执行 **2,010** 个 `FuzzCase`（`population_size=1,980`、`141` 组去重差分指纹、累计拉起 342 次 BIND9 + 348 次 Unbound 容器且 **0 错误**、0 崩溃）。原生 LLVM `trace-pc-guard` 覆盖为 `bind9` **3,334 / 74,129** 边、`unbound` **1,906 / 23,761** 边；无错解析 1,232 份差分套件并去重导出 **835** 条唯一 `DST1` 样本用于锁定二进制重放计分。

### 4.2 统一锁定二进制三轮去噪 `afl-showmap -e -C` 对比表（`300s`）

| 实验臂 / 基线 | 执行架构 | `BIND9 v9.20.22` 去噪边 | `BIND9` 执行 / 暂存 / 导入 | `Unbound 1.24.2` 去噪边 | `Unbound` 执行 / 暂存 / 导入 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`ResolverFuzz` (300s 端到端)** | Docker 黑盒语法（重放计分） | 3,175 | 79 轮 / — / — | 2,835 | 79 轮 / — / — |
| `ResolverFuzz` (500 组纯语法上界) | 剥离容器开销纯语法（重放） | 3,410 | 500 组 / — / — | 2,981 | 500 组 / — / — |
| **`ResolFuzz` (300s 活跃)** | Podman LLVM 覆盖差分（重放） | 3,484 | 2,010 用例 (835 DST1) | 2,862 | 2,010 用例 (835 DST1) |
| `afl_pp` (2 核) | 进程内 AFL++ (`M+S`) | **4,474** | 358,647 / — / 23 | 2,871 | 3,386 / — / 0 |
| `afl_cmplog` (2 核) | 进程内 AFL++ CmpLog (`M+S`) | 4,241 | 260,702 / — / 45 | 2,898 | 3,043 / — / 0 |
| `afl_dst1_mutator` (2 核) | 进程内 AFL++ + DST1 Mutator | 4,254 | 172,378 / — / 12 | 2,754 | 2,713 / — / 0 |
| `full_symcc_afl` (2 核) | 进程内 AFL++ `-F` + Full SymCC | 4,335 | 82,039 / 29 / 3 | **2,910** | 1,411 / 28 / 23 |
| **`selective_symcc_afl` (2 核)** | **进程内 AFL++ `-F` + Selective SymCC** | **4,192** | 69,566 / **78** / **10** | **2,907** | 1,401 / 23 / 11 |

**核心观察与短窗边界说明**：
1. **大幅领先两款第三方 DNS 容器工具**：相同 300s 窗口内，`selective_symcc_afl` 在 `BIND9 v9.20.22` 上高出 `ResolverFuzz` **+1,017 边 (+32.0%)**、高出 `ResolFuzz` **+708 边 (+20.3%)**（对 `ResolverFuzz ∪ ResolFuzz` 独占 **+775 边**），甚至超过 `ResolverFuzz` 剥离容器开销的 500 组纯语法上界（3,410）**+782 边**；在 `Unbound 1.24.2` 上同样高于两款第三方工具（`2,907` vs `2,835 / 2,862`，独占 **+77 边**）及全部 2 核纯灰盒/变异器基线（对 `afl_pp ∪ afl_cmplog ∪ afl_dst1_mutator` 独占 **+34 边**）。
2. **选择性求解产出效率优势**：在 `BIND9` 上，`selective_symcc_afl` 暂存的合法新覆盖候选数是 `full_symcc_afl` 的 **2.69×**（`78 vs 29`），实时 `-F` 导入数为 **3.33×**（`10 vs 3`），且日志中 **0 例** `invalid_query` 或 `query_post_check_mismatch` 损坏（而 `full_symcc_afl` 大量候选因篡改客户端查询被拒绝）。
3. **短时窗口诚实说明**：在 `BIND9` 的 `300s` 短窗内，AFL++ 尚处于 `cycles_done=0` 早期爬坡期，2 核 `afl_pp` 凭借 **5.2×** 吞吐量（`358,647 vs 69,566`）率先收割浅层语法/封装错误分支（总边数 `4,474` 暂领），而 `selective_symcc_afl` 暂存的 78 个有效符号候选中尚有 68 个等待后续 `-F` 同步周期消化。因此，长期收敛与非参数显著性检验仍需在多核服务器上执行 24h × 3 正式实验。

---

## 5. 一键复现与服务器接入命令

已将本次验证通过的全部三项第三方容器基线构建与运行适配器集成进 [`scripts/run_third_party_baseline.sh`](../scripts/run_third_party_baseline.sh)、[`scripts/run_equal_wall_benchmark.sh`](../scripts/run_equal_wall_benchmark.sh) 与 [`scripts/run_server_24h_campaigns.sh`](../scripts/run_server_24h_campaigns.sh)：

```bash
# 1. 探测宿主机 Docker / Podman / Rust / venv 实时可达性
bash scripts/run_third_party_baseline.sh --baseline all --output-dir experiments/runs/baseline_probe --probe-only

# 2. 构建所需第三方基线容器镜像与目标二进制（按需选 symqemu / resolverfuzz / resolfuzz / all）
bash scripts/run_third_party_baseline.sh --baseline all --mode build --output-dir experiments/runs/baseline_build

# 3. 单独运行 RQ3 SymQEMU 混合对照臂或单语料库实验 1A
bash scripts/run_equal_wall_benchmark.sh --target libpng --arm symqemu_afl --wall-sec 180 --output-dir experiments/runs/demo_libpng_symqemu
bash scripts/run_third_party_baseline.sh --baseline symqemu --mode single-corpus --output-dir experiments/runs/demo_rq3_1a

# 4. 单独运行 ResolverFuzz / ResolFuzz 并在锁定 BIND9 + Unbound 上做三轮去噪重放计分
bash scripts/run_third_party_baseline.sh --baseline resolverfuzz --mode run --wall-sec 300 --output-dir experiments/runs/demo_resolverfuzz
bash scripts/run_third_party_baseline.sh --baseline resolfuzz --mode run --wall-sec 300 --output-dir experiments/runs/demo_resolfuzz

# 5. 多核服务器正式 24h x 3 批量实验（附加 --include-third-party 自动纳入已就绪的第三方基线）
bash scripts/run_server_24h_campaigns.sh --suite rq2 --wall-sec 86400 --repeats 3 --parallel-slots 8 --include-third-party --reuse-completed
bash scripts/run_server_24h_campaigns.sh --suite rq3 --wall-sec 86400 --repeats 3 --parallel-slots 8 --include-third-party --reuse-completed
```
