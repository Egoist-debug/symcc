# Selective DSE 使用手册与多程序适配指南（`paper/selective-dse`）

本文档是 `paper/selective-dse` 分支的主使用手册，系统说明：

1. **分支定位与 7 目标基准全景**；
2. **核心代码实现逻辑**（选择性运行时、`-F` 隔离 Producer、2 核等墙钟编排、非参数统计汇总）；
3. **统一源码补丁工作流**（`experiments/benchmarks/patches/` + GNU `patch` + SHA-256 锁定）；
4. **完整命令速查**（构建、Pre-Gate B 冒烟、RQ1、单次等墙钟评估、服务器 24h×3 RQ2/RQ3 批量运行与汇总）；
5. **如何将框架适配到多种不同架构的被测程序**（纯解析库 / 去 Socket 守护进程 / 完整有状态协议服务）与实战避坑指南。

> **分支隔离约定**：`paper/selective-dse` 专注“结构化协议解析器与 DNS 解析器的选择性混合符号执行（Selective DSE）”；旧版六解析器差分投毒实验线完整保留在 `dev` 分支，两者互不干扰。

---

## 1. 7 目标基准与选择性策略总览

所有被测目标的版本 commit、源码补丁 SHA-256、种子集 SHA-256、选择性符号化区间及三套工具链构建配方（`afl` / `cmplog` / `symcc`）均集中锁定在 [`experiments/benchmarks/benchmarks.lock.json`](../experiments/benchmarks/benchmarks.lock.json)：

| 目标 | 锁定 Tag | 类别 / RQ 分组 | 输入格式 | 选择性策略 | 源码补丁数 | 适配模式 |
| --- | --- | --- | --- | --- | --- | --- |
| `bind9` | `v9.20.22` | 主 DNS 解析器（RQ1/RQ2） | `DST1` transcript | `SYMCC_SELECTIVE_MODE=dst1_response_sections` | 1 | 模式 C（进程内无锁覆写） |
| `unbound` | `release-1.24.2` | 次 DNS 解析器（RQ2） | `DST1` transcript | `SYMCC_SELECTIVE_MODE=dst1_response_sections` | 2 | 模式 C（回环 IPC + 影子重注入） |
| `dnsmasq` | `v2.92` | 备选 DNS 解析器（RQ2 fallback） | Raw DNS wire | `SYMCC_SYMBOLIC_RANGES=12:` | 0（外部 harness） | 模式 B（单进程去 Socket） |
| `c-ares` | `v1.34.4` | 结构化协议解析库（RQ3） | Raw DNS wire | `SYMCC_SYMBOLIC_RANGES=12:` | 0（上游 harness） | 模式 A（纯解析库） |
| `libpcap` | `libpcap-1.10.5` | 结构化协议解析库（RQ3） | PCAP 文件 | `SYMCC_SYMBOLIC_RANGES=40:` | 0（外部 harness） | 模式 A（纯解析库） |
| `libpng` | `v1.6.45` | 结构化协议解析库（RQ3） | PNG 文件 | `SYMCC_SYMBOLIC_RANGES=33:` | 0（外部 harness） | 模式 A（纯解析库） |
| `zlib` | `v1.3.1` | 高吞吐反例（RQ3 counterexample） | Zlib 流 | `SYMCC_SYMBOLIC_RANGES=2:` | 0（外部 harness） | 模式 A（纯解析库） |

> 全部 7 目标均已通过 Pre-Gate B 端到端冒烟验证（非零符号化字节、0 个未选中头部篡改、正 3 次交集边覆盖、实时 `sync:foreign_0` 队列导入），报告固化于 [`experiments/benchmarks/smoke_pregate_report.json`](../experiments/benchmarks/smoke_pregate_report.json)。

---

## 2. 核心代码实现逻辑

系统由四层构成，从字节级选择性污点到论文级统计聚合形成完整闭环：

```text
输入种子 (DST1 / Wire / PCAP / PNG / Zlib)
   │
   ├─► [1. runtime/ 选择性符号运行时]
   │      全量具体字节落盘 + 按偏移/结构按需创建符号表达式 + SYMCC_SOLVER_TIMEOUT_MS
   │
   ├─► [2. util/symcc_fuzzing_cpp/ 协同 Producer]
   │      --foreign-sync-only + 独立 --symcc-dir + 原子 staging + SYMCC_TARGET_* 超时/库路径解耦
   │
   ├─► [3. scripts/run_equal_wall_benchmark.sh 等墙钟编排]
   │      2 核公平预算 + AFL++ -F 实时同步 (AFL_OLD_CHILD_SYNC=1) + 3 次交集 afl-showmap 去噪
   │
   └─► [4. dnslab_core/ 统计与聚合引擎]
          timeseries.tsv 严格单调导出 + Mann-Whitney U + Vargha-Delaney A12 + equal-wall-aggregate
```

### 2.1 运行时选择性符号化（`runtime/src/Config.cpp`、`runtime/src/SelectiveInput.cpp`）

- **“具体存储”与“符号创建”解耦**：
  - 读入文件/stdin（覆盖 `read`/`fread`/`fgets`/`getc`/`fgetc`/`mmap64`）时，运行时始终将**全部具体字节**保存在底层 concrete buffer 中，确保 QSYM `saveValues()` 写出的新候选是完整合法的协议包或 `DST1` transcript。
  - 仅为落在选中区间内的字节调用 `createRead(offset)` 生成符号表达式；未选中前缀（如 12B DNS 头部、40B PCAP+记录头、33B PNG 签名+IHDR、2B Zlib 头或 DST1 封装帧）的 shadow 保持 `nullptr`，因此求解器绝不会为头部魔数/长度/校验约束浪费算力，也绝不会破坏头部合法性。
- **两类选择性定位机制**：
  1. **通用偏移区间 `SYMCC_SYMBOLIC_RANGES`**：支持半开 `start:end`、闭区间 `start-end`、单字节 `N`，以及新增的**开放尾区间 `start:`**（解析为 `[start, UINT64_MAX)`，自动覆盖变长输入从偏移 `start` 至 EOF 的全部载荷，无需预知每个样本长度）。
  2. **结构感知模式 `SYMCC_SELECTIVE_MODE`**：原生解析 `DST1` 容器，支持：
     - `dst1_response_rdata`：仅符号化上游响应 RR 的 RDATA；
     - `dst1_response_sections`（DNS 推荐）：符号化上游响应中 12B 头部之后的 RR sections；
     - `dst1_response_full`：符号化完整上游响应报文；
     - `all` / `full`：全量符号化（用于 `full_symcc_afl` 对照组，`full` 为 `all` 的显式别名）。
- **单查询超时治理 `SYMCC_SOLVER_TIMEOUT_MS`**：
  - 范围 `1..600000` ms（默认不设时保持上游 QSYM 10000 ms；论文默认采用 **`500`** ms）。
  - RQ1 敏感性实验已证实 `10000ms` 会在 BIND9 `isc_halfsiphash24`/`isc_siphash24` 哈希分支上产生 81s 级长尾卡顿且几乎无边覆盖增益，而 `500ms` 在保证有效求解率的同时大幅削减尾延迟。
- **流式 EOF 缓冲与 `_exit(0)` 安全统计**：
  - 选择性模式下对 `stdin` 流缓冲至 EOF 再求解，避免输出截断候选；非法 `DST1` 自动清空影子并丢弃待解分支。
  - `SYMCC_SELECTIVE_STATS_FILE` 配合弱符号 `_sym_flush_selective_stats()` 在进程 `_exit(0)` 前原子落盘选择性统计。

### 2.2 隔离式 Hybrid Producer（`util/symcc_fuzzing_cpp/src/{main,symcc,testcase}.cpp`）

- **避免队列污染的 `--foreign-sync-only` + `--symcc-dir`**：
  - 传统 SymCC helper 把输出目录放在 `afl_out/<symcc_name>` 内，容易与 AFL++ 目录扫描相互干扰。
  - 新增 `--foreign-sync-only` 与独立 `--symcc-dir <dir>`：helper 将经过筛选与去重的新候选通过 **`.tmp_<pid>_<seq>` -> 原子 `rename()`** 写入独立的 `symcc_stage/queue/`，再由 `afl-fuzz -F <stage_dir>/queue` 以只读外部语料库方式安全导入。
- **共享库与超时双解耦**：
  - `SYMCC_TARGET_LD_LIBRARY_PATH`：仅对 SymCC 目标子进程生效，与 `afl-showmap` / AFL 构建树共享库严格隔离（避免 BIND9 `v9.20.22-symcc` 与 `v9.20.22-afl` 共享库串链）。
  - `SYMCC_TARGET_REPLY_TIMEOUT_MS`（默认对 BIND9 设为 `5000`）：仅注入给较慢的 SymCC 目标子进程，而 helper 内部调用 `afl-showmap` 验证候选时继续使用快速的 `80ms` 超时，避免每个畸形候选空等 5 秒。
  - `SYMCC_RUN_TIMEOUT_SEC`：限制单次 SymCC 进程墙钟上限，防止极端样本拖死整个调度循环。

### 2.3 等墙钟公平编排与去噪计分（`scripts/run_equal_wall_benchmark.sh`）

- **2 核等墙钟公平对齐**：
  - 全部 5 组实验臂均严格按 2 核等墙钟资源对齐：
    - `afl_pp`：`afl-fuzz -M master` + `afl-fuzz -S secondary`（2 核）
    - `afl_cmplog`：`afl-fuzz -M master -c <cmplog_bin>` + `afl-fuzz -S secondary`（2 核）
    - `afl_dst1_mutator`（仅 DNS 目标）：2 核 AFL++ 加载 `libafl_dst1_mutator.so`
    - `full_symcc_afl`：1 核 `afl-fuzz -M master -F <stage>` + 1 核 `symcc_fuzzing_helper`（全量符号化）
    - `selective_symcc_afl`：1 核 `afl-fuzz -M master -F <stage>` + 1 核 `symcc_fuzzing_helper`（选择性符号化 + `500ms` 超时）
  - 通过 `/usr/bin/time -v` 分别采集两个并发进程的 `user_cpu_sec`、`sys_cpu_sec`、`wall_sec`、`max_rss_kb`，写入 `run_result.json`。
- **绕过 AFL++ 5.03c futex `AFL_FINAL_SYNC` 竞态缺陷**：
  - AFL++ 5.03c 默认 futex forkserver 在 `-V` 退出触发 `AFL_FINAL_SYNC=1` 时，`*stop_soon_p == 1` 会导致 `afl_futex_wait()` 立即杀掉任何耗时超过数微秒的外部同步目标；同样，用 `SIGTERM` 停止 AFL++ 会置 `stop_soon = 2` 中断外部同步。
  - 编排脚本统一使用 **`afl-fuzz -V <WALL_SEC>` 定时自然收尾** 并强制导出 **`AFL_OLD_CHILD_SYNC=1`**（走管道同步路径），保证 7/7 目标在短/长跑中均稳定产生真实的 `sync:foreign_0` 覆盖率导入。
- **3 次交集 `afl-showmap -e -C` 去噪覆盖率**：
  - 对最终合并语料目录执行 3 次独立 `afl-showmap -e -C`（每轮对 BIND9 分配不重叠端口，避免 `TIME_WAIT` 冲突），取 3 次命中边集合的**严格交集**作为最终 `denoised_edges`，彻底消除多线程/定时器调度抖动带来的伪边噪声。
  - 支持 `--sample-interval-sec <S>` 周期采样，输出严格单调不减的 `timeseries.tsv`。

### 2.4 非参数统计与汇总（`dnslab_core/src/{statistics,aggregation}.cpp`）

- **`statistics.cpp`**：
  - 双边 **Mann-Whitney U 检验**（小样本精确动态规划 + 含并列校正与连续性校正的正态近似），给出精确 $p$ 值。
  - **Vargha-Delaney $\hat{A}_{12}$ 效应量**及标准定性分档（`negligible` / `small` / `medium` / `large`）。
  - 95% 置信区间与中位数/IQR 汇总。
- **`aggregation.cpp`（`dnslabctl equal-wall-aggregate`）**：
  - 读取一组 `run_result.json`（及各自 `timeseries.tsv`），校验 `wall_sec` 一致性，汇总每组 `(target, arm)` 的去噪边覆盖、CPU 秒、内存峰值、成对检验结果，并自动对缺失/不可用的第三方基线状态（`unavailable_upstream_artifact`）诚实透传，绝不伪造代理数值。

---

## 3. 统一源码补丁工作流（Unified `.patch` Workflow）

为保证所有需修改上游源码的目标可复现、可审计、零临时脚本拼凑，本分支统一采用 **GNU `patch` + 锁定 SHA-256 + `git archive HEAD` 洁净解压** 机制：

1. **补丁存放位置**：`experiments/benchmarks/patches/<target>/NNNN-<description>.patch`（标准 `unified diff`，`git diff` / `diff -ruN` 格式）。
   - `bind9`：`experiments/benchmarks/patches/bind9/0001-bind9-v9.20.22-afl-symcc-cache-harness.patch`
   - `unbound`：
     - `experiments/benchmarks/patches/unbound/0001-unbound-1.24.2-fuzzme-harness.patch`
     - `experiments/benchmarks/patches/unbound/0002-unbound-1.24.2-symcc-shadow-reinject-and-localzone.patch`
   - 其余 5 个目标（`dnsmasq`、`c-ares`、`libpcap`、`libpng`、`zlib`）无需改动上游源码，通过独立 harness 文件（`experiments/benchmarks/harnesses/`）或上游自带 harness 链接即可。
2. **锁定与校验**：每个补丁的路径、SHA-256 与用途登记在 `experiments/benchmarks/benchmarks.lock.json` 的 `targets.<name>.patches[]` 数组中。
3. **构建与验证时的无污染应用（`scripts/build_structured_benchmarks.sh`）**：
   - 先用 `sha256sum` 校验每个 `.patch` 文件与锁文件一致（任何篡改立即 fail-closed 报错）；
   - 通过 `git -C <src_dir> archive HEAD | tar -x -C <build_tree>` 从锁定 commit 导出完全干净的构建树（避免脏工作树或 `.git` 残留）；
   - 按顺序执行：
     ```bash
     patch -d <build_tree> -p1 --batch --forward --no-backup-if-mismatch < <patch_file>
     ```
   - 在 `--verify-only` 模式下，脚本会自动在临时目录干跑 `git archive HEAD` + 全部 `.patch` 应用，确保补丁永不腐烂。
4. **如何更新或新增补丁**：
   ```bash
   # 1. 在临时干净目录导出上游锁定版本并修改所需文件
   TMP_CLEAN=$(mktemp -d)
   git -C experiments/subjects/<target>/<tag> archive HEAD | tar -x -C "$TMP_CLEAN"
   # 2. 生成 unified diff（相对仓库根 a/ b/）
   diff -ruN --exclude='.git' "$TMP_CLEAN" "$MODIFIED_DIR" \
     | sed "s|$TMP_CLEAN|a|g; s|$MODIFIED_DIR|b|g" \
     > experiments/benchmarks/patches/<target>/000N-<topic>.patch
   # 3. 计算 SHA-256 并写入 experiments/benchmarks/benchmarks.lock.json 的 patches 数组
   sha256sum experiments/benchmarks/patches/<target>/000N-<topic>.patch
   # 4. 校验补丁干净应用并重编目标
   bash scripts/build_structured_benchmarks.sh --targets <target> --rebuild
   bash scripts/build_structured_benchmarks.sh --verify-only
   ```

> **注意**：`patch/fuzz/bind9` 与 `patch/cache/{bind9,unbound}` 仍保留作为 `named_experiment/` 与 `dnslab_core` 单元测试的受管同步源（由 `test/test_resolver_cache_patch_layout.sh` 与 `test/test_named_patch_split.sh` 校验），请勿向 `patch/fuzz/` 添加其他解析器目录。

---

## 4. 完整命令速查

### 4.1 一次性环境准备与核心工具链构建

系统依赖（Ubuntu 24.04+）：`xmake`、`clang`/`llvm`（如 LLVM 21）、`libz3-dev`、`afl++`（`afl-clang-fast`、`afl-fuzz`、`afl-showmap`）、`nlohmann-json3-dev`、`libssl-dev`、`libcli11-dev`、`uuid-dev`、`jq`、`patch`、`time`；构建 BIND9/Unbound 还需 `libuv1-dev`、`liburcu-dev`、`libcap-dev`、`pkg-config`、`autoconf`、`automake`、`libtool`、`bison`、`flex`、`libexpat1-dev`。

```bash
# 拉取 runtime 子模块（确保在 paper/selective-dse 提交上）
git submodule update --init --recursive

# 配置并构建 SymCC Pass、运行时、协同 helper、变异器与统计 CLI
xmake f -c -m release --backend=qsym -y
xmake build SymCC SymCCRuntime_shared SymCCRuntime_static
xmake build symcc_fuzzing_helper dnslabctl gen_input afl_dst1_mutator
```

### 4.2 构建或校验全部 7 目标 × 3 工具链（21 个 ELF）

```bash
# 完整拉取锁定源码、校验补丁/种子 SHA-256 并构建 21 个二进制（afl / cmplog / symcc）
bash scripts/build_structured_benchmarks.sh

# 仅构建/重编指定目标
bash scripts/build_structured_benchmarks.sh --targets bind9,unbound --rebuild

# 零编译快速完整性审计（校验 commit、patch SHA-256 与干跑应用、种子 SHA-256、21 个二进制与动态链接）
bash scripts/build_structured_benchmarks.sh --verify-only
```

### 4.3 运行 Pre-Gate B 7 目标端到端冒烟

```bash
# 完整运行全部 7 目标冒烟（约 6~7 分钟），输出 experiments/benchmarks/smoke_pregate_report.json
bash scripts/run_smoke_pregate.sh

# 仅重跑此前失败的目标，复用已通过的目标产物
bash scripts/run_smoke_pregate.sh --reuse-passed
```

验证内容包含：第三方基线 fail-closed 探测、单样本选择性污点字节 > 0、未选中头部 0 字节篡改、2 核实时 `AFL++ -F + SymCC` 队列导入（`imported > 0`）、3 次交集去噪边覆盖 > 0，以及 `dnslabctl equal-wall-aggregate` 汇总干跑。

### 4.4 运行 RQ1（求解器超时敏感性与 4 档粒度对照）

```bash
# 在 BIND9 v9.20.22 上对 {100, 250, 500, 1000, 10000} ms 扫描并生成 Table 2 粒度对照
bash scripts/run_rq1_solver_timeout_sensitivity.sh

# 断点续跑（跳过已有结果的 timeout 档位）
bash scripts/run_rq1_solver_timeout_sensitivity.sh --reuse-completed
```

产物输出至 `experiments/results/rq1/`：
- `rq1_solver_timeout_sensitivity.{json,tsv}`（含 5 档超时的求解耗时、有效候选项、3 次去噪边增量及未修改种子零噪声负对照）
- `rq1_granularity_comparison.{json,tsv}`（综合冻结的 `docs/phase2_go_no_go.json` 构成 4 档粒度对照表）

### 4.5 单次 2 核等墙钟基准运行

```bash
# 示例 1：在 libpng 上运行 selective_symcc_afl 10 分钟（每 60 秒采样一次时间序列）
bash scripts/run_equal_wall_benchmark.sh \
  --target libpng \
  --arm selective_symcc_afl \
  --wall-sec 600 \
  --sample-interval-sec 60 \
  --output-dir experiments/runs/demo_libpng_sel \
  --repeat-index 1 \
  --seed 1337 \
  --solver-timeout-ms 500

# 示例 2：在 BIND9 上运行 full_symcc_afl 对照（自动隔离端口，支持多实例并发）
bash scripts/run_equal_wall_benchmark.sh \
  --target bind9 \
  --arm full_symcc_afl \
  --wall-sec 600 \
  --port-base 55600 \
  --output-dir experiments/runs/demo_bind9_full
```

可选 `--arm`：`afl_pp` | `afl_cmplog` | `afl_dst1_mutator`（DNS 目标）| `full_symcc_afl` | `selective_symcc_afl` | `symqemu_afl`（RQ3 第三方容器对照，自动委托至 `scripts/run_third_party_baseline.sh`）。

### 4.6 多核服务器批量实验（RQ1 / RQ2 / RQ3，支持可变时长参数）

推荐使用统一入口 `scripts/run_campaigns.sh`，通过启动参数灵活指定运行时间（支持 `s`/`m`/`h`/`d` 后缀或纯秒数，自动推导合理的采样间隔，并默认开启断点续跑 `--reuse-completed`）。每个并行槽位（`--parallel-slots K`）占用 **2 个 CPU 核心** 与互不重叠的 UDP 端口段，请确保宿主机空闲核心数 $\ge 2K$：

```bash
# 示例 1：RQ2 每轮 6h、RQ3 每轮 3h，3 槽并行，直接托管至 tmux
bash scripts/run_campaigns.sh \
  --rq2-duration 6h \
  --rq3-duration 3h \
  --parallel-slots 3 \
  --tmux

# 示例 2：仅运行 RQ3，每轮 3h、每 10 分钟采样一次（支持 --dry-run 预览排程）
bash scripts/run_campaigns.sh \
  --suites rq3 \
  --duration 3h \
  --sample-interval 10m \
  --parallel-slots 3

# 示例 3：完整流水线（RQ1 + RQ2 + RQ3）统一 24h × 3 正式实验（含已就绪第三方容器基线）
bash scripts/run_campaigns.sh \
  --suites rq1,rq2,rq3 \
  --duration 24h \
  --repeats 3 \
  --parallel-slots 8 \
  --include-third-party \
  --tmux
```

底层单套件脚本 `scripts/run_server_24h_campaigns.sh` 亦保留可直接调用（以秒为单位传入 `--wall-sec`）：

```bash
# RQ2：bind9, unbound × 5 arms × 3 repeats × 24h（例如 32 核服务器可设 --parallel-slots 12）
# 若宿主机已构建 ResolverFuzz / ResolFuzz 镜像，追加 --include-third-party 即可一并运行并汇总
bash scripts/run_server_24h_campaigns.sh \
  --suite rq2 \
  --wall-sec 86400 \
  --repeats 3 \
  --sample-interval-sec 1800 \
  --parallel-slots 8 \
  --include-third-party \
  --reuse-completed

# RQ3：c-ares, libpcap, libpng, zlib × 4 arms × 3 repeats × 24h
# 追加 --include-third-party 将自动纳入 symqemu_afl（若宿主机 Docker 与 SymQEMU 镜像就绪）
bash scripts/run_server_24h_campaigns.sh \
  --suite rq3 \
  --wall-sec 86400 \
  --repeats 3 \
  --sample-interval-sec 1800 \
  --parallel-slots 8 \
  --include-third-party \
  --reuse-completed
```

脚本结束时自动调用 `dnslabctl equal-wall-aggregate` 生成统计汇总（中位数、IQR、Mann-Whitney U $p$ 值、Vargha-Delaney $\hat{A}_{12}$、独占边差集与时间序列均值）。

### 4.7 独立调用 `dnslabctl equal-wall-aggregate` 与第三方容器基线（SymQEMU / ResolverFuzz / ResolFuzz）

```bash
# 对任意一批 runs_manifest.json 执行非参数统计汇总
./build/linux/x86_64/release/dnslabctl equal-wall-aggregate \
  --input experiments/results/rq2/runs_manifest.json \
  --output-dir experiments/results/rq2

# 1) 探测锁定第三方基线（ResolverFuzz / ResolFuzz / SymQEMU）的宿主机前置条件（fail-closed，--probe-only 兼容）
bash scripts/run_third_party_baseline.sh \
  --baseline all \
  --mode probe \
  --output-dir experiments/runs/baseline_probe

# 2) 构建三套第三方基线的容器镜像与目标（SymQEMU Docker + 4 个 plain ELF；ResolverFuzz 5 镜像 + venv；ResolFuzz Rust + Podman 镜像）
bash scripts/run_third_party_baseline.sh \
  --baseline all \
  --mode build \
  --output-dir experiments/runs/baseline_build

# 3) 运行 RQ3 SymQEMU 单语料对照（60s/seed 上限，输出 3 次交集去噪边增益与头部保留率）
bash scripts/run_third_party_baseline.sh \
  --baseline symqemu \
  --mode single-corpus \
  --target libpng \
  --per-seed-timeout 60 \
  --output-dir experiments/runs/tp_symqemu_single_libpng

# 4) 运行 RQ3 2 核等墙钟 SymQEMU + AFL++ 对照（直接产出 run_result.json + denoised_edges.txt + timeseries.tsv）
bash scripts/run_equal_wall_benchmark.sh \
  --target libpng \
  --arm symqemu_afl \
  --wall-sec 180 \
  --output-dir experiments/runs/tp_symqemu_afl_libpng

# 5) 运行 RQ2 ResolverFuzz / ResolFuzz 端到端容器对照并重放至本地锁定 BIND9/Unbound 评分
bash scripts/run_third_party_baseline.sh \
  --baseline resolverfuzz --mode run --wall-sec 300 \
  --output-dir experiments/runs/tp_resolverfuzz_300s
bash scripts/run_third_party_baseline.sh \
  --baseline resolfuzz --mode run --wall-sec 300 \
  --output-dir experiments/runs/tp_resolfuzz_300s
```

> **试点对照实证记录**：在本地 Docker + Podman 上完成的全部三套第三方基线对照结果已固化至 [`experiments/benchmarks/third_party_pilot_report.json`](../experiments/benchmarks/third_party_pilot_report.json)，完整分析与服务器 24h×3 扩展命令见 [`docs/ThirdPartyControlledComparisonReport.md`](ThirdPartyControlledComparisonReport.md)。

### 4.8 RQ4 独占深层分支档案（`scripts/run_rq4_dossier.sh`）与投稿一致性校验

完成 RQ2/RQ3 实验并可选构建 `*-cov` 覆盖率二进制后，可一键归因并 3 次重放验证 `selective_symcc_afl` 与 `selective_symcc_afl_mutator` 相对灰盒基线（`afl_pp ∪ afl_cmplog ∪ afl_dst1_mutator`）的独占边：

```bash
# 1) 可选构建独立 llvm-cov 覆盖率二进制（不改动 21 个锁定实验 ELF 的 SHA-256）
bash scripts/build_structured_benchmarks.sh --targets bind9,unbound,libpng,libpcap --with-cov

# 2) 生成并 3 次重放校验 RQ4 深层分支档案（输出 rq4_dossier.{json,tsv,md}）
bash scripts/run_rq4_dossier.sh \
  --campaign-root experiments/results/arm64_20261216 \
  --verify-cases

# 3) 论文数据与实验产物一致性的 fail-closed 校验门禁
bash scripts/check_paper_claim_alignment.sh \
  --campaign-root experiments/results/arm64_20261216
```

---

## 5. 如何适配多种被测程序

本框架的核心原则是：**不同程序按其输入边界与进程模型归入三类模式；选择性符号化尽量留在运行时配置层，仅在符号影子被 I/O 边界截断时才通过最小 `.patch` 做内存直传或影子重注入。**

### 5.1 三类程序适配模式

#### 模式 A：纯解析库 / 无状态文件格式（`c-ares`、`libpcap`、`libpng`、`zlib`）

- **适用特征**：提供单缓冲区解析入口（如 `LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`、`ares_parse_*`、`png_read_info`、`inflate`）。
- **接入方式**：
  1. 复用 [`experiments/benchmarks/harnesses/stdin_driver_main.c`](../experiments/benchmarks/harnesses/stdin_driver_main.c)（支持 `stdin` 与文件参数，兼容 `AFL++` 持久模式与 `SymCC` 单次执行）；
  2. 编写 50~150 行薄 harness（如 [`libpcap_fuzz.c`](../experiments/benchmarks/harnesses/libpcap_fuzz.c)、[`libpng_fuzz.c`](../experiments/benchmarks/harnesses/libpng_fuzz.c)、[`zlib_fuzz.c`](../experiments/benchmarks/harnesses/zlib_fuzz.c)），直接对内存缓冲区调用目标解析函数；
  3. **零上游源码补丁**；
  4. 通过 `SYMCC_SYMBOLIC_RANGES=<prefix_len>:` 冻结固定协议头（魔数/版本/全局头），只符号化变长载荷：
     - Raw DNS（`c-ares`）：`12:`（冻结 12B DNS Header）
     - PCAP（`libpcap`）：`40:`（冻结 24B Global Header + 16B 首包 Record Header）
     - PNG（`libpng`）：`33:`（冻结 8B PNG Signature + 25B IHDR Chunk）
     - Zlib（`zlib`）：`2:`（冻结 2B CMF/FLG Header）

#### 模式 B：单进程去 Socket 网络服务（`dnsmasq`）

- **适用特征**：原程序为守护进程，但核心协议解析函数（如 `dnsmasq` 的 `extract_request()` / `answer_request()`）可在不启动真实 `socket()`/`select()` 主循环的情况下直接调用。
- **接入方式**：
  1. 在 harness（如 [`dnsmasq_fuzz.c`](../experiments/benchmarks/harnesses/dnsmasq_fuzz.c)）中初始化最小 `daemon` 全局结构体与工作缓冲区（如 `daemon->namebuff`、`daemon->workspacename`、`daemon->addrbuff2`、`daemon->packet`），把输入字节直接拷入请求缓冲区调用解析入口；
  2. **零上游源码补丁**；
  3. 用 `SYMCC_SYMBOLIC_RANGES=12:` 冻结固定协议头。

#### 模式 C：多线程 / 强有状态协议服务（`bind9`、`unbound`）

- **适用特征**：必须经过完整的事务状态机、缓存层与事件循环（如递归 DNS 解析器的 query -> upstream fetch -> response validation -> cache insertion -> post-check），无法简单抽离单个无状态解析函数。
- **接入方式**：
  1. 用统一的 `DST1` 容器封装多步交互输入（`client_query` + `upstream_response_seq` + `post_check_query`）；
  2. 以统一 `.patch` 注入进程内驱动器（orchestrator），并在上游响应进入解析器时保持符号影子连通：
     - **零拷贝内存覆写（首选，如 BIND9）**：通过 `memory_response_override` 在进程内存中直接把响应字节交给 `udpresphook`，符号影子零损耗穿越至 `dns_rdata_fromwire` 与 `dns_db_addrdataset`；
     - **回环 UDP + 影子重注入（次选，如 Unbound）**：当事件循环必须走内核 loopback UDP socket 时，内核态会抹掉符号影子；此时在收到回环报文的回调入口（`libworker_handle_service_reply`）处将原输入缓冲区中的字节连同其符号影子直接拷回 reply buffer（见 [`0002-unbound-1.24.2-symcc-shadow-reinject-and-localzone.patch`](../experiments/benchmarks/patches/unbound/0002-unbound-1.24.2-symcc-shadow-reinject-and-localzone.patch)）；
  3. 使用 `SYMCC_SELECTIVE_MODE=dst1_response_sections` 自动解析 `DST1` 结构并冻结帧头与客户端查询，仅符号化上游响应载荷。

### 5.2 新增一个目标的 4 步标准清单

假设要新增协议解析器 `foo`：

1. **选择适配模式并准备 harness / patch**：
   - 模式 A/B：新增 `experiments/benchmarks/harnesses/foo_fuzz.c`；
   - 模式 C：生成标准 unified diff 放入 `experiments/benchmarks/patches/foo/0001-foo-*.patch`。
2. **准备最小种子集**：
   - 将 3~5 个合法多样化种子放入 `experiments/benchmarks/seeds/foo/`，计算集合 SHA-256：
     ```bash
     (cd experiments/benchmarks/seeds/foo && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')
     ```
3. **登记到锁文件与构建脚本**：
   - 在 `experiments/benchmarks/benchmarks.lock.json` 的 `targets.foo` 中填写 `repo_url`、`tag`、`commit_sha`、`patches`、`selective_config`、`seed_dir`、`seed_corpus_sha256`、`build_recipes.{afl,cmplog,symcc}`；
   - 在 `scripts/build_structured_benchmarks.sh` 中增加 `build_foo()` 构建函数（编译 `afl` / `cmplog` / `symcc` 三套二进制）并加入分发 `case`。
4. **通过两道自动化验证**：
   ```bash
   bash scripts/build_structured_benchmarks.sh --targets foo --rebuild
   bash scripts/build_structured_benchmarks.sh --verify-only
   TARGETS_CSV=foo bash scripts/run_smoke_pregate.sh
   ```
   确认 `smoke_pregate` 报告中 `foo` 满足：符号字节 > 0、未选中前缀 0 篡改、`sync:foreign_0` 导入 > 0、3 次去噪边覆盖 > 0。

### 5.3 实战避坑指南（必读）

1. **禁止符号数据穿越内核态或临时文件**：
   - 将输入写到 `/tmp` 再 `fopen`、或经 `sendto`/`recvfrom` 走回环 UDP，都会导致 SymCC 符号影子丢失。
   - **解法**：优先使用 `fmemopen` / 内存回调（如 `libpcap` 用 `pcap_fopen_offline(fmemopen(...))`、`libpng` 用 `png_set_read_fn`、`bind9` 用 `memory_response_override`）；若架构强制走回环 socket（如 `unbound`），在接收回调处从原内存输入缓冲区拷贝重注入影子。
2. **用 SymCC 编译目标时务必关闭 FORTIFY**：
   - 始终在 `symcc` 编译配方中传入 `CPPFLAGS="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"`，防止 glibc 将 `memcpy`/`memmove` 重定向为未插桩的 `__memcpy_chk` 导致影子在库调用处断裂。
3. **编译阶段务必设置 `SYMCC_NO_SYMBOLIC_INPUT=1`**：
   - 防止 `configure` 探测脚本或构建期自举工具在编译时意外触发符号执行。
4. **禁用阻断覆盖探索的弱校验和（可选但推荐）**：
   - 如 `libpng` 在 harness 中调用 `png_set_crc_action(png_ptr, PNG_CRC_QUIET_USE, PNG_CRC_QUIET_USE)` 与 `png_set_option(png_ptr, PNG_IGNORE_ADLER32, PNG_OPTION_ON)`，避免 AFL++ 与 SymCC 陷入 CRC32/Adler32 死胡同（`zlib` 作为反例刻意保留完整 deflate/Adler32 行为）。
5. **共享库构建树必须使用独立 `LD_LIBRARY_PATH`**：
   - 若目标像 BIND9 一样依赖构建树内的 `.so`，必须把 `ld_library_paths_rel` 填进 `benchmarks.lock.json`，确保 `afl-fuzz`、`afl-cmplog` 与 `symcc`（通过 `SYMCC_TARGET_LD_LIBRARY_PATH`）绝不混链彼此的共享库。
6. **并发跑服务类目标时隔离端口与状态目录**：
   - 借助 `--port-base` 与模板化 `named.conf`（`__RUNTIME_STATE_DIR__` / `__LISTEN_PORT__` / `__FORWARD_PORT__`），确保多槽位并行与 3 次 `afl-showmap` 评分互不抢占端口。

---

## 6. 常用环境变量速查

| 环境变量 | 生效层 | 说明与推荐值 |
| --- | --- | --- |
| `SYMCC_SYMBOLIC_RANGES` | `runtime/` | 显式字节偏移/区间 CSV，支持 `start:end`、`start-end`、`N` 与开放尾区间 **`start:`** |
| `SYMCC_SELECTIVE_MODE` | `runtime/` | DST1 结构感知模式：`dst1_response_sections`（推荐）\| `dst1_response_rdata` \| `dst1_response_full` \| `all` \| `full` |
| `SYMCC_SELECTIVE_RESPONSE_INDEX` | `runtime/` | 0-based 上游响应序号 CSV（限制仅符号化指定序号的响应） |
| `SYMCC_SOLVER_TIMEOUT_MS` | `runtime/` | 单查询 Z3 超时毫秒数（`1..600000`，默认推荐 **`500`**） |
| `SYMCC_SELECTIVE_STATS_FILE` | `runtime/` | 选择性符号化统计落盘路径（`_exit(0)` 安全刷新） |
| `SYMCC_TARGET_LD_LIBRARY_PATH` | `symcc_fuzzing_helper` | 仅注入给 SymCC 目标子进程的隔离 `LD_LIBRARY_PATH` |
| `SYMCC_TARGET_REPLY_TIMEOUT_MS` | `symcc_fuzzing_helper` | 仅注入给 SymCC 目标的响应等待超时（默认 `5000`，与 `afl-showmap` 的 `80ms` 解耦） |
| `SYMCC_RUN_TIMEOUT_SEC` | `symcc_fuzzing_helper` | 单次 SymCC 子进程墙钟上限秒数 |
| `AFL_OLD_CHILD_SYNC=1` | `afl-fuzz` | 绕过 AFL++ 5.03c futex `AFL_FINAL_SYNC` 竞态，保障 `-F` 外部队列稳定导入 |
| `SYMCC_NO_SYMBOLIC_INPUT=1` | `runtime/` | 关闭符号化（构建期自举或纯具体执行时使用） |

更多底层 SymCC 编译与运行时选项见 [`docs/Configuration.txt`](Configuration.txt)；相关文献定位见 [`docs/SelectiveDSELiteratureNotes.md`](SelectiveDSELiteratureNotes.md)；阶段 2 实证报告见 [`docs/Phase2GoNoGoReport.md`](Phase2GoNoGoReport.md)；第三方容器基线受控对照试点报告见 [`docs/ThirdPartyControlledComparisonReport.md`](ThirdPartyControlledComparisonReport.md)。
