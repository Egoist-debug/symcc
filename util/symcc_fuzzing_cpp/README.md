# `symcc_fuzzing_cpp`（C++17 `symcc_fuzzing_helper`）

本目录是 SymCC 混合模糊测试协同 helper 的纯 C++17 实现（由仓库根目录 `xmake.lua` 统一纳入构建），是 `paper/selective-dse` 分支唯一的默认 SymCC 协同进程。

---

## 构建

在仓库根目录执行（推荐）：

```bash
xmake f -c -m release --backend=qsym -y
xmake build symcc_fuzzing_helper
```

产物位于 `build/linux/x86_64/release/symcc_fuzzing_helper`。

---

## 用法

```bash
./build/linux/x86_64/release/symcc_fuzzing_helper \
  -a <fuzzer_name> \
  -o <afl_output_dir> \
  -n <symcc_name> \
  [--foreign-sync-only] \
  [--symcc-dir <isolated_stage_dir>] \
  [--require-poison-eligible] \
  [-v] \
  -- <symcc_target> [args...]
```

- `--foreign-sync-only`：启用隔离式外部队列发布模式，不向 AFL 同步树写入主目录元数据，仅原子发布候选文件供 `afl-fuzz -F <stage_dir>/queue` 读取。
- `--symcc-dir <dir>`：将 SymCC staging 目录与工作目录放置在 `afl_out/` 之外，彻底避免与 AFL++ 目录扫描冲突。
- `--require-poison-eligible`：启用 `DST1Mutator::validatePoisonEligible` 门禁，仅保留结构合法的 DST1 投毒候选进入输出队列。

---

## 关键环境变量与运行特性

| 环境变量 | 说明 |
| --- | --- |
| `SYMCC_TARGET_LD_LIBRARY_PATH` | 仅在执行 SymCC 目标子进程时注入的隔离 `LD_LIBRARY_PATH`，避免与 `afl-showmap` / AFL 构建树共享库冲突 |
| `SYMCC_TARGET_REPLY_TIMEOUT_MS` | 仅注入给 SymCC 目标子进程的响应等待超时（如 BIND9 设为 `5000`），使内部 `afl-showmap` 保持快速 `80ms` 超时 |
| `SYMCC_RUN_TIMEOUT_SEC` | 单次 SymCC 子进程执行的墙钟上限秒数 |
| `SYMCC_SELECTIVE_MODE` / `SYMCC_SYMBOLIC_RANGES` / `SYMCC_SELECTIVE_RESPONSE_INDEX` / `SYMCC_SOLVER_TIMEOUT_MS` | 透传给 SymCC 目标子进程，控制运行时选择性符号化与单查询求解超时（详见 [`docs/SelectiveDSEUsageGuide.md`](../../docs/SelectiveDSEUsageGuide.md) 与 [`docs/Configuration.txt`](../../docs/Configuration.txt)） |
| `SYMCC_HIGH_VALUE_MANIFEST` / `SYMCC_SEMANTIC_FRONTIER_MANIFEST` | 可选样本优先级清单 |

### 核心可靠性机制

- **原子发布（`.tmp_<pid>_<seq>` -> `rename()`）**：避免 `afl-fuzz -F` 读到写了一半的候选文件。
- **AFL++ Bitmap 识别与归一化**：自动从 `fuzzer_stats` 解析 `map_size` / `afl_map_size` / `real_map_size`，在调用 `afl-showmap` 时同步设置 `AFL_MAP_SIZE` / `AFL_MAPSIZE`，并对命中计数执行 AFL++ 风格 bucket 归一化。
- **队列复制与位图原子一致**：候选写入 `queue/` 发生 I/O 或复制错误时严格报错，禁止静默吞错或提前提交覆盖率位图。
- **对应回归测试**：`bash test/test_symcc_foreign_sync_only.sh`、`bash test/test_symcc_afl_coverage_baseline.sh`、`B3_OUTPUT_ROOT=/tmp bash test/test_symcc_real_feedback.sh`。
