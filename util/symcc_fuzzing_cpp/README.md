# `symcc_fuzzing_cpp`（C++ `symcc_fuzzing_helper`）

本目录是 `util/symcc_fuzzing_helper` 的纯 C++17 重写版（由仓库根目录 `xmake.lua` 统一纳入构建），也是当前实验流水线的唯一默认 SymCC 协同 helper。

---

## 构建

在仓库根目录执行（推荐）：

```bash
xmake f -c -m release --backend=qsym -y
xmake build symcc_fuzzing_helper
```

产物位于 `build/linux/x86_64/release/symcc_fuzzing_helper`。

也可在子项目模式下独立构建：

```bash
xmake f -P util/symcc_fuzzing_cpp -m release
xmake b -P util/symcc_fuzzing_cpp
```

---

## 用法

```bash
./build/linux/x86_64/release/symcc_fuzzing_helper \
  -a <fuzzer_name> \
  -o <afl_output_dir> \
  -n <symcc_name> \
  [--require-poison-eligible] \
  [-v] \
  -- <symcc_target> [args...]
```

- `--require-poison-eligible`：启用 `DST1Mutator::validatePoisonEligible` 门禁，仅保留结构合法的 DST1 投毒候选进入输出队列。

---

## 关键环境变量与运行特性

| 环境变量 | 说明 |
| --- | --- |
| `SYMCC_TARGET_LD_LIBRARY_PATH` | 仅在执行 SymCC 目标子进程时注入的隔离 `LD_LIBRARY_PATH`，避免与 `afl-showmap` / AFL 构建树共享库冲突 |
| `SYMCC_HIGH_VALUE_MANIFEST` | 由 C++ `dnslabctl`（`triage-report` / `campaign-report`）生成的高价值样本清单，用于提升求解优先级 |
| `SYMCC_SEMANTIC_FRONTIER_MANIFEST` | 由 C++ `dnslabctl` 生成的跨解析器语义分歧前沿清单（支持周期重载与重试调度） |
| `SYMCC_FRONTIER_RELOAD_SEC` | 前沿清单重载周期（秒，默认 `15`） |
| `SYMCC_FRONTIER_RETRY_LIMIT` | 前沿样本允许的额外重访次数上限（默认 `1`） |
| `SYMCC_SELECTIVE_MODE` / `SYMCC_SYMBOLIC_RANGES` / `SYMCC_SELECTIVE_RESPONSE_INDEX` / `SYMCC_SOLVER_TIMEOUT_MS` | 由外层编排透传给 SymCC 目标子进程，控制运行时选择性符号化与求解器超时（详见 [`docs/Configuration.txt`](../../docs/Configuration.txt)） |

### 核心可靠性机制

- **AFL++ Bitmap 识别与归一化**：自动从 `fuzzer_stats` 解析 `map_size` / `afl_map_size` / `real_map_size`，在调用 `afl-showmap` 时同步设置 `AFL_MAP_SIZE` / `AFL_MAPSIZE`，并对命中计数执行 AFL++ 风格 bucket 归一化。
- **队列复制与位图原子一致**：候选写入 `queue/` 发生 I/O 或复制错误时严格报错，禁止静默吞错或提前提交覆盖率位图。
- **对应回归测试**：`bash test/test_symcc_afl_coverage_baseline.sh`、`bash test/test_symcc_semantic_priority.sh`、`bash test/test_symcc_semantic_revisit.sh`。
