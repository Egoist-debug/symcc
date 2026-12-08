# `gen_input`：DNS / DST1 格式感知语料生成器与 AFL++ 自定义变异器

`gen_input` 是集成在 SymCC 仓库中的纯 C++17 模块，承担三项核心职责：

1. **格式感知语料生成（`gen_input`）**：支持字节级探索及结构化 DNS / `DST1` 有状态 transcript 生成（参考 Pointner et al., *"Generating Inputs for Grammar Mining using Dynamic Symbolic Execution"*）。
2. **AFL++ 自定义变异器（`libafl_dst1_mutator.so`）**：提供保持 `DST1` 帧结构的定向变异回调，以及供 AFL++ 与 `symcc_fuzzing_helper` 共用的 `DST1Mutator::validatePoisonEligible` 合法性门禁。
3. **源头选择性符号化区间下发（`SymCCRunner`）**：在开启头部/问题段冻结（`FreezeDNSHeaderQuestion`）时，直接通过 `SYMCC_SYMBOLIC_RANGES` 向 SymCC 子进程传递可变负载偏移区间，替代早期仅靠求解后覆写头部字节的方式。

> 英文版见 [`README.md`](README.md)。历史停用的三阶段语法挖掘死代码（`ThreePhaseGenerator`、`PlaceholderEngine`、`ConstraintManager`、`InputPrefix`、`SymCCIntegration`）及冗余 Z3 链接依赖已于阶段 2（`gen-input-dead-path-cleanup`）移除；`--three-phase` 现按 fail-closed 显式报错退出。

---

## 构建与单元测试

在仓库根目录通过 `xmake` 构建：

```bash
xmake f -c -m release --backend=qsym -y
xmake build gen_input afl_dst1_mutator test_dns_format test_dst1_mutator
```

产物位于 `build/linux/x86_64/release/`：
- `gen_input`：语料生成可执行程序（无 `libz3` 链接依赖）
- `libafl_dst1_mutator.so`：AFL++ 自定义变异共享库（`AFL_CUSTOM_MUTATOR_LIBRARY`）
- `test_dns_format`、`test_dst1_mutator`：C++ 单元测试程序

运行单元测试与冒烟回归：

```bash
xmake run test_dns_format
xmake run test_dst1_mutator
bash test/test_gen_input_three_phase_fail_closed.sh
bash test/test_dst1_mutator_smoke.sh
bash test/test_dst1_structured_splice.sh
```

---

## 命令行用法

```bash
./build/linux/x86_64/release/gen_input [选项] <target_program>
```

### 支持的输入格式（`-f, --format`）

| 格式 | 说明 |
| --- | --- |
| `dns` | RFC 1035 DNS 请求报文（Header + Question） |
| `dns-response` | DNS 响应报文（Header + Question + Answer/Authority/Additional） |
| `dns-poison-response` | 面向缓存投毒的综合响应生成（投毒模板 + 响应语法变异 + 可选 `--hybrid` 负载探索） |
| `dns-stateful-transcript` | `DST1` 有状态 transcript（`client_query` + `upstream_response_seq` + `post_check_query`；不支持 `--hybrid`） |
| `dns-header-question` | 冻结 DNS Header/Question 的响应生成模式（通过 `SYMCC_SYMBOLIC_RANGES` 仅符号化可变负载区间） |
| `tlv` | 大端 Type-Length-Value 二进制格式 |

### 主要选项

| 选项 | 说明 | 默认值 |
| --- | --- | --- |
| `-o, --output <dir>` | 输出有效语料目录 | `/tmp/geninput_output` |
| `-s, --seed <string>` | 初始字符串种子 | 空 |
| `--seed-file <path>` | 初始二进制种子文件 | — |
| `--seed-dir <path>` | 种子目录（按字典序读取常规文件） | — |
| `--seed-dir-limit <n>` | 从 `--seed-dir` 最多加载的文件数（`0` 不限制） | `0` |
| `-f, --format <name>` | 结构化格式名（见上表） | 字节级模式 |
| `--mode <name>` | 生成模式（支持 `dns-header-question`） | — |
| `-l, --max-length <n>` | 最大输入字节长度 | `64` |
| `-i, --max-iter <n>` | 最大探索迭代轮数 | `1000` |
| `-t, --timeout <s>` | 单次 SymCC 执行超时（秒） | `10` |
| `--max-byte-diff <n>` | 格式感知模式下允许与父样本的最大字节差异 | `32` |
| `--hybrid` | 混合模式：保留前缀字节，仅探索后续负载 | 关闭 |
| `--preserve <n>` | `--hybrid` 模式下保留的前缀字节数 | `20` |
| `--tail-focus-last <n>` | 尾部聚焦变异窗口大小（字节） | — |
| `--tail-focus-ratio <x>` | 尾部聚焦变异比例（`[0.0, 1.0]`） | — |
| `--tail-strategies <csv>` | 尾部变异策略（`truncate,append,bitflip,rdlength-mismatch,count-mismatch`） | — |
| `-a, --all-chars` | 字节级模式下允许非打印字符 | 仅可打印字符 |
| `-v, --verbose` | 输出详细日志 | 关闭 |
| `--three-phase` | **已移除（fail-closed）**：显式打印报错并返回非零退出码 | — |
| `-h, --help` | 显示帮助 | — |

---

## 典型用法示例

### 1. 生成 DNS Query 与缓存投毒 Response 语料

```bash
# 生成 DNS query 种子
./build/linux/x86_64/release/gen_input \
  -f dns -i 100 -o ./query_corpus ./dns_parser_sym

# 基于 query_corpus 生成综合投毒 response 语料
./build/linux/x86_64/release/gen_input \
  -f dns-poison-response --hybrid --preserve 20 \
  --seed-dir ./query_corpus -i 128 -o ./response_corpus <target>
```

### 2. 生成 `DST1` 有状态 Transcript 语料

```bash
./build/linux/x86_64/release/gen_input \
  -f dns-stateful-transcript \
  --seed-dir ./transcript_seed_mix \
  -i 64 -o ./transcript_corpus <target>
```

### 3. 在 BIND9 实验线中使用

`named_experiment/run_named_afl_symcc.sh` 的 `gen-seeds` 与 `start` 阶段会自动调用 `gen_input` 与 `libafl_dst1_mutator.so`，详见 [`named_experiment/StatefulDNSExperiment.md`](../named_experiment/StatefulDNSExperiment.md)。

---

## 目录结构

```text
gen_input/
├── include/
│   ├── BinaryFormat.h          # DNS / TLV 二进制格式定义
│   ├── DST1Mutator.h           # DST1 变异器与 validatePoisonEligible 门禁
│   ├── DST1Transcript.h        # DST1 transcript 编解码
│   ├── FormatAwareGenerator.h  # 格式感知与混合生成器
│   └── SymCCRunner.h           # 支持 SYMCC_SYMBOLIC_RANGES 的 SymCC 子进程执行器
├── src/
│   ├── BinaryFormat.cpp
│   ├── DST1Mutator.cpp
│   ├── FormatAwareGenerator.cpp
│   ├── SymCCRunner.cpp
│   ├── afl_dst1_mutator.cpp    # AFL++ 自定义变异器 C ABI 回调
│   └── main.cpp
├── test/
│   ├── dns_parser.c
│   ├── dns_response_parser.c
│   ├── simple_parser.c
│   ├── test_dns_format.cpp
│   └── test_dst1_mutator.cpp
└── xmake.lua
```
