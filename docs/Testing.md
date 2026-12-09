# 构建、测试与 CI 验证指南

本文档汇总 `paper/selective-dse` 分支的全部构建目标、C++ 单元测试、选择性 SymCC 运行时与 Producer 隔离测试、7 目标基准门禁以及 CI 回归清单。

---

## 1. `xmake` 构建目标总览

```bash
# Release + QSYM 后端（默认实验与生产配置）
xmake f -c -m release --backend=qsym -y

# 1) SymCC 编译器 Pass 与运行时
xmake build SymCC SymCCRuntime_shared SymCCRuntime_static

# 2) 协同 Producer、语料生成器、AFL 自定义变异器与统计 CLI
xmake build symcc_fuzzing_helper gen_input afl_dst1_mutator dnslab_core dnslabctl

# 3) 全部 C++ 单元测试目标（dnslab_core 17 项 + gen_input 2 项）
xmake build -g tests
xmake build test_dns_format test_dst1_mutator
```

验证 `simple` 后端兼容编译：

```bash
xmake f -c -m release --backend=simple -y
xmake build SymCCRuntime_shared SymCCRuntime_static
```

---

## 2. C++ 单元测试套件

### 2.1 `dnslab_core`（17 项，含 Mann-Whitney U / $\hat{A}_{12}$ 与 `equal-wall-aggregate`）

```bash
xmake test
```

或按目标逐项运行（与 `.github/workflows/dns_diff_regressions.yml` 一致）：`dnslab_core_statistics_test`、`dnslab_core_aggregation_test`、`dnslab_core_publication_audit_test`、`dnslab_core_cache_analysis_test` 等共 17 项。

### 2.2 `gen_input` 单元测试与变异器回归

```bash
xmake run test_dns_format
xmake run test_dst1_mutator
bash test/test_gen_input_three_phase_fail_closed.sh
bash test/test_dst1_mutator_smoke.sh
bash test/test_dst1_structured_splice.sh
bash test/test_afl_dst1_custom_callbacks.sh
bash test/test_track2_generator_mutator_fidelity.sh
bash test/test_unbound_mutator_fidelity.sh
```

---

## 3. Selective DSE 运行时、Producer 隔离与 BIND9 闭环测试

需先构建 `SymCC`、`SymCCRuntime_shared`、`symcc_fuzzing_helper` 与 `afl_dst1_mutator`：

| 测试脚本 | 验证范围 |
| --- | --- |
| `bash test/test_runtime_thread_safety.sh` | `runtime/` 多线程并发、锁序、`mmap64` 偏移及双后端构建健康 |
| `bash test/test_runtime_selective_symbolization.sh` | `SYMCC_SYMBOLIC_RANGES`（含开放尾区间 **`start:`**）、`SYMCC_SELECTIVE_MODE`（含 `full` 别名）、流式 stdin EOF 缓冲、非法 DST1 清零、`_exit(0)` 统计落盘与 `SYMCC_SOLVER_TIMEOUT_MS` |
| `bash test/test_symcc_foreign_sync_only.sh` | `--foreign-sync-only`、独立 `--symcc-dir`、`.tmp -> rename` 原子发布与 `afl-fuzz -F` 实时导入 |
| `bash test/test_symcc_afl_coverage_baseline.sh` | `SYMCC_TARGET_LD_LIBRARY_PATH` 库路径隔离、队列复制失败诚实报错与位图不提前提交 |
| `B3_OUTPUT_ROOT=/tmp bash test/test_symcc_real_feedback.sh` | 小目标端到端 SymCC 求解 -> `afl-showmap` -> 队列回流 |
| `bash test/test_named_worker_port_isolation.sh` | BIND9 模板化 `named.conf` 与多 worker 端口隔离 |
| `bash test/test_named_patch_split.sh` | `patch/fuzz/bind9` 与 `patch/cache/bind9` 10 文件映射一致性 |
| `bash test/test_named_afl_persistent_driver.sh` | BIND9 持久模式循环配置 |
| `bash test/test_named_deterministic_fetch.sh` | BIND9 确定性单发回放稳定性 |
| `bash test/test_named_producer_execution.sh` | `run_named_afl_symcc.sh` 调度、manifest/provenance 与进程清理 |
| `bash test/test_named_seed_provenance.sh` | Producer 种子溯源与哈希记录 |
| `bash test/test_track3_harness_and_shadow.sh` | BIND9/SymCC harness 编译与内存影子传播探针 |
| `bash test/test_bind9_selective_symbolic_closure.sh` | **真实 `BIND9 v9.20.22` 七阶段符号闭环**（需先构建 `v9.20.22-{afl,symcc}`） |

---

## 4. 补丁布局、基准门禁与审计回归

```bash
# 统一 .patch SHA-256、干跑应用、种子 SHA-256 与 21 个基准二进制审计
bash scripts/build_structured_benchmarks.sh --verify-only

# 7 目标 Pre-Gate B 端到端冒烟（可加 --reuse-passed 复用已通过目标）
bash scripts/run_smoke_pregate.sh --reuse-passed

# 受管补丁目录边界、多轮统计汇总、论文就绪审计与 xmake LLVM 自动探测
bash test/test_resolver_cache_patch_layout.sh
bash test/test_multi_run_aggregate.sh
bash test/test_publication_readiness_audit.sh
bash test/test_xmake_llvm_discovery.sh
```

---

## 5. CI 门禁（`.github/workflows/dns_diff_regressions.yml`）

CI 在 `ubuntu-24.04` 上自动执行：
1. 构建 `dnslabctl`、`gen_input` 与全部 `-g tests` C++ 测试目标；
2. 运行全部 17 项 `dnslab_core` 单元测试；
3. 运行核心 shell 回归：`test_resolver_cache_patch_layout.sh`、`test_named_patch_split.sh`、`test_named_worker_port_isolation.sh`、`test_multi_run_aggregate.sh`、`test_publication_readiness_audit.sh`、`test_xmake_llvm_discovery.sh`、`test_gen_input_three_phase_fail_closed.sh`、`test_dst1_mutator_smoke.sh`。

---

## 6. OpenSpec 规范校验与上游 `lit` 测试

```bash
# OpenSpec 规范一致性检查
openspec list --json
openspec validate --all

# 上游 SymCC 基础 C/Docker smoke（LLVM lit/FileCheck 详见 docs/Testing.txt）
bash test/test_readme_c_smoke.sh
bash test/test_sympp_root_in_docker.sh symcc
```
