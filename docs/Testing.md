# 构建、测试与 CI 验证指南

本文档汇总本仓库全部构建目标、单元测试、运行时/BIND9 符号闭环测试、DNS 差分回归脚本以及 CI 检查入口。

---

## 1. `xmake` 构建目标总览

在仓库根目录执行配置与构建：

```bash
# Release + QSYM 后端（默认实验与生产推荐配置）
xmake f -c -m release --backend=qsym -y

# 1) SymCC 编译器 Pass 与运行时
xmake build SymCC SymCCRuntime_shared SymCCRuntime_static

# 2) DNS 差分核心库与 CLI
xmake build dnslab_core dnslabctl

# 3) 语料生成、AFL 自定义变异器与 SymCC helper
xmake build gen_input afl_dst1_mutator symcc_fuzzing_helper

# 4) 全部 C++ 单元测试目标（dnslab_core 17 项 + gen_input 2 项）
xmake build -g tests
xmake build test_dns_format test_dst1_mutator
```

如需验证 `simple` 后端兼容编译：

```bash
xmake f -c -m release --backend=simple -y
xmake build SymCCRuntime_shared SymCCRuntime_static
```

自动 LLVM 探测回归：

```bash
bash test/test_xmake_llvm_discovery.sh
```

---

## 2. C++ 单元测试套件

### 2.1 `dnslab_core`（17 项，与 `.github/workflows/dns_diff_regressions.yml` 一致）

```bash
for target in \
  dnslab_core_json_parser_test \
  dnslab_core_transcript_test \
  dnslab_core_contract_test \
  dnslab_core_lock_test \
  dnslab_core_reporting_test \
  dnslab_core_oracle_test \
  dnslab_core_concrete_adapters_test \
  dnslab_core_cache_analysis_test \
  dnslab_core_experiment_config_test \
  dnslab_core_replay_failure_test \
  dnslab_core_native_replay_harness_test \
  dnslab_core_statistics_test \
  dnslab_core_triage_and_cache_test \
  dnslab_core_aggregation_test \
  dnslab_core_input_model_and_matrix_test \
  dnslab_core_publication_audit_test \
  dnslabctl_batch_secondary_test
do
  xmake run "$target"
done
```

### 2.2 `gen_input` 单元测试

```bash
xmake run test_dns_format
xmake run test_dst1_mutator
bash test/test_gen_input_three_phase_fail_closed.sh
bash test/test_dst1_mutator_smoke.sh
bash test/test_dst1_structured_splice.sh
```

---

## 3. SymCC 运行时与 BIND9 符号闭环测试

需先完成 `SymCC`、`SymCCRuntime_shared`、`symcc_fuzzing_helper` 与 `afl_dst1_mutator` 构建：

| 测试脚本 | 验证范围 |
| --- | --- |
| `bash test/test_runtime_thread_safety.sh` | `runtime/` 多线程并发、锁序、`mmap64` 偏移及双后端构建健康 |
| `bash test/test_runtime_selective_symbolization.sh` | `SYMCC_SYMBOLIC_RANGES`、三档 `SYMCC_SELECTIVE_MODE`、流式 stdin EOF 缓冲、非法 DST1 清零、`_exit(0)` 统计落盘与 `SYMCC_SOLVER_TIMEOUT_MS` |
| `B3_OUTPUT_ROOT=/tmp bash test/test_symcc_real_feedback.sh` | 小目标端到端 SymCC 求解 -> `afl-showmap` -> 队列回流 |
| `bash test/test_symcc_afl_coverage_baseline.sh` | `symcc_fuzzing_helper` 库路径隔离（`SYMCC_TARGET_LD_LIBRARY_PATH`）、队列复制失败诚实报错与位图不提前提交 |
| `bash test/test_named_patch_split.sh` | `patch/fuzz/bind9` 与 `patch/cache/bind9` 10 文件映射一致性 |
| `bash test/test_named_producer_execution.sh` | `run_named_afl_symcc.sh` 单核 `-n` 调度、manifest/provenance 与进程清理 |
| `bash test/test_bind9_selective_symbolic_closure.sh` | **真实 `BIND9 v9.20.22` 七阶段符号闭环**（需先同步构建 `v9.20.22-{afl,symcc}`，依赖 `test/bind9_rdata_shadow_probe.c` 与 `test/curated_dst1_corpus_builder.cpp`） |

---

## 4. DNS 差分与论文证据契约回归脚本

### 4.1 CI 门禁回归链（`.github/workflows/dns_diff_regressions.yml`）

```bash
bash test/test_dns_diff_cli_smoke.sh
bash test/test_follow_diff_pipeline.sh
bash test/test_follow_diff_window.sh
bash test/test_campaign_close_loop.sh
bash test/test_replay_failure_evidence.sh
bash test/test_triage_contract.sh
bash test/test_campaign_report.sh
bash test/test_multi_run_aggregate.sh
bash test/test_publication_evidence_bundle.sh
bash test/test_publication_readiness_audit.sh
```

### 4.2 补丁布局、Oracle 保真度与多解析器扩展回归

```bash
bash test/test_resolver_cache_patch_layout.sh
bash test/test_unbound_mutator_fidelity.sh
bash test/test_native_replay_oracle.sh
bash test/test_input_model_eval_smoke.sh
bash test/test_resolver_matrix_aggregate.sh
bash test/test_resolver_capability_report.sh
bash test/test_rq3_snapshot.sh
bash test/test_semantic_frontier_manifest.sh
bash test/test_symcc_semantic_priority.sh
bash test/test_symcc_semantic_revisit.sh
```

---

## 5. OpenSpec 规范校验

在仓库根目录执行：

```bash
openspec list --json
openspec validate --all
```

要求 `root.path` 指向本仓库根目录且全部活体规范（当前 11 项）零失败。

---

## 6. 上游 SymCC `lit` / FileCheck 与 Docker Smoke 测试

关于上游编译器 Pass 的 LLVM `lit` / FileCheck 测试规范，参见 [`Testing.txt`](Testing.txt)。容器与基础 C/C++ smoke 测试：

```bash
bash test/test_readme_c_smoke.sh
bash test/test_sympp_root_in_docker.sh symcc
```
