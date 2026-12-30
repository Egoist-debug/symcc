# BIND9 `CVE-2025-40775` 选择性 DSE 有效性验证方案（Task 4.2 / 4.3）

本文档记录如何基于 BIND9 历史缺陷 **`CVE-2025-40775`**（对应 [AlexSvobo/nhi-zero-trust-bypass](https://github.com/AlexSvobo/nhi-zero-trust-bypass) 案例中用于触发 BIND9 异常终止的底层协议缺陷），在 `paper/selective-dse` 当前实验框架内开展**防御性、可复现、离线隔离**的有效性验证与消融评测。

---

## 1. 源码级根因与修复核验（`v9.20.8` vs `v9.20.22`）

本地仓库已在 `experiments/subjects/cve_defects/cve_2025_40775_bind9/src` 锁定漏洞版本 **`v9.20.8`**（commit `6400fd6c05506b7c67b9384ac659ba3af553e4ba`），并与主实验使用的修复版本 **`v9.20.22`**（commit `e6099075cd523b9715839000a28d32dae6640956`）完成源码对比：

1. **解析约束（`lib/dns/message.c:1294-1308` & `lib/dns/rdata/any_255/tsig_250.c:257-320`）**
   - 入站 DNS 报文需满足 `QR=0`（客户端请求），且 Additional 段**最后一个 RR** 为 `TYPE=250 (TSIG)`、`CLASS=255 (ANY)`；
   - `RDLENGTH` 必须与 `fromwire_any_tsig()` 解析的变长 RDATA（非压缩算法域名 + 8B 时间/fudge + 2B `siglen` + MAC + 4B orig_id/error + 2B `otherlen` + other）严格闭合。
2. **缺陷根因（`v9.20.8` `lib/dns/tsig.c:208-230, 973-990`）**
   - `dns_tsig_verify()` 在 keyring 未命中对应 `(keyname, algorithm)` 时，调用 `dns_tsigkey_create(keyname, dns__tsig_algfromname(&tsig.algorithm), NULL, 0, ...)`；
   - 若 `tsig.algorithm` 为非内置算法名（不在 7 种已知 TSIG 算法表内），`dns__tsig_algfromname()` 返回 `DST_ALG_UNKNOWN`，而 `namefromalg(DST_ALG_UNKNOWN)` 返回 `NULL`，导致 `msg->tsigkey->algorithm == NULL`。
3. **断言终止点（`v9.20.8` `lib/dns/message.c:709` & `lib/dns/tsig.c:624`）**
   - 准备 `NOTAUTH`/`BADKEY` 回复时，`dns_message_reply()` 调用 `spacefortsig(msg->tsigkey, otherlen)` → `dns_name_toregion(key->algorithm, &r2)`（`lib/dns/include/dns/name.h:713`），触发 `REQUIRE(DNS_NAME_VALID(name))` 断言失败（`SIGABRT`）；渲染阶段 `dns_tsig_sign()` 中 `dns_name_clone(key->algorithm, &tsig.algorithm)` 亦存在同类空指针断言。
4. **上游修复机制（`v9.20.9+` / 本地 `v9.20.22`）**
   - `struct dns_tsigkey` 改为记录 `dst_algorithm_t alg` 与 `dns_name_t algname`；遇到 `DST_ALG_UNKNOWN` 时克隆原始算法名至 `algname`，并通过 `dns_tsigkey_algorithm(tkey)` 统一读取，消除空指针断言。

---

## 2. 对当前实验有效性的两层评估结论

### 2.1 策略适用边界（诚实边界界定）

- RQ1/RQ2 主实验的 `named` `DST1` 模式采用 `SYMCC_SELECTIVE_MODE=dst1_response_sections`：
  - 该策略将 `client_query` 保持为具体字节，仅符号化**上游响应**（用于面向缓存投毒/解析器上游响应解析的语义覆盖与差分测试）；
  - 且上游响应在未配置 `querytsig` 时，会在 `lib/dns/tsig.c:908` 直接早退 `DNS_R_UNEXPECTEDTSIG`，不进入未知算法密钥创建分支。
- 因此，**`dst1_response_sections` 模式本身不覆盖客户端入站 TSIG 缺陷**。这体现了选择性符号化“保护与目标攻击面无关的前缀/方向字段”的固有权衡，在论文 Threats to Validity / Scope Boundary 中应当如实说明。

### 2.2 直接可验证的有效性（原始 DNS 线格式选择性策略 `12:`）

- 当前实验已在 [`experiments/benchmarks/benchmarks.lock.json`](../experiments/benchmarks/benchmarks.lock.json) 中为原始 DNS 线格式目标（`dnsmasq` / `c-ares`）确立了 **`SYMCC_SYMBOLIC_RANGES="12:"`**：
  - 冻结前 12 字节 DNS 报文头部 `[0, 12)`（保持 `QR=0`、`Opcode=0`、`QDCOUNT=1`、`ARCOUNT=1` 等有效请求帧头不被 SMT 破坏）；
  - 符号化 `[12, EOF)`（Question 与 Additional RR 全部字段、类型/类魔数、长度域及变长 RDATA）。
- 在离线 `libdns` Harness [`experiments/benchmarks/harnesses/bind9_cve_2025_40775_fuzz.c`](../experiments/benchmarks/harnesses/bind9_cve_2025_40775_fuzz.c) 中，从**零 TSIG 提示的 4 个常规 DNS 查询种子**出发，模糊测试器与符号执行器必须联合求解：
  1. Additional 段尾 RR 的双魔数条件（`TYPE == 250`、`CLASS == 255`）；
  2. 外层 `RDLENGTH` 与内层 `fromwire_any_tsig()` 变长结构（非压缩域名 + 固定 14B + `siglen` + `otherlen`）精确长度闭合；
  3. 保持 `QR=0` 与合法 DNS 头部计数不失效。
- 这使得 `CVE-2025-40775` 成为 **Task 4.2 / 4.3** 评估 4 臂（`afl_pp` / `afl_cmplog` / `full_symcc_afl` / `selective_symcc_afl`）触发率、右删失中位 TTT 及 3 类血统归因（`direct_symcc` / `symcc_derived` / `afl_native_only`）的理想 DNS 协议真实缺陷基准。

---

## 3. 洁净初始种子集（零 TSIG 泄漏）

由纯 C 确定性生成器 [`experiments/benchmarks/harnesses/generate_bind9_clean_seeds.c`](../experiments/benchmarks/harnesses/generate_bind9_clean_seeds.c) 产出至 `experiments/benchmarks/seeds/bind9_cve_2025_40775/`：

| 种子文件 | 字节数 | 说明 | SHA-256 |
| --- | ---: | --- | --- |
| `seed_01_query_a_edns0.dns` | 45 | 标准 `IN A` 查询 + 空 EDNS0 OPT (`TYPE=41`) | `2655f6691f98ac384bb8f2d904e03370fa3fd4856f3f52f967f4ec51d744f9a0` |
| `seed_02_query_aaaa_edns0_cookie.dns` | 57 | 标准 `IN AAAA` 查询 + EDNS0 COOKIE 选项 | `bef950ac7ccfc9f5e552f536f5cb58470ca6196879caf1aab6a8df9e0a269b9e` |
| `seed_03_query_soa_edns0_pad.dns` | 74 | 标准 `IN SOA` 查询 + EDNS0 PADDING 选项（RFC 7830） | `94619d60adb3adb35a1f97bb0708f2781e30278880c6585de90ef4c23ad3874d` |
| `seed_04_query_mx_additional_txt.dns` | 90 | 标准 `IN MX` 查询 + 非根域名 Additional `TXT` RR | `71fe780e96c8501e2c082a702c085708dfb66d88919e37ad48e77f8464c21dcf` |

- **锁定 `seed_corpus_sha256`**：`2fa7ccbdc19bb05b2fbc4be8a475e4ef068be6283cc8969581e04b501db19bff`
- **设计原则**：刻意不放入任何包含合法 `hmac-sha256` TSIG 的种子，避免单纯 1 字节随机变异即秒触发导致各实验臂失去区分度。

---

## 4. 待 `unbound` `rq2_n5` 结束后的执行步骤

> **资源纪律**：当前 4 核 ARM64 主机正满载运行 `unbound` `rq2_n5` 等墙钟实验。请等待其完成后再执行以下编译与压测命令，以确保两套等墙钟数据均无 CPU 争抢污染。

### 步骤 1：构建 4 套离线 `v9.20.8` 二进制及 `v9.20.22` 修复版对照

```bash
# 主机空闲后可使用 --jobs 4 --nice 0 加速构建；如需连带构建未修改 v9.20.8 named，追加 --with-named
bash scripts/build_bind9_cve_2025_40775.sh \
  --modes asan,afl,cmplog,symcc,patched_check \
  --jobs 4 --nice 0
```

验证动态库严格隔离（每套二进制仅链接各自模式的 `libdns`/`libisc`，`symcc` 链接 `libsymcc-rt.so`）：

```bash
bash scripts/build_bind9_cve_2025_40775.sh --verify-only --modes asan,afl,cmplog,symcc,patched_check
```

### 步骤 2：锁定 `cve_defects.lock.json` 并通过 `--verify-only` 门禁

先独立准备一个本地回归样本，并分别用漏洞版 ASan harness 与修复版 harness 做单输入预检，再计算其 SHA-256 并合入下方锁条目。样本必须在 `run_cve_ttt_benchmark.sh` 正式实验启动前存在，因为 runner 会先执行 PoC 正向触发和初始种子反向触发检查。不能依赖正式 TTT 运行产生的 `triggering_poc` 来通过这个启动门禁。

你给出的仓库中的 [dns_exploit.py](https://github.com/AlexSvobo/nhi-zero-trust-bypass/blob/main/dns_exploit.py) 提供了一个 TSIG 候选包构造，字段与 harness 目标路径相符。仓库 [README](https://github.com/AlexSvobo/nhi-zero-trust-bypass/blob/main/README.md) 声称容器 crash 和断言日志有截图佐证，但脚本本身只调用 Scapy send，不检查目标进程状态；脚本注释又称算法无效性是推测，并把 CVE 写成 placeholder。该脚本没有把固定 raw DNS 字节写入文件。因此它是有价值的候选参考，仍需本地双版本预检，才能锁成 PoC。

当前工作区仍没有独立回归样本，`cve_defects.lock.json` 也只登记了 libpng。应从候选构造离线序列化 DNS 层字节并保存 raw DNS fixture，不能执行 `send()` 路径。模板中的 PoC 路径和 SHA-256 仍是占位符，在漏洞版与修复版预检通过前，BIND9 TTT 尚未进入可执行状态。

从候选构造离线提取 DNS 层字节并确认 fixture 写盘后，从仓库根目录按下列命令保存两版退出状态和输出。只有漏洞版以信号终止并匹配 TSIG 断言，而修复版正常退出时，才把样本 SHA-256 写入锁文件。FIXTURE、两个二进制和库目录需要指向已完成构建的本地文件。

    set -euo pipefail
    FIXTURE=/absolute/path/to/local-bind9-regression.dns
    AUDIT_DIR=experiments/results/arm64_post_rq3_v2/cve_ttt/preflight
    OLD_BIN=experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-cve-asan
    OLD_LD=experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-asan/lib/dns/.libs:experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-asan/lib/isc/.libs
    FIXED_BIN=experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-v9.20.22-patched-check
    FIXED_LD=experiments/subjects/bind9/v9.20.22-afl/lib/dns/.libs:experiments/subjects/bind9/v9.20.22-afl/lib/isc/.libs

    mkdir -p "$AUDIT_DIR"
    set +e
    timeout -k 2 15 env LD_LIBRARY_PATH="$OLD_LD" "$OLD_BIN" \
      <"$FIXTURE" >"$AUDIT_DIR/v9.20.8.stdout" 2>"$AUDIT_DIR/v9.20.8.stderr"
    old_rc=$?
    timeout -k 2 15 env LD_LIBRARY_PATH="$FIXED_LD" "$FIXED_BIN" \
      <"$FIXTURE" >"$AUDIT_DIR/v9.20.22.stdout" 2>"$AUDIT_DIR/v9.20.22.stderr"
    fixed_rc=$?
    set -e

    test "$old_rc" -ge 128
    grep -Eq "(dns/name\\.h:713|dns/name\\.c:[0-9]+): REQUIRE\\(.*failed|spacefortsig|dns_tsig_sign" \
      "$AUDIT_DIR/v9.20.8.stderr"
    test "$fixed_rc" -eq 0
    sha256sum "$FIXTURE"

该预检是正式 TTT 的输入资格门禁。它不能替代下面的 --verify-only，后者还会确认锁定提交、PoC 哈希和四个初始种子均满足要求。

```json
"CVE-2025-40775-bind9": {
  "cve_id": "CVE-2025-40775",
  "target_family": "bind9",
  "tag": "v9.20.8",
  "commit_sha": "6400fd6c05506b7c67b9384ac659ba3af553e4ba",
  "repo_url": "https://gitlab.isc.org/isc-projects/bind9.git",
  "is_dns_target": true,
  "input_format": "raw_dns_wire",
  "harness": "experiments/benchmarks/harnesses/bind9_cve_2025_40775_fuzz.c + experiments/benchmarks/harnesses/stdin_driver_main.c",
  "build_recipe": "scripts/build_bind9_cve_2025_40775.sh --modes asan,afl,cmplog,symcc (isolated BIND9 v9.20.8 libisc/libdns shared builds with -Wl,-rpath and per-arm LD_LIBRARY_PATH)",
  "seed_dir": "experiments/benchmarks/seeds/bind9_cve_2025_40775",
  "seed_corpus_sha256": "2fa7ccbdc19bb05b2fbc4be8a475e4ef068be6283cc8969581e04b501db19bff",
  "poc_path": "<LOCAL_AUTHORIZED_REGRESSION_FIXTURE_PATH>",
  "poc_sha256": "<SHA256_OF_LOCAL_FIXTURE>",
  "oracle_binary_relpath": "experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-cve-asan",
  "oracle_ld_library_paths_rel": [
    "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-asan/lib/dns/.libs",
    "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-asan/lib/isc/.libs"
  ],
  "binaries": {
    "afl": "experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-cve-afl",
    "cmplog": "experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-cve-cmplog",
    "symcc": "experiments/subjects/cve_defects/cve_2025_40775_bind9/bind9-cve-symcc"
  },
  "binaries_ld_library_paths_rel": {
    "afl": [
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-afl/lib/dns/.libs",
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-afl/lib/isc/.libs"
    ],
    "cmplog": [
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-cmplog/lib/dns/.libs",
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-cmplog/lib/isc/.libs"
    ],
    "symcc": [
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-symcc/lib/dns/.libs",
      "experiments/subjects/cve_defects/cve_2025_40775_bind9/v9.20.8-symcc/lib/isc/.libs",
      "@RELEASE_DIR@"
    ]
  },
  "selective_config": {
    "symcc_selective_mode": "all",
    "symcc_symbolic_ranges": "12:"
  },
  "trigger_predicate": {
    "type": "crash_signal",
    "regex": "(dns/name\\.h:713|dns/name\\.c:[0-9]+): REQUIRE\\(.*failed|spacefortsig|dns_tsig_sign"
  },
  "notes": "Real historical BIND 9.20.0-9.20.8 TSIG unknown-algorithm NULL-name REQUIRE assertion (fixed in 9.20.9 via dns_tsigkey_algorithm/algname). Uses benign non-TSIG DNS query seeds and SYMCC_SYMBOLIC_RANGES=12: matching dnsmasq/c-ares."
}
```

然后执行双目标门禁校验：

```bash
bash scripts/run_cve_ttt_benchmark.sh --verify-only
```

### 步骤 3：运行 `n = 5` 等墙钟 CVE TTT 对比实验（P1a 对齐 + 血统归因）

```bash
bash scripts/run_cve_ttt_benchmark.sh \
  --defects CVE-2025-40775-bind9 \
  --wall-sec 1800 \
  --repeats 5 \
  --parallel-slots 2 \
  --solver-timeout-ms 500 \
  --max-total-solver-time-ms 4000 \
  --symcc-run-timeout-sec 20 \
  --opportunistic-worker2 \
  --opportunistic-min-active-ms 3000 \
  --max-symcc-input-bytes 4096 \
  --output-dir experiments/results/arm64_post_rq3_v2/cve_ttt
```

完成后统一汇总 `CVE-2025-66293-libpng` 与 `CVE-2025-40775-bind9`：

```bash
bash scripts/run_cve_ttt_benchmark.sh \
  --summarize-only \
  --output-dir experiments/results/arm64_post_rq3_v2/cve_ttt
```

### 步骤 4：离线修复回归对照（`v9.20.8` vs `v9.20.22`）

对步骤 3 中所有命中的 `triggering_poc`（位于 `experiments/results/arm64_post_rq3_v2/cve_ttt/runs/CVE-2025-40775-bind9/*/*/triggering_poc`），用 `bind9-cve-asan`（`v9.20.8`）与 `bind9-v9.20.22-patched-check`（`v9.20.22`）逐一离线复测：
- `v9.20.8`：`SIGABRT` 且 `stderr` 命中 `dns/name.h:713: REQUIRE(...) failed`（`spacefortsig`）；
- `v9.20.22`：退出码 `0`（安全构建带原始算法名的 `NOTAUTH`/`BADKEY` 回复，无断言终止）。

同时可在修复版 `v9.20.22` 构建树中运行 BIND9 上游单元测试（`tests/dns/tsig_test`）验证补丁回归完整性。

## 5. 当前审查与验证记录（2026-12-30）

- 漏洞源码 checkout 的 HEAD 与锁定值一致，为 `6400fd6c05506b7c67b9384ac659ba3af553e4ba`。生成器重新编译运行后，四个种子与仓库副本文件名和字节完全一致，corpus SHA-256 为 `2fa7ccbdc19bb05b2fbc4be8a475e4ef068be6283cc8969581e04b501db19bff`。
- 现有 `bind9-v9.20.22-patched-check` 动态链接到 `v9.20.22-afl` 的 `libdns` 和 `libisc`。四个种子逐一运行均为退出码 `0`、stderr 为空。
- `bash -n`、`jq empty experiments/benchmarks/cve_defects.lock.json`、`git diff --check` 与 `bash test/test_cve_ttt_benchmark.sh` 均通过。TTT 测试覆盖 raw DNS 默认四臂、CmpLog `-c 0` 与动态库路径、SymCC target 库路径，以及既有 manifest、删失统计和血统检查。
- harness 的 size guard、解析失败、QR 响应和缺少 `msg->saved` 分支会在 TSIG 验证前返回。`stdin_driver_main.c` 忽略 `LLVMFuzzerTestOneInput()` 的返回值，SymCC wrapper 从其输出目录收集生成文件，不依赖 harness 返回非零。因此 `return 0` 不会阻止 SymCC 收集候选，但上述早退路径自身不会执行 TSIG 缺陷分支。
- 漏洞版 ASan 构建尚未完成。本次审查时，4 核 ARM64 主机上仍有 `unbound` `rq2_n5` 的两个 10800 秒 run 在执行。一次构建尝试在未先发现这两组运行的情况下启动，并在 `configure` 阶段收到 SIGINT 后退出，不能视为构建通过或源码构建失败。该短暂重叠可能影响这两组 run 的等墙钟性能数据，其数据完整性尚未确认。
- 外部仓库目前只提供未本地验证的候选包构造，工作区仍缺少独立验证过的回归 PoC，`cve_defects.lock.json` 也没有 BIND9 条目。因此漏洞版/修复版 PoC 对照、正式 TTT、汇总和修复回归均未执行。只有解除该前置条件后才能将实验结果作为有效性数据。
