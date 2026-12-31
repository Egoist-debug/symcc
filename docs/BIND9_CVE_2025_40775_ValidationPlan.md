# BIND9 `CVE-2025-40775` 选择性 DSE 有效性验证方案（Task 4.2 / 4.3）

本文档记录如何基于 ISC 公告确认的 BIND9 历史缺陷 **`CVE-2025-40775`**，在 `paper/selective-dse` 实验框架内使用固定 raw DNS fixture 开展**可复现、离线隔离**的漏洞触发验证与 TTT 消融评测。

---

## 1. 源码级根因与修复核验（`v9.20.8` vs `v9.20.22`）

本地仓库已在 `experiments/subjects/cve_defects/cve_2025_40775_bind9/src` 锁定漏洞版本 **`v9.20.8`**（commit `6400fd6c05506b7c67b9384ac659ba3af553e4ba`），并与主实验使用的修复版本 **`v9.20.22`**（commit `e6099075cd523b9715839000a28d32dae6640956`）完成源码对比：

1. **解析约束（`lib/dns/message.c:1294-1308` & `lib/dns/rdata/any_255/tsig_250.c:257-320`）**
   - 入站 DNS 报文需满足 `QR=0`（客户端请求），且 Additional 段**最后一个 RR** 为 `TYPE=250 (TSIG)`、`CLASS=255 (ANY)`；
   - `RDLENGTH` 必须与 `fromwire_any_tsig()` 解析的变长 RDATA 严格闭合。算法域名不允许压缩，RDATA 总长为算法域名 wire 长度 + 16B 固定字段 + MAC 长度 + Other 长度。固定字段依次为 8B 时间/fudge、2B MAC 长度、4B `orig_id`/`error` 和 2B Other 长度。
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
  2. 外层 `RDLENGTH` 与内层 `fromwire_any_tsig()` 变长结构精确闭合，即非压缩算法域名 wire 长度 + 16B 固定字段 + MAC/Other 数据长度；
  3. 保持 `QR=0` 与合法 DNS 头部计数不失效。
- 这使得 `CVE-2025-40775` 成为 **Task 4.2 / 4.3** 评估 6 臂（`afl_pp` / `afl_cmplog` / `afl_dst1_mutator` / `full_symcc_afl` / `selective_symcc_afl` / `selective_symcc_afl_mutator`）触发率、右删失中位 TTT 及 3 类血统归因（`direct_symcc` / `symcc_derived` / `afl_native_only`）的 DNS 协议真实缺陷基准。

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

> **资源纪律**：执行时确认 4 核 ARM64 主机没有并行的 `unbound` `rq2_n5` 进程，并将 TTT 并行度限制为两个 2-core slot。每个 run 的 worker-sharing 和 P1a 参数保存在 `ttt_result.json`。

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

ISC 公告确认 BIND 9.20.0–9.20.8 受影响，9.20.9 起修复。PoC 由纯 C 生成器 [`generate_bind9_cve_2025_40775_poc.c`](../experiments/benchmarks/harnesses/generate_bind9_cve_2025_40775_poc.c) 离线序列化为单个 DNS wire query，不创建 socket，也不发送网络报文。报文有 `QR=0`、一个 `example.com A` question，以及一个位于 Additional 段尾部的 TSIG RR。TSIG owner 为 `exploit.key.name.`，class 为 `ANY`，algorithm 为未注册的 `invalid-algo-id-255.example.com.`，RDATA 使用空 MAC 和零长度 other data。

生成的 106-byte fixture 位于 [`cve_2025_40775_bind9.dns`](../experiments/benchmarks/pocs/cve_2025_40775_bind9.dns)，SHA-256 为 `69a51684750cd9689faaae98d33779620c3611c3b978c6224002cca932ce745e`。漏洞版 ASan harness 返回 `134`，stderr 命中 `dns/name.h:713: REQUIRE(...)`；BIND 9.20.22 修复版 harness 返回 `0`。四个不含 TSIG 的起始种子在漏洞版和修复版均正常退出。预检日志保存在 `experiments/results/arm64_post_rq3_v2/cve_ttt/preflight/`。

该 PoC 已登记在 `experiments/benchmarks/cve_defects.lock.json`。完整构建与复现命令如下，锁定的摘要由 `run_cve_ttt_benchmark.sh --verify-only` 再次校验。

    set -euo pipefail
    FIXTURE=experiments/benchmarks/pocs/cve_2025_40775_bind9.dns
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

该单输入对照用于确认断言与修复行为。正式 TTT 的入口还会校验锁定提交、PoC 与四个初始种子的摘要，并逐个确认 PoC 正向触发、初始种子不触发。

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
  "poc_path": "experiments/benchmarks/pocs/cve_2025_40775_bind9.dns",
  "poc_sha256": "69a51684750cd9689faaae98d33779620c3611c3b978c6224002cca932ce745e",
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

对步骤 3 生成的 29 个 BIND9 `triggering_poc` 逐一进行离线回放，审计记录位于 `experiments/results/arm64_post_rq3_v2/cve_ttt/preflight/triggering-pocs-patch-regression.tsv`：
- `v9.20.8` ASan harness：29/29 均以信号退出，并命中 `dns/name.h:713: REQUIRE(...)`；
- `v9.20.22` patched harness：29/29 均以退出码 `0` 完成。

该对照只验证已记录的触发样本与修复后的断言行为。BIND9 上游单元测试（`tests/dns/tsig_test`）未作为本次 TTT 的运行步骤。

## 5. 当前审查与验证记录（2026-12-31）

- BIND9 v9.20.8 source commit 与 lock 一致，为 `6400fd6c05506b7c67b9384ac659ba3af553e4ba`。四个起始 DNS seed 的 corpus SHA-256 为 `2fa7ccbdc19bb05b2fbc4be8a475e4ef068be6283cc8969581e04b501db19bff`。
- `asan`、`afl`、`cmplog`、`symcc` 四个 harness 均完成隔离动态库审计；`patched_check` 链接到 BIND9 v9.20.22 的 `libdns` / `libisc` 并通过四个 seed 的负向检查。
- 106-byte PoC 在 v9.20.8 ASan harness 上以 `SIGABRT` / exit `134` 命中 `dns/name.h:713: REQUIRE(...)`，在 v9.20.22 harness 上 exit `0`。`run_cve_ttt_benchmark.sh --verify-only` 对 `CVE-2025-66293-libpng` 和 `CVE-2025-40775-bind9` 均通过。
- `jq empty`、构建脚本和 runner 的 `bash -n`，以及 `bash test/test_cve_ttt_benchmark.sh` 均通过。测试覆盖 raw DNS 六臂选择、CmpLog `-c 0`、隔离动态库、右删失汇总和三类血统归因。
- 双目标 TTT 汇总包含 50 次独立 run。BIND9 六臂各 5 次、每次 1800 s，命中率依次为 `afl_pp` 4/5、`afl_cmplog` 5/5、`afl_dst1_mutator` 5/5、`full_symcc_afl` 5/5、`selective_symcc_afl` 5/5、`selective_symcc_afl_mutator` 5/5。对应右删失中位 TTT 为 441、99、182、153、147、146 s。`full_symcc_afl` 五次均为 `direct_symcc`，selective 臂记录了直接、派生及 AFL 原生来源。libpng 四臂各 5 次，命中率为 1/5、1/5、0/5、2/5，四臂中位 TTT 均为 `>1800` s。摘要文件保存每个正样本 SHA-256、TTT 和 lineage。
- CVE-2025-66293 的锁定 PoC 在 vulnerable libpng v1.6.45 harness 上触发 ASan `global-buffer-overflow`，在独立构建的 v1.6.52 ASan harness 上退出码为 `0`。该版源码锁定 commit `fbed16182b92eeb3a06d96e49f0836d450318098`，配置使用 zlib 1.3.1。TTT 中生成的 4 个 libpng 触发样本全部在 v1.6.45 上复现、在 v1.6.52 上正常退出。审计记录也保存在 `triggering-pocs-patch-regression.tsv`。
- `cve_ttt_summary.{json,tsv}` 由 `scripts/run_cve_ttt_benchmark.sh --summarize-only` 重建并复核，`--verify-only` 对两个锁定缺陷通过。`bash test/test_cve_ttt_benchmark.sh`、`bash -n`、`jq empty` 和 `git diff --check` 均通过。
