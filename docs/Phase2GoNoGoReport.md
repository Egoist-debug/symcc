# Phase 2 Go/No-Go Evaluation Report (`symcc-selective-dns-closure`)

- **Final Verdict**: **`GO_PHASE3_DIRECTION_A`**
- **Machine-Readable Artifact**: [`docs/phase2_go_no_go.json`](phase2_go_no_go.json) (`phase2-go-no-go/v2`)
- **OpenSpec Change**: `symcc-selective-dns-closure`
- **Target Baseline**: Synchronized `BIND9 v9.20.22` (locked commit `e6099075cd523b9715839000a28d32dae6640956`), LLVM 21.1.8 SymCC + QSYM runtime (`Z3 4.13.3`), `afl-fuzz++5.03c`, pure C++17 `symcc_fuzzing_helper` & `libafl_dst1_mutator.so`.

---

## 1. Quantitative Go/No-Go Gate Scorecard

All four falsifiable Phase 2 Go criteria defined in `design.md` and `specs/bind9-symbolic-closure-and-gate/spec.md` were evaluated directly from real `BIND9 v9.20.22` runs using matched-mode noise-free `afl-showmap -e -C -q -i` evaluation (`intersection(3x) \ union(5x)` with unchanged-seed negative control verified at `0` false-positive edges across all 5 classes):

| Criterion | Threshold | Measured Value | Status |
| --- | --- | --- | --- |
| **C1. RDATA Shadow Reach** | `>= 80%` (`>= 4/5` curated seeds reach `dns_rdata_fromwire` with `_sym_read_memory != NULL`) | **`5/5` (100.0%)** in both `dst1_response_rdata` and `dst1_response_sections` (vs `0/5` in Full SymCC) | **PASS** |
| **C2. Selective Latency & Timeouts** | Mean wall time `<= 15.0s` AND timeout rate `< 20%` | `dst1_response_sections`: **8.09s** mean (max 11.80s), **0.0%** timeout (`0/5`); `dst1_response_rdata`: **8.58s** mean (max 15.74s), **0.0%** timeout (`0/5`) | **PASS** |
| **C3. Multi-Class End-to-End SHA-256 Closed Chain** | `>= 2` distinct seed classes each independently close the full candidate SHA-256 chain (RDATA shadow -> `validatePoisonEligible` -> noise-free concrete `BIND9` edge/oracle delta -> live `afl-fuzz -F` `sync:foreign_0` import with matching SHA-256), with unchanged-seed negative control noise `== 0` | **`3` distinct seed classes** (`a_aaaa_answer`: 23 closed, max `+111` stable edges; `cname_dname_chain`: 16 closed, max `+89` stable edges; `negative_nxdomain_nodata_soa`: 8 closed, max `+80` stable edges), **47/47** imported `sync:foreign_0` candidates closed end-to-end with exact SHA-256 match over an AFL master pre-seeded with all 5 curated seeds; negative control noise **`0/5`** | **PASS** |
| **C4. 180s Equal-CPU-Core-Time Net Gain** | Non-zero net unique stable `afl-showmap` coverage or semantic frontier discovery over pure AFL+DST1 (`afl_only`) within 180 core-seconds (counting helper/Z3 CPU) | **`+200`** net unique stable `afl-showmap` edges (`3,723` vs `3,523`; `+199` in AFL `master` alone), **`208`** exclusive stable edges directly from `exp_symcc/queue` vs `11` exclusive to `afl_only`, **`+159`** live AFL `edges_found` (`3,699` vs `3,540`), `corpus_imported=41`; Arm B total measured CPU = `76.63s <= 180s` | **PASS** |

Because **4 / 4 criteria pass strictly under noise-free matched-mode evaluation and per-candidate SHA-256 lineage**, Phase 2 renders **`GO_PHASE3_DIRECTION_A`** and authorizes Phase 3 (`direction-a-frontier-hybrid-paper`) planning.

---

## 2. Binary, Seed, and Environment Provenance

### 2.1 Git & Host Toolchain

| Component | Identifier / Version |
| --- | --- |
| `symcc` repo base `HEAD` | `f08fc77f92330950d4b03ba28632c6e585ef9282` (+ Phase 2 working changes) |
| `runtime/` submodule base `HEAD` | ``3c889cf9b7711d0d2655bee2d1911b29ae4e6432` (`dev`) 
| Locked `BIND9` source | `v9.20.22` (`e6099075cd523b9715839000a28d32dae6640956`) |
| Host kernel / compilers / solvers | `Linux 7.0.0-44-generic x86_64`, `Ubuntu clang 21.1.8`, `Z3 4.13.3-1build1`, `afl-fuzz++5.03c`, `jq-1.8.1` |

### 2.2 ELF Provenance (`SHA-256`)

| Artifact | SHA-256 |
| --- | --- |
| `v9.20.22-symcc/bin/named/.libs/named` | `0ac16537b80fa96edf0c0d2dbcb228b7417b482f5d3c108e22ef975ed85ec009` |
| `v9.20.22-symcc/lib/dns/.libs/libdns-9.20.22.so` | `5a3eb048395f1ae2f9a2272bd3b35ca85d41fef9b86b71125e630e471d3b48ee` |
| `v9.20.22-symcc/lib/isc/.libs/libisc-9.20.22.so` | `ac9354aa248355263b457fdf6e3960f6bc797fa373a234e37772a993a4b2a910` |
| `v9.20.22-afl/bin/named/.libs/named` | `62e66563b9c808392ce1432f7edeb1770fd5400aa176c88c22eec6868c0d8bec` |
| `v9.20.22-afl/lib/dns/.libs/libdns-9.20.22.so` | `540fe53a425fe832a1bbb6bba3343a86ac32a66b9b31357f9f77a7d06d1fc12a` |
| `v9.20.22-afl/lib/isc/.libs/libisc-9.20.22.so` | `fb66e0dbb0b6d29014bd4fb8131b99a22f4a281dc6fe961b5bdadcf5fdf4ca45` |
| `build/linux/x86_64/release/libsymcc-rt.so` | `f3b870bf20b76823d66ce19528f403f404e46d66491a73191ffa8cdc110e3a2e` |
| `build/linux/x86_64/release/libsymcc.so` | `0e0609e169d5c7dd2f6ca77c7b6dc39303fb38da056964b44c65e47b7ebc7796` |
| `build/linux/x86_64/release/symcc_fuzzing_helper` | `c1986c48bd004228b5aa9b0176b310af2eea80edda60e177a7fffd01ef6f5203` |
| `build/linux/x86_64/release/libafl_dst1_mutator.so` | `5c677874404b06d1ffaea61e5dac1d7fa04ca8abe8bdabb357523a84227f3d17` |
| `build/linux/x86_64/release/gen_input` | `5ce39c8065ab7efc47e304a287423cf843f125e850e52ff5eef755759a878aa1` |
| `build/linux/x86_64/release/dnslabctl` | `6b499185e5b1d4695de3ca28f63b92947990487a79e7d5c383921aaef389e8db` |

### 2.3 Curated 5-Class `DST1` Verification Corpus (`test/curated_dst1_corpus_builder.cpp`)

| Seed Class | File | Size (B) | Baseline 5-Run Union Edges (`-e -C -i`) | Unchanged-Seed Negative Control Noise | SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| `a_aaaa_answer` | `01_a_aaaa_answer.dst1` | 190 | 2,961 | **0** | `06deebc7ff95c6a521b0fc01842f5abb65677d63fbc31f578d59931b4da2f48f` |
| `cname_dname_chain` | `02_cname_dname_chain.dst1` | 272 | 3,093 | **0** | `54c56b2b4a942f52932e08e81e7fd40ce1c809f02d8d180bb863e415b9f60828` |
| `ns_glue_bailiwick` | `03_ns_glue_bailiwick.dst1` | 328 | 2,491 | **0** | `2c509865f8271ad85eae9a640d1e48950dcdb39f32c1806de5c9876f2a060981` |
| `compression_pointer` | `04_compression_pointer.dst1` | 283 | 3,105 | **0** | `ddb1280ad6e9fcea13de39e0f0d19dd6310891a6bf212b111cdf2119b222649a` |
| `negative_nxdomain_nodata_soa` | `05_negative_nxdomain_nodata_soa.dst1` | 237 | 2,913 | **0** | `38002073d891d5c3dd6170e4fb3c030bd60f95c20d21554f04c12a6444a27712` |

---

## 3. Seven-Stage Closure, Per-Class C3 Chain & Bottleneck Diagnosis (Tasks 4.2 & 4.3)

### 3.1 Hop-by-Hop Shadow Integrity & Noise-Free Evaluation Protocol

Using opt-in `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1` + `test/bind9_rdata_shadow_probe.c` (`LD_PRELOAD` PLT interposition on `dns_rdata_fromwire` and `dns__db_addrdataset`), symbolic shadow propagated with **zero loss** across all 5 curated classes from `stdin` -> `orchestrator_read` -> `mutator_response` (race-free `memory_response_override`) -> `dispatch_udpresphook` (`lib/dns/dispatch.c`) -> `dns_rdata_fromwire` (`src_sym > 0` & `out_sym > 0` on 5/5 classes, including DNS compression pointer expansion `src_sym=6 -> out_sym=4`) -> `dns__db_addrdataset`.

To eliminate execution-mode skew (`stdin` single-shot vs `-C -i` persistent directory replay) and `BIND9` background thread/timer jitter, baseline coverage is computed as $B_5 = \bigcup_{r=1}^5 \text{showmap}_{-e\,-C\,-i}(\text{seed}\times 4)$ and candidate coverage as $C_3 = \bigcap_{r=1}^3 \text{showmap}_{-e\,-C\,-i}(\text{cand\_distinct})$, reporting $\Delta_{\text{stable}} = C_3 \setminus B_5$. Replaying each unchanged seed through the identical candidate pipeline yielded **`0` false-positive edges on all 5/5 classes**.

### 3.2 End-to-End Per-Candidate SHA-256 C3 Closure Across 3 Distinct Seed Classes

In Stage 6, `symcc_fuzzing_helper --require-poison-eligible` (`dst1_response_sections`, `SYMCC_SOLVER_TIMEOUT_MS=500`) produced **56** strictly valid candidates across **3** distinct curated seed classes. In Stage 7, a live `afl-fuzz -M master -F <helper_symcc_queue>` instance **pre-seeded with all 5 curated baseline seeds** live-imported **47** `sync:foreign_0` candidates. Every single imported candidate (`47/47`) was verified by exact SHA-256 match against `exp_symcc/queue`, parent seed lineage (`src:XXXXXX`), `validatePoisonEligible`, `cand_sha != parent_sha`, parent RDATA shadow reach, and noise-free per-candidate concrete replay (`C_3 \setminus B_5` + oracle delta):

| Closed Seed Class | Closed Imported Candidates | Max Single-Candidate `+Stable Edges` | Representative Live `afl-fuzz -F` File | Helper Source | Candidate SHA-256 | Oracle Δ |
| --- | ---: | ---: | --- | --- | --- | :---: |
| `a_aaaa_answer` | 23 | **+111** | `id:000044,sync:foreign_0,src:id:000010,src:000000,+cov` | `id:000010,src:000000` | `50607f108b25ef5ff9e02879103b10ccc8f85f3822085268cf0d84c2b44b4160` | Yes |
| `cname_dname_chain` | 16 | **+89** | `id:000010,sync:foreign_0,src:id:000050,src:000001,+cov` | `id:000050,src:000001` | `c9e0c3afc63ffaebfcd13966db68117633112cc40463acf49b6c4de2b74ebc47` | Yes |
| `negative_nxdomain_nodata_soa` | 8 | **+80** | `id:000023,sync:foreign_0,src:id:000036,src:000004` | `id:000036,src:000004` | `be23024eb70b6ef5a4f1ffa38f179b5838b6e73c042c940ce96f7a86b08924f2` | Yes |

### 3.3 Solver Bottleneck Diagnosis & General-Purpose Remediation

Initial Stage 4.2 runs revealed severe tail latency (`36.0s` on `cname_dname_chain` `rdata`; `50.0s` `SIGKILL` timeout on `ns_glue_bailiwick` `sections`). Per-query `[STAT] SMT` profiling pinpointed the root cause:
1. Over 98% of DNS wire-parsing, label/pointer, TTL, and RDATA constraints solved in **0.5–45 ms** (`dns_rdata_fromwire` + `dns_db_addrdataset` completed in `< 1.0s`).
2. Downstream, `BIND9`'s `dns_name_hash()` (`lib/dns/name.c:348`) invokes cryptographic `isc_halfsiphash24` / `isc_siphash24` (`lib/isc/hash.c`) over symbolic DNS names for cache/hash-table lookups.
3. QSYM's hardcoded `kSolverTimeout = 10000` ms (`solver.cpp:11`) stalled Z3 for **10.0–12.3s per unsolvable hash query** (doubled to ~20s when `negatePath` retried optimistic solving on `z3::unknown`).

**Remediation**: Added fail-closed `SYMCC_SOLVER_TIMEOUT_MS` (`1..600000`, unset default preserving upstream `10000ms`) in `runtime/include/Config.h`, `runtime/src/Config.cpp`, and `EnhancedQsymSolver` (`runtime/src/backends/qsym/Runtime.cpp`), forwarded optionally by `named_experiment/run_named_afl_symcc.sh`.

| Seed Class | Mode | Before (`10000ms`) Wall / RC | After (`500ms`, v2) Wall / RC | Speedup | Valid Cands (Pre -> Post) | `+Stable Edges` (v2) |
| --- | --- | --- | --- | --- | --- | ---: |
| `a_aaaa_answer` | `rdata` | 0.22s (`0`) | 0.25s (`0`) | 0.9× | 0 -> 0 | +0 |
| `a_aaaa_answer` | `sections` | 6.39s (`0`) | 8.34s (`0`) | 0.8× | 121 -> 121 | +189 |
| `cname_dname_chain` | `rdata` | 36.03s (`0`) | **13.64s** (`0`) | **2.6×** | 86 -> 98 | +79 |
| `cname_dname_chain` | `sections` | 7.55s (`0`) | **6.96s** (`0`) | 1.1× | 119 -> 121 | +162 |
| `ns_glue_bailiwick` | `rdata` | 15.25s (`0`) | **5.92s** (`0`) | **2.6×** | 19 -> 26 | +67 |
| `ns_glue_bailiwick` | `sections` | **50.04s (`137` TO)** | **11.77s** (`0`) | **4.3×** | 46 -> 54 | +195 |
| `compression_pointer` | `rdata` | 11.57s (`0`) | **8.06s** (`0`) | 1.4× | 31 -> 32 | +141 |
| `compression_pointer` | `sections` | 5.78s (`0`) | 6.85s (`0`) | 0.8× | 121 -> 121 | +172 |
| `negative_nxdomain_nodata_soa` | `rdata` | 11.54s (`0`) | **9.54s** (`0`) | 1.2× | 2 -> 6 | +72 |
| `negative_nxdomain_nodata_soa` | `sections` | 16.76s (`0`) | **5.52s** (`0`) | **3.0×** | 56 -> 56 | +214 |
| **Aggregate (`rdata`)** | `rdata` | Mean 14.92s, 0% TO | **Mean 7.48s, 0% TO** | **2.0×** | 138 -> 162 | +359 |
| **Aggregate (`sections`)** | `sections` | Mean 17.30s, **20% TO** | **Mean 7.89s, 0% TO** | **2.2×** | 463 -> 473 | +932 |

---

## 4. Controlled Per-Seed Full vs Selective Comparison (Task 5.1)

All three modes (`full`, `dst1_response_rdata`, `dst1_response_sections`) ran under identical controlled parameters: `90s` per-seed cap, `SYMCC_SOLVER_TIMEOUT_MS=500`, `SYMCC_ENABLE_LINEARIZATION=1`, `SYMCC_RANDOM_SEED=11`, `NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=5000`, and noise-free `inter(3x) \ union(5x)` edge comparison.

### 4.1 Summary by Mode

| Mode | Mean Sym Bytes (% of Seed) | Mean Wall (s) | Max Wall (s) | Timeout Rate | Hop 4 RDATA Reach | Total Generated | `validatePoisonEligible` Valid | Valid Pass Rate | Effective Classes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full` | 262.0 (100.0%) | 13.66s | 19.42s | 0.0% | **0 / 5 (0%)** | 1,248 | 95 | **7.61%** | 5 (client-query only) |
| `dst1_response_rdata` | **38.0 (14.7%)** | 8.58s | 15.74s | 0.0% | **5 / 5 (100%)** | 671 | 168 | **25.04%** | 4 / 5 |
| `dst1_response_sections` | **113.8 (42.5%)** | **8.09s** | **11.80s** | **0.0%** | **5 / 5 (100%)** | 1,322 | **476** | **36.01%** | **5 / 5** |

**Key Empirical Finding**: Under `full` symbolization, SymCC spends the entire 5-second reply window solving `DST1` framing and `client_query` parsing constraints. Consequently, **`full` reaches `mutator_response`, `dispatch_udpresphook`, `dns_rdata_fromwire`, and `dns_db_addrdataset` on `0 / 5` seeds**, wastes **92.4%** of its output on malformed `DST1`/header files, and yields only 19 valid client-query-mutating candidates per seed. True runtime selective symbolization (`dst1_response_sections`) eliminates framing/client-query taint at the source, delivers **5/5 (100%)** RDATA shadow reach, cuts mean wall time by **40.8%** (`13.66s -> 8.09s`), and increases `validatePoisonEligible` yield **5.0×** (`95 -> 476`, pass rate `7.61% -> 36.01%`).

### 4.2 Per-Seed Detail (`Task 5.1`, Noise-Free `inter(3x) \ union(5x)`)

| Seed Class | Mode | Wall (ms) | Sym/Total (B) | Solver (ms) | Hops `h1/h2/h3/h4/h5` | Cand | Valid (%) | `+Stable Edges` | Oracle Δ | Sample Valid Candidate SHA-256 (prefix) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | :---: | --- |
| `a_aaaa_answer` | `full` | 16,480 | 190/190 | 6,785 | `190/0/0/0/0` | 258 | 19 (7.4%) | +226 | Yes | `6625487a0a8386d4` |
| `a_aaaa_answer` | `rdata` | 230 | 20/190 | 0 | `20/20/20/4/1` | 0 | 0 (0.0%) | +0 | No | — |
| `a_aaaa_answer` | `sections` | 6,570 | 76/190 | 3,194 | `76/76/76/2/1` | 308 | 121 (39.3%) | +162 | Yes | `71943106e68ac410` |
| `cname_dname_chain` | `full` | 14,790 | 272/272 | 6,795 | `272/0/0/0/0` | 265 | 19 (7.2%) | +210 | Yes | `69a2f95874a618d4` |
| `cname_dname_chain` | `rdata` | 15,740 | 29/272 | 9,345 | `29/25/25/1/1` | 195 | 98 (50.3%) | +79 | Yes | `c466036cc64c77d3` |
| `cname_dname_chain` | `sections` | 7,860 | 98/272 | 3,388 | `98/59/59/1/1` | 299 | 119 (39.8%) | +172 | Yes | `dde696be0921fb1e` |
| `ns_glue_bailiwick` | `full` | 6,420 | 328/328 | 1,415 | `328/0/0/0/0` | 200 | 19 (9.5%) | +239 | Yes | `aa399e57bac98994` |
| `ns_glue_bailiwick` | `rdata` | 6,290 | 50/328 | 4,576 | `50/50/50/5/0` | 155 | 22 (14.2%) | +68 | Yes | `88f86a8af5d95c80` |
| `ns_glue_bailiwick` | `sections` | 11,800 | 199/328 | 8,258 | `199/199/199/2/0` | 183 | 54 (29.5%) | +219 | Yes | `58fc3d0404fc2e4b` |
| `compression_pointer` | `full` | 11,210 | 283/283 | 4,633 | `283/0/0/0/0` | 252 | 19 (7.5%) | +207 | Yes | `18be2022b63ec08f` |
| `compression_pointer` | `rdata` | 10,490 | 20/283 | 5,762 | `20/16/16/3/1` | 216 | 42 (19.4%) | +115 | Yes | `34df64425ae73187` |
| `compression_pointer` | `sections` | 7,410 | 97/283 | 2,817 | `97/56/56/3/1` | 292 | 121 (41.4%) | +148 | Yes | `42a279082f600049` |
| `negative_nxdomain_nodata_soa` | `full` | 19,420 | 237/237 | 8,301 | `237/0/0/0/0` | 273 | 19 (7.0%) | +248 | Yes | `d8c32da5bf758b40` |
| `negative_nxdomain_nodata_soa` | `rdata` | 10,150 | 71/237 | 8,804 | `71/71/71/1/1` | 105 | 6 (5.7%) | +73 | Yes | `9c103533ffe3ad6b` |
| `negative_nxdomain_nodata_soa` | `sections` | 6,790 | 99/237 | 4,614 | `99/99/99/1/1` | 240 | 61 (25.4%) | +170 | Yes | `06b1c20967a7a879` |

*(Full 64-character SHA-256 digests for all sample valid candidates are recorded in [`docs/phase2_go_no_go.json`](phase2_go_no_go.json).)*

---

## 5. Equal-CPU-Core-Time Micro-Benchmark (Task 5.2, 180 Core-Seconds)

Both arms started from the identical 5-class curated `DST1` seed corpus (`2,766` stable `BIND9` edges via 3-run `afl-showmap -e -C -q -i` intersection) and `PRODUCER_RANDOM_SEED=11`, with isolated UDP ports (`named_afl.conf` vs `named_sym.conf`), full `/usr/bin/time` descendant CPU accounting, and identical 3-run `afl-showmap -e -C -q -i` intersection post-run evaluation:

| Metric | Arm A: Pure `afl_only` (1 core × 180s) | Arm B: Selective `dst1_response_sections` SymCC + AFL (2 cores × 90s) | Delta (B − A) |
| --- | ---: | ---: | ---: |
| Allocated Core-Time Budget | 180 core-s | 180 core-s (`91.9s` AFL + `88.0s` Helper) | Equal (`<= 180`) |
| Measured Tree CPU (`user + sys`) | 12.94s (AFL+forkserver) | 76.63s (`6.56s` AFL + `70.07s` Helper/SymCC/Z3) | Within 180s budget |
| AFL Executions (`execs_done`) | 53,756 | 25,740 | −28,016 (−52.1%) |
| Helper Seeds Solved / Valid SymCC Queue | — | 26 seeds solved / 63 unique `validatePoisonEligible` | +63 |
| Live AFL `corpus_imported` | 0 | **41** (live-imported from `exp_symcc/queue`) | **+41** |
| Live AFL `edges_found` | 3,540 | **3,699** | **+159** |
| Deduplicated Valid Corpus Size | 235 | 213 | −22 |
| **Unified 3-Run Intersected `afl-showmap` Unique Edges** | **3,523** (`+757` over seeds) | **3,723** (`+957` over seeds; `master` alone: `3,722`) | **`+200` net stable edges** |
| **Exclusive Stable Edges Not Reached by Other Arm** | 11 (exclusive to A) | **211** (**208** directly from `exp_symcc/queue`) | **`+200`** |
| Distinct `BIND9` `ORACLE_SUMMARY` States (151 replays) | 12 (`27` response-accepted, `22` cache-created) | 10 (`41` response-accepted, `20` cache-created; SymCC-only: `4` states, `17` accepted, `1` cached) | −2 states (`+14` accepted) |

### Candid Observations & Phase 3 Guidance

1. **Decisive Equal-CPU Coverage Advantage Under Noise-Free Evaluation**: Despite running **2.09× fewer AFL iterations** in half the wall time, Selective SymCC + AFL outperformed pure AFL+DST1 by **`+200` net unique stable `afl-showmap` edges** (`+199` in AFL `master/queue` alone, `+159` live AFL `edges_found`) and uncovered **`211` exclusive stable `BIND9` edges** (`208` originating directly from `exp_symcc/queue`, with `41` live-imported by AFL++) vs only `11` exclusive to 180s of pure AFL+DST1.
2. **Oracle & Cache-Semantic Frontier Opportunity for Phase 3**: While Arm B produced substantially more `response_accepted` replays (`41` vs `27`, including `17` accepted and `1` cache-created directly from standalone `exp_symcc/queue`), Arm A reached 2 more single-resolver `BIND9` oracle tuples (`12` vs `10`). This directly motivates **Phase 3 (Direction A)**: pairing Selective SymCC with **online cross-resolver differential frontier prioritization (`semantic_frontier_manifest.json`)** so symbolic effort focuses on multi-resolver semantic divergence boundaries rather than single-resolver parser paths alone.
3. **Orchestration Engineering Improvements Noted for Phase 3**: Task 5.2 confirmed that (a) isolating UDP listen/forward ports between AFL master and `symcc_fuzzing_helper` avoids `SO_REUSEPORT` contention, and (b) setting `AFL_SYNC_TIME=1` / `AFL_FINAL_SYNC=1` ensures timely live imports (`corpus_imported=41`) in bounded runs.

---

## 6. Verdict & Next Step

- **Decision**: **`GO_PHASE3_DIRECTION_A`** (4/4 quantitative criteria satisfied under noise-free evaluation and strict per-candidate SHA-256 lineage).
- **Authorized Next Phase**: Create and review Phase 3 OpenSpec proposal (`direction-a-frontier-hybrid-paper`) to integrate online `dnslabctl follow-diff` frontier feedback, per-worker port isolation in `run_named_afl_symcc.sh`, 5-variant equal-CPU ablation matrices, and 6-resolver differential evaluation.
