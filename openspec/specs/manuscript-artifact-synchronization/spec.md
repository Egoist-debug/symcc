# manuscript-artifact-synchronization Specification

## Purpose

Synchronize all manuscript prose, tables, figures, and claim-evidence registers under `selective-dse-paper/` with the finalized post-fix ARM64 campaign artifacts (including differential RQ4, recalibrated `libpcap`, P1a/`2×2` ablations, `n >= 5` statistics, and dual-target CVE TTT with lineage) and enforce a zero-violation submission gate.

## Requirements

### Requirement: Complete post-fix artifact synchronization across manuscript sections and tables
Every quantitative table, experimental budget statement, repeat count, statistical test value, and case study in `selective-dse-paper/{sections,tables,data,pcr.md}` SHALL be updated from the frozen post-fix campaign outputs, removing all stale `24h` claims, pre-fix Phase 2 mixed rows, and `[PENDING_SERVER_24H_DATA]` / `\pendingtag` placeholders.

#### Scenario: Manuscript reports complete RQ1-RQ4, ablation, and CVE TTT evidence without placeholders
- **WHEN** the manuscript update completes for `selective-dse-paper/`
- **THEN** the manuscript SHALL report post-fix 4-granularity RQ1 (`n=15`), P1a Layer 1/2/3 ablation, 6-arm RQ2 (`BIND9` & `Unbound`, `n=5` on core arms), `2×2` BIND9 producer ablation, 4-target RQ3 (`c-ares`, recalibrated `libpcap`, `libpng` `n=5`, `zlib`) with `libpcap` over-constraining sensitivity analysis, differential RQ4 case studies (`bind9`/`unbound`/`libpng`), and dual-target CVE TTT with honest lineage attribution

### Requirement: Zero-violation automated paper-claim alignment gate
`scripts/check_paper_claim_alignment.sh` SHALL verify parity between `selective-dse-paper/` and the frozen campaign root across RQ1, P1a ablation, RQ2, RQ3, differential RQ4 (`cov_status == llvm_cov_ok` on positive targets), and CVE TTT summary/lineage artifacts, exiting `0` and emitting a signed SHA-256 `paper_alignment_report.json` only when zero discrepancies exist.

#### Scenario: Submission gate passes cleanly on synchronized manuscript and frozen artifacts
- **WHEN** `scripts/check_paper_claim_alignment.sh --campaign-root <frozen_root>` runs after manuscript synchronization
- **THEN** it SHALL report zero stale placeholders, zero wall-budget or repeat-count mismatches, zero metric drifts, and emit `paper_alignment_report.json` with verified SHA-256 hashes for every referenced artifact

### Requirement: Formal specification of three-layer CRC, cryptographic hashing, and non-linear computation elimination
`selective-dse-paper/` SHALL dedicate a self-contained design subsection in Section III to the implemented three-layer non-linear computation elimination algorithm, presenting exact pseudocode, structural classification rules, parser-safety invariants, soundness/complexity boundaries, and cross-target compile-time audit evidence grounded verbatim in `compiler/Pass.cpp`, `runtime/`, and frozen campaign artifacts.

#### Scenario: Manuscript formally specifies compile-time Layer-1 detection and sound output shadow clearing
- **WHEN** a reader inspects the non-linear elimination subsection of `selective-dse-paper/sections/03_design.tex`
- **THEN** the manuscript SHALL specify (a) override precedence (`force-symbolize` > `force-concretize` > automatic structural detection), (b) the purity and VM/switch-PHI guards that prevent protocol-parser false positives, (c) loop-carried SSA-cycle extraction and all five structural rules (`cyclic_arx`, `cyclic_const_table_xor`, `cyclic_mul_mix`, `cyclic_bitwise_crc`, and `unrolled_arx_avalanche`), (d) non-local memory output shadow clearing (`concretizeFunctionOutputs`) that preserves concrete bit-for-bit parity without stale shadow leakage, and (e) the cross-target Layer-1 compile-time audit across all six audited C targets (13 skipped hash/CRC/mixing functions, zero protocol-parser false positives)

#### Scenario: Manuscript formally specifies runtime Layer-2 parser-safe mixing guard and Layer-3 solver defense
- **WHEN** a reader inspects the runtime and solver defense layers in `selective-dse-paper/sections/03_design.tex`
- **THEN** the manuscript SHALL formally define the memoized AST `mixScore` and `depth` recurrence (explicitly demonstrating that linear wire-parsing operations such as byte-aligned shifts, constant bitmasks, pure linear additions, and small/power-of-two stride multiplications incur zero mixing cost), the runtime subtree auto-concretization guard (`mix=64`, `depth=48`), the per-site consecutive timeout circuit breaker (`site_timeout_limit=2`) under 500\,ms/4\,s solver caps, and the Layer-3 high-dependency split (`max_deps=24`) that skips non-linear high-fan-in constraints while routing pure-linear (`mixScore == 0`) high-dependency constraints to isolated optimistic solving without polluting the dependency forest

#### Scenario: Algorithmic motivation and ablation evidence stay synchronized with frozen artifacts
- **WHEN** the manuscript motivates and evaluates the three-layer defense across Sections I, III, IV, and V
- **THEN** every quantitative claim SHALL match frozen repository artifacts verbatim—including Unbound `lookup3::hashlittle` forensic metrics (`1,416` `_sym_*` relocations, `35.92 ms/query`, `268` timeouts), the Unbound 15-seed four-configuration ablation (`Baseline` / `+L1` / `+L1+L2` / `+L1+L2+L3`: `-93.5%` to `-96.3%` timeouts, `4.49x`--`4.52x` candidates, `109` high-dep isolations), and the BIND9 5-seed L2+L3 calibration (`-27.6%` mean solver time, `130` runtime `mixScore` concretizations, valid candidates `325` to `408`)—while `scripts/check_paper_claim_alignment.sh` continues to pass with zero violations

### Requirement: Evidence-calibrated academic writing and terminology consistency across manuscript sections
`selective-dse-paper/` SHALL enforce a unified terminology ledger and non-redundant evidence-allocation discipline across Abstract, Introduction, Background, Design, Evaluation, Discussion, and Conclusion, removing internal engineering roadmap tags, factual list/count mismatches, forward equation references, and duplicated prose--caption numeric inventories.

#### Scenario: Reader-facing prose uses canonical academic terminology without internal roadmap codes
- **WHEN** the finalized manuscript prose, captions, and headings in `selective-dse-paper/{sections,tables,figures}/` are audited
- **THEN** internal OpenSpec roadmap labels (`P1a`) SHALL be replaced in reader-facing prose and captions by canonical academic terminology (e.g., *Three-Layer Non-Linear Defense (L1--L3)*, retaining literal filenames only when citing frozen artifacts), units (`min`, `h`, `ms`, `s`), thousands separators, monospace source line ranges, and mathematical symbols (`p_{\mathrm{elig}}`, `\bar{q}_{\mathrm{AFL}}`) SHALL be consistent and defined at first use, and list counts (e.g., five producer isolation mechanisms) SHALL match their itemized bullets exactly

#### Scenario: Abstract, Results, Discussion, and Conclusion respect main-text discipline without claim drift
- **WHEN** the manuscript narrative is reviewed end-to-end against `pcr.md` and frozen datasets
- **THEN** the Abstract SHALL stay concise (~210--250 words), Results prose SHALL avoid duplicating full table/caption statistics verbatim while clearly reconciling `fig7_rq3` (`n=3` 10-min trajectories) with Table VIII (`n=5` upgraded `libpng` and recalibrated `libpcap`), and Discussion/Conclusion SHALL synthesize cross-RQ findings and honest scope boundaries (`libpcap`, `zlib`, native-AFL `libpng` CVE lineage) without replaying entire tables
