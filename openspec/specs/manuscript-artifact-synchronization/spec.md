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
