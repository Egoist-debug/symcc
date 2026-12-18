# Spec Delta

## Purpose

Enforce strict consistency between quantitative claims, experimental budgets, and tables in `selective-dse-paper/` and the frozen post-fix machine-readable campaign artifacts before manuscript submission.

## ADDED Requirements

### Requirement: Automated manuscript-to-artifact provenance consistency check
The system SHALL provide `scripts/check_paper_claim_alignment.sh` that inspects `selective-dse-paper/{sections,tables,data}` against a designated frozen campaign root (`--campaign-root <dir>`) and fails closed on any discrepancy in experimental wall budget (`6h`/`3h` vs `24h`), repeat count (`n`), pending placeholder tags (`\pendingtag`, `PENDING_SERVER_24H_DATA`), or mismatched RQ1–RQ4 summary metrics.

#### Scenario: Unreplaced placeholder or mismatched wall-clock duration fails the gate
- **WHEN** `scripts/check_paper_claim_alignment.sh --campaign-root <dir>` detects `\pendingtag`, `PENDING_SERVER_24H_DATA`, or a claimed `24h` RQ2/RQ3 duration that disagrees with `runs_manifest.json` (`wall_budget_sec`)
- **THEN** the check SHALL exit non-zero and enumerate every conflicting file and line number

#### Scenario: Mixed pre-fix and post-fix RQ1 tables fail the gate
- **WHEN** `rq1_granularity_comparison.json` in the designated campaign root mixes different `seed_count` values or pre-fix frozen Phase 2 rows in primary comparison entries
- **THEN** `scripts/check_paper_claim_alignment.sh` SHALL fail with an explicit provenance-mismatch diagnostic

#### Scenario: Aligned post-fix artifacts pass cleanly with a frozen checksum report
- **WHEN** all manuscript tables (including the six-arm RQ2 table with `selective_symcc_afl_mutator`), wall durations, repeat counts, and RQ1–RQ4 figures match the campaign root's JSON/TSV outputs with zero pending placeholders
- **THEN** `scripts/check_paper_claim_alignment.sh` SHALL exit `0` and emit a deterministic `paper_alignment_report.json` recording every verified artifact SHA-256
