# Spec Delta

## Purpose

Provide an automated, reproducible post-campaign workflow that attributes exclusive edges from both `selective_symcc_afl` and `selective_symcc_afl_mutator` (relative to `afl_pp ∪ afl_cmplog ∪ afl_dst1_mutator`) to minimal triggering inputs, source file/line locations, and protocol semantic phases for paper RQ4 case studies.

## ADDED Requirements

### Requirement: End-to-end RQ4 exclusive-branch dossier generation
The system SHALL provide `scripts/run_rq4_dossier.sh` invoking `dnslabctl rq4-attribute` over completed RQ2/RQ3 campaigns for both `selective_symcc_afl` and `selective_symcc_afl_mutator` exclusive-vs-greybox edge sets, outputting machine-readable (`rq4_dossier.{json,tsv}`) and human-readable (`rq4_dossier.md`) dossiers.

#### Scenario: RQ4 dossier maps exclusive edges from both selective arms to minimal inputs and source locations
- **WHEN** `scripts/run_rq4_dossier.sh --campaign-root <dir>` runs after RQ2/RQ3 aggregation completes
- **THEN** for each target with non-empty `exclusive/<target>_selective_exclusive_vs_greybox.edges` or `exclusive/<target>_selective_mutator_exclusive_vs_greybox.edges`, the dossier SHALL list candidate exclusive edges per arm, minimal triggering input path and SHA-256, origin provenance (`sync:foreign_0` symbolic direct vs mutator+SymCC derived), DNS/parser semantic phase bucket, and exact `file:line` / function name when the target's `llvm-cov` binary is present

#### Scenario: Targets with zero exclusive edges are reported honestly without fabrication
- **WHEN** a target (such as negative-boundary `zlib` or `c-ares`) has zero exclusive edges for `selective_symcc_afl`
- **THEN** `rq4_dossier.json` and `rq4_dossier.md` SHALL explicitly record `exclusive_edge_count: 0` and classify the target as a documented zero-exclusive boundary rather than omitting it or substituting non-exclusive edges

### Requirement: Reproducible verification of RQ4 case-study entries
Every curated RQ4 case study selected for the manuscript SHALL be backed by a deterministic replay verification record confirming that the minimal triggering input hits the claimed exclusive edge(s) on the AFL binary and that no input from the union of `afl_pp`, `afl_cmplog`, and `afl_dst1_mutator` corpora hits those edge(s).

#### Scenario: Replay verification rejects stale or flaky edge claims
- **WHEN** `scripts/run_rq4_dossier.sh --verify-cases` replays a candidate minimal input three times via `afl-showmap -e`
- **THEN** an edge SHALL be marked `verified_exclusive: true` only if it appears in all 3 replays of the Selective input and in 0 of 3 replays of the combined greybox/CmpLog/Mutator corpus union
