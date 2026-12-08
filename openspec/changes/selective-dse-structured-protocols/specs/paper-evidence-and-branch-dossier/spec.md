# Spec Delta

## Purpose

Enforce the two mandatory Phase 3 pre-gates (hybrid/selective literature consolidation and local 4-core 5-minute multi-target smoke verification), produce machine-verified RQ1 through RQ4 paper datasets including solver-timeout sensitivity and exclusive deep-branch case studies, and freeze the SHA-256 section-to-evidence ledger for CCF-B submission.

## ADDED Requirements

### Requirement: Mandatory literature and local multi-target smoke pre-gates
Before launching 24-hour multi-run server campaigns, Phase 3 SHALL complete both (a) a structured literature synthesis covering core hybrid and selective concolic execution papers (`SymCC`, `QSYM`, `SymQEMU`, `Fuzzolic`, `Driller`, `Pangolin`) supporting Table 1, and (b) a local 4-core 5-minute compilation and selective taint/coverage smoke gate verifying every added DNS resolver, FuzzBench/OSS-Fuzz target, and runnable baseline.

#### Scenario: Smoke pre-gate validates selective tainting and non-zero coverage before server runs
- **WHEN** the local smoke pre-gate executes across the extended DNS resolver, `c-ares`, `libpcap`, `libpng`, `zlib`, and runnable baselines
- **THEN** it SHALL emit `smoke_pregate_report.json` verifying clean builds, non-zero symbolic bytes inside configured `start:` or `dst1_*` intervals, preserved concrete header bytes, and positive AFL `-F` imports before authorizing 24h runs

### Requirement: Structured RQ1 through RQ4 dataset generation and exclusive branch dossier
The pipeline SHALL emit provenance-complete datasets for RQ1 (`BIND9` granularity comparison + `SYMCC_SOLVER_TIMEOUT_MS` ∈ `{100, 250, 500, 1000, 10000}` ms sensitivity with `0` negative-control noise), RQ2 (two real DNS resolvers 2-core × 24h × `repeat>=3`), RQ3 (`c-ares`, `libpcap`, `libpng`, and counter-example `zlib` 2-core × 24h × `repeat>=3`), and RQ4 (3–5 manually verified code-level case studies of branches exclusively reached by Selective SymCC).

#### Scenario: Solver timeout sensitivity sweep preserves zero negative-control noise
- **WHEN** the RQ1 timeout sensitivity benchmark executes across all 5 curated `DST1` seed classes for each threshold in `{100, 250, 500, 1000, 10000}` ms
- **THEN** it SHALL emit `rq1_solver_timeout_sensitivity.json` and `.tsv` recording wall time, timeout rate, `validatePoisonEligible` yield, and de-noised stable edge deltas with unchanged-seed noise equal to `0`

#### Scenario: Exclusive branch dossier maps Selective-only edges to source predicates
- **WHEN** RQ4 analyzes the deduplicated `Selective \ (Greybox ∪ CmpLog ∪ Mutator)` edge set
- **THEN** it SHALL document at least `3` reproducible inputs linking each candidate SHA-256 to concrete target source file/function lines, triggering path constraints, and security/parsing relevance

### Requirement: SHA-256 paper evidence traceability ledger
Phase 3 SHALL produce `docs/PaperEvidenceLedger.md` and `docs/Phase3PaperDataReport.md` binding every paper section (§1–§6), Table 1–5, and Fig. 1–4 directly to machine-readable artifact paths, SHA-256 digests, statistical test outputs, and exact regeneration commands.

#### Scenario: Paper evidence ledger verifies all referenced table and figure artifacts
- **WHEN** final Phase 3 verification checks `docs/PaperEvidenceLedger.md`
- **THEN** every artifact path referenced for Tables 1–5 and Figs. 1–4 SHALL exist on disk with matching SHA-256 digests and passing repository regression checks
