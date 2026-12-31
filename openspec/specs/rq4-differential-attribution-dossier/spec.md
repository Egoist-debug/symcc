# rq4-differential-attribution-dossier Specification

## Purpose

Provide an automated, differential, and deterministically verified RQ4 exclusive-branch dossier workflow (`scripts/run_rq4_dossier.sh`) that accurately resolves target coverage shared libraries and objects, subtracts greybox-union coverage, and produces concise publication-ready case studies.

## Requirements

### Requirement: Target-isolated coverage shared-library and object resolution
`scripts/run_rq4_dossier.sh` SHALL automatically resolve target-specific coverage runtime library paths (`--cov-ld-library-path`) and instrumented shared objects (`--cov-object`), including BIND9's `v9.20.22-cov/lib/{dns,isc,isccc,isccfg,ns}/.libs` libraries, independently from AFL runtime library paths so `llvm-cov` profiling never fails with `no_profraw_generated` due to AFL library leakage.

#### Scenario: BIND9 coverage profiling uses v9.20.22-cov libraries and exports libdns/libns symbols
- **WHEN** `scripts/run_rq4_dossier.sh --campaign-root <dir> --verify-cases` runs on a completed RQ2 campaign containing BIND9 exclusive edges and a built `v9.20.22-cov` tree
- **THEN** `rq4_dossier.json` SHALL report `cov_status == "llvm_cov_ok"` for both `bind9/selective_symcc_afl` and `bind9/selective_symcc_afl_mutator`, and attributed case studies SHALL resolve symbols in `libdns`/`libns`/`named`

### Requirement: Greybox-union baseline coverage subtraction in RQ4 dossiers
When `--cov-bin` is available for a target with exclusive edges, `scripts/run_rq4_dossier.sh` SHALL build and cache a single merged greybox-union LLVM profile (`greybox_union.profdata`) per target across `afl_pp`, `afl_cmplog`, and `afl_dst1_mutator` corpora and pass it to `dnslabctl rq4-attribute --greybox-profdata` so every case study reports only differential functions, source lines, and branches uniquely reached by the selective input.

#### Scenario: Differential RQ4 markdown and JSON omit boilerplate shared functions
- **WHEN** `scripts/run_rq4_dossier.sh` finishes attributing exclusive edges on `bind9`, `unbound`, or `libpng`
- **THEN** each case study entry in `rq4_dossier.json`, `rq4_dossier.tsv`, and `rq4_dossier.md` SHALL list exact `differential_functions` and `differential_lines` (`file:line`) hit by the minimal selective input and missed by the entire greybox corpus union, alongside 3-replay `afl-showmap -e` verification status (`3/3` selective and `0/3` greybox)
