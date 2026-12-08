# Spec Delta: cpp-dnslabctl-experiment-pipeline

## Purpose

Consolidate all DNS differential fuzzing orchestration, triage, statistical aggregation, input-model evaluation, multi-resolver reporting, and shell workflow helpers into `dnslabctl` as a single C++ source of truth.

## ADDED Requirements

### Requirement: Complete single-source dnslabctl CLI surface
`dnslabctl` SHALL provide native C++ implementations for all retained experiment and analysis commands (`follow-diff`, `triage`, `triage-report`, `parse-cache`, `replay-diff-cache`, `dump-cache`, `fetch`, `input-model-eval`, `campaign-aggregate`, `campaign-matrix`, `resolver-matrix-aggregate`, `rq3-snapshot`, `resolver-capability-report`) and emit `dnslabctl` regenerate commands in all generated reports.

#### Scenario: Report artifacts reference dnslabctl regenerate commands
- **WHEN** `dnslabctl report` or `dnslabctl campaign-report` generates `evidence_bundle.json`
- **THEN** every artifact `regenerate_command` SHALL invoke `dnslabctl` and SHALL NOT reference `python3 -m tools.dns_diff.cli`

#### Scenario: Continuous follow-diff and offline triage rewrite
- **WHEN** a caller runs `dnslabctl follow-diff` or `dnslabctl triage --root <dir> --rewrite`
- **THEN** `dnslabctl` SHALL continuously consume queue entries or rewrite existing `triage.json` filter labels and `cluster_key` values using the unified C++ cache projection contract

### Requirement: Strict JSON parsing and statistical confidence contract
`dnslabctl` SHALL parse JSON inputs using a single shared parser that preserves strict distinctions among integers, floating-point numbers, booleans, and strings, and SHALL compute sample standard deviation (`n-1`) and 95% Student-t confidence intervals while rejecting malformed metric types.

#### Scenario: Single-run statistics preserve NA/null instead of zero
- **WHEN** `dnslabctl campaign-aggregate` aggregates an experiment variant with only `1` run
- **THEN** `variance_status` SHALL be `insufficient_runs`, `sample_stddev`, `standard_error`, `ci95_lower`, and `ci95_upper` SHALL be `null`/`NA`, and `rq3-snapshot` SHALL preserve `NA` for unverified mean/interval fields

#### Scenario: Numeric strings and booleans rejected in metric aggregation
- **WHEN** an input `summary.json` supplies a boolean (`true`/`false`) or quoted string (such as `"1.0"`) for a numeric metric field
- **THEN** `dnslabctl` statistics computation SHALL reject the value with an error rather than coercing it into a float

### Requirement: Canonical three-variant matrix runner and provenance separation
`dnslabctl campaign-matrix` SHALL execute the canonical three-variant generation set (`full_stack`, `afl_only`, `no_mutator`) defined in `experiments/matrices/*.json`, record explicit `execution_mode`, and compute `v2` queue snapshot digests excluding `*.meta.json` sidecar files.

#### Scenario: Matrix execution outputs canonical variants and v2 digest
- **WHEN** `dnslabctl campaign-matrix` runs with a matrix configuration under `experiments/matrices/`
- **THEN** it SHALL produce `variant_summary.tsv` and `matrix_manifest.json` containing the three canonical variants, explicit `execution_mode`, and `sha256-relative-path-size-content-v2` queue digests unaffected by `*.meta.json` edits

#### Scenario: Multi-resolver aggregation preserves execution_mode and grouping columns
- **WHEN** `dnslabctl resolver-matrix-aggregate` merges multiple resolver `variant_summary.tsv` outputs
- **THEN** `resolver_variant_summary.tsv` and `resolver_full_stack.tsv` SHALL preserve `execution_mode`, `generation_evidence`, `source_queue_dir`, and all metric statistics columns in their headers

### Requirement: Fair input-model evaluation with per-sample metadata
`dnslabctl input-model-eval` SHALL evaluate `dst1_transcript`, `query_only`, `random_packet`, and `legacy_response_tail` models against `BIND9`, write per-sample `sample.meta.json` files with SHA-256 identity and command provenance, and report unapplicable `effective_post_check_rate` as `null` rather than `0.0`.

#### Scenario: Timeout or non-applicable post-check does not produce false zero metrics
- **WHEN** a sample execution times out or belongs to a model without post-check capability
- **THEN** `input-model-eval` SHALL keep timeout samples explicitly accounted for in failure denominators and output `null`/`NA` for non-applicable post-check rates

### Requirement: Shell helper subcommands for producer orchestration
`dnslabctl` SHALL expose `queue-snapshot-digest`, `producer-manifest`, and `frontier-sync` subcommands so shell orchestration scripts manage queue digests, producer manifests, and semantic frontier synchronization without inline Python.

#### Scenario: Producer scripts invoke dnslabctl for manifest and digest updates
- **WHEN** `named_experiment/run_named_afl_symcc.sh` records `producer_execution_manifest.json` or computes a queue snapshot
- **THEN** `dnslabctl producer-manifest` and `dnslabctl queue-snapshot-digest` SHALL produce valid JSON manifests and deterministic `v2` SHA-256 digests directly
