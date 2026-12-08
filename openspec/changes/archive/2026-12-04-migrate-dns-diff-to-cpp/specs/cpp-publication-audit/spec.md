# Spec Delta: cpp-publication-audit

## Purpose

Provide a single authoritative C++ publication readiness gate (`dnslabctl publication-audit`) that enforces experimental independence, canonical variant completeness, strict seed validation, artifact SHA-256 integrity, statistical recomputability, and single-reviewer case study adjudication.

## ADDED Requirements

### Requirement: Canonical variant and execution-mode gating
`dnslabctl publication-audit` SHALL require the three canonical generation variants (`full_stack`, `afl_only`, `no_mutator`), enforce a minimum of `5` independent runs per variant, and reject runs whose `execution_mode` is `shared_queue_replay` or missing when auditing generation readiness.

#### Scenario: Shared-queue replay fails generation readiness audit
- **WHEN** a matrix run records `execution_mode=shared_queue_replay`
- **THEN** `publication-audit` SHALL report a readiness issue and mark `publication_readiness.json` `status` as `not_ready`

#### Scenario: Legacy no_cache_delta compatibility tag does not count as independent generation
- **WHEN** an archived matrix includes `no_cache_delta` alongside the canonical three variants
- **THEN** `publication-audit` SHALL treat `no_cache_delta` as a legacy non-generative compatibility label rather than an independent fourth generation mechanism

### Requirement: Strict PRODUCER_RANDOM_SEED validation and leading-zero deduplication
`dnslabctl publication-audit` SHALL accept only non-negative ASCII decimal `PRODUCER_RANDOM_SEED` values within `0..9223372036854775807` (normalized to canonical integer semantics so `"0007"` equals `7`) and SHALL allow identical queue snapshot content across distinct independent runs while rejecting duplicate numeric seeds within a comparable variant group.

#### Scenario: Leading-zero string seed collides with canonical integer seed
- **WHEN** two independent runs in the same variant declare seeds `"0007"` and `7`
- **THEN** `publication-audit` SHALL treat them as the same canonical seed `7` and flag duplicate seed provenance

#### Scenario: Identical queue snapshot across distinct seeds passes independence check
- **WHEN** two independent `independent_producer_generation` runs use distinct valid seeds (`11` and `22`) and produce identical `v2` queue digests
- **THEN** `publication-audit` SHALL NOT fail independence solely due to equal content digests

#### Scenario: Malformed or out-of-range seed rejected
- **WHEN** a manifest contains a boolean seed, negative seed, hex literal, whitespace-padded string, or value exceeding `9223372036854775807`
- **THEN** `publication-audit` SHALL reject the manifest with an explicit seed validation issue

### Requirement: Artifact SHA-256, statistics recomputation, and single-reviewer case study gate
`dnslabctl publication-audit` SHALL verify byte sizes and SHA-256 digests for all required evidence artifacts, recompute aggregate statistics under strict numeric type checking, verify run comparability, and enforce at least `2` adjudicated case studies using single-reviewer non-placeholder truth records deduplicated by `sample_id` across runs.

#### Scenario: Placeholder reviewer or duplicate cross-run sample fails case study threshold
- **WHEN** case studies list placeholder names such as `review1` or `adjudicator1`, or rely on identical `sample_id` exports across runs to reach count `2`
- **THEN** `publication-audit` SHALL reject placeholder identities and deduplicate by `sample_id`, marking `status=not_ready` when unique adjudicated cases fall below the minimum threshold

#### Scenario: Valid three-variant matrix passes with status=ready
- **WHEN** all three canonical variants each provide at least 5 valid independent runs with matching comparability keys, valid `v2` digests, intact artifact hashes, valid statistics, and at least 2 unique non-placeholder adjudicated case studies
- **THEN** `publication-audit` SHALL write `publication_readiness.json` with `status="ready"` and `issue_count=0`
