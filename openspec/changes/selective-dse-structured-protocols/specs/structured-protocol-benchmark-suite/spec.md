# Spec Delta

## Purpose

Provide a reproducible, locked-version multi-target benchmark suite and two-core equal-wall evaluation harness covering two real DNS resolvers (`BIND9` plus an extended resolver `Unbound` or `dnsmasq`), FuzzBench/OSS-Fuzz structured parsers (`c-ares`, `libpcap`, `libpng`, and counter-example `zlib`), greybox/CmpLog/Full-SymCC baselines, and third-party DNS fuzzers (`ResolverFuzz`/`ResolFuzz`).

## ADDED Requirements

### Requirement: Locked multi-target structured benchmark inventory
The benchmark suite SHALL lock source revisions and selective byte-range specifications in `experiments/benchmarks/benchmarks.lock.json` covering `BIND9 v9.20.22`, a second real DNS resolver (`Unbound release-1.24.2` or `dnsmasq v2.92`), three FuzzBench/OSS-Fuzz structured targets (`c-ares` with `12:`, `libpcap` with `40:`, `libpng` with `33:`), and one high-throughput counter-example target (`zlib` with `2:`).

#### Scenario: Benchmark lockfile pins commits and selective ranges for every target
- **WHEN** the benchmark preflight script inspects `experiments/benchmarks/benchmarks.lock.json`
- **THEN** every target entry SHALL specify a pinned commit or tag SHA, build recipe for `AFL++`, `AFL++ CmpLog`, and `SymCC`, initial seed corpus SHA-256, and explicit selective configuration (`SYMCC_SELECTIVE_MODE` or `SYMCC_SYMBOLIC_RANGES`)

### Requirement: Equal-cores equal-wall execution protocol with unified de-noised scoring
Each benchmark comparison arm (`AFL++`, `AFL++ CmpLog`, `AFL++ + DST1 Mutator`, `Full SymCC + AFL++`, `Selective SymCC + AFL++`, and runnable third-party baselines `ResolverFuzz`/`ResolFuzz` or optional `SymQEMU`) SHALL execute under an identical two-core wall-clock allocation (parameterized for `180s` local smoke and `24h × repeat>=3` server runs) and SHALL be scored through the unified 3-run intersected `afl-showmap -e -C` de-noised coverage protocol.

#### Scenario: Two-core greybox arm matches two-core hybrid arm wall clock and core count
- **WHEN** an equal-wall campaign runs on a DNS resolver or FuzzBench/OSS-Fuzz target for wall budget `T`
- **THEN** pure greybox baselines run `2` AFL++ workers (`master` + `secondary`) for duration `T`, hybrid baselines run `1` AFL++ `master` plus `1` SymCC helper for duration `T`, and all resulting corpora are evaluated on the same concrete AFL binary via 3-run intersected `afl-showmap -e -C`

#### Scenario: Unavailable third-party baseline records explicit fail-closed boundary
- **WHEN** an optional external baseline cannot build or run cleanly on the host kernel or against locked resolver versions
- **THEN** the harness SHALL record `status="unavailable_upstream_artifact"` with diagnostic provenance in `benchmark_comparison.json` rather than fabricating proxy numbers
