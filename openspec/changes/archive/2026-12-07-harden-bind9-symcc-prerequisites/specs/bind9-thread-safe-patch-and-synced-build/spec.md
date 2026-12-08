# Spec Delta: bind9-thread-safe-patch-and-synced-build

## Purpose

Eliminate multi-threaded `setenv`/`getenv` races and per-testcase `/tmp` file materialization in patched `BIND9` while synchronizing clean AFL and SymCC builds of locked `BIND9 v9.20.22` with verified library linkage and DST1 smoke execution.

## ADDED Requirements

### Requirement: Race-free in-memory DST1 transcript dispatch without runtime environment mutation
Both `patch/fuzz/bind9` and `patch/cache/bind9` SHALL dispatch `DST1` transcript responses via explicit in-memory override state without calling `setenv`/`unsetenv` or creating temporary response files during multi-threaded execution, while preserving `NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*` fallback for non-`DST1` requests.

#### Scenario: DST1 transcript execution avoids environment mutation and temp-file churn
- **WHEN** `named` processes a `DST1` transcript containing zero or more upstream responses
- **THEN** the response hook reads strictly from the active in-memory override without calling `setenv`/`unsetenv` or falling back to stale `NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL*` environment variables

#### Scenario: Legacy non-DST1 requests and patch variant switching remain intact
- **WHEN** `named` processes a legacy non-`DST1` request or `test/test_named_patch_split.sh` exercises `fuzz`/`cache` variant switching
- **THEN** legacy response-tail environment handling and exact 10-file patch parity succeed unchanged

### Requirement: Synchronized BIND9 v9.20.22 AFL and SymCC builds with verified linkage and concrete smoke
The workspace SHALL build the SymCC toolchain and materialize locked `BIND9` (`v9.20.22`), producing synchronized `v9.20.22-afl` and `v9.20.22-symcc` `named` binaries whose SymCC binary links `libsymcc-rt.so` and SymCC-instrumented `libdns`/`libisc` and completes a concrete `DST1` smoke run.

#### Scenario: Clean synchronized build resolves SymCC runtime and passes concrete DST1 smoke
- **WHEN** `v9.20.22` is materialized, patched from `patch/fuzz/bind9`, built for AFL and SymCC, and executed on a real `DST1` input
- **THEN** `ldd`/`readelf` on `v9.20.22-symcc` `named` confirms `libsymcc-rt.so` and SymCC-built `libdns`/`libisc` linkage, source/ELF digests are recorded, and both binaries exit cleanly with valid `ORACLE_SUMMARY` output
