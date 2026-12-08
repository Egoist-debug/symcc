# Spec Delta: bind9-synchronized-symbolic-runtime

## Purpose

Extend the locked synchronized `BIND9` (`v9.20.22`) baseline with optional selective-symbolization orchestration forwarding, probe-synchronized `v9.20.22-symcc` rebuilds, and zero-overhead opt-in hop-by-hop shadow diagnostic probing down to `libdns` RDATA parsing.

## ADDED Requirements

### Requirement: Selective symbolization orchestration forwarding and probe-synchronized rebuild
`named_experiment/run_named_afl_symcc.sh` SHALL forward optional selective-symbolization flags (`SYMCC_SELECTIVE_MODE`, `SYMCC_SELECTIVE_RESPONSE_INDEX`, `SYMCC_SYMBOLIC_RANGES`, `SYMCC_SELECTIVE_STATS_FILE`) to `helper_env` without changing default behavior when unset, and updating selective runtime libraries or shadow probes SHALL synchronize into rebuilt `v9.20.22-symcc` preserving 10-file patch parity and isolated library resolution.

#### Scenario: Optional selective flags forward into helper_env while unset defaults stay unchanged
- **WHEN** `run_named_afl_symcc.sh` launches `symcc_fuzzing_helper` with selective environment variables set versus unset
- **THEN** set variables are forwarded in `helper_env` alongside `SYMCC_TARGET_LD_LIBRARY_PATH` and `-n`, while unset runs preserve exact existing helper arguments and default behavior

#### Scenario: Synchronized v9.20.22-symcc rebuild resolves selective runtime without cross-tree contamination
- **WHEN** `v9.20.22-symcc` is resynchronized and rebuilt against updated `patch/fuzz/bind9` probes and selective `libsymcc-rt.so`
- **THEN** all 10 patched files match `patch/fuzz/bind9` (`main.c` compat diff excepted), `ldd`/`readelf -d` confirms isolated `libsymcc-rt.so` and SymCC-built `libdns` linkage, and updated ELF SHA-256 digests are recorded

### Requirement: Zero-overhead opt-in hop-by-hop shadow diagnostic probing
Patched `BIND9` (`patch/fuzz/bind9`) and a standalone diagnostic RDATA probe SHALL support opt-in shadow observability across stdin ingestion, synthetic `udpresphook` dispatch, and `libdns` RDATA parsing (`NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1`), with zero behavioral or output change when unset.

#### Scenario: Shadow probe reports symbolic preservation across dispatch and RDATA consumer hops
- **WHEN** SymCC `named` executes a valid `DST1` input with `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1` and the RDATA probe active
- **THEN** diagnostic output records symbolic vs concrete byte counts at each hop from `orchestrator` through `dispatch` to `dns_rdata_fromwire`, pinpointing the first concrete drop if any occurs

#### Scenario: Unset shadow probe preserves default runtime behavior
- **WHEN** `NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE` is unset or `0`
- **THEN** `named` emits no shadow-probe diagnostics and behaves identically to standard production execution
