# Spec Delta: python-removal-and-script-migration

## Purpose

Eliminate all repository-owned Python code, dual-backend comparison shims, and production `python3` invocations so the DNS differential fuzzing stack builds, orchestrates, and tests purely via C++ (`dnslabctl` / `dnslab_core`), shell scripts, and `jq`.

## ADDED Requirements

### Requirement: Complete removal of repository-owned Python source and test files
The repository SHALL contain zero project-authored `.py` files under `tools/`, `test/`, `scripts/`, `named_experiment/`, `unbound_experiment/`, `dnslab_core/`, and `gen_input/`, while keeping the third-party `runtime/` submodule unmodified.

#### Scenario: Python source directories and test scripts removed
- **WHEN** the change is complete and the repository is scanned for `.py` files outside `runtime/`
- **THEN** `tools/dns_diff/`, `tools/dns_replay_support.py`, `tools/*_replay_harness.py`, and all `test/*.py` files SHALL no longer exist and zero project `.py` files SHALL be present

### Requirement: Removal of dual-backend switching and matrix configuration relocation
The system SHALL relocate matrix configurations from `tools/dns_diff/config/*.json` to `experiments/matrices/*.json` updated to the canonical three-variant structure (`full_stack`, `afl_only`, `no_mutator`), and SHALL remove `resolver-backend-matrix-compare`, `DNS_DIFF_REPLAY_BACKEND`, and `DNS_DIFF_CLI_BACKEND`.

#### Scenario: Dual-backend commands and environment switches removed
- **WHEN** `dnslabctl` help output and production scripts are inspected
- **THEN** `resolver-backend-matrix-compare`, `DNS_DIFF_REPLAY_BACKEND`, and `DNS_DIFF_CLI_BACKEND` SHALL NOT exist, and `experiments/matrices/*.json` SHALL hold all five resolver matrix configs

### Requirement: Zero Python dependency in production scripts and CI workflow
All orchestration scripts (`named_experiment/run_named_afl_symcc.sh`, `unbound_experiment/run_unbound_afl_symcc.sh`, `scripts/*.sh`, `scripts/lib/real_experiment_paths.sh`) and `.github/workflows/dns_diff_regressions.yml` SHALL operate with zero `python3` or `python` invocations.

#### Scenario: Production scripts and CI execute via dnslabctl only
- **WHEN** production shell scripts and `.github/workflows/dns_diff_regressions.yml` are scanned for `python` or `python3`
- **THEN** zero occurrences SHALL remain and CI SHALL build `dnslabctl` plus C++ test targets without requiring `setup-python` for DNS differential tests

### Requirement: C++ unit test coverage and jq-based shell regressions
All unit tests previously residing in `test/*.py` SHALL be ported to C++ test targets declared in `dnslab_core/xmake.lua`, and all retained `test/*.sh` integration tests SHALL perform assertions exclusively via `dnslabctl`, standard POSIX tools, and `jq`.

#### Scenario: C++ test suite and shell regressions pass without python3
- **WHEN** `xmake build` builds `dnslabctl` and all `dnslab_core` test targets and the regression scripts run in an environment without project Python modules
- **THEN** every C++ test target and retained shell regression SHALL pass with zero invocations of `tools.dns_diff` or `test/*.py`
