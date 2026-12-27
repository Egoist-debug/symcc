#!/usr/bin/env bash

experiment_run_manifest_matches() {
	local run_dir="$1"
	local result_json="$2"
	local expected_fingerprint="$3"
	local manifest_path="$run_dir/run_manifest.json"

	[ -s "$manifest_path" ] &&
		[ -s "$result_json" ] &&
		[ "$(jq -r '.status // ""' "$result_json" 2>/dev/null || true)" = "ok" ] &&
		[ "$(jq -r '.fingerprint // ""' "$manifest_path" 2>/dev/null || true)" = "$expected_fingerprint" ] &&
		[ "$(jq -r '.run_fingerprint // ""' "$result_json" 2>/dev/null || true)" = "$expected_fingerprint" ]
}

experiment_compatible_run_manifest_matches() {
	local run_dir="$1"
	local result_json="$2"
	local expected_manifest="$3"
	local manifest_path="$run_dir/run_manifest.json"

	[ -s "$manifest_path" ] && [ -s "$result_json" ] && [ -s "$expected_manifest" ] || return 1
	[ "$(jq -r '.status // ""' "$result_json" 2>/dev/null || true)" = "ok" ] || return 1

	local prior_fp result_fp
	prior_fp="$(jq -r '.fingerprint // ""' "$manifest_path" 2>/dev/null || true)"
	result_fp="$(jq -r '.run_fingerprint // ""' "$result_json" 2>/dev/null || true)"
	[ -n "$prior_fp" ] && [ "$prior_fp" = "$result_fp" ] || return 1

	# Strict semantic reuse across homogeneous CPU slots (e.g., 0,1 vs 2,3 on an
	# identical NUMA-0 core set) and non-runtime commits: every binary/artifact
	# digest, runner/library digest, seed corpus, lockfile, and fuzzing/solver
	# parameter must match verbatim, and the prior run must come from a clean tree.
	jq -en --slurpfile prev "$manifest_path" --slurpfile exp "$expected_manifest" '
		($prev[0]) as $p | ($exp[0]) as $e |
		($p.working_tree_diff_sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") and
		($p.schema_version == $e.schema_version) and
		($p.target == $e.target) and
		($p.arm == $e.arm) and
		($p.producer_profile == $e.producer_profile) and
		($p.repeat_index == $e.repeat_index) and
		($p.wall_sec == $e.wall_sec) and
		($p.sample_interval_sec == $e.sample_interval_sec) and
		($p.timeseries_mode == $e.timeseries_mode) and
		($p.opportunistic_worker2 == $e.opportunistic_worker2) and
		($p.opportunistic_min_active_ms == $e.opportunistic_min_active_ms) and
		($p.max_symcc_input_bytes == $e.max_symcc_input_bytes) and
		($p.random_seed == $e.random_seed) and
		($p.solver_timeout_ms == $e.solver_timeout_ms) and
		($p.max_total_solver_time_ms == $e.max_total_solver_time_ms) and
		($p.symcc_run_timeout_sec == $e.symcc_run_timeout_sec) and
		($p.nonlinear_defense == $e.nonlinear_defense) and
		($p.afl_timeout_ms == $e.afl_timeout_ms) and
		($p.selective_mode == $e.selective_mode) and
		($p.selective_ranges == $e.selective_ranges) and
		($p.target_source_commit == $e.target_source_commit) and
		($p.seed_corpus_sha256 == $e.seed_corpus_sha256) and
		($p.benchmark_lock_sha256 == $e.benchmark_lock_sha256) and
		($p.binaries == $e.binaries) and
		($p.runner_sha256 == $e.runner_sha256) and
		($p.affinity_library_sha256 == $e.affinity_library_sha256) and
		($p.cpu_accounting_library_sha256 == $e.cpu_accounting_library_sha256) and
		($p.producer_switches == $e.producer_switches)
	' >/dev/null 2>&1
}

experiment_pure_afl_baseline_matches() {
	local run_dir="$1"
	local result_json="$2"
	local expected_manifest="$3"
	local manifest_path="$run_dir/run_manifest.json"

	[ -s "$manifest_path" ] && [ -s "$result_json" ] && [ -s "$expected_manifest" ] || return 1
	[ "$(jq -r '.status // ""' "$result_json" 2>/dev/null || true)" = "ok" ] || return 1

	local arm prior_fp result_fp
	arm="$(jq -r '.arm // ""' "$expected_manifest" 2>/dev/null || true)"
	case "$arm" in
		afl_pp|afl_cmplog|afl_dst1_mutator) ;;
		*) return 1 ;;
	esac

	prior_fp="$(jq -r '.fingerprint // ""' "$manifest_path" 2>/dev/null || true)"
	result_fp="$(jq -r '.run_fingerprint // ""' "$result_json" 2>/dev/null || true)"
	[ -n "$prior_fp" ] && [ "$prior_fp" = "$result_fp" ] || return 1

	# Pure-AFL baseline reuse validates identical target commit, seed corpus,
	# AFL/CmpLog/Mutator binary digests, and fuzzing configuration (deliberately
	# omitting whole-file benchmark_lock_sha256 because benchmarks.lock.json also
	# records SymCC-only patch hashes that do not alter pure-AFL/CmpLog binaries).
	jq -en --slurpfile prev "$manifest_path" --slurpfile exp "$expected_manifest" '
		($prev[0]) as $p | ($exp[0]) as $e |
		($p.working_tree_diff_sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") and
		($p.target == $e.target) and
		($p.arm == $e.arm) and
		($p.repeat_index == $e.repeat_index) and
		($p.wall_sec == $e.wall_sec) and
		($p.sample_interval_sec == $e.sample_interval_sec) and
		($p.timeseries_mode == $e.timeseries_mode) and
		($p.random_seed == $e.random_seed) and
		($p.afl_timeout_ms == $e.afl_timeout_ms) and
		($p.target_source_commit == $e.target_source_commit) and
		($p.seed_corpus_sha256 == $e.seed_corpus_sha256) and
		($p.binaries.afl_sha256 == $e.binaries.afl_sha256) and
		($p.binaries.afl_artifact_sha256 == $e.binaries.afl_artifact_sha256) and
		($p.binaries.cmplog_sha256 == $e.binaries.cmplog_sha256) and
		($p.binaries.cmplog_artifact_sha256 == $e.binaries.cmplog_artifact_sha256) and
		($p.binaries.mutator_sha256 == $e.binaries.mutator_sha256)
	' >/dev/null 2>&1
}

experiment_locked_binary_digest() {
	local binary="$1"
	local target="$2"
	[ -f "$binary" ] || return 1

	if [ "$target" = "bind9" ]; then
		local artifact_root="${binary%/bin/named/.libs/named}"
		[ "$artifact_root" != "$binary" ] || return 1
		(
			cd "$artifact_root"
			find . -type f \
				\( -name 'named' -o -name '*.so' -o -name '*.so.*' \) \
				-print0 |
				LC_ALL=C sort -z |
				xargs -0 sha256sum |
				sha256sum |
				awk '{print $1}'
		)
	else
		sha256sum "$binary" | awk '{print $1}'
	fi
}
