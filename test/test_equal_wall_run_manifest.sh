#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT_DIR/build/linux/x86_64/release"
TMP_ROOT="$(mktemp -d "$ROOT_DIR/build/linux/x86_64/release/run-manifest-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

BIN_DIR="$TMP_ROOT/bin"
SEED_DIR="$TMP_ROOT/seeds"
mkdir -p "$BIN_DIR" "$SEED_DIR"
printf 'afl binary\n' >"$BIN_DIR/afl"
printf 'cmplog binary\n' >"$BIN_DIR/cmplog"
printf 'symcc binary\n' >"$BIN_DIR/symcc"
printf 'seed\n' >"$SEED_DIR/seed"
chmod +x "$BIN_DIR/afl" "$BIN_DIR/cmplog" "$BIN_DIR/symcc"

relative_tmp="${TMP_ROOT#"$ROOT_DIR"/}"
relative_seed="${SEED_DIR#"$ROOT_DIR"/}"
LOCK_FILE="$TMP_ROOT/benchmarks.lock.json"
jq -n \
	--arg seed_dir "$relative_seed" \
	--arg afl "$relative_tmp/bin/afl" \
	--arg cmplog "$relative_tmp/bin/cmplog" \
	--arg symcc "$relative_tmp/bin/symcc" \
	'{
		targets: {
			"libpcap": {
				commit_sha: "test-commit",
				seed_dir: $seed_dir,
				selective_config: {symcc_symbolic_ranges:"40:"},
				build_recipes: {
					afl: {binary_relpath:$afl, ld_library_paths_rel:[]},
					cmplog: {binary_relpath:$cmplog, ld_library_paths_rel:[]},
					symcc: {binary_relpath:$symcc, ld_library_paths_rel:[]}
				}
			}
		}
	}' >"$LOCK_FILE"

write_manifest() {
	local out="$1"
	LOCK_FILE="$LOCK_FILE" bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
		--target libpcap \
		--arm selective_symcc_afl \
		--wall-sec 180 \
		--repeat-index 2 \
		--seed 1539 \
		--solver-timeout-ms 500 \
		--cpu-set "$CPU_SET" \
		--manifest-only \
		--output-dir "$out"
}

source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
experiment_load_allowed_cpus "$$"
CPU_SET="$(experiment_cpu_pair 0)"
write_manifest "$TMP_ROOT/first"
write_manifest "$TMP_ROOT/second"
first_fingerprint="$(jq -r '.fingerprint' "$TMP_ROOT/first/run_manifest.json")"
second_fingerprint="$(jq -r '.fingerprint' "$TMP_ROOT/second/run_manifest.json")"
[ "$first_fingerprint" = "$second_fingerprint" ] || {
	printf 'ASSERT FAIL: identical run configuration produced different fingerprints\n' >&2
	exit 1
}
[ "$(jq -r '.cpu_set' "$TMP_ROOT/first/run_manifest.json")" = "$CPU_SET" ] || {
	printf 'ASSERT FAIL: CPU affinity is missing from the run manifest\n' >&2
	exit 1
}
[ "$(jq -r '.producer_switches.fast_afl_bitmap' "$TMP_ROOT/first/run_manifest.json")" = "1" ] || {
	printf 'ASSERT FAIL: optimized profile omitted fast bitmap switch\n' >&2
	exit 1
}

LOCK_FILE="$LOCK_FILE" bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm selective_symcc_afl \
	--wall-sec 180 \
	--repeat-index 2 \
	--seed 1539 \
	--solver-timeout-ms 500 \
	--producer-profile legacy \
	--manifest-only \
	--output-dir "$TMP_ROOT/legacy"
legacy_fingerprint="$(jq -r '.fingerprint' "$TMP_ROOT/legacy/run_manifest.json")"
[ "$legacy_fingerprint" != "$first_fingerprint" ] || {
	printf 'ASSERT FAIL: producer profile is missing from the run fingerprint\n' >&2
	exit 1
}
[ "$(jq -r '[.producer_switches[]] | all(. == 0)' "$TMP_ROOT/legacy/run_manifest.json")" = "true" ] || {
	printf 'ASSERT FAIL: legacy profile left optimized helper switches enabled\n' >&2
	exit 1
}

RUN_DIR="$TMP_ROOT/completed-run"
FINGERPRINT="$first_fingerprint"
mkdir -p "$RUN_DIR"
cp "$TMP_ROOT/first/run_manifest.json" "$RUN_DIR/run_manifest.json"
jq -n --arg fingerprint "$FINGERPRINT" \
	'{status:"ok",run_fingerprint:$fingerprint}' >"$RUN_DIR/run_result.json"
source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"
experiment_run_manifest_matches "$RUN_DIR" "$RUN_DIR/run_result.json" "$FINGERPRINT" || {
	printf 'ASSERT FAIL: complete matching run was rejected for reuse\n' >&2
	exit 1
}
! experiment_run_manifest_matches "$RUN_DIR" "$RUN_DIR/run_result.json" "different" || {
	printf 'ASSERT FAIL: run with a mismatching fingerprint was accepted for reuse\n' >&2
	exit 1
}
jq -n '{status:"ok"}' >"$RUN_DIR/run_result.json"
! experiment_run_manifest_matches "$RUN_DIR" "$RUN_DIR/run_result.json" "$FINGERPRINT" || {
	printf 'ASSERT FAIL: legacy run missing its result fingerprint was accepted\n' >&2
	exit 1
}

# Verify solver budget, SymCC wall timeout, nonlinear defense provenance, and combined arm manifest
LOCK_FILE="$LOCK_FILE" \
SYMCC_MAX_EXPR_MIX_SCORE=24 \
SYMCC_MAX_EXPR_DEPTH=64 \
SYMCC_SITE_TIMEOUT_LIMIT=2 \
SYMCC_MAX_CONSTRAINT_DEPS=32 \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm selective_symcc_afl_mutator \
	--wall-sec 180 \
	--repeat-index 1 \
	--seed 1438 \
	--solver-timeout-ms 500 \
	--max-total-solver-time-ms 8000 \
	--symcc-run-timeout-sec 20 \
	--cpu-set "$CPU_SET" \
	--manifest-only \
	--output-dir "$TMP_ROOT/combined_budget"

jq -e '
	.arm == "selective_symcc_afl_mutator" and
	.max_total_solver_time_ms == 8000 and
	.symcc_run_timeout_sec == 20 and
	.nonlinear_defense.max_expr_mix_score == 24 and
	.nonlinear_defense.max_expr_depth == 64 and
	.nonlinear_defense.site_timeout_limit == 2 and
	.nonlinear_defense.max_constraint_deps == 32 and
	(.binaries.helper_sha256 | length == 64) and
	(.binaries.mutator_sha256 | length == 64)
' "$TMP_ROOT/combined_budget/run_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: combined arm or solver budget manifest fields invalid\n' >&2
	exit 1
}

# Verify compatible manifest reuse across homogeneous CPU slots and non-runtime commits
COMPAT_DIR="$TMP_ROOT/compat-run"
mkdir -p "$COMPAT_DIR"
CLEAN_SHA="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
jq --arg clean "$CLEAN_SHA" \
	'.working_tree_diff_sha256 = $clean | .cpu_set = "2,3" | .source_revision = "0000000000000000000000000000000000000001" | .manifest_library_sha256 = "old-lib" | .campaign_controller_sha256 = "old-ctrl"' \
	"$TMP_ROOT/combined_budget/run_manifest.json" >"$COMPAT_DIR/run_manifest.json"
COMPAT_FP="$(jq -r '.fingerprint' "$COMPAT_DIR/run_manifest.json")"
jq -n --arg fp "$COMPAT_FP" '{status:"ok",run_fingerprint:$fp}' >"$COMPAT_DIR/run_result.json"
jq --arg clean "$CLEAN_SHA" '.working_tree_diff_sha256 = $clean | .cpu_set = "0,1"' \
	"$TMP_ROOT/combined_budget/run_manifest.json" >"$TMP_ROOT/compat_expected.json"

experiment_compatible_run_manifest_matches "$COMPAT_DIR" "$COMPAT_DIR/run_result.json" "$TMP_ROOT/compat_expected.json" || {
	printf 'ASSERT FAIL: compatible clean run differing only in cpu_set/source_revision was rejected\n' >&2
	exit 1
}
jq '.max_symcc_input_bytes = 9999' "$TMP_ROOT/compat_expected.json" >"$TMP_ROOT/compat_bad_cap.json"
! experiment_compatible_run_manifest_matches "$COMPAT_DIR" "$COMPAT_DIR/run_result.json" "$TMP_ROOT/compat_bad_cap.json" || {
	printf 'ASSERT FAIL: compatible reuse accepted mismatched max_symcc_input_bytes\n' >&2
	exit 1
}
jq '.binaries.symcc_sha256 = "tampered"' "$TMP_ROOT/compat_expected.json" >"$TMP_ROOT/compat_bad_bin.json"
! experiment_compatible_run_manifest_matches "$COMPAT_DIR" "$COMPAT_DIR/run_result.json" "$TMP_ROOT/compat_bad_bin.json" || {
	printf 'ASSERT FAIL: compatible reuse accepted mismatched binary sha256\n' >&2
	exit 1
}
jq '.working_tree_diff_sha256 = "dirty"' "$COMPAT_DIR/run_manifest.json" >"$COMPAT_DIR/run_manifest.dirty.json"
mv "$COMPAT_DIR/run_manifest.dirty.json" "$COMPAT_DIR/run_manifest.json"
! experiment_compatible_run_manifest_matches "$COMPAT_DIR" "$COMPAT_DIR/run_result.json" "$TMP_ROOT/compat_expected.json" || {
	printf 'ASSERT FAIL: compatible reuse accepted dirty prior working tree\n' >&2
	exit 1
}

printf 'PASS: canonical run fingerprints, solver budgets, combined arm provenance, compatible reuse, and producer-profile switches\n'
