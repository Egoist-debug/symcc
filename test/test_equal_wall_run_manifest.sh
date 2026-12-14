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

printf 'PASS: canonical run fingerprints and producer-profile switches\n'
