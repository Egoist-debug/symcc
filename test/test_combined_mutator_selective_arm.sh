#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/combined-mutator-arm-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

OUT_DIR="$TMP_ROOT/run_bind9_combined"
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target bind9 \
	--arm selective_symcc_afl_mutator \
	--wall-sec 30 \
	--repeat-index 1 \
	--sample-interval-sec 0 \
	--port-base 56700 \
	--seed 1438 \
	--solver-timeout-ms 500 \
	--max-total-solver-time-ms 8000 \
	--symcc-run-timeout-sec 20 \
	--output-dir "$OUT_DIR"

jq -e '
	.arm == "selective_symcc_afl_mutator" and
	.max_total_solver_time_ms == 8000 and
	.symcc_run_timeout_sec == 20 and
	(.binaries.helper_sha256 | length == 64) and
	(.binaries.mutator_sha256 | length == 64)
' "$OUT_DIR/run_manifest.json" >/dev/null

if grep -qi 'libafl_dst1_mutator' "$OUT_DIR/helper.log"; then
	printf 'ASSERT FAIL: mutator library leaked into symcc_fuzzing_helper log\n' >&2
	exit 1
fi
grep -qi 'custom mutator' "$OUT_DIR/master.log" || {
	printf 'ASSERT FAIL: AFL master did not load custom mutator library\n' >&2
	exit 1
}

jq -e '
	.status == "ok" and
	.arm == "selective_symcc_afl_mutator" and
	.metrics.stable_unique_edges > 0 and
	.metrics.execs_done > 0
' "$OUT_DIR/run_result.json" >/dev/null

MANIFEST="$TMP_ROOT/manifest.json"
jq -n --slurpfile r "$OUT_DIR/run_result.json" '{
	campaign_name: "smoke_combined",
	wall_budget_sec: 30,
	cores_per_arm: 2,
	baseline_arm: "afl_pp",
	runs: $r
}' >"$MANIFEST"
"$RELEASE_DIR/dnslabctl" equal-wall-aggregate --input "$MANIFEST" --output-dir "$TMP_ROOT/agg" >/dev/null
[ -s "$TMP_ROOT/agg/summary.json" ] && [ -s "$TMP_ROOT/agg/summary.tsv" ]

printf 'PASS: live selective_symcc_afl_mutator smoke test (isolated helper, custom mutator master, manifest & aggregation) verified\n'
