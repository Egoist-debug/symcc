#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-real-campaign-matrix.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

OUT_DIR="$(
	env \
		RESULT_ROOT_BASE="$WORKDIR/out" \
		BUDGET_SEC="${BUDGET_SEC:-1}" \
		REPEAT_COUNT="${REPEAT_COUNT:-1}" \
		QUEUE_LIMIT="${QUEUE_LIMIT:-1}" \
		"$ROOT_DIR/scripts/run_real_campaign_matrix_multi_resolver.sh"
)"

[ -f "$OUT_DIR/matrix_run_status.tsv" ] || {
	printf 'ASSERT FAIL: 缺少 matrix_run_status.tsv\n' >&2
	exit 1
}
[ -f "$OUT_DIR/_resolver_summary/resolver_full_stack.tsv" ] || {
	printf 'ASSERT FAIL: 缺少 resolver_full_stack.tsv\n' >&2
	exit 1
}
[ -f "$OUT_DIR/_resolver_summary/resolver_variant_summary.tsv" ] || {
	printf 'ASSERT FAIL: 缺少 resolver_variant_summary.tsv\n' >&2
	exit 1
}

awk -F'\t' 'NR>1 {n++} END { if (n != 5) { printf "ASSERT FAIL: resolver 状态数应为 5，实际 %d\n", n+0 > "/dev/stderr"; exit 1 } }' "$OUT_DIR/matrix_run_status.tsv"
awk -F'\t' 'NR>1 {n++} END { if (n < 1) { printf "ASSERT FAIL: resolver full_stack 汇总至少应有 1 条成功记录\n" > "/dev/stderr"; exit 1 } }' "$OUT_DIR/_resolver_summary/resolver_full_stack.tsv"

printf 'PASS: real multi-resolver campaign matrix generated at %s\n' "$OUT_DIR"
