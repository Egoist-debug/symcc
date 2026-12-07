#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-resolver-matrix-aggregate.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

write_matrix_root() {
	local base="$1"
	local matrix_name="$2"
	local resolver_pair="$3"
	local runtime_env_json="$4"
	local total="$5"
	local cluster="$6"
	local summary_dir="$base/_summary"
	mkdir -p "$summary_dir"

	jq -n --arg mn "$matrix_name" --arg rp "$resolver_pair" --argjson env "$runtime_env_json" '{
	  matrix_name: $mn,
	  resolver_pair: $rp,
	  producer_profile: "poison-stateful",
	  input_model: "DST1 transcript",
	  runtime_env: $env
	}' >"$summary_dir/matrix_manifest.json"

	cat >"$summary_dir/variant_summary.tsv" <<EOF
variant_name	run_count	variance_status	mutator	cache-delta	triage	symcc	aggregation_key	baseline_compare_key	total_samples_mean	total_samples_stddev	cluster_count_mean	cluster_count_stddev
full_stack	5	ok	on	on	on	on	agg-a	base-a	$total	1.000000	$cluster	0.500000
afl_only	5	ok	on	on	on	off	agg-b	base-a	80.000000	2.000000	15.000000	0.700000
EOF
}

MATRIX_A="$WORKDIR/unbound"
MATRIX_B="$WORKDIR/knot"
OUT_DIR="$WORKDIR/out"

write_matrix_root "$MATRIX_A" "poison_stateful_unbound_longbudget" "bind9_vs_unbound" '{}' "100.000000" "20.000000"
write_matrix_root "$MATRIX_B" "poison_stateful_knot_longbudget" "bind9_vs_knot-resolver" '{"DNS_DIFF_SECONDARY_RESOLVER":"knot-resolver"}' "96.000000" "18.000000"

"$DNSLABCTL_BIN" resolver-matrix-aggregate \
	--matrix-root "$MATRIX_A" \
	--matrix-root "$MATRIX_B" \
	--output-dir "$OUT_DIR" >/dev/null

VARIANT_SUMMARY="$OUT_DIR/resolver_variant_summary.tsv"
FULL_STACK="$OUT_DIR/resolver_full_stack.tsv"
MANIFEST="$OUT_DIR/resolver_matrix_manifest.json"
for p in "$VARIANT_SUMMARY" "$FULL_STACK" "$MANIFEST"; do
	[ -f "$p" ] || { printf 'ASSERT FAIL: 缺少输出文件 %s\n' "$p" >&2; exit 1; }
done

tail -n +2 "$VARIANT_SUMMARY" | grep -Fq $'bind9_vs_unbound\tunbound' || {
	printf 'ASSERT FAIL: resolver_variant_summary.tsv 缺少 unbound 行\n' >&2
	exit 1
}
tail -n +2 "$VARIANT_SUMMARY" | grep -Fq $'bind9_vs_knot-resolver\tknot-resolver' || {
	printf 'ASSERT FAIL: resolver_variant_summary.tsv 缺少 knot-resolver 行\n' >&2
	exit 1
}
[ "$(wc -l <"$FULL_STACK")" -eq 3 ] || {
	printf 'ASSERT FAIL: resolver_full_stack.tsv 行数非法: %s\n' "$(wc -l <"$FULL_STACK")" >&2
	exit 1
}
if tail -n +2 "$FULL_STACK" | grep -Fq $'\tafl_only\t'; then
	printf 'ASSERT FAIL: resolver_full_stack.tsv 不应包含 afl_only\n' >&2
	exit 1
fi
jq -e '.record_count == 4' "$MANIFEST" >/dev/null || {
	printf 'ASSERT FAIL: record_count != 4\n' >&2
	exit 1
}

printf 'PASS: resolver matrix aggregate smoke test passed\n'
