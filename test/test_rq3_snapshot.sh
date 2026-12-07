#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-rq3-snapshot.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

SOURCE_TSV="$WORKDIR/resolver_variant_summary.tsv"
OUT_DIR="$WORKDIR/out"

cat >"$SOURCE_TSV" <<'EOF'
matrix_name	matrix_root	resolver_pair	secondary_resolver	producer_profile	input_model	variant_name	run_count	variance_status	mutator	cache-delta	triage	symcc	aggregation_key	baseline_compare_key	runtime_env_json	total_samples_mean	total_samples_stddev	included_samples_mean	included_samples_stddev	excluded_samples_mean	excluded_samples_stddev	unknown_samples_mean	unknown_samples_stddev	needs_review_count_mean	needs_review_count_stddev	cluster_count_mean	cluster_count_stddev	repro_rate_mean	repro_rate_stddev	oracle_audit_candidate_count_mean	oracle_audit_candidate_count_stddev	semantic_diff_count_mean	semantic_diff_count_stddev
poison	/tmp/x	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	full_stack	2	ok	on	on	on	on	a	b	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
poison	/tmp/x	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	afl_only	2	ok	on	on	on	off	a	b	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
poison	/tmp/x	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	no_mutator	2	ok	off	on	on	on	a	b	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
poison	/tmp/x	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	no_cache_delta	2	ok	on	off	on	on	a	b	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
poison	/tmp/x	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	custom_variant	2	ok	on	on	on	on	a	b	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
EOF

"$DNSLABCTL_BIN" rq3-snapshot \
  --resolver-variant-summary-tsv "$SOURCE_TSV" \
  --output-dir "$OUT_DIR" >/dev/null

test -f "$OUT_DIR/rq3_hybrid_snapshot.tsv"
test -f "$OUT_DIR/rq3_hybrid_snapshot.json"

row_count="$(awk 'END {print NR - 1}' "$OUT_DIR/rq3_hybrid_snapshot.tsv")"
[ "$row_count" -eq 3 ] || { printf 'ASSERT FAIL: row_count=%s != 3\n' "$row_count" >&2; exit 1; }
jq -e '
  .row_count == 3 and
  ([.rows[] | .variant_name] == ["full_stack","afl_only","no_mutator"]) and
  ([.rows[] | (.total_samples_mean == "1.000000" and .total_samples_sample_stddev == "NA" and .total_samples_ci95_lower == "NA" and .total_samples_ci95_upper == "NA")] | all)
' "$OUT_DIR/rq3_hybrid_snapshot.json" >/dev/null || {
	printf 'ASSERT FAIL: rq3_hybrid_snapshot.json 校验失败\n' >&2
	cat "$OUT_DIR/rq3_hybrid_snapshot.json" >&2
	exit 1
}

awk -F'\t' '
  BEGIN {OFS="\t"}
  NR==1 {
    for(i=1;i<=NF;i++) c[$i]=i
    print $0, "total_samples_ci95_lower", "total_samples_ci95_upper", "total_samples_sample_stddev"
    next
  }
  {
    $c["run_count"]="1"
    $c["variance_status"]="insufficient_runs"
    print $0, "0.000000", "0.000000", "0.000000"
  }
' "$SOURCE_TSV" >"$WORKDIR/legacy.tsv"
cp "$WORKDIR/legacy.tsv" "$WORKDIR/legacy.original.tsv"
"$DNSLABCTL_BIN" rq3-snapshot \
  --resolver-variant-summary-tsv "$WORKDIR/legacy.tsv" \
  --output-dir "$WORKDIR/legacy-out" >/dev/null
cmp "$WORKDIR/legacy.tsv" "$WORKDIR/legacy.original.tsv"
jq -e '
  .row_count == 3 and
  ([.rows[] | (.total_samples_mean == "NA" and .total_samples_sample_stddev == "NA" and .total_samples_ci95_lower == "NA" and .total_samples_ci95_upper == "NA")] | all)
' "$WORKDIR/legacy-out/rq3_hybrid_snapshot.json" >/dev/null || {
	printf 'ASSERT FAIL: legacy rq3_hybrid_snapshot.json 校验失败\n' >&2
	cat "$WORKDIR/legacy-out/rq3_hybrid_snapshot.json" >&2
	exit 1
}

printf 'PASS: rq3 snapshot smoke test passed\n'
