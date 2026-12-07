#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-resolver-capability-report.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

REPLAY_DIR="$WORKDIR/replay"
BATCH_DIR="$WORKDIR/batch"
OUT_DIR="$WORKDIR/out"
mkdir -p "$REPLAY_DIR" "$BATCH_DIR/_resolver_summary"

cat >"$REPLAY_DIR/matrix.tsv" <<'EOF'
resolver	capability	status	started_at	finished_at	script
unbound	replay_real	pass	2026-05-14T07:03:00Z	2026-05-14T07:03:01Z	test_unbound.sh
smartdns	build_real	pass	2026-05-14T07:03:02Z	2026-05-14T07:03:04Z	test_smartdns_build.sh
smartdns	replay_real	pass	2026-05-14T07:03:04Z	2026-05-14T07:03:07Z	test_smartdns_replay.sh
EOF

cat >"$BATCH_DIR/matrix_run_status.tsv" <<'EOF'
resolver	status	work_root	matrix_file
unbound	pass	/tmp/unbound	cfg-unbound.json
smartdns	pass	/tmp/smartdns	cfg-smartdns.json
EOF

cat >"$BATCH_DIR/_resolver_summary/resolver_full_stack.tsv" <<'EOF'
matrix_name	matrix_root	resolver_pair	secondary_resolver	producer_profile	input_model	variant_name	run_count	variance_status	mutator	cache-delta	triage	symcc	aggregation_key	baseline_compare_key	runtime_env_json	total_samples_mean	total_samples_stddev	included_samples_mean	included_samples_stddev	excluded_samples_mean	excluded_samples_stddev	unknown_samples_mean	unknown_samples_stddev	needs_review_count_mean	needs_review_count_stddev	cluster_count_mean	cluster_count_stddev	repro_rate_mean	repro_rate_stddev	oracle_audit_candidate_count_mean	oracle_audit_candidate_count_stddev	semantic_diff_count_mean	semantic_diff_count_stddev
poison_stateful_longbudget	/tmp/unbound	bind9_vs_unbound	unbound	poison-stateful	DST1 transcript	full_stack	2	ok	on	on	on	on	agg1	base1	{}	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000
poison_stateful_smartdns_longbudget	/tmp/smartdns	bind9_vs_smartdns	smartdns	poison-stateful	DST1 transcript	full_stack	2	ok	on	on	on	on	agg2	base2	{"DNS_DIFF_SECONDARY_RESOLVER":"smartdns"}	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	1.000000	0.000000	1.000000	0.000000	1.000000	0.000000	0.000000	0.000000	0.000000	0.000000	0.000000	0.000000
EOF

mkdir -p "$BATCH_DIR/unbound/matrix_runs/full_stack/run-01/campaign_reports/report-01"
jq -n '{semantic_counts:{oracle_and_cache_diff:1}}' >"$BATCH_DIR/unbound/matrix_runs/full_stack/run-01/campaign_reports/report-01/summary.json"
mkdir -p "$BATCH_DIR/smartdns/matrix_runs/full_stack/run-01/campaign_reports/report-01"
jq -n '{semantic_counts:{runtime_or_parse_failure:1}}' >"$BATCH_DIR/smartdns/matrix_runs/full_stack/run-01/campaign_reports/report-01/summary.json"

"$DNSLABCTL_BIN" resolver-capability-report \
	--replay-matrix-dir "$REPLAY_DIR" \
	--matrix-batch-dir "$BATCH_DIR" \
	--output-dir "$OUT_DIR" >/dev/null

SUMMARY_TSV="$OUT_DIR/resolver_capability_summary.tsv"
SUMMARY_JSON="$OUT_DIR/resolver_capability_summary.json"
for p in \
	"$SUMMARY_TSV" \
	"$SUMMARY_JSON" \
	"$OUT_DIR/resolver_adapter_cost.tsv" \
	"$OUT_DIR/resolver_build_replay_matrix.tsv" \
	"$OUT_DIR/resolver_semantic_distribution.tsv"
do
	[ -f "$p" ] || { printf 'ASSERT FAIL: 缺少文件 %s\n' "$p" >&2; exit 1; }
done

grep -Fq $'unbound\tbind9_vs_unbound\tnative_orchestrator\thigh\tobservable\tpass\t' "$SUMMARY_TSV" || {
	printf 'ASSERT FAIL: summary.tsv 缺少 unbound 行\n' >&2
	cat "$SUMMARY_TSV" >&2
	exit 1
}
grep -Fq $'smartdns\tbind9_vs_smartdns\tnative_cpp_harness\tlow\tobservable\tpass\tpass\t2.000000\tpass\t3.000000' "$SUMMARY_TSV" || {
	printf 'ASSERT FAIL: summary.tsv 缺少 smartdns native_cpp_harness 或 build/replay duration\n' >&2
	cat "$SUMMARY_TSV" >&2
	exit 1
}
grep -Fq 'oracle_and_cache_diff' "$SUMMARY_TSV" || {
	printf 'ASSERT FAIL: summary.tsv 缺少 semantic_counts 快照\n' >&2
	exit 1
}

jq -e '
  .record_count == 2 and
  (.outputs | has("resolver_adapter_cost_tsv") and has("resolver_build_replay_matrix_tsv") and has("resolver_semantic_distribution_tsv"))
' "$SUMMARY_JSON" >/dev/null || {
	printf 'ASSERT FAIL: summary.json 校验失败\n' >&2
	cat "$SUMMARY_JSON" >&2
	exit 1
}

printf 'PASS: resolver capability report smoke test passed\n'
