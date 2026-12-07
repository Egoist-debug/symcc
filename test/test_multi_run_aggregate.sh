#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-multi-run-aggregate.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

assert_file_exists() {
	local path="$1"
	if [ ! -f "$path" ]; then
		printf 'ASSERT FAIL: 缺少文件 %s\n' "$path" >&2
		exit 1
	fi
}

assert_file_contains() {
	local path="$1"
	local expected="$2"
	if ! grep -Fq -- "$expected" "$path"; then
		printf 'ASSERT FAIL: 期望 %s 包含: %s\n' "$path" "$expected" >&2
		cat "$path" >&2
		exit 1
	fi
}

run_cli() {
	env ROOT_DIR="$ROOT_DIR" "$DNSLABCTL_BIN" "$@"
}

get_latest_aggregate_dir() {
	local base="$1"
	local latest
	[ -d "$base" ] || { printf 'ASSERT FAIL: 聚合目录不存在 %s\n' "$base" >&2; exit 1; }
	latest="$(find "$base" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
	[ -n "$latest" ] || { printf 'ASSERT FAIL: %s 下为空\n' "$base" >&2; exit 1; }
	printf '%s\n' "$latest"
}

write_summary() {
	local run_dir="$1"
	local payload_json="$2"
	mkdir -p "$run_dir"
	printf '%s\n' "$payload_json" | jq '.' >"$run_dir/summary.json"
}

assert_summary_status() {
	local summary_path="$1"
	local expected_run_count="$2"
	local expected_status="$3"
	jq -e --argjson rc "$expected_run_count" --arg st "$expected_status" '
	  .run_count == $rc and
	  .variance_status == $st and
	  .aggregate_metrics == ["total_samples","included_samples","excluded_samples","unknown_samples","needs_review_count","cluster_count","repro_rate","oracle_audit_candidate_count","semantic_diff_count"]
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: summary status 校验失败 (%s)\n' "$summary_path" >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_variance_ok_payload() {
	jq -e '
	  .statistics == {confidence_level:0.95,confidence_interval_method:"student_t_df_le_30_normal_asymptotic",sample_stddev_denominator:"n-1",legacy_stddev_semantics:"population"} and
	  (.aggregates | keys | sort) == ["cluster_count","excluded_samples","included_samples","needs_review_count","oracle_audit_candidate_count","repro_rate","semantic_diff_count","total_samples","unknown_samples"] and
	  ((.aggregates.total_samples.mean - 15.0) | fabs < 1e-9) and
	  ((.aggregates.total_samples.min - 10.0) | fabs < 1e-9) and
	  ((.aggregates.total_samples.max - 20.0) | fabs < 1e-9) and
	  ((.aggregates.total_samples.stddev - 5.0) | fabs < 1e-9) and
	  ((.aggregates.total_samples.sample_stddev - (50 | sqrt)) | fabs < 1e-9) and
	  ((.aggregates.total_samples.standard_error - 5.0) | fabs < 1e-9) and
	  ((.aggregates.total_samples.ci95_lower - (-48.53)) | fabs < 1e-9) and
	  ((.aggregates.total_samples.ci95_upper - 78.53) | fabs < 1e-9) and
	  ((.aggregates.repro_rate.mean - 0.5) | fabs < 1e-9) and
	  ((.aggregates.repro_rate.stddev - 0.3) | fabs < 1e-9)
	' "$1" >/dev/null || {
		printf 'ASSERT FAIL: variance_ok payload 校验失败\n' >&2
		cat "$1" >&2
		exit 1
	}
}

COMMON_KEY='{"resolver_pair":"bind9_vs_unbound","producer_profile":"poison-stateful","input_model":"DST1 transcript","source_queue_dir":"/tmp/follow/queue","budget_sec":5,"seed_timeout_sec":1,"variant_name":"control","ablation_status":{"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"},"contract_version":1}'
BASELINE_KEY='{"resolver_pair":"bind9_vs_unbound","producer_profile":"poison-stateful","input_model":"DST1 transcript","source_queue_dir":"/tmp/follow/queue","budget_sec":5,"seed_timeout_sec":1,"repeat_count":3,"contract_version":1}'
ALT_KEY='{"resolver_pair":"bind9_vs_unbound","producer_profile":"poison-stateful","input_model":"DST1 transcript","source_queue_dir":"/tmp/follow/queue","budget_sec":30,"seed_timeout_sec":1,"variant_name":"control","ablation_status":{"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"},"contract_version":1}'

MIX_ROOT="$WORKDIR/mixed/campaign_reports"
mkdir -p "$MIX_ROOT"
write_summary "$MIX_ROOT/run-a" "{\"total_samples\":10,\"needs_review_count\":1,\"cluster_count\":2,\"repro_rate\":0.2,\"oracle_audit_candidate_count\":4,\"semantic_diff_count\":3,\"semantic_counts\":{\"no_diff\":7,\"cache_diff_interesting\":3},\"metric_denominators\":{\"analysis_state\":{\"included\":8,\"excluded\":1,\"unknown\":1}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"
write_summary "$MIX_ROOT/run-b" "{\"total_samples\":20,\"needs_review_count\":3,\"cluster_count\":5,\"repro_rate\":0.8,\"oracle_audit_candidate_count\":6,\"semantic_diff_count\":10,\"semantic_counts\":{\"no_diff\":10,\"cache_diff_interesting\":10},\"metric_denominators\":{\"analysis_state\":{\"included\":15,\"excluded\":3,\"unknown\":2}},\"comparability\":{\"status\":\"non_comparable\",\"reason\":\"aggregation_key_conflict\",\"aggregation_key\":$ALT_KEY,\"baseline_compare_key\":$BASELINE_KEY,\"aggregation_key_conflict_fields\":[\"budget_sec\"]}}"

MIX_STDERR="$WORKDIR/mixed.stderr"
if run_cli campaign-aggregate --reports-root "$MIX_ROOT" --output-dir "$WORKDIR/mixed/out" >/dev/null 2>"$MIX_STDERR"; then
	printf 'ASSERT FAIL: mixed aggregation_key 场景应返回非零\n' >&2
	exit 1
fi
assert_file_contains "$MIX_STDERR" "comparability.aggregation_key"

MIX_LATEST="$(get_latest_aggregate_dir "$WORKDIR/mixed/out/campaign_aggregates")"
assert_file_exists "$MIX_LATEST/summary.json"
assert_file_exists "$MIX_LATEST/run_matrix.tsv"
assert_file_exists "$MIX_LATEST/variance.tsv"
assert_file_exists "$MIX_LATEST/comparability.tsv"
assert_summary_status "$MIX_LATEST/summary.json" 2 "incompatible_aggregation_key"
assert_file_contains "$MIX_LATEST/comparability.tsv" "run-a"
assert_file_contains "$MIX_LATEST/comparability.tsv" "run-b"
assert_file_contains "$MIX_LATEST/comparability.tsv" "budget_sec"
assert_file_contains "$MIX_LATEST/variance.tsv" $'__status__\tincompatible_aggregation_key'

MISSING_ROOT="$WORKDIR/missing/campaign_reports"
mkdir -p "$MISSING_ROOT"
write_summary "$MISSING_ROOT/run-a" "{\"total_samples\":9,\"needs_review_count\":1,\"cluster_count\":2,\"repro_rate\":0.1,\"oracle_audit_candidate_count\":2,\"semantic_diff_count\":1,\"semantic_counts\":{\"no_diff\":8,\"cache_diff_interesting\":1},\"metric_denominators\":{\"analysis_state\":{\"included\":7,\"excluded\":1,\"unknown\":1}}}"
write_summary "$MISSING_ROOT/run-b" "{\"total_samples\":11,\"needs_review_count\":2,\"cluster_count\":3,\"repro_rate\":0.2,\"oracle_audit_candidate_count\":3,\"semantic_diff_count\":2,\"semantic_counts\":{\"no_diff\":9,\"cache_diff_interesting\":2},\"metric_denominators\":{\"analysis_state\":{\"included\":9,\"excluded\":1,\"unknown\":1}}}"

MISSING_STDERR="$WORKDIR/missing.stderr"
if run_cli campaign-aggregate --reports-root "$MISSING_ROOT" --output-dir "$WORKDIR/missing/out" >/dev/null 2>"$MISSING_STDERR"; then
	printf 'ASSERT FAIL: 缺失 comparability 元数据场景应返回非零\n' >&2
	exit 1
fi
assert_file_contains "$MISSING_STDERR" "缺失 comparability 元数据"

MISSING_LATEST="$(get_latest_aggregate_dir "$WORKDIR/missing/out/campaign_aggregates")"
assert_summary_status "$MISSING_LATEST/summary.json" 2 "missing_comparability_metadata"
assert_file_contains "$MISSING_LATEST/comparability.tsv" "<null>"
assert_file_contains "$MISSING_LATEST/variance.tsv" $'__status__\tmissing_comparability_metadata'

DRIFT_ROOT="$WORKDIR/drift/campaign_reports"
mkdir -p "$DRIFT_ROOT"
write_summary "$DRIFT_ROOT/run-a" "{\"total_samples\":12,\"needs_review_count\":2,\"cluster_count\":3,\"repro_rate\":0.4,\"oracle_audit_candidate_count\":5,\"semantic_counts\":{\"no_diff\":11,\"cache_diff_interesting\":1},\"metric_denominators\":{\"analysis_state\":{\"included\":9,\"excluded\":2,\"unknown\":1}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"
write_summary "$DRIFT_ROOT/run-b" "{\"total_samples\":13,\"needs_review_count\":2,\"cluster_count\":4,\"repro_rate\":0.5,\"semantic_diff_count\":1,\"semantic_counts\":{\"no_diff\":12,\"cache_diff_interesting\":1},\"metric_denominators\":{\"analysis_state\":{\"included\":10,\"excluded\":2,\"unknown\":1}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"

DRIFT_STDERR="$WORKDIR/drift.stderr"
if run_cli campaign-aggregate --reports-root "$DRIFT_ROOT" --output-dir "$WORKDIR/drift/out" >/dev/null 2>"$DRIFT_STDERR"; then
	printf 'ASSERT FAIL: 缺失 canonical 指标字段场景应返回非零\n' >&2
	exit 1
fi
assert_file_contains "$DRIFT_STDERR" "缺失 canonical 指标字段"

DRIFT_LATEST="$(get_latest_aggregate_dir "$WORKDIR/drift/out/campaign_aggregates")"
assert_summary_status "$DRIFT_LATEST/summary.json" 2 "missing_canonical_metrics"
assert_file_contains "$DRIFT_LATEST/run_matrix.tsv" $'\tNA'
assert_file_contains "$DRIFT_LATEST/variance.tsv" $'__status__\tmissing_canonical_metrics'

OK_ROOT="$WORKDIR/ok/campaign_reports"
mkdir -p "$OK_ROOT"
write_summary "$OK_ROOT/run-1" "{\"total_samples\":10,\"needs_review_count\":1,\"cluster_count\":2,\"repro_rate\":0.2,\"oracle_audit_candidate_count\":4,\"semantic_diff_count\":3,\"semantic_counts\":{\"no_diff\":7,\"cache_diff_interesting\":3},\"metric_denominators\":{\"analysis_state\":{\"included\":8,\"excluded\":1,\"unknown\":1}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"
write_summary "$OK_ROOT/run-2" "{\"total_samples\":20,\"needs_review_count\":3,\"cluster_count\":5,\"repro_rate\":0.8,\"oracle_audit_candidate_count\":6,\"semantic_diff_count\":10,\"semantic_counts\":{\"no_diff\":10,\"cache_diff_interesting\":10},\"metric_denominators\":{\"analysis_state\":{\"included\":15,\"excluded\":3,\"unknown\":2}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"

run_cli campaign-aggregate --reports-root "$OK_ROOT" --output-dir "$WORKDIR/ok/out" >/dev/null
OK_LATEST="$(get_latest_aggregate_dir "$WORKDIR/ok/out/campaign_aggregates")"
assert_summary_status "$OK_LATEST/summary.json" 2 "ok"
assert_variance_ok_payload "$OK_LATEST/summary.json"
assert_file_contains "$OK_LATEST/run_matrix.tsv" $'run_id\tsummary_path\ttotal_samples'
assert_file_contains "$OK_LATEST/variance.tsv" $'metric\tcount\tmean\tmin\tmax\tstddev\tsample_stddev\tstandard_error\tci95_lower\tci95_upper'

ONE_ROOT="$WORKDIR/one/campaign_reports"
mkdir -p "$ONE_ROOT"
write_summary "$ONE_ROOT/run-only" "{\"total_samples\":12,\"needs_review_count\":2,\"cluster_count\":3,\"repro_rate\":0.4,\"oracle_audit_candidate_count\":5,\"semantic_diff_count\":1,\"semantic_counts\":{\"no_diff\":11,\"cache_diff_interesting\":1},\"metric_denominators\":{\"analysis_state\":{\"included\":9,\"excluded\":2,\"unknown\":1}},\"comparability\":{\"status\":\"comparable\",\"reason\":\"ok\",\"aggregation_key\":$COMMON_KEY,\"baseline_compare_key\":$BASELINE_KEY}}"

run_cli campaign-aggregate --reports-root "$ONE_ROOT" --output-dir "$WORKDIR/one/out" >/dev/null
ONE_LATEST="$(get_latest_aggregate_dir "$WORKDIR/one/out/campaign_aggregates")"
assert_summary_status "$ONE_LATEST/summary.json" 1 "insufficient_runs"
assert_file_contains "$ONE_LATEST/variance.tsv" $'__status__\tinsufficient_runs'

UNKNOWN_ROOT="$WORKDIR/unknown/campaign_reports"
mkdir -p "$(dirname "$UNKNOWN_ROOT")"
cp -R "$OK_ROOT" "$UNKNOWN_ROOT"
jq 'del(.repro_rate) | .cluster_count = -1 | del(.metric_denominators.analysis_state.unknown)' \
	"$UNKNOWN_ROOT/run-1/summary.json" >"$UNKNOWN_ROOT/run-1/summary.json.tmp"
mv "$UNKNOWN_ROOT/run-1/summary.json.tmp" "$UNKNOWN_ROOT/run-1/summary.json"

set +e
run_cli campaign-aggregate --reports-root "$UNKNOWN_ROOT" --output-dir "$WORKDIR/unknown/out" \
	>/dev/null 2>"$WORKDIR/unknown.stderr"
status=$?
set -e
test "$status" -eq 2
UNKNOWN_LATEST="$(get_latest_aggregate_dir "$WORKDIR/unknown/out/campaign_aggregates")"
jq -e '
  .variance_status == "missing_metrics" and
  .aggregates == {} and
  (.missing_metrics["run-1"] | sort) == ["cluster_count","repro_rate","unknown_samples"]
' "$UNKNOWN_LATEST/summary.json" >/dev/null
awk -F'\t' '
  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
  NR==2 {if($c["repro_rate"]!="NA" || $c["cluster_count"]!="NA" || $c["unknown_samples"]!="NA") exit 1}
  NR==3 {if($c["repro_rate"]!="0.800000") exit 1}
' "$UNKNOWN_LATEST/run_matrix.tsv"

printf 'PASS: multi-run aggregate regression test passed\n'
