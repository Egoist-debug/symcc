#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-campaign-report.XXXXXX")"
EMPTY_ROOT="$WORKDIR/empty-follow"
NONEMPTY_ROOT="$WORKDIR/nonempty-follow"
FAIL_ROOT="$WORKDIR/fail-follow"
BAD_TRUTH_ROOT="$WORKDIR/bad-truth-follow"
MISSING_TRIAGE_ROOT="$WORKDIR/missing-triage-follow"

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

assert_file_not_contains() {
	local path="$1"
	local unexpected="$2"
	if grep -Fq -- "$unexpected" "$path"; then
		printf 'ASSERT FAIL: 不期望 %s 包含: %s\n' "$path" "$unexpected" >&2
		cat "$path" >&2
		exit 1
	fi
}

run_cli() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		ENABLE_DST1_MUTATOR=0 \
		ENABLE_CACHE_DELTA=1 \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC=1 \
		"$DNSLABCTL_BIN" "$@"
}

get_latest_report_dir() {
	local report_base="$1"
	local latest
	latest="$(find "$report_base" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
	[ -n "$latest" ] || {
		printf 'ASSERT FAIL: 期望 %s 下至少有 1 个报告目录\n' "$report_base" >&2
		exit 1
	}
	printf '%s\n' "$latest"
}

assert_summary_contract() {
	local summary_path="$1"
	jq -e \
		--argjson total "$2" \
		--argjson nr "$3" \
		--argjson cc "$4" \
		--argjson ms "$5" \
		--argjson rc "$6" \
		--argjson rr "$7" \
		--argjson oac "$8" \
		--argjson sdc "$9" '
		.total_samples == $total and
		.needs_review_count == $nr and
		.cluster_count == $cc and
		.manifest_size == $ms and
		.reproduced_count == $rc and
		((.repro_rate - $rr) | fabs < 1e-9) and
		.oracle_audit_candidate_count == $oac and
		.semantic_diff_count == $sdc and
		(.campaign_id | type == "string" and length > 0) and
		.ablation_status == {"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"}
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: summary contract 校验失败 (%s)\n' "$summary_path" >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_summary_metadata_contract() {
	local summary_path="$1"
	local scenario="$2"
	jq -e --arg sc "$scenario" '
		.contract_version == 1 and
		(.metric_denominators | type == "object") and
		(.comparability | type == "object") and
		(
		  if $sc == "empty" then
		    .metric_denominators == {"total_samples":0,"analysis_state":{"included":0,"excluded":0,"unknown":0},"comparable_samples":0,"non_comparable_samples":0} and
		    .semantic_counts == {} and
		    .run_id == null and
		    .comparability.status == "non_comparable" and
		    .comparability.reason == "no_samples" and
		    .comparability.aggregation_key == null and
		    .comparability.baseline_compare_key == null
		  else
		    .metric_denominators == {"total_samples":2,"analysis_state":{"included":2,"excluded":0,"unknown":0},"comparable_samples":2,"non_comparable_samples":0} and
		    .semantic_counts == {"cache_diff_interesting":1,"no_diff":1} and
		    .run_id == null and
		    .comparability.status == "comparable" and
		    .comparability.reason == "ok" and
		    .comparability.aggregation_key == {"resolver_pair":"bind9_vs_unbound","producer_profile":"poison-stateful","input_model":"DST1 transcript","source_queue_dir":"/tmp/follow/queue","budget_sec":5,"seed_timeout_sec":1,"variant_name":"control","ablation_status":{"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"},"contract_version":1} and
		    .comparability.baseline_compare_key == {"resolver_pair":"bind9_vs_unbound","producer_profile":"poison-stateful","input_model":"DST1 transcript","source_queue_dir":"/tmp/follow/queue","budget_sec":5,"seed_timeout_sec":1,"repeat_count":3,"contract_version":1}
		  end
		)
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: summary metadata contract 校验失败 (%s)\n' "$scenario" >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_oracle_reliability_scaffold() {
	jq -e '
		(.signals | keys | sort) == ["cache_entry_created_any","oracle_diff_any","response_accepted_any","second_query_hit_any"] and
		(.signal_combos | keys | sort) == ["oracle_diff_plus_cache_diff"] and
		([.signals[], .signal_combos[]] | all(
			(keys | sort) == ["confirmed_relevant_count","eligible_count","false_positive_count","inconclusive_count","judged_count","pending_manual_count"] and
			.judged_count == 0 and .confirmed_relevant_count == 0 and
			.false_positive_count == 0 and .inconclusive_count == 0
		))
	' "$1" >/dev/null || {
		printf 'ASSERT FAIL: oracle_reliability scaffold 校验失败\n' >&2
		exit 1
	}
}

assert_oracle_audit_header() {
	local actual expected
	actual="$(head -n 1 "$1")"
	expected=$'sample_id\ttriage_status\tanalysis_state\tsemantic_outcome\toracle_audit_candidate\tmanual_truth_status\texecuted_resolvers\tskipped_resolvers_json\tdiff_detected\toracle_diff_fields\tresponse_accepted_any\tsecond_query_hit_any\tcache_entry_created_any\tresolver_diffs_json\tparse_ok_by_resolver_json\tresponse_accepted_by_resolver_json\tsecond_query_hit_by_resolver_json\tcache_entry_created_by_resolver_json\tsample_meta_path\toracle_path\tcache_diff_path\ttriage_path'
	[ "$actual" = "$expected" ] || {
		printf 'ASSERT FAIL: oracle_audit.tsv 表头不匹配\n' >&2
		exit 1
	}
}

assert_oracle_reliability_gate_with_noneligible_signal_hits() {
	local hit_count
	hit_count="$(awk -F'\t' 'NR>1 && $5=="false" && ($11=="true" || $12=="true" || $13=="true" || $10!="-") {c++} END{print c+0}' "$2")"
	[ "$hit_count" -gt 0 ] || {
		printf 'ASSERT FAIL: 期望存在非 candidate 命中信号样本\n' >&2
		exit 1
	}
	jq -e '[.signals[], .signal_combos[]] | all(
		.eligible_count == 0 and .pending_manual_count == 0 and .judged_count == 0 and
		.confirmed_relevant_count == 0 and .false_positive_count == 0 and .inconclusive_count == 0
	)' "$1" >/dev/null
}

write_sample_meta() {
	local path="$1"
	local id="$2"
	jq -n --arg id "$id" '{
	  schema_version: 1, generated_at: "2026-03-23T00:00:00Z", sample_id: $id, contract_version: 1,
	  aggregation_key: {resolver_pair:"bind9_vs_unbound",producer_profile:"poison-stateful",input_model:"DST1 transcript",source_queue_dir:"/tmp/follow/queue",budget_sec:5,seed_timeout_sec:1,variant_name:"control",ablation_status:{mutator:"off","cache-delta":"on",triage:"on",symcc:"on"},contract_version:1},
	  baseline_compare_key: {resolver_pair:"bind9_vs_unbound",producer_profile:"poison-stateful",input_model:"DST1 transcript",source_queue_dir:"/tmp/follow/queue",budget_sec:5,seed_timeout_sec:1,repeat_count:3,contract_version:1}
	}' >"$path"
}

mkdir -p "$EMPTY_ROOT" "$NONEMPTY_ROOT" "$FAIL_ROOT"
touch "$EMPTY_ROOT/high_value_samples.txt"

run_cli campaign-report --root "$EMPTY_ROOT" >/dev/null
EMPTY_REPORT_DIR="$(get_latest_report_dir "$EMPTY_ROOT/campaign_reports")"

for f in summary.json ablation_matrix.tsv cluster_counts.tsv cluster.tsv repro_rate.tsv oracle_audit.tsv oracle_reliability.json evidence_bundle.json case_studies/index.tsv; do
	assert_file_exists "$EMPTY_REPORT_DIR/$f"
done
assert_summary_contract "$EMPTY_REPORT_DIR/summary.json" 0 0 0 0 0 0.0 0 0
assert_summary_metadata_contract "$EMPTY_REPORT_DIR/summary.json" empty
assert_oracle_audit_header "$EMPTY_REPORT_DIR/oracle_audit.tsv"
assert_oracle_reliability_scaffold "$EMPTY_REPORT_DIR/oracle_reliability.json"
assert_file_contains "$EMPTY_REPORT_DIR/repro_rate.tsv" $'manifest_size\t0'
assert_file_contains "$EMPTY_REPORT_DIR/ablation_matrix.tsv" $'mutator\toff'

mkdir -p "$NONEMPTY_ROOT/sample" "$NONEMPTY_ROOT/sample-1"
printf '\x00\x00\x00\x00' >"$NONEMPTY_ROOT/sample/sample.bin"
write_sample_meta "$NONEMPTY_ROOT/sample/sample.meta.json" "sample"
cat >"$NONEMPTY_ROOT/sample/triage.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"sample","status":"completed_no_diff","diff_class":"no_diff","analysis_state":"included","exclude_reason":null,"semantic_outcome":"no_diff","filter_labels":[],"cluster_key":"non-manifest-cluster","cache_delta_triggered":false,"interesting_delta_count":0,"needs_manual_review":false,"notes":[]}
EOF
cat >"$NONEMPTY_ROOT/sample/oracle.json" <<'EOF'
{"bind9.parse_ok":true,"unbound.parse_ok":true,"bind9.response_accepted":true,"unbound.response_accepted":false,"bind9.second_query_hit":false,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":false}
EOF
cat >"$NONEMPTY_ROOT/sample/cache_diff.json" <<'EOF'
{"bind9":{"has_cache_diff":false},"unbound":{"has_cache_diff":false}}
EOF

printf '\x01\x02\x03\x04' >"$NONEMPTY_ROOT/sample-1/sample.bin"
write_sample_meta "$NONEMPTY_ROOT/sample-1/sample.meta.json" "sample-1"
cat >"$NONEMPTY_ROOT/sample-1/triage.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"sample-1","status":"completed_cache_changed_needs_review","diff_class":"cache_diff_interesting","analysis_state":"included","exclude_reason":null,"semantic_outcome":"cache_diff_interesting","filter_labels":["cache_delta_review"],"cluster_key":"review-cluster","cache_delta_triggered":true,"interesting_delta_count":1,"needs_manual_review":true,"notes":[]}
EOF
cat >"$NONEMPTY_ROOT/sample-1/oracle.json" <<'EOF'
{"bind9.parse_ok":true,"unbound.parse_ok":false,"bind9.response_accepted":false,"unbound.response_accepted":false,"bind9.second_query_hit":true,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":true}
EOF
cat >"$NONEMPTY_ROOT/sample-1/cache_diff.json" <<'EOF'
{"bind9":{"has_cache_diff":true},"unbound":{"has_cache_diff":false}}
EOF
printf '%s\n' "$(cd "$NONEMPTY_ROOT/sample-1" && pwd -P)/sample.bin" >"$NONEMPTY_ROOT/high_value_samples.txt"

run_cli campaign-report --root "$NONEMPTY_ROOT" >/dev/null
NONEMPTY_REPORT_DIR="$(get_latest_report_dir "$NONEMPTY_ROOT/campaign_reports")"
assert_summary_contract "$NONEMPTY_REPORT_DIR/summary.json" 2 1 2 1 1 1.0 0 0
assert_summary_metadata_contract "$NONEMPTY_REPORT_DIR/summary.json" comparable
assert_oracle_audit_header "$NONEMPTY_REPORT_DIR/oracle_audit.tsv"
assert_oracle_reliability_scaffold "$NONEMPTY_REPORT_DIR/oracle_reliability.json"
assert_oracle_reliability_gate_with_noneligible_signal_hits "$NONEMPTY_REPORT_DIR/oracle_reliability.json" "$NONEMPTY_REPORT_DIR/oracle_audit.tsv"

run_cli report --root "$NONEMPTY_ROOT" >/dev/null
assert_file_exists "$NONEMPTY_ROOT/status_summary.tsv"
assert_file_exists "$NONEMPTY_ROOT/semantic_frontier_manifest.json"
assert_file_contains "$NONEMPTY_ROOT/status_summary.tsv" $'__total__\t2'
assert_file_not_contains "$NONEMPTY_ROOT/status_summary.tsv" $'unknown\t'

RESOLVED_NONEMPTY="$(cd "$NONEMPTY_ROOT" && pwd -P)"
jq -e --arg root "$RESOLVED_NONEMPTY" '
  (keys | sort) == ["contract_name","contract_version","entries","generated_at","root"] and
  .contract_name == "semantic_frontier_manifest" and
  .contract_version == 1 and
  .root == $root and
  (.entries | map(.sample_path)) == [($root + "/sample-1/sample.bin"), ($root + "/sample/sample.bin")] and
  (.entries | map(.priority_tier)) == [3, 0]
' "$NONEMPTY_ROOT/semantic_frontier_manifest.json" >/dev/null

mkdir -p "$FAIL_ROOT/sample-1"
printf '\x01' >"$FAIL_ROOT/sample-1/sample.bin"
printf '{"schema_version":1,"contract_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"sample-1"}\n' >"$FAIL_ROOT/sample-1/sample.meta.json"
printf '{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"sample-1","status":"completed_cache_changed_needs_review","diff_class":"cache_diff_interesting","filter_labels":["cache_delta_review"],"cluster_key":"review-cluster","cache_delta_triggered":true,"interesting_delta_count":1,"needs_manual_review":true,"notes":[]}\n' >"$FAIL_ROOT/sample-1/triage.json"

mkdir -p "$BAD_TRUTH_ROOT/sample-bad-truth"
printf '\x02' >"$BAD_TRUTH_ROOT/sample-bad-truth/sample.bin"
printf '{"schema_version":1,"contract_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"sample-bad-truth"}\n' >"$BAD_TRUTH_ROOT/sample-bad-truth/sample.meta.json"
printf '{"broken":' >"$BAD_TRUTH_ROOT/sample-bad-truth/triage.json"

FAIL_MANIFEST_TARGET="$FAIL_ROOT/manifest-target-dir"
mkdir -p "$FAIL_MANIFEST_TARGET"
REPORT_FAIL_STDERR="$WORKDIR/report-fail.stderr"
if env \
	ROOT_DIR="$ROOT_DIR" \
	ENABLE_DST1_MUTATOR=0 \
	ENABLE_CACHE_DELTA=1 \
	ENABLE_TRIAGE=1 \
	ENABLE_SYMCC=1 \
	SYMCC_HIGH_VALUE_MANIFEST="$FAIL_MANIFEST_TARGET" \
	"$DNSLABCTL_BIN" report --root "$FAIL_ROOT" >/dev/null 2>"$REPORT_FAIL_STDERR"; then
	printf 'ASSERT FAIL: manifest 目标不可写时 report 不应成功\n' >&2
	exit 1
fi
assert_file_contains "$REPORT_FAIL_STDERR" "写入 high_value_samples.txt 失败:"

mkdir -p "$MISSING_TRIAGE_ROOT/sample-missing-triage"
printf '\x09\x08\x07\x06' >"$MISSING_TRIAGE_ROOT/sample-missing-triage/sample.bin"
printf '{"schema_version":1,"generated_at":"2026-03-26T00:00:00Z","sample_id":"sample-missing-triage","status":"completed","contract_version":1}\n' >"$MISSING_TRIAGE_ROOT/sample-missing-triage/sample.meta.json"

MISSING_TRIAGE_STDERR="$WORKDIR/missing-triage.stderr"
if run_cli report --root "$MISSING_TRIAGE_ROOT" >/dev/null 2>"$MISSING_TRIAGE_STDERR"; then
	printf 'ASSERT FAIL: report 对缺失 triage.json 输入不应成功\n' >&2
	exit 1
fi
assert_file_contains "$MISSING_TRIAGE_STDERR" '样本 semantic truth-source 无效:'
assert_file_contains "$MISSING_TRIAGE_STDERR" 'file=triage.json'
assert_file_contains "$MISSING_TRIAGE_STDERR" 'reason=文件缺失'

CAMPAIGN_BAD_TRUTH_STDERR="$WORKDIR/campaign-bad-truth.stderr"
if run_cli campaign-report --root "$BAD_TRUTH_ROOT" >/dev/null 2>"$CAMPAIGN_BAD_TRUTH_STDERR"; then
	printf 'ASSERT FAIL: campaign-report 对坏 truth-source 输入不应成功\n' >&2
	exit 1
fi
assert_file_contains "$CAMPAIGN_BAD_TRUTH_STDERR" '样本 semantic truth-source 无效:'
assert_file_contains "$CAMPAIGN_BAD_TRUTH_STDERR" 'file=triage.json'
assert_file_not_contains "$CAMPAIGN_BAD_TRUTH_STDERR" 'Traceback'
if [ -e "$BAD_TRUTH_ROOT/campaign_reports" ]; then
	printf 'ASSERT FAIL: bad truth-source 时不应生成 campaign_reports 目录\n' >&2
	exit 1
fi

printf 'PASS: campaign report regression test passed\n'
