#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-triage-contract.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"
SNAPSHOT_FILE="$WORKDIR/triage-snapshot.json"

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

write_common_files() {
	local dir="$1"
	local id="$2"
	local cache_diff_json="$3"
	mkdir -p "$dir"
	jq -n --arg id "$id" '{
	  schema_version: 1,
	  generated_at: "2026-03-23T00:00:00Z",
	  sample_id: $id,
	  "bind9.forwarding_path": "iterative",
	  "bind9.retry_seen": false,
	  "bind9.msg_cache_seen": false,
	  "bind9.rrset_cache_seen": false,
	  "bind9.negative_cache_seen": false,
	  "unbound.forwarding_path": "iterative",
	  "unbound.retry_seen": false,
	  "unbound.msg_cache_seen": false,
	  "unbound.rrset_cache_seen": false,
	  "unbound.negative_cache_seen": false
	}' >"$dir/state_fingerprint.json"
	jq -n --arg id "$id" '{
	  schema_version: 1,
	  generated_at: "2026-03-23T00:00:00Z",
	  sample_id: $id,
	  status: "completed_no_diff",
	  diff_class: "no_diff",
	  filter_labels: ["legacy_label"],
	  cluster_key: "legacy|no_diff|legacy_label",
	  cache_delta_triggered: false,
	  interesting_delta_count: 0,
	  needs_manual_review: false,
	  notes: ["legacy triage should be rewritten"]
	}' >"$dir/triage.json"
	printf '%s\n' "$cache_diff_json" >"$dir/cache_diff.json"
}

write_fixture_root() {
	mkdir -p "$FOLLOW_ROOT"
	local empty_diff
	empty_diff='{"schema_version":1,"cache_comparison_version":1,"cache_comparison_status":"comparable","diff_detected":false,"resolver_diffs":[],"cache_delta_triggered":false,"interesting_delta_count":0,"bind9":{"has_cache_diff":false,"interesting_delta_count":0,"delta_items":[]},"unbound":{"has_cache_diff":false,"interesting_delta_count":0,"delta_items":[]}}'

	write_common_files "$FOLLOW_ROOT/failed_replay" "failed_replay" "$empty_diff"
	cat >"$FOLLOW_ROOT/failed_replay/sample.meta.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"failed_replay","status":"failed","failure":{"kind":"replay_error","message":"unbound.before 未生成有效文件: unbound.before.cache.txt","exit_code":5,"reason":"missing_artifact","stage":"unbound.before","resolver":"unbound","artifact_path":"unbound.before.cache.txt"}}
EOF
	cat >"$FOLLOW_ROOT/failed_replay/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}
EOF

	write_common_files "$FOLLOW_ROOT/failed_replay_timeout" "failed_replay_timeout" "$empty_diff"
	cat >"$FOLLOW_ROOT/failed_replay_timeout/sample.meta.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"failed_replay_timeout","status":"failed","failure":{"kind":"replay_error","message":"unbound.before 超时，退出码=124","exit_code":4,"reason":"timeout","stage":"unbound.before","resolver":"unbound","returncode":124}}
EOF
	cat >"$FOLLOW_ROOT/failed_replay_timeout/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}
EOF

	write_common_files "$FOLLOW_ROOT/failed_parse" "failed_parse" "$empty_diff"
	cat >"$FOLLOW_ROOT/failed_parse/sample.meta.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"failed_parse","status":"completed"}
EOF
	cat >"$FOLLOW_ROOT/failed_parse/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"missing_summary"}
EOF

	write_common_files "$FOLLOW_ROOT/oracle_diff" "oracle_diff" "$empty_diff"
	cat >"$FOLLOW_ROOT/oracle_diff/sample.meta.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"oracle_diff","status":"completed"}
EOF
	cat >"$FOLLOW_ROOT/oracle_diff/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok","bind9.parse_ok":true,"unbound.parse_ok":false,"bind9.resolver_fetch_started":true,"unbound.resolver_fetch_started":true,"bind9.response_accepted":true,"unbound.response_accepted":true,"bind9.second_query_hit":false,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":false,"bind9.timeout":false,"unbound.timeout":false}
EOF

	local interesting_diff
	interesting_diff='{"schema_version":1,"cache_comparison_version":1,"cache_comparison_status":"comparable","diff_detected":true,"resolver_diffs":["bind9_extra_cache_change"],"cache_delta_triggered":true,"interesting_delta_count":1,"bind9":{"has_cache_diff":true,"interesting_delta_count":1,"delta_items":[{"qname":"www.example.","rrtype":"A","rdata":"192.0.2.1"}]},"unbound":{"has_cache_diff":false,"interesting_delta_count":0,"delta_items":[]}}'
	write_common_files "$FOLLOW_ROOT/cache_diff" "cache_diff" "$interesting_diff"
	cat >"$FOLLOW_ROOT/cache_diff/sample.meta.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-23T00:00:00Z","sample_id":"cache_diff","status":"completed"}
EOF
	cat >"$FOLLOW_ROOT/cache_diff/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok","bind9.parse_ok":true,"unbound.parse_ok":true,"bind9.resolver_fetch_started":true,"unbound.resolver_fetch_started":true,"bind9.response_accepted":true,"unbound.response_accepted":true,"bind9.second_query_hit":false,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":false,"bind9.timeout":false,"unbound.timeout":false}
EOF
}

run_triage_rewrite() {
	"$DNSLABCTL_BIN" triage --root "$FOLLOW_ROOT" --rewrite >/dev/null
}

check_sample() {
	local id="$1"
	local expr="$2"
	jq -e "$expr" "$FOLLOW_ROOT/$id/triage.json" >/dev/null || {
		printf 'ASSERT FAIL: triage contract 校验失败 (%s)\n' "$id" >&2
		cat "$FOLLOW_ROOT/$id/triage.json" >&2
		exit 1
	}
}

assert_triage_contract() {
	check_sample failed_replay '
	  .status == "failed_replay" and .diff_class == "replay_incomplete" and
	  .analysis_state == "excluded" and .exclude_reason == "infra_failure" and
	  .semantic_outcome == "infra_failure" and
	  .failure_bucket_primary == "infra_artifact_failure" and
	  .failure_bucket_detail == "replay_missing_artifact" and
	  .oracle_audit_candidate == false and .case_study_candidate == false and
	  .manual_truth_status == "not_applicable" and .needs_manual_review == true and
	  .failure_taxonomy_version == 1 and
	  .cache_delta_triggered == false and .interesting_delta_count == 0 and
	  (.filter_labels | index("oracle_missing") != null and index("replay_missing_artifact") != null) and
	  (.cluster_key | startswith("failed_replay|replay_incomplete|") and contains("oracle_missing") and contains("replay_missing_artifact") and contains("fp:iterative->iterative"))
	'
	check_sample failed_replay_timeout '
	  .status == "failed_replay" and .diff_class == "replay_incomplete" and
	  .analysis_state == "unknown" and .exclude_reason == null and
	  .semantic_outcome == "runtime_or_parse_failure" and
	  .failure_bucket_primary == "target_runtime_failure" and
	  .failure_bucket_detail == "replay_timeout" and
	  .oracle_audit_candidate == false and .case_study_candidate == false and
	  .manual_truth_status == "not_applicable" and .needs_manual_review == true and
	  .failure_taxonomy_version == 1 and
	  .cache_delta_triggered == false and .interesting_delta_count == 0 and
	  (.filter_labels | index("oracle_missing") != null and index("replay_timeout") != null) and
	  (.cluster_key | startswith("failed_replay|replay_incomplete|") and contains("oracle_missing") and contains("replay_timeout") and contains("fp:iterative->iterative"))
	'
	check_sample failed_parse '
	  .status == "failed_parse" and .diff_class == "oracle_parse_incomplete" and
	  .analysis_state == "unknown" and .exclude_reason == null and
	  .semantic_outcome == "runtime_or_parse_failure" and
	  .failure_bucket_primary == "input_parse_failure" and
	  .failure_bucket_detail == "oracle_parse_incomplete" and
	  .oracle_audit_candidate == false and .case_study_candidate == false and
	  .manual_truth_status == "not_applicable" and .needs_manual_review == true and
	  .failure_taxonomy_version == 1 and
	  (.filter_labels | index("oracle_parse_incomplete") != null) and
	  (.cluster_key | startswith("failed_parse|oracle_parse_incomplete|") and contains("oracle_parse_incomplete") and contains("fp:iterative->iterative"))
	'
	check_sample oracle_diff '
	  .status == "completed_oracle_diff" and .diff_class == "oracle_diff" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "oracle_diff" and
	  .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "oracle_diff" and
	  .oracle_audit_candidate == true and .case_study_candidate == true and
	  .manual_truth_status == "not_started" and .needs_manual_review == true and
	  .failure_taxonomy_version == 1 and
	  (.filter_labels | index("oracle_diff") != null) and
	  (.cluster_key | startswith("completed_oracle_diff|oracle_diff|") and contains("oracle_diff") and contains("fp:iterative->iterative"))
	'
	check_sample cache_diff '
	  .status == "completed_cache_changed_needs_review" and .diff_class == "cache_diff_interesting" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "cache_diff_interesting" and
	  .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "cache_diff_interesting" and
	  .oracle_audit_candidate == true and .case_study_candidate == true and
	  .manual_truth_status == "not_started" and .needs_manual_review == true and
	  .failure_taxonomy_version == 1 and
	  .cache_delta_triggered == true and .interesting_delta_count == 1 and
	  (.filter_labels | index("cache_diff_present") != null and index("cache_delta_review") != null and index("cache_delta_triggered") != null and index("cache_delta_items_present") != null) and
	  (.cluster_key | startswith("completed_cache_changed_needs_review|cache_diff_interesting|") and contains("cache_delta_review") and contains("cache_delta_triggered") and contains("fp:iterative->iterative"))
	'

	local current_snap="$WORKDIR/triage-current.json"
	jq -S '{status,diff_class,analysis_state,exclude_reason,semantic_outcome,failure_bucket_primary,failure_bucket_detail,oracle_audit_candidate,case_study_candidate,manual_truth_status,filter_labels,cluster_key,cache_delta_triggered,interesting_delta_count,needs_manual_review}' \
		"$FOLLOW_ROOT"/*/triage.json >"$current_snap"
	if [ -f "$SNAPSHOT_FILE" ]; then
		cmp -s "$SNAPSHOT_FILE" "$current_snap" || {
			printf 'ASSERT FAIL: 第二次 triage --rewrite 结果发生漂移\n' >&2
			exit 1
		}
	else
		cp "$current_snap" "$SNAPSHOT_FILE"
	fi
}

write_fixture_root

for sample_id in failed_replay failed_replay_timeout failed_parse oracle_diff cache_diff; do
	assert_file_exists "$FOLLOW_ROOT/$sample_id/triage.json"
done

run_triage_rewrite
assert_triage_contract

run_triage_rewrite
assert_triage_contract

echo "PASS: triage contract regression test passed"
