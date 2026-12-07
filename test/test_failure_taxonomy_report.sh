#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-failure-taxonomy.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

run_cli() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		ENABLE_DST1_MUTATOR=0 \
		ENABLE_CACHE_DELTA=1 \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC=1 \
		"$DNSLABCTL_BIN" "$@"
}

write_sample_common() {
	local sample_id="$1"
	local sample_dir="$FOLLOW_ROOT/$sample_id"
	mkdir -p "$sample_dir"
	jq -n --arg id "$sample_id" '{
	  schema_version: 1, generated_at: "2026-03-24T00:00:00Z", sample_id: $id,
	  "bind9.forwarding_path": "iterative", "bind9.retry_seen": false, "bind9.msg_cache_seen": false,
	  "bind9.rrset_cache_seen": false, "bind9.negative_cache_seen": false,
	  "unbound.forwarding_path": "iterative", "unbound.retry_seen": false, "unbound.msg_cache_seen": false,
	  "unbound.rrset_cache_seen": false, "unbound.negative_cache_seen": false
	}' >"$sample_dir/state_fingerprint.json"
	jq -n --arg id "$sample_id" '{
	  schema_version: 1, sample_id: $id, cache_comparison_version: 1, cache_comparison_status: "comparable",
	  diff_detected: false, resolver_diffs: [], cache_delta_triggered: false, interesting_delta_count: 0,
	  bind9: {cache_comparison_status: "comparable", entries_before: 0, entries_after: 0, has_cache_diff: false, interesting_delta_count: 0, delta_items: []},
	  unbound: {cache_comparison_status: "comparable", entries_before: 0, entries_after: 0, has_cache_diff: false, interesting_delta_count: 0, delta_items: []}
	}' >"$sample_dir/cache_diff.json"
}

write_fixtures() {
	mkdir -p "$FOLLOW_ROOT"
	local ok_oracle='{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok","bind9.parse_ok":true,"unbound.parse_ok":true,"bind9.response_accepted":true,"unbound.response_accepted":true,"bind9.second_query_hit":false,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":false,"bind9.timeout":false,"unbound.timeout":false}'

	write_sample_common "completed_no_diff"
	jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"completed_no_diff",status:"completed"}' >"$FOLLOW_ROOT/completed_no_diff/sample.meta.json"
	printf '%s\n' "$ok_oracle" >"$FOLLOW_ROOT/completed_no_diff/oracle.json"

	write_sample_common "completed_cache_changed_but_benign"
	jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"completed_cache_changed_but_benign",status:"completed"}' >"$FOLLOW_ROOT/completed_cache_changed_but_benign/sample.meta.json"
	printf '%s\n' "$ok_oracle" >"$FOLLOW_ROOT/completed_cache_changed_but_benign/oracle.json"
	jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"completed_cache_changed_but_benign",cache_delta_triggered:false,
	  bind9:{entries_before:0,entries_after:1,has_cache_diff:true,interesting_delta_count:0,delta_items:[]},
	  unbound:{entries_before:0,entries_after:0,has_cache_diff:false,interesting_delta_count:0,delta_items:[]}
	}' >"$FOLLOW_ROOT/completed_cache_changed_but_benign/cache_diff.json"

	write_sample_common "failed_parse"
	jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_parse",status:"completed"}' >"$FOLLOW_ROOT/failed_parse/sample.meta.json"
	jq -n '{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"missing_summary"}' >"$FOLLOW_ROOT/failed_parse/oracle.json"

	write_sample_common "failed_replay_missing_artifact"
	jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_replay_missing_artifact",status:"failed",
	  failure:{kind:"replay_error",reason:"missing_artifact",message:"unbound.before 未生成有效文件: unbound.before.cache.txt",stage:"unbound.before",resolver:"unbound",artifact_path:"unbound.before.cache.txt",exit_code:5}
	}' >"$FOLLOW_ROOT/failed_replay_missing_artifact/sample.meta.json"
	jq -n '{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}' >"$FOLLOW_ROOT/failed_replay_missing_artifact/oracle.json"

	write_sample_common "failed_replay_subprocess_launch_error"
	jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_replay_subprocess_launch_error",status:"failed",
	  failure:{kind:"replay_error",reason:"subprocess_launch_error",message:"子进程执行失败: [Errno 8] Exec format error",stage:"unbound.before",resolver:"unbound",exit_code:4}
	}' >"$FOLLOW_ROOT/failed_replay_subprocess_launch_error/sample.meta.json"
	jq -n '{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}' >"$FOLLOW_ROOT/failed_replay_subprocess_launch_error/oracle.json"

	write_sample_common "failed_replay_timeout"
	jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_replay_timeout",status:"failed",
	  failure:{kind:"replay_error",reason:"timeout",message:"unbound.before 超时，退出码=124",stage:"unbound.before",resolver:"unbound",returncode:124,exit_code:4}
	}' >"$FOLLOW_ROOT/failed_replay_timeout/sample.meta.json"
	jq -n '{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}' >"$FOLLOW_ROOT/failed_replay_timeout/oracle.json"

	write_sample_common "oracle_diff"
	jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"oracle_diff",status:"completed"}' >"$FOLLOW_ROOT/oracle_diff/sample.meta.json"
	printf '%s\n' "$ok_oracle" | jq '.["unbound.parse_ok"] = false' >"$FOLLOW_ROOT/oracle_diff/oracle.json"
}

get_latest_report_dir() {
	local latest
	latest="$(find "$1" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
	[ -n "$latest" ] || { printf 'ASSERT FAIL: 期望 %s 下存在 campaign 报告目录\n' "$1" >&2; exit 1; }
	printf '%s\n' "$latest"
}

assert_triage_fields() {
	local sid="$1" st="$2" out="$3" pri="$4" det="$5" exc="$6"
	jq -e --arg st "$st" --arg out "$out" --arg pri "$pri" --arg det "$det" --arg exc "$exc" '
	  .failure_taxonomy_version == 1 and
	  .analysis_state == $st and
	  .semantic_outcome == $out and
	  .failure_bucket_primary == $pri and
	  .failure_bucket_detail == $det and
	  (if $exc == "__null__" then .exclude_reason == null else .exclude_reason == $exc end)
	' "$FOLLOW_ROOT/$sid/triage.json" >/dev/null || {
		printf 'ASSERT FAIL: %s taxonomy 不符合预期\n' "$sid" >&2
		cat "$FOLLOW_ROOT/$sid/triage.json" >&2
		exit 1
	}
}

assert_taxonomy_contract() {
	assert_triage_fields "completed_no_diff" "included" "no_diff" "valid_negative" "no_diff" "__null__"
	assert_triage_fields "completed_cache_changed_but_benign" "unknown" "cache_comparison_incomplete" "input_parse_failure" "cache_comparison_incomplete" "__null__"
	assert_triage_fields "failed_parse" "unknown" "runtime_or_parse_failure" "input_parse_failure" "oracle_parse_incomplete" "__null__"
	assert_triage_fields "failed_replay_missing_artifact" "excluded" "infra_failure" "infra_artifact_failure" "replay_missing_artifact" "infra_failure"
	assert_triage_fields "failed_replay_subprocess_launch_error" "excluded" "infra_failure" "orchestrator_compat_failure" "replay_subprocess_launch_error" "infra_failure"
	assert_triage_fields "failed_replay_timeout" "unknown" "runtime_or_parse_failure" "target_runtime_failure" "replay_timeout" "__null__"
	assert_triage_fields "oracle_diff" "included" "oracle_diff" "semantic_diff" "oracle_diff" "__null__"
}

assert_campaign_outputs() {
	local report_dir="$1"
	jq -e '
	  .metric_denominators.total_samples == 7 and
	  .metric_denominators.analysis_state == {included: 2, excluded: 2, unknown: 3}
	' "$report_dir/summary.json" >/dev/null || {
		printf 'ASSERT FAIL: metric_denominators.analysis_state 不符合预期\n' >&2
		cat "$report_dir/summary.json" >&2
		exit 1
	}

	awk -F'\t' '
	  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
	  {
	    p=$c["failure_bucket_primary"]; d=$c["failure_bucket_detail"]; n=$c["count"]+0
	    if (p == "__total__") { tot++; tot_cnt=n; next }
	    m[p "|" d] = n; rows++
	  }
	  END {
	    if (tot != 1 || tot_cnt != 7 || rows != 7) exit 1
	    if (m["valid_negative|no_diff"] != 1) exit 2
	    if (m["input_parse_failure|cache_comparison_incomplete"] != 1) exit 3
	    if (m["input_parse_failure|oracle_parse_incomplete"] != 1) exit 4
	    if (m["infra_artifact_failure|replay_missing_artifact"] != 1) exit 5
	    if (m["orchestrator_compat_failure|replay_subprocess_launch_error"] != 1) exit 6
	    if (m["target_runtime_failure|replay_timeout"] != 1) exit 7
	    if (m["semantic_diff|oracle_diff"] != 1) exit 8
	  }
	' "$report_dir/failure_taxonomy.tsv" || {
		printf 'ASSERT FAIL: failure_taxonomy.tsv 不符合预期\n' >&2
		cat "$report_dir/failure_taxonomy.tsv" >&2
		exit 1
	}

	awk -F'\t' '
	  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
	  {
	    p=$c["failure_bucket_primary"]; st=$c["analysis_state"]; n=$c["count"]+0
	    if (p == "__total__") next
	    m[p] = st "|" n; rows++
	  }
	  END {
	    if (rows != 6) exit 1
	    if (m["semantic_diff"] != "included|1") exit 2
	    if (m["valid_negative"] != "included|1") exit 3
	    if (m["input_parse_failure"] != "unknown|2") exit 4
	    if (m["infra_artifact_failure"] != "excluded|1") exit 5
	    if (m["orchestrator_compat_failure"] != "excluded|1") exit 6
	    if (m["target_runtime_failure"] != "unknown|1") exit 7
	  }
	' "$report_dir/exclusion_summary.tsv" || {
		printf 'ASSERT FAIL: exclusion_summary.tsv 不符合预期\n' >&2
		cat "$report_dir/exclusion_summary.tsv" >&2
		exit 1
	}
}

write_fixtures
run_cli triage --root "$FOLLOW_ROOT" --rewrite >/dev/null
assert_taxonomy_contract

run_cli campaign-report --root "$FOLLOW_ROOT" >/dev/null
REPORT_DIR="$(get_latest_report_dir "$FOLLOW_ROOT/campaign_reports")"

if [ ! -f "$REPORT_DIR/failure_taxonomy.tsv" ]; then
	printf 'ASSERT FAIL: 缺少文件 %s\n' "$REPORT_DIR/failure_taxonomy.tsv" >&2
	exit 1
fi
if [ ! -f "$REPORT_DIR/exclusion_summary.tsv" ]; then
	printf 'ASSERT FAIL: 缺少文件 %s\n' "$REPORT_DIR/exclusion_summary.tsv" >&2
	exit 1
fi

assert_campaign_outputs "$REPORT_DIR"

echo "PASS: failure taxonomy campaign report test passed"
