#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-sample-analysis-state.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

write_fingerprint() {
	local path="$1" sample_id="$2"
	jq -n --arg id "$sample_id" '{
	  schema_version: 1,
	  generated_at: "2026-03-24T00:00:00Z",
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
	}' >"$path"
}

write_stale_triage() {
	local path="$1" sample_id="$2"
	jq -n --arg id "$sample_id" '{
	  schema_version: 1,
	  generated_at: "2026-03-24T00:00:00Z",
	  sample_id: $id,
	  status: "completed_no_diff",
	  diff_class: "no_diff",
	  analysis_state: "unknown",
	  exclude_reason: null,
	  semantic_outcome: "legacy",
	  filter_labels: ["legacy_label"],
	  cluster_key: "legacy|no_diff|legacy_label",
	  cache_delta_triggered: false,
	  interesting_delta_count: 0,
	  needs_manual_review: false,
	  oracle_audit_candidate: false,
	  case_study_candidate: false,
	  manual_truth_status: "not_applicable",
	  notes: ["legacy triage should be rewritten"]
	}' >"$path"
}

write_cache_diff_empty() {
	local path="$1" sample_id="$2"
	jq -n --arg id "$sample_id" '
	  ({
	    entries_before: 0,
	    entries_after: 0,
	    has_cache_diff: false,
	    interesting_delta_count: 0,
	    delta_items: [],
	    cache_comparison_status: "comparable",
	    semantic_delta: false,
	    observations_before: [],
	    observations_after: []
	  }) as $r |
	  {
	    schema_version: 1,
	    generated_at: "2026-03-24T00:00:00Z",
	    sample_id: $id,
	    cache_delta_triggered: false,
	    diff_detected: false,
	    cache_comparison_version: 1,
	    cache_comparison_status: "comparable",
	    compatibility_secondary_resolver: "unbound",
	    executed_resolvers: ["bind9", "unbound"],
	    bind9: $r,
	    unbound: $r,
	    resolvers: { bind9: $r, unbound: $r },
	    resolver_diffs: []
	  }' >"$path"
}

write_cache_diff_present() {
	local path="$1" sample_id="$2" interesting="$3"
	jq -n --arg id "$sample_id" --argjson intr "$interesting" '
	  ({
	    entries_before: 0,
	    entries_after: 1,
	    has_cache_diff: true,
	    interesting_delta_count: (if $intr then 1 else 0 end),
	    delta_items: [{
	      kind: "added",
	      count_before: 0,
	      count_after: 1,
	      delta: 1,
	      fields: {
	        resolver: "bind9",
	        view: "_default",
	        qname: "example.com.",
	        qtype: "A",
	        rrtype: "A",
	        section: "RRSET",
	        cache_type: "rrset",
	        rdata_norm: "192.0.2.1",
	        flags: "class=IN"
	      }
	    }],
	    cache_comparison_status: "comparable",
	    semantic_delta: true,
	    observations_before: [],
	    observations_after: [{
	      resolver: "bind9",
	      view: "_default",
	      qname: "example.com.",
	      qtype: "A",
	      rrtype: "A",
	      section: "RRSET",
	      cache_type: "rrset",
	      ttl: "300",
	      rdata_norm: "192.0.2.1",
	      flags: "class=IN"
	    }]
	  }) as $b |
	  ({
	    entries_before: 0,
	    entries_after: 0,
	    has_cache_diff: false,
	    interesting_delta_count: 0,
	    delta_items: [],
	    cache_comparison_status: "comparable",
	    semantic_delta: false,
	    observations_before: [],
	    observations_after: []
	  }) as $u |
	  {
	    schema_version: 1,
	    generated_at: "2026-03-24T00:00:00Z",
	    sample_id: $id,
	    cache_delta_triggered: $intr,
	    diff_detected: true,
	    cache_comparison_version: 1,
	    cache_comparison_status: "comparable",
	    compatibility_secondary_resolver: "unbound",
	    executed_resolvers: ["bind9", "unbound"],
	    bind9: $b,
	    unbound: $u,
	    resolvers: { bind9: $b, unbound: $u },
	    resolver_diffs: [{
	      left_resolver: "bind9",
	      right_resolver: "unbound",
	      difference_fields: ["has_cache_diff", "delta_items"]
	    }]
	  }' >"$path"
}

write_oracle() {
	local path="$1" unbound_parse_ok="$2"
	jq -n --argjson upok "$unbound_parse_ok" '{
	  "bind9.stderr_parse_status": "ok",
	  "unbound.stderr_parse_status": "ok",
	  "bind9.parse_ok": true,
	  "unbound.parse_ok": $upok,
	  "bind9.resolver_fetch_started": true,
	  "unbound.resolver_fetch_started": true,
	  "bind9.response_accepted": true,
	  "unbound.response_accepted": true,
	  "bind9.second_query_hit": false,
	  "unbound.second_query_hit": false,
	  "bind9.cache_entry_created": false,
	  "unbound.cache_entry_created": false,
	  "bind9.timeout": false,
	  "unbound.timeout": false
	}' >"$path"
}

write_sample() {
	local sid="$1" meta_json="$2" oracle_mode="$3" cache_mode="$4"
	local sdir="$FOLLOW_ROOT/$sid"
	mkdir -p "$sdir"
	printf '%s\n' "$meta_json" >"$sdir/sample.meta.json"
	case "$oracle_mode" in
		same) write_oracle "$sdir/oracle.json" true ;;
		diff) write_oracle "$sdir/oracle.json" false ;;
		missing_summary)
			jq -n '{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"missing_summary"}' >"$sdir/oracle.json"
			;;
		null_parse)
			jq -n '{"bind9.stderr_parse_status":null,"unbound.stderr_parse_status":null}' >"$sdir/oracle.json"
			;;
	esac
	case "$cache_mode" in
		empty) write_cache_diff_empty "$sdir/cache_diff.json" "$sid" ;;
		present_interesting) write_cache_diff_present "$sdir/cache_diff.json" "$sid" true ;;
		present_uninteresting) write_cache_diff_present "$sdir/cache_diff.json" "$sid" false ;;
		legacy) jq -n '{"bind9":{"has_cache_diff":true}}' >"$sdir/cache_diff.json" ;;
	esac
	write_fingerprint "$sdir/state_fingerprint.json" "$sid"
	write_stale_triage "$sdir/triage.json" "$sid"
}

write_fixture_root() {
	mkdir -p "$FOLLOW_ROOT"
	write_sample "oracle_diff" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"oracle_diff",status:"completed"}')" diff empty
	write_sample "oracle_and_cache_diff" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"oracle_and_cache_diff",status:"completed"}')" diff present_uninteresting
	write_sample "cache_diff_interesting" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"cache_diff_interesting",status:"completed"}')" same present_interesting
	write_sample "cache_diff_without_details" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"cache_diff_without_details",status:"completed"}')" same present_uninteresting
	write_sample "legacy_cache" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"legacy_cache",status:"completed"}')" same legacy
	write_sample "completed_no_diff" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"completed_no_diff",status:"completed"}')" same empty
	write_sample "failed_parse" "$(jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_parse",status:"completed"}')" missing_summary empty
	write_sample "failed_replay_timeout" "$(jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_replay_timeout",status:"failed",
	  failure:{kind:"replay_error",message:"unbound.before 超时，退出码=124",exit_code:4,reason:"timeout",stage:"unbound.before",resolver:"unbound",returncode:124}
	}')" null_parse empty
	write_sample "failed_replay_missing_artifact" "$(jq -n '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"failed_replay_missing_artifact",status:"failed",
	  failure:{kind:"replay_error",message:"unbound.before 未生成有效文件: unbound.before.cache.txt",exit_code:5,reason:"missing_artifact",stage:"unbound.before",resolver:"unbound",artifact_path:"unbound.before.cache.txt"}
	}')" null_parse empty
}

run_triage_rewrite() {
	"$DNSLABCTL_BIN" triage --root "$FOLLOW_ROOT" --rewrite >/dev/null
}

assert_sample_triage() {
	local sid="$1" jq_filter="$2"
	local triage_path="$FOLLOW_ROOT/$sid/triage.json"
	jq -e '
	  ((.analysis_state == "excluded") or (.exclude_reason == null)) and
	  (.manual_truth_status == "not_started" or .manual_truth_status == "not_applicable") and
	  (.case_study_candidate == (.oracle_audit_candidate and .needs_manual_review))
	' "$triage_path" >/dev/null || {
		printf 'ASSERT FAIL: %s triage invariant 失败\n' "$sid" >&2
		cat "$triage_path" >&2
		exit 1
	}
	jq -e "$jq_filter" "$triage_path" >/dev/null || {
		printf 'ASSERT FAIL: %s triage 字段不符合预期\n' "$sid" >&2
		cat "$triage_path" >&2
		exit 1
	}
}

assert_sample_analysis_state() {
	assert_sample_triage "oracle_diff" '
	  .status == "completed_oracle_diff" and .diff_class == "oracle_diff" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "oracle_diff" and .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "oracle_diff" and .oracle_audit_candidate == true and
	  .case_study_candidate == true and .manual_truth_status == "not_started" and .needs_manual_review == true
	'
	assert_sample_triage "oracle_and_cache_diff" '
	  .status == "completed_oracle_diff" and .diff_class == "oracle_and_cache_diff" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "oracle_and_cache_diff" and .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "oracle_and_cache_diff" and .oracle_audit_candidate == true and
	  .case_study_candidate == true and .manual_truth_status == "not_started" and .needs_manual_review == true
	'
	assert_sample_triage "cache_diff_interesting" '
	  .status == "completed_cache_changed_needs_review" and .diff_class == "cache_diff_interesting" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "cache_diff_interesting" and .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "cache_diff_interesting" and .oracle_audit_candidate == true and
	  .case_study_candidate == true and .manual_truth_status == "not_started" and .needs_manual_review == true
	'
	assert_sample_triage "cache_diff_without_details" '
	  .status == "completed_cache_changed_needs_review" and .diff_class == "cache_diff_interesting" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "cache_diff_interesting" and .failure_bucket_primary == "semantic_diff" and
	  .failure_bucket_detail == "cache_diff_interesting" and .oracle_audit_candidate == true and
	  .case_study_candidate == true and .manual_truth_status == "not_started" and .needs_manual_review == true
	'
	assert_sample_triage "legacy_cache" '
	  .status == "incomplete_cache_comparison" and .diff_class == "cache_comparison_incomplete" and
	  .analysis_state == "unknown" and .failure_bucket_primary == "input_parse_failure" and
	  .failure_bucket_detail == "cache_comparison_incomplete" and .oracle_audit_candidate == false and
	  .case_study_candidate == false and .manual_truth_status == "not_applicable"
	'
	assert_sample_triage "completed_no_diff" '
	  .status == "completed_no_diff" and .diff_class == "no_diff" and
	  .analysis_state == "included" and .exclude_reason == null and
	  .semantic_outcome == "no_diff" and .failure_bucket_primary == "valid_negative" and
	  .failure_bucket_detail == "no_diff" and .oracle_audit_candidate == false and
	  .case_study_candidate == false and .manual_truth_status == "not_applicable" and .needs_manual_review == false
	'
	assert_sample_triage "failed_parse" '
	  .status == "failed_parse" and .diff_class == "oracle_parse_incomplete" and
	  .analysis_state == "unknown" and .exclude_reason == null and
	  .semantic_outcome == "runtime_or_parse_failure" and .failure_bucket_primary == "input_parse_failure" and
	  .failure_bucket_detail == "oracle_parse_incomplete" and .oracle_audit_candidate == false and
	  .case_study_candidate == false and .manual_truth_status == "not_applicable" and .needs_manual_review == true
	'
	assert_sample_triage "failed_replay_timeout" '
	  .status == "failed_replay" and .diff_class == "replay_incomplete" and
	  .analysis_state == "unknown" and .exclude_reason == null and
	  .semantic_outcome == "runtime_or_parse_failure" and .failure_bucket_primary == "target_runtime_failure" and
	  .failure_bucket_detail == "replay_timeout" and .oracle_audit_candidate == false and
	  .case_study_candidate == false and .manual_truth_status == "not_applicable" and .needs_manual_review == true
	'
	assert_sample_triage "failed_replay_missing_artifact" '
	  .status == "failed_replay" and .diff_class == "replay_incomplete" and
	  .analysis_state == "excluded" and .exclude_reason == "infra_failure" and
	  .semantic_outcome == "infra_failure" and .failure_bucket_primary == "infra_artifact_failure" and
	  .failure_bucket_detail == "replay_missing_artifact" and .oracle_audit_candidate == false and
	  .case_study_candidate == false and .manual_truth_status == "not_applicable" and .needs_manual_review == true
	'
}

write_fixture_root
run_triage_rewrite
assert_sample_analysis_state

echo "PASS: sample analysis_state mapping regression test passed"
