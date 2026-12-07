#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-case-study-secondary.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"
REPORT_DIR="$WORKDIR/report"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

SAMPLE_DIR="$FOLLOW_ROOT/sample-dnsmasq"
mkdir -p "$SAMPLE_DIR"

jq -n '{
  schema_version: 1,
  generated_at: "2026-05-10T00:00:00Z",
  sample_id: "sample-dnsmasq",
  status: "completed",
  artifacts: {
    sample_bin: "sample.bin",
    bind9_stderr: "bind9.stderr",
    dnsmasq_stderr: "dnsmasq.stderr",
    bind9_before_cache: "bind9.before.cache.txt",
    bind9_after_cache: "bind9.after.cache.txt",
    dnsmasq_before_cache: "dnsmasq.before.cache.txt",
    dnsmasq_after_cache: "dnsmasq.after.cache.txt",
    oracle: "oracle.json"
  }
}' >"$SAMPLE_DIR/sample.meta.json"

jq -n '{
  schema_version: 1,
  generated_at: "2026-05-10T00:00:00Z",
  sample_id: "sample-dnsmasq",
  "bind9.stderr_parse_status": "ok",
  "dnsmasq.stderr_parse_status": "ok",
  "bind9.parse_ok": true,
  "dnsmasq.parse_ok": true,
  "bind9.resolver_fetch_started": true,
  "dnsmasq.resolver_fetch_started": true,
  "bind9.response_accepted": true,
  "dnsmasq.response_accepted": true,
  "bind9.second_query_hit": false,
  "dnsmasq.second_query_hit": true,
  "bind9.cache_entry_created": false,
  "dnsmasq.cache_entry_created": true,
  "bind9.timeout": false,
  "dnsmasq.timeout": false
}' >"$SAMPLE_DIR/oracle.json"

jq -n '{
  schema_version: 1,
  generated_at: "2026-05-10T00:00:00Z",
  sample_id: "sample-dnsmasq",
  cache_delta_triggered: true,
  bind9: {has_cache_diff: false, interesting_delta_count: 0, delta_items: []},
  dnsmasq: {has_cache_diff: true, interesting_delta_count: 1, delta_items: []}
}' >"$SAMPLE_DIR/cache_diff.json"

jq -n '{
  schema_version: 1,
  generated_at: "2026-05-10T00:00:00Z",
  sample_id: "sample-dnsmasq",
  status: "completed_oracle_diff",
  diff_class: "oracle_diff",
  analysis_state: "included",
  exclude_reason: null,
  semantic_outcome: "oracle_diff",
  failure_taxonomy_version: 1,
  failure_bucket_primary: "semantic_diff",
  failure_bucket_detail: "oracle_diff",
  oracle_audit_candidate: true,
  case_study_candidate: true,
  manual_truth_status: "not_started",
  filter_labels: ["oracle_diff"],
  cluster_key: "completed_oracle_diff|oracle_diff|oracle_diff|fp:iterative->dnsmasq",
  cache_delta_triggered: true,
  interesting_delta_count: 1,
  needs_manual_review: true,
  notes: ["dnsmasq secondary resolver"]
}' >"$SAMPLE_DIR/triage.json"

printf '\x00\x01' >"$SAMPLE_DIR/sample.bin"
printf 'bind9 stderr\n' >"$SAMPLE_DIR/bind9.stderr"
printf 'dnsmasq stderr\n' >"$SAMPLE_DIR/dnsmasq.stderr"

"$DNSLABCTL_BIN" case-study-export \
	--root "$FOLLOW_ROOT" \
	--campaign-report-dir "$REPORT_DIR" \
	--top-n 1 >/dev/null

jq -e '
  .raw_evidence.resolver_context.secondary == "dnsmasq" and
  (.raw_evidence.paths | has("dnsmasq_stderr_path")) and
  (.raw_evidence.stderr | has("dnsmasq")) and
  .automated_summary.secondary_resolver == "dnsmasq" and
  .automated_summary.dnsmasq_has_cache_diff == true
' "$REPORT_DIR/case_studies/sample-dnsmasq.json" >/dev/null || {
	printf 'ASSERT FAIL: sample-dnsmasq.json 校验失败\n' >&2
	cat "$REPORT_DIR/case_studies/sample-dnsmasq.json" >&2
	exit 1
}

printf 'PASS: case study secondary resolver regression test passed\n'
