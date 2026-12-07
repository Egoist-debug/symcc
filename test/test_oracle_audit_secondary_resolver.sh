#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-oracle-audit-secondary.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow"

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
  status: "completed_oracle_diff",
  analysis_state: "included",
  semantic_outcome: "oracle_diff",
  oracle_audit_candidate: true,
  manual_truth_status: "not_started"
}' >"$SAMPLE_DIR/triage.json"

jq -n '{
  "bind9.parse_ok": true,
  "dnsmasq.parse_ok": false,
  "bind9.response_accepted": true,
  "dnsmasq.response_accepted": true,
  "bind9.second_query_hit": false,
  "dnsmasq.second_query_hit": true,
  "bind9.cache_entry_created": false,
  "dnsmasq.cache_entry_created": true,
  "bind9.resolver_fetch_started": true,
  "dnsmasq.resolver_fetch_started": true,
  "bind9.timeout": false,
  "dnsmasq.timeout": false,
  "bind9.stderr_parse_status": "ok",
  "dnsmasq.stderr_parse_status": "ok"
}' >"$SAMPLE_DIR/oracle.json"

jq -n '{
  bind9: {has_cache_diff: false},
  dnsmasq: {has_cache_diff: true}
}' >"$SAMPLE_DIR/cache_diff.json"

"$DNSLABCTL_BIN" campaign-report --root "$FOLLOW_ROOT" >/dev/null

REPORT_DIR="$(find "$FOLLOW_ROOT/campaign_reports" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"

audit_rows="$(awk 'END {print NR - 1}' "$REPORT_DIR/oracle_audit.tsv")"
[ "$audit_rows" -eq 1 ] || {
	printf 'ASSERT FAIL: 期望 1 条 audit 记录，实际 %s\n' "$audit_rows" >&2
	exit 1
}

awk -F'\t' '
  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
  NR==2 {
    if ($c["sample_id"] != "sample-dnsmasq") exit 1
    if ($c["oracle_diff_fields"] != "parse_ok,second_query_hit,cache_entry_created") exit 2
    print $c["second_query_hit_by_resolver_json"]
  }
' "$REPORT_DIR/oracle_audit.tsv" | jq -e '.dnsmasq == true' >/dev/null || {
	printf 'ASSERT FAIL: oracle_audit.tsv 列校验失败\n' >&2
	cat "$REPORT_DIR/oracle_audit.tsv" >&2
	exit 1
}

parse_ok_col="$(awk -F'\t' 'NR==1 {for(i=1;i<=NF;i++) if($i=="parse_ok_by_resolver_json") print i}' "$REPORT_DIR/oracle_audit.tsv")"
awk -F'\t' -v c="$parse_ok_col" 'NR==2 {print $c}' "$REPORT_DIR/oracle_audit.tsv" | jq -e '.dnsmasq == false' >/dev/null || {
	printf 'ASSERT FAIL: dnsmasq parse_ok 未映射到列\n' >&2
	exit 1
}

jq -e '.signals.oracle_diff_any.eligible_count == 1' "$REPORT_DIR/oracle_reliability.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle_diff_any.eligible_count 应为 1\n' >&2
	exit 1
}

printf 'PASS: oracle audit secondary resolver regression test passed\n'
