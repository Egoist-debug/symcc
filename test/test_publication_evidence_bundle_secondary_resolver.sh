#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-evidence-secondary.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"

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
  contract_version: 1,
  aggregation_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: "/tmp/follow/queue",
    budget_sec: 5,
    seed_timeout_sec: 1,
    variant_name: "control",
    ablation_status: {mutator: "off", "cache-delta": "on", triage: "on", symcc: "on"},
    contract_version: 1
  },
  baseline_compare_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: "/tmp/follow/queue",
    budget_sec: 5,
    seed_timeout_sec: 1,
    repeat_count: 1,
    contract_version: 1
  },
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
  cluster_key: "cluster-x",
  cache_delta_triggered: false,
  interesting_delta_count: 0,
  needs_manual_review: true,
  notes: ["dnsmasq secondary"]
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
  "bind9.stderr_parse_status": "ok",
  "dnsmasq.stderr_parse_status": "ok"
}' >"$SAMPLE_DIR/oracle.json"

jq -n '{
  cache_delta_triggered: false,
  bind9: {has_cache_diff: false, interesting_delta_count: 0},
  dnsmasq: {has_cache_diff: true, interesting_delta_count: 1}
}' >"$SAMPLE_DIR/cache_diff.json"

printf '\x00\x01' >"$SAMPLE_DIR/sample.bin"
printf 'bind9\n' >"$SAMPLE_DIR/bind9.stderr"
printf 'dnsmasq\n' >"$SAMPLE_DIR/dnsmasq.stderr"

"$DNSLABCTL_BIN" campaign-report --root "$FOLLOW_ROOT" >/dev/null

REPORT_DIR="$(find "$FOLLOW_ROOT/campaign_reports" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"

jq -e '.raw_sample_root.claim_review_artifacts | index("dnsmasq.stderr") != null' "$REPORT_DIR/evidence_bundle.json" >/dev/null || {
	printf 'ASSERT FAIL: claim_review_artifacts 缺少 dnsmasq.stderr\n' >&2
	exit 1
}

printf 'PASS: publication evidence bundle secondary resolver regression test passed\n'
