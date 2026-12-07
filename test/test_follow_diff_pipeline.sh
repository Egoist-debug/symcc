#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-follow-diff-pipeline.XXXXXX")"
QUEUE_DIR="$WORKDIR/work/afl_out/master/queue"
FOLLOW_ROOT="$WORKDIR/work/follow_diff"
STATE_FILE="$WORKDIR/work/follow_diff.state.json"
FIRST_SEEN_SNAPSHOT="$WORKDIR/first-seen.snapshot"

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
	if ! grep -Fq "$expected" "$path"; then
		printf 'ASSERT FAIL: 期望 %s 包含: %s\n' "$path" "$expected" >&2
		printf '实际内容:\n' >&2
		cat "$path" >&2
		exit 1
	fi
}

run_cli() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$WORKDIR/work" \
		"$DNSLABCTL_BIN" "$@"
}

run_cli follow-diff-once >/dev/null
if [ ! -d "$FOLLOW_ROOT" ]; then
	printf 'ASSERT FAIL: follow_diff 根目录未创建\n' >&2
	exit 1
fi

LEGACY_SAMPLE_DIR="$FOLLOW_ROOT/legacy-only"
LEGACY_QUEUE_SAMPLE_DIR="$FOLLOW_ROOT/id:009998,orig:legacy__deadbeef"
mkdir -p "$LEGACY_SAMPLE_DIR"
mkdir -p "$LEGACY_QUEUE_SAMPLE_DIR"
printf '\x01\x02\x03\x04' >"$LEGACY_SAMPLE_DIR/sample.bin"
printf '\x05\x06\x07\x08' >"$LEGACY_QUEUE_SAMPLE_DIR/sample.bin"

run_cli follow-diff-once >/dev/null
assert_file_exists "$LEGACY_SAMPLE_DIR/sample.meta.json"
assert_file_exists "$LEGACY_SAMPLE_DIR/state_fingerprint.json"
assert_file_exists "$LEGACY_SAMPLE_DIR/cache_diff.json"
assert_file_exists "$LEGACY_SAMPLE_DIR/triage.json"
assert_file_exists "$LEGACY_QUEUE_SAMPLE_DIR/sample.meta.json"
assert_file_exists "$STATE_FILE"

jq -e '
  has("queue_event_id") and has("source_queue_file") and
  .queue_event_id == null and .source_queue_file == null
' "$LEGACY_SAMPLE_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: legacy sample meta 不符合预期\n' >&2
	exit 1
}

jq -e '
  .status == "failed_replay" and
  .diff_class == "replay_incomplete" and
  .filter_labels == ["oracle_missing"]
' "$LEGACY_SAMPLE_DIR/triage.json" >/dev/null || {
	printf 'ASSERT FAIL: legacy sample triage 不符合预期\n' >&2
	exit 1
}

jq -e '
  .queue_event_id == "id:009998,orig:legacy" and
  .source_queue_file == null
' "$LEGACY_QUEUE_SAMPLE_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: queue-shaped legacy sample meta 不符合预期\n' >&2
	exit 1
}

jq -e '
  has("schema_version") and has("last_scan_ts") and has("last_queue_event_id") and
  has("running_sample_id") and has("completed_count") and has("failed_count") and
  .schema_version == 1 and
  (.last_scan_ts | type == "string" and length > 0) and
  (.running_sample_id == null or .running_sample_id == "") and
  (.last_queue_event_id == null or .last_queue_event_id == "") and
  (if (.retry_count? != null) then (.retry_count | type == "number" and . >= 0) else true end)
' "$STATE_FILE" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.state.json 格式不符合预期\n' >&2
	exit 1
}

jq '. + {
  run_id: "manual-seeded-run",
  last_exit_reason: "quiescent",
  retry_count: 3,
  last_attempt_ts: "2026-03-24T00:00:01Z"
}' "$STATE_FILE" >"$STATE_FILE.tmp"
mv "$STATE_FILE.tmp" "$STATE_FILE"

run_cli follow-diff-once >/dev/null

jq -e '
  .schema_version == 1 and
  .run_id == "manual-seeded-run" and
  .last_exit_reason == "quiescent" and
  .retry_count == 3 and
  .last_attempt_ts == "2026-03-24T00:00:01Z"
' "$STATE_FILE" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.state.json optional 字段未保留\n' >&2
	exit 1
}

mkdir -p "$QUEUE_DIR"
QUEUE_FILE="$QUEUE_DIR/id:000001,orig:seed"
printf '\x09\x08\x07\x06' >"$QUEUE_FILE"

SAMPLE_ID="$("$DNSLABCTL_BIN" sample-id --input "$QUEUE_FILE" --queue-event-id "${QUEUE_FILE##*/}" | jq -r '.sample_id')"

COMPLETED_DIR="$FOLLOW_ROOT/$SAMPLE_ID"
mkdir -p "$COMPLETED_DIR"
cp "$QUEUE_FILE" "$COMPLETED_DIR/sample.bin"

cp "$ROOT_DIR/test/fixtures/cache_semantics/bind.cache" "$COMPLETED_DIR/bind9.before.cache.txt"
cp "$ROOT_DIR/test/fixtures/cache_semantics/bind.cache" "$COMPLETED_DIR/bind9.after.cache.txt"
cp "$ROOT_DIR/test/fixtures/cache_semantics/unbound.cache" "$COMPLETED_DIR/unbound.before.cache.txt"
cp "$ROOT_DIR/test/fixtures/cache_semantics/unbound.cache" "$COMPLETED_DIR/unbound.after.cache.txt"

jq -n --arg id "$SAMPLE_ID" '{
  schema_version: 1,
  generated_at: "2026-03-23T00:00:00Z",
  sample_id: $id,
  status: "completed"
}' >"$COMPLETED_DIR/sample.meta.json"

jq -n --arg id "$SAMPLE_ID" '{
  schema_version: 1,
  generated_at: "2026-03-23T00:00:00Z",
  sample_id: $id,
  status: "completed_no_diff",
  diff_class: "no_diff",
  filter_labels: [],
  cluster_key: "_",
  cache_delta_triggered: false,
  interesting_delta_count: 0,
  needs_manual_review: false,
  notes: []
}' >"$COMPLETED_DIR/triage.json"

cat >"$COMPLETED_DIR/oracle.json" <<'EOF'
{
  "bind9.stderr_parse_status": "ok",
  "unbound.stderr_parse_status": "ok",
  "bind9.parse_ok": true,
  "unbound.parse_ok": true,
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
}
EOF

jq -n --arg id "$SAMPLE_ID" '{
  schema_version: 1,
  sample_id: $id,
  cache_comparison_version: 1,
  cache_comparison_status: "comparable",
  diff_detected: false,
  resolver_diffs: [],
  cache_delta_triggered: false,
  interesting_delta_count: 0,
  bind9: {has_cache_diff: false, interesting_delta_count: 0, delta_items: []},
  unbound: {has_cache_diff: false, interesting_delta_count: 0, delta_items: []}
}' >"$COMPLETED_DIR/cache_diff.json"

jq -n --arg id "$SAMPLE_ID" '{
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
}' >"$COMPLETED_DIR/state_fingerprint.json"

run_cli follow-diff-once >/dev/null

jq -e --arg id "$SAMPLE_ID" '
  .sample_id == $id and
  .status == "completed" and
  (.first_seen_ts | type == "string" and length > 0)
' "$COMPLETED_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: first_seen_ts 或 completed 状态校验失败\n' >&2
	exit 1
}
jq -r '.first_seen_ts' "$COMPLETED_DIR/sample.meta.json" >"$FIRST_SEEN_SNAPSHOT"

run_cli follow-diff-once >/dev/null

FIRST_SEEN_BEFORE="$(cat "$FIRST_SEEN_SNAPSHOT")"
QUEUE_EVENT_ID="${QUEUE_FILE##*/}"

jq -e --arg id "$SAMPLE_ID" --arg ts "$FIRST_SEEN_BEFORE" '
  .sample_id == $id and
  .status == "completed" and
  .first_seen_ts == $ts
' "$COMPLETED_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: 二次 follow-diff-once 后 sample.meta.json 被异常修改\n' >&2
	exit 1
}

jq -e --arg qid "$QUEUE_EVENT_ID" '
  .schema_version == 1 and
  (.last_scan_ts | type == "string" and length > 0) and
  (.running_sample_id == null or .running_sample_id == "") and
  .last_queue_event_id == $qid
' "$STATE_FILE" >/dev/null || {
	printf 'ASSERT FAIL: 二次 follow-diff-once 后 state 校验失败\n' >&2
	exit 1
}

run_cli triage-report >/dev/null
assert_file_exists "$FOLLOW_ROOT/cluster_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/status_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/triage_report.md"
assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" "completed_no_diff"

echo "PASS: follow-diff pipeline regression test passed"
