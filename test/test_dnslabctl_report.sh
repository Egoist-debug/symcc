#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-report.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow"
BAD_ROOT="$WORKDIR/bad-follow"
MANIFEST_DIR="$WORKDIR/semantic-export"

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
		printf '实际内容:\n' >&2
		cat "$path" >&2
		exit 1
	fi
}

mkdir -p "$FOLLOW_ROOT/sample-a" "$FOLLOW_ROOT/sample-b" "$BAD_ROOT/sample-bad" "$MANIFEST_DIR"

printf 'sample-a' >"$FOLLOW_ROOT/sample-a/sample.bin"
SAMPLE_A_REAL="$(cd "$FOLLOW_ROOT/sample-a" && pwd -P)/sample.bin"
jq -n --arg src "$SAMPLE_A_REAL" '{sample_id:"sample-a",source_queue_file:$src}' >"$FOLLOW_ROOT/sample-a/sample.meta.json"
jq -n '{
  sample_id:"sample-a",status:"completed_oracle_diff",cluster_key:"cluster-a",
  analysis_state:"included",semantic_outcome:"oracle_diff",oracle_audit_candidate:true,
  needs_manual_review:true,filter_labels:[]
}' >"$FOLLOW_ROOT/sample-a/triage.json"

printf 'sample-b' >"$FOLLOW_ROOT/sample-b/transcript"
jq -n '{sample_id:"sample-b"}' >"$FOLLOW_ROOT/sample-b/sample.meta.json"
jq -n '{
  sample_id:"sample-b",status:"completed_no_diff",cluster_key:"_",
  analysis_state:"excluded",semantic_outcome:"no_diff",oracle_audit_candidate:false,
  needs_manual_review:true,filter_labels:["review_only"]
}' >"$FOLLOW_ROOT/sample-b/triage.json"

jq -n '{sample_id:"sample-bad"}' >"$BAD_ROOT/sample-bad/sample.meta.json"
printf '{"broken":' >"$BAD_ROOT/sample-bad/triage.json"

env \
	SYMCC_HIGH_VALUE_MANIFEST="$MANIFEST_DIR/high_value_samples.txt" \
	"$DNSLABCTL_BIN" report --root "$FOLLOW_ROOT" >"$WORKDIR/report.json"

assert_file_exists "$FOLLOW_ROOT/cluster_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/status_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/triage_report.md"
assert_file_exists "$MANIFEST_DIR/high_value_samples.txt"
assert_file_exists "$MANIFEST_DIR/semantic_frontier_manifest.json"

assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" $'status\tcount'
assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" $'completed_no_diff\t1'
assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" $'completed_oracle_diff\t1'
assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" $'__total__\t2'
assert_file_contains "$FOLLOW_ROOT/cluster_summary.tsv" $'cluster-a\t1\tsample-a'
assert_file_contains "$FOLLOW_ROOT/cluster_summary.tsv" $'review_only\t1\tsample-b'
assert_file_contains "$FOLLOW_ROOT/cluster_summary.tsv" $'__total__\t2\t-'
assert_file_contains "$FOLLOW_ROOT/triage_report.md" '# DNS Diff Triage Report'

FOLLOW_ROOT_REAL="$(cd "$FOLLOW_ROOT" && pwd -P)"
SAMPLE_A_PATH="$FOLLOW_ROOT_REAL/sample-a/sample.bin"
SAMPLE_B_PATH="$FOLLOW_ROOT_REAL/sample-b/transcript"

jq -e '.sample_count == 2 and .semantic_frontier_entry_count == 2' "$WORKDIR/report.json" >/dev/null || {
	printf 'ASSERT FAIL: report.json 校验失败\n' >&2
	cat "$WORKDIR/report.json" >&2
	exit 1
}
jq -e --arg pa "$SAMPLE_A_PATH" --arg pb "$SAMPLE_B_PATH" '
  (.entries | type == "array" and length == 2) and
  ([.entries[] | .sample_path] == [$pa, $pb]) and
  ([.entries[] | .priority_tier] == [3, 1])
' "$MANIFEST_DIR/semantic_frontier_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: semantic_frontier_manifest.json 校验失败\n' >&2
	cat "$MANIFEST_DIR/semantic_frontier_manifest.json" >&2
	exit 1
}

expected_manifest="$(printf '%s\n%s\n' "$SAMPLE_A_PATH" "$SAMPLE_B_PATH")"
actual_manifest="$(cat "$MANIFEST_DIR/high_value_samples.txt")"
if [ "$actual_manifest" != "$expected_manifest" ]; then
	printf 'ASSERT FAIL: high_value_samples.txt 不符合预期\n' >&2
	exit 1
fi

if "$DNSLABCTL_BIN" report --root "$BAD_ROOT" >/dev/null 2>"$WORKDIR/bad.stderr"; then
	printf 'ASSERT FAIL: 坏 triage 输入不应成功\n' >&2
	exit 1
fi
assert_file_contains "$WORKDIR/bad.stderr" '样本 semantic truth-source 无效:'
assert_file_contains "$WORKDIR/bad.stderr" 'file=triage.json'

printf 'PASS: dnslabctl report regression test passed\n'
