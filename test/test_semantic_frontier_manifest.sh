#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-semantic-frontier.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"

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

assert_file_not_exists() {
	local path="$1"
	if [ -e "$path" ]; then
		printf 'ASSERT FAIL: 不期望存在文件 %s\n' "$path" >&2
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

run_cli() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		ENABLE_DST1_MUTATOR=0 \
		ENABLE_CACHE_DELTA=1 \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC=1 \
		"$DNSLABCTL_BIN" "$@"
}

assert_report_fail_closed() {
	local root="$1"
	local stderr_path="$2"
	shift 2

	if run_cli report --root "$root" >/dev/null 2>"$stderr_path"; then
		printf 'ASSERT FAIL: report 对坏 truth-source 输入不应成功: %s\n' "$root" >&2
		exit 1
	fi

	assert_file_contains "$stderr_path" '样本 semantic truth-source 无效:'
	for expected in "$@"; do
		assert_file_contains "$stderr_path" "$expected"
	done
	assert_file_not_exists "$root/high_value_samples.txt"
	assert_file_not_exists "$root/semantic_frontier_manifest.json"
}

write_sample() {
	local sid="$1" ast="$2" sem="$3" cand="$4" rev="$5" art="$6"
	local sdir="$FOLLOW_ROOT/$sid"
	mkdir -p "$sdir"
	jq -n --arg id "$sid" '{sample_id:$id}' >"$sdir/sample.meta.json"
	jq -n --arg id "$sid" --arg ast "$ast" --arg sem "$sem" --argjson cand "$cand" --argjson rev "$rev" '{
	  schema_version: 1,
	  generated_at: "2026-03-25T00:00:00Z",
	  sample_id: $id,
	  status: "completed",
	  diff_class: $sem,
	  analysis_state: $ast,
	  exclude_reason: null,
	  semantic_outcome: $sem,
	  failure_taxonomy_version: 1,
	  failure_bucket_primary: "semantic_diff",
	  failure_bucket_detail: $sem,
	  oracle_audit_candidate: $cand,
	  case_study_candidate: ($cand and $rev),
	  manual_truth_status: (if $cand then "not_started" else "not_applicable" end),
	  filter_labels: [],
	  cluster_key: $id,
	  cache_delta_triggered: ($sem == "cache_diff_interesting"),
	  interesting_delta_count: (if $sem == "cache_diff_interesting" then 1 else 0 end),
	  needs_manual_review: $rev,
	  notes: []
	}' >"$sdir/triage.json"
	if [ -n "$art" ]; then
		printf '%s' "$sid" >"$sdir/$art"
	fi
}

mkdir -p "$FOLLOW_ROOT"
write_sample "sample-t3-oracle-cache" "included" "oracle_and_cache_diff" true true "sample.bin"
write_sample "sample-t3-oracle" "included" "oracle_diff" true true "transcript"
write_sample "sample-t3-cache" "included" "cache_diff_interesting" false true "sample.bin"
write_sample "sample-t2-audit" "excluded" "no_diff" true false "sample.bin"
write_sample "sample-t1-review" "excluded" "no_diff" false true "sample.bin"
write_sample "sample-t0-other" "included" "no_diff" false false "sample.bin"
write_sample "sample-missing" "included" "oracle_diff" true true ""

CORRUPT_TRIAGE_ROOT="$WORKDIR/corrupt-triage"
CORRUPT_META_ROOT="$WORKDIR/corrupt-meta"
TYPE_INVALID_TRIAGE_ROOT="$WORKDIR/type-invalid-triage"
MISSING_META_ROOT="$WORKDIR/missing-meta"
INVALID_UTF8_META_ROOT="$WORKDIR/invalid-utf8-meta"
DIRECTORY_META_ROOT="$WORKDIR/directory-meta"

valid_triage_json() {
	jq -n --arg id "$1" '{
	  schema_version: 1, generated_at: "2026-03-25T00:00:00Z", sample_id: $id,
	  status: "completed", diff_class: "oracle_diff", analysis_state: "included", exclude_reason: null,
	  semantic_outcome: "oracle_diff", failure_taxonomy_version: 1, failure_bucket_primary: "semantic_diff",
	  failure_bucket_detail: "oracle_diff", oracle_audit_candidate: true, case_study_candidate: true,
	  manual_truth_status: "not_started", filter_labels: [], cluster_key: $id,
	  cache_delta_triggered: false, interesting_delta_count: 0, needs_manual_review: true, notes: []
	}'
}

mkdir -p "$CORRUPT_TRIAGE_ROOT/sample-corrupt-triage"
jq -n '{sample_id:"sample-corrupt-triage"}' >"$CORRUPT_TRIAGE_ROOT/sample-corrupt-triage/sample.meta.json"
printf 'A' >"$CORRUPT_TRIAGE_ROOT/sample-corrupt-triage/sample.bin"
printf '{"broken":' >"$CORRUPT_TRIAGE_ROOT/sample-corrupt-triage/triage.json"

mkdir -p "$CORRUPT_META_ROOT/sample-corrupt-meta"
valid_triage_json "sample-corrupt-meta" >"$CORRUPT_META_ROOT/sample-corrupt-meta/triage.json"
printf 'B' >"$CORRUPT_META_ROOT/sample-corrupt-meta/sample.bin"
printf '{"broken":' >"$CORRUPT_META_ROOT/sample-corrupt-meta/sample.meta.json"

mkdir -p "$TYPE_INVALID_TRIAGE_ROOT/sample-type-invalid-triage"
jq -n '{sample_id:"sample-type-invalid-triage"}' >"$TYPE_INVALID_TRIAGE_ROOT/sample-type-invalid-triage/sample.meta.json"
printf 'C' >"$TYPE_INVALID_TRIAGE_ROOT/sample-type-invalid-triage/sample.bin"
printf '["not-an-object"]\n' >"$TYPE_INVALID_TRIAGE_ROOT/sample-type-invalid-triage/triage.json"

mkdir -p "$MISSING_META_ROOT/sample-missing-meta"
valid_triage_json "sample-missing-meta" >"$MISSING_META_ROOT/sample-missing-meta/triage.json"
printf 'D' >"$MISSING_META_ROOT/sample-missing-meta/sample.bin"

mkdir -p "$INVALID_UTF8_META_ROOT/sample-invalid-utf8-meta"
valid_triage_json "sample-invalid-utf8-meta" >"$INVALID_UTF8_META_ROOT/sample-invalid-utf8-meta/triage.json"
printf 'E' >"$INVALID_UTF8_META_ROOT/sample-invalid-utf8-meta/sample.bin"
printf '\xff\xfe{not-utf8}' >"$INVALID_UTF8_META_ROOT/sample-invalid-utf8-meta/sample.meta.json"

mkdir -p "$DIRECTORY_META_ROOT/sample-directory-meta/sample.meta.json"
valid_triage_json "sample-directory-meta" >"$DIRECTORY_META_ROOT/sample-directory-meta/triage.json"
printf 'F' >"$DIRECTORY_META_ROOT/sample-directory-meta/sample.bin"

run_cli report --root "$FOLLOW_ROOT" >/dev/null

assert_file_exists "$FOLLOW_ROOT/high_value_samples.txt"
assert_file_exists "$FOLLOW_ROOT/semantic_frontier_manifest.json"

FOLLOW_ROOT_REAL="$(cd "$FOLLOW_ROOT" && pwd -P)"
jq -e --arg r "$FOLLOW_ROOT_REAL" '
  (keys | sort) == ["contract_name","contract_version","entries","generated_at","root"] and
  .contract_name == "semantic_frontier_manifest" and
  .contract_version == 1 and
  (.generated_at | type == "string" and length > 0) and
  .root == $r and
  .entries == [
    {sample_path:($r+"/sample-t3-oracle-cache/sample.bin"),sample_id:"sample-t3-oracle-cache",analysis_state:"included",semantic_outcome:"oracle_and_cache_diff",oracle_audit_candidate:true,needs_manual_review:true,priority_tier:3},
    {sample_path:($r+"/sample-t3-oracle/transcript"),sample_id:"sample-t3-oracle",analysis_state:"included",semantic_outcome:"oracle_diff",oracle_audit_candidate:true,needs_manual_review:true,priority_tier:3},
    {sample_path:($r+"/sample-t3-cache/sample.bin"),sample_id:"sample-t3-cache",analysis_state:"included",semantic_outcome:"cache_diff_interesting",oracle_audit_candidate:false,needs_manual_review:true,priority_tier:3},
    {sample_path:($r+"/sample-t2-audit/sample.bin"),sample_id:"sample-t2-audit",analysis_state:"excluded",semantic_outcome:"no_diff",oracle_audit_candidate:true,needs_manual_review:false,priority_tier:2},
    {sample_path:($r+"/sample-t1-review/sample.bin"),sample_id:"sample-t1-review",analysis_state:"excluded",semantic_outcome:"no_diff",oracle_audit_candidate:false,needs_manual_review:true,priority_tier:1},
    {sample_path:($r+"/sample-t0-other/sample.bin"),sample_id:"sample-t0-other",analysis_state:"included",semantic_outcome:"no_diff",oracle_audit_candidate:false,needs_manual_review:false,priority_tier:0}
  ]
' "$FOLLOW_ROOT/semantic_frontier_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: semantic_frontier_manifest.json 校验失败\n' >&2
	cat "$FOLLOW_ROOT/semantic_frontier_manifest.json" >&2
	exit 1
}

expected_txt="$(jq -r '.entries[] | select(.priority_tier > 0) | .sample_path' "$FOLLOW_ROOT/semantic_frontier_manifest.json")"
actual_txt="$(cat "$FOLLOW_ROOT/high_value_samples.txt")"
[ "$actual_txt" = "$expected_txt" ] || {
	printf 'ASSERT FAIL: high_value_samples.txt 不一致\n' >&2
	exit 1
}

assert_report_fail_closed \
	"$CORRUPT_TRIAGE_ROOT" \
	"$WORKDIR/corrupt-triage.stderr" \
	'file=triage.json' \
	'reason=JSON 损坏'

assert_report_fail_closed \
	"$CORRUPT_META_ROOT" \
	"$WORKDIR/corrupt-meta.stderr" \
	'file=sample.meta.json' \
	'reason=JSON 损坏'

assert_report_fail_closed \
	"$TYPE_INVALID_TRIAGE_ROOT" \
	"$WORKDIR/type-invalid-triage.stderr" \
	'file=triage.json' \
	'reason=JSON 顶层类型无效（期望 object）'

assert_report_fail_closed \
	"$MISSING_META_ROOT" \
	"$WORKDIR/missing-meta.stderr" \
	'file=sample.meta.json' \
	'reason=文件缺失'

assert_report_fail_closed \
	"$INVALID_UTF8_META_ROOT" \
	"$WORKDIR/invalid-utf8-meta.stderr" \
	'file=sample.meta.json' \
	'reason=UTF-8 解码失败'

assert_report_fail_closed \
	"$DIRECTORY_META_ROOT" \
	"$WORKDIR/directory-meta.stderr" \
	'file=sample.meta.json' \
	'reason=文件读取失败'

printf 'PASS: semantic frontier manifest regression test passed\n'
