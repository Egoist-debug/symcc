#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-case-study.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"
EMPTY_ROOT="$WORKDIR/follow_diff_empty"
BAD_ROOT="$WORKDIR/follow_diff_bad"
TRANSCRIPT_ROOT="$WORKDIR/follow_diff_transcript"
CAMPAIGN_REPORT_DIR="$WORKDIR/campaign_report"
EMPTY_REPORT_DIR="$WORKDIR/campaign_report_empty"
BAD_REPORT_DIR="$WORKDIR/campaign_report_bad"
TRANSCRIPT_CPP_REPORT_DIR="$WORKDIR/campaign_report_transcript_cpp"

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
	env ROOT_DIR="$ROOT_DIR" "$DNSLABCTL_BIN" "$@"
}

assert_case_study_fail_closed() {
	local root="$1"
	local report_dir="$2"
	local stderr_path="$3"
	shift 3

	if run_cli case-study-export --root "$root" --campaign-report-dir "$report_dir" >/dev/null 2>"$stderr_path"; then
		printf 'ASSERT FAIL: case-study-export 对坏 truth-source 输入不应成功: %s\n' "$root" >&2
		exit 1
	fi

	assert_file_contains "$stderr_path" '样本 semantic truth-source 无效:'
	for expected in "$@"; do
		assert_file_contains "$stderr_path" "$expected"
	done
	assert_file_not_exists "$report_dir/case_studies/index.tsv"
}

write_cs_sample() {
	local root_dir="$1" sid="$2" status="$3" failure_json="$4" oracle_diff="$5" interesting="$6"
	local t_status="$7" diff_class="$8" astate="$9" soutcome="${10}" primary="${11}" detail="${12}"
	local rev="${13}" labels_json="${14}" notes_json="${15}" oac="${16}" csc="${17}" mtruth="${18}"
	local sdir="$root_dir/$sid"
	mkdir -p "$sdir"
	jq -n --arg id "$sid" --arg st "$status" --argjson fail "$failure_json" '
	  {schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,status:$st,sample_sha1:("sha1-"+$id),sample_size:4,sample_path:("/fixtures/"+$id+".bin")} +
	  (if $fail == null then {} else {failure:$fail} end)
	' >"$sdir/sample.meta.json"
	if [ "$status" = "failed" ]; then
		jq -n --arg id "$sid" '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id}' >"$sdir/oracle.json"
	elif [ "$oracle_diff" = "incomplete" ]; then
		jq -n --arg id "$sid" '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"missing_summary"}' >"$sdir/oracle.json"
	else
		local u_pok=true
		[ "$oracle_diff" = "true" ] && u_pok=false
		jq -n --arg id "$sid" --argjson upok "$u_pok" '{
		  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,
		  "bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok",
		  "bind9.parse_ok":true,"unbound.parse_ok":$upok,
		  "bind9.resolver_fetch_started":true,"unbound.resolver_fetch_started":true,
		  "bind9.response_accepted":true,"unbound.response_accepted":true,
		  "bind9.second_query_hit":false,"unbound.second_query_hit":false,
		  "bind9.cache_entry_created":false,"unbound.cache_entry_created":false,
		  "bind9.timeout":false,"unbound.timeout":false
		}' >"$sdir/oracle.json"
	fi
	jq -n --arg id "$sid" --argjson intr "$interesting" '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,cache_delta_triggered:$intr,
	  bind9:{has_cache_diff:$intr,interesting_delta_count:(if $intr then 1 else 0 end),delta_items:(if $intr then [{kind:"added",fields:{resolver:"bind9",qname:($id+".example."),qtype:"A"}}] else [] end)},
	  unbound:{has_cache_diff:false,interesting_delta_count:0,delta_items:[]}
	}' >"$sdir/cache_diff.json"
	jq -n --arg id "$sid" --arg st "$t_status" --arg dc "$diff_class" --arg ast "$astate" \
	  --arg sem "$soutcome" --arg pri "$primary" --arg det "$detail" --argjson rev "$rev" \
	  --argjson lbl "$labels_json" --argjson notes "$notes_json" --argjson oac "$oac" --argjson csc "$csc" \
	  --arg mt "$mtruth" --argjson intr "$interesting" '
	  {
	    schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,status:$st,diff_class:$dc,
	    analysis_state:$ast,exclude_reason:(if $ast == "excluded" then $pri else null end),
	    semantic_outcome:$sem,failure_taxonomy_version:1,failure_bucket_primary:$pri,failure_bucket_detail:$det,
	    oracle_audit_candidate:$oac,case_study_candidate:$csc,manual_truth_status:$mt,
	    filter_labels:$lbl,cluster_key:($st+"|"+$dc+"|"+(if ($lbl|length)>0 then ($lbl|join(",")) else "_" end)+"|fp:iterative->iterative"),
	    cache_delta_triggered:$intr,interesting_delta_count:(if $intr then 1 else 0 end),needs_manual_review:$rev,notes:$notes
	  }
	' >"$sdir/triage.json"
	printf '\x01\x02\x03\x04' >"$sdir/sample.bin"
	printf '===== bind9.after =====\nORACLE_SUMMARY sample=%s parse_ok=1\n' "$sid" >"$sdir/bind9.stderr"
	printf '===== unbound.after =====\nORACLE_SUMMARY sample=%s parse_ok=1\n' "$sid" >"$sdir/unbound.stderr"
	for r in bind9 unbound; do
		printf 'before\n' >"$sdir/$r.before.cache.txt"
		printf 'after\n' >"$sdir/$r.after.cache.txt"
	done
}

write_main_fixture_root() {
	mkdir -p "$FOLLOW_ROOT"
	write_cs_sample "$FOLLOW_ROOT" "sample-001" "completed" null true true "completed_oracle_diff" "oracle_and_cache_diff" "included" "oracle_and_cache_diff" "semantic_diff" "oracle_and_cache_diff" true '["oracle_diff","cache_diff_present","cache_delta_review"]' '["oracle 与 cache 差异同时命中"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-002" "completed" null true false "completed_oracle_diff" "oracle_diff" "included" "oracle_diff" "semantic_diff" "oracle_diff" true '["oracle_diff"]' '["oracle parse_ok 字段不一致"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-003" "completed" null true false "completed_oracle_diff" "oracle_diff" "included" "oracle_diff" "semantic_diff" "oracle_diff" true '["oracle_diff"]' '["oracle parse_ok 字段不一致"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-004" "completed" null true true "completed_oracle_diff" "oracle_and_cache_diff" "included" "oracle_and_cache_diff" "semantic_diff" "oracle_and_cache_diff" true '["oracle_diff","cache_diff_present","cache_delta_review"]' '["oracle 与 cache 差异同时命中"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-005" "completed" null false true "completed_cache_changed_needs_review" "cache_diff_interesting" "included" "cache_diff_interesting" "semantic_diff" "cache_diff_interesting" true '["cache_diff_present","cache_delta_review"]' '["cache interesting delta 命中"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-006" "completed" null false true "completed_cache_changed_needs_review" "cache_diff_interesting" "included" "cache_diff_interesting" "semantic_diff" "cache_diff_interesting" true '["cache_diff_present","cache_delta_review"]' '["cache interesting delta 命中"]' true true "not_started"
	write_cs_sample "$FOLLOW_ROOT" "sample-007" "completed" null false false "completed_no_diff" "no_diff" "included" "no_diff" "valid_negative" "no_diff" false '[]' '["无结构化差异"]' false false "not_applicable"
	write_cs_sample "$FOLLOW_ROOT" "failed_replay" "failed" '{"kind":"replay_error","reason":"missing_artifact","message":"oracle 缺失","artifact_path":"oracle.json"}' false false "failed_replay" "replay_incomplete" "excluded" "replay_missing_artifact" "infra_artifact_failure" "replay_missing_artifact" true '["oracle_missing","replay_missing_artifact"]' '["oracle.json 缺失，作为 replay 缺件失败"]' false false "not_applicable"
	write_cs_sample "$FOLLOW_ROOT" "failed_parse" "completed" null incomplete false "failed_parse" "oracle_parse_incomplete" "unknown" "oracle_parse_incomplete" "input_parse_failure" "oracle_parse_incomplete" true '["oracle_parse_incomplete"]' '["oracle parse 不完整"]' false false "not_applicable"
}

write_empty_fixture_root() {
	mkdir -p "$EMPTY_ROOT"
	write_cs_sample "$EMPTY_ROOT" "failed_only" "failed" null incomplete false "failed_parse" "oracle_parse_incomplete" "unknown" "oracle_parse_incomplete" "input_parse_failure" "oracle_parse_incomplete" true '["oracle_parse_incomplete"]' '["oracle parse 不完整"]' false false "not_applicable"
	write_cs_sample "$EMPTY_ROOT" "no_diff_only" "completed" null false false "completed_no_diff" "no_diff" "included" "no_diff" "valid_negative" "no_diff" false '[]' '["无结构化差异"]' false false "not_applicable"
}

write_bad_fixture_root() {
	mkdir -p "$BAD_ROOT"
	write_cs_sample "$BAD_ROOT" "sample-bad-oracle" "completed" null false false "completed_oracle_diff" "oracle_diff" "included" "oracle_diff" "semantic_diff" "oracle_diff" true '["oracle_diff"]' '["bad oracle fixture"]' true true "not_started"
	printf '{broken' >"$BAD_ROOT/sample-bad-oracle/oracle.json"
}

write_transcript_fixture_root() {
	mkdir -p "$TRANSCRIPT_ROOT"
	write_cs_sample "$TRANSCRIPT_ROOT" "sample-transcript" "completed" null true false "completed_oracle_diff" "oracle_diff" "included" "oracle_diff" "semantic_diff" "oracle_diff" true '["oracle_diff"]' '["transcript fallback"]' true true "not_started"
	rm -f "$TRANSCRIPT_ROOT/sample-transcript/sample.bin"
	printf 'hello-world' >"$TRANSCRIPT_ROOT/sample-transcript/transcript"
}

assert_case_study_contract() {
	local follow_real report_real case_dir index_path expected_hdr actual_hdr
	follow_real="$(cd "$FOLLOW_ROOT" && pwd -P)"
	report_real="$(cd "$CAMPAIGN_REPORT_DIR" && pwd -P)"
	case_dir="$report_real/case_studies"
	index_path="$case_dir/index.tsv"
	expected_hdr=$'sample_id\tsemantic_outcome\tselection_reason\tcase_study_path'
	actual_hdr="$(head -n 1 "$index_path")"
	[ "$actual_hdr" = "$expected_hdr" ] || { printf 'ASSERT FAIL: index.tsv 表头不匹配\n' >&2; exit 1; }

	local actual_order expected_order
	actual_order="$(awk -F'\t' 'NR>1 {print $1}' "$index_path")"
	expected_order="$(printf 'sample-001\nsample-002\nsample-003\nsample-004\nsample-005')"
	[ "$actual_order" = "$expected_order" ] || { printf 'ASSERT FAIL: index.tsv 顺序异常\n' >&2; exit 1; }

	local row_idx=0 sid outcome reason cs_path
	while IFS=$'\t' read -r sid outcome reason cs_path; do
		row_idx=$((row_idx + 1))
		[ "$row_idx" -eq 1 ] && continue
		local sdir="$follow_real/$sid"
		local expected_cs="$case_dir/$sid.json"
		local cs_real
		cs_real="$(cd "$(dirname "$cs_path")" && pwd -P)/$(basename "$cs_path")"
		[ "$cs_real" = "$expected_cs" ] || { printf 'ASSERT FAIL: %s case_study_path 不匹配\n' "$sid" >&2; exit 1; }
		jq -e --arg id "$sid" --arg rsn "$reason" --arg out "$outcome" --arg sd "$sdir" '
		  has("sample_id") and has("selection_reason") and has("replay_command") and has("raw_evidence") and
		  has("automated_summary") and has("manual_truth") and has("claim_scope") and has("limitations") and
		  .sample_id == $id and .selection_reason == $rsn and
		  (.replay_command | type == "string" and length > 0) and
		  (if $id == "sample-005" then (.selection_reason | contains("次优先级")) else (.selection_reason | contains("高优先级")) end) and
		  (.raw_evidence.paths | keys | sort) == [
		    "bind9_after_cache_path","bind9_before_cache_path","bind9_stderr_path","cache_diff_path","oracle_path",
		    "sample_bin_path","sample_meta_path","triage_path","unbound_after_cache_path","unbound_before_cache_path","unbound_stderr_path"
		  ] and
		  .raw_evidence.paths.sample_meta_path == ($sd + "/sample.meta.json") and
		  .raw_evidence.paths.oracle_path == ($sd + "/oracle.json") and
		  .raw_evidence.paths.cache_diff_path == ($sd + "/cache_diff.json") and
		  .raw_evidence.paths.triage_path == ($sd + "/triage.json") and
		  .raw_evidence.paths.sample_bin_path == ($sd + "/sample.bin") and
		  .raw_evidence.paths.bind9_stderr_path == ($sd + "/bind9.stderr") and
		  .raw_evidence.paths.unbound_stderr_path == ($sd + "/unbound.stderr") and
		  .raw_evidence.paths.bind9_before_cache_path == ($sd + "/bind9.before.cache.txt") and
		  .raw_evidence.paths.bind9_after_cache_path == ($sd + "/bind9.after.cache.txt") and
		  .raw_evidence.paths.unbound_before_cache_path == ($sd + "/unbound.before.cache.txt") and
		  .raw_evidence.paths.unbound_after_cache_path == ($sd + "/unbound.after.cache.txt") and
		  .raw_evidence.triage.analysis_state == "included" and
		  .raw_evidence.triage.semantic_outcome == $out and
		  .raw_evidence.sample_bin.exists == true and
		  .raw_evidence.sample_bin.size == 4 and
		  .raw_evidence.stderr.bind9.exists == true and
		  .raw_evidence.stderr.unbound.exists == true and
		  .automated_summary.semantic_outcome == $out and
		  (.automated_summary.summary_text | type == "string" and length > 0) and
		  (.automated_summary.filter_labels | type == "array") and
		  (.automated_summary.notes | type == "array") and
		  .manual_truth == {status:"not_started",reviewer_primary:"",reviewer_secondary:"",adjudicator:"",judgment:"",notes:"",decided_at:""} and
		  (.claim_scope | type == "array" and length > 0) and
		  (.limitations | type == "array" and length > 0)
		' "$expected_cs" >/dev/null || {
			printf 'ASSERT FAIL: %s.json 契约校验失败\n' "$sid" >&2
			cat "$expected_cs" >&2
			exit 1
		}
		jq -e '(has("manual_truth") | not) and .manual_truth_status == "not_started"' "$sdir/triage.json" >/dev/null || {
			printf 'ASSERT FAIL: %s triage.json 被异常改写\n' "$sid" >&2
			exit 1
		}
	done <"$index_path"

	for sid in failed_replay failed_parse sample-006 sample-007; do
		assert_file_not_exists "$case_dir/$sid.json"
	done
}

assert_empty_export_contract() {
	local case_dir="$EMPTY_REPORT_DIR/case_studies"
	[ "$(wc -l <"$case_dir/index.tsv")" -eq 1 ]
	[ "$(head -n 1 "$case_dir/index.tsv")" = $'sample_id\tsemantic_outcome\tselection_reason\tcase_study_path' ]
	local json_cnt
	json_cnt="$(find "$case_dir" -maxdepth 1 -name '*.json' | wc -l)"
	[ "$json_cnt" -eq 0 ]
}

assert_transcript_export_contract() {
	local root_real report_real case_dir
	root_real="$(cd "$TRANSCRIPT_ROOT" && pwd -P)"
	report_real="$(cd "$TRANSCRIPT_CPP_REPORT_DIR" && pwd -P)"
	case_dir="$report_real/case_studies"
	[ "$(awk 'END{print NR-1}' "$case_dir/index.tsv")" -eq 1 ]
	[ "$(awk -F'\t' 'NR==2{print $1}' "$case_dir/index.tsv")" = "sample-transcript" ]
	jq -e --arg exp "$root_real/sample-transcript/transcript" '
	  .raw_evidence.paths.sample_bin_path == $exp and
	  .raw_evidence.sample_bin.exists == true and
	  .raw_evidence.sample_bin.size == 11 and
	  ([.claim_scope[] | contains("transcript")] | any)
	' "$case_dir/sample-transcript.json" >/dev/null || {
		printf 'ASSERT FAIL: sample-transcript.json 校验失败\n' >&2
		cat "$case_dir/sample-transcript.json" >&2
		exit 1
	}
}

write_main_fixture_root
write_empty_fixture_root
write_bad_fixture_root
write_transcript_fixture_root

run_cli case-study-export --root "$FOLLOW_ROOT" --campaign-report-dir "$CAMPAIGN_REPORT_DIR" --top-n 5 >/dev/null
assert_file_exists "$CAMPAIGN_REPORT_DIR/case_studies/index.tsv"
assert_file_exists "$CAMPAIGN_REPORT_DIR/case_studies/sample-001.json"
assert_file_exists "$CAMPAIGN_REPORT_DIR/case_studies/sample-005.json"
assert_file_not_exists "$CAMPAIGN_REPORT_DIR/case_studies/sample-006.json"
assert_case_study_contract

run_cli case-study-export --root "$EMPTY_ROOT" --campaign-report-dir "$EMPTY_REPORT_DIR" >/dev/null
assert_file_exists "$EMPTY_REPORT_DIR/case_studies/index.tsv"
assert_empty_export_contract

run_cli case-study-export --root "$TRANSCRIPT_ROOT" --campaign-report-dir "$TRANSCRIPT_CPP_REPORT_DIR" >/dev/null
assert_file_exists "$TRANSCRIPT_CPP_REPORT_DIR/case_studies/index.tsv"
assert_file_exists "$TRANSCRIPT_CPP_REPORT_DIR/case_studies/sample-transcript.json"
assert_transcript_export_contract

assert_case_study_fail_closed \
	"$BAD_ROOT" \
	"$BAD_REPORT_DIR" \
	"$WORKDIR/case-study-bad.stderr" \
	'file=oracle.json' \
	'reason=JSON 损坏'

printf 'PASS: case study export contract test passed\n'
