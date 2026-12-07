#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"

resolve_helper_bin() {
	local best=""
	local best_mtime=-1
	local cand mtime
	for cand in \
		"$ROOT_DIR/build/linux/x86_64/release/symcc_fuzzing_helper" \
		"$ROOT_DIR/util/symcc_fuzzing_cpp/build/linux/x86_64/release/symcc_fuzzing_helper"
	do
		if [ -f "$cand" ] && [ -x "$cand" ]; then
			mtime="$(stat -c%Y "$cand" 2>/dev/null || echo 0)"
			if [ "$mtime" -ge "$best_mtime" ]; then
				best_mtime="$mtime"
				best="$cand"
			fi
		fi
	done
	[ -n "$best" ] || return 1
	printf '%s\n' "$best"
}

ensure_helper_bin() {
	xmake f -P "$ROOT_DIR/util/symcc_fuzzing_cpp" -m release >/dev/null
	xmake b -P "$ROOT_DIR/util/symcc_fuzzing_cpp" symcc_fuzzing_helper >/dev/null
	local helper_bin=""
	helper_bin="$(resolve_helper_bin || true)"
	if [[ -z "$helper_bin" ]]; then
		printf 'ASSERT FAIL: 未找到 symcc_fuzzing_helper，可执行文件构建失败\n' >&2
		exit 1
	fi
	printf '%s\n' "$helper_bin"
}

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

assert_file_not_contains() {
	local path="$1"
	local unexpected="$2"
	if grep -Fq -- "$unexpected" "$path"; then
		printf 'ASSERT FAIL: 不期望 %s 包含: %s\n' "$path" "$unexpected" >&2
		printf '实际内容:\n' >&2
		cat "$path" >&2
		exit 1
	fi
}

assert_running_sequence() {
	local log_file="$1"
	shift
	local -a expected=("$@")
	local -a actual=()
	local line
	while IFS= read -r line; do
		if [[ "$line" == *"Running SymCC on request sample "* ]]; then
			actual+=("${line#*Running SymCC on request sample }")
		fi
	done <"$log_file"
	local n="${#expected[@]}"
	if [ "${#actual[@]}" -lt "$n" ]; then
		printf 'ASSERT FAIL: helper 处理序列过短 actual=%s expected=%s\n' "${actual[*]-}" "${expected[*]}" >&2
		cat "$log_file" >&2 || true
		exit 1
	fi
	local i
	for ((i = 0; i < n; i++)); do
		if [ "${actual[$i]}" != "${expected[$i]}" ]; then
			printf 'ASSERT FAIL: helper 处理顺序不符合预期[%d]: actual=%s expected=%s\n' "$i" "${actual[$i]}" "${expected[$i]}" >&2
			cat "$log_file" >&2 || true
			exit 1
		fi
	done
}

assert_all_copy_counts_zero() {
	local log_file="$1" seen=0 line=""
	while IFS= read -r line; do
		if [[ "$line" =~ Generated\ [0-9]+\ test\ cases,\ copied\ ([0-9]+)\ to\ AFL\ queue ]]; then
			seen=1
			if [ "${BASH_REMATCH[1]}" -ne 0 ]; then
				printf 'ASSERT FAIL: semantic-only 调度不应向 AFL queue 复制新样本: %s\n' "$line" >&2
				cat "$log_file" >&2 || true
				exit 1
			fi
		fi
	done <"$log_file"
	if [ "$seen" -eq 0 ]; then
		printf 'ASSERT FAIL: 未找到 AFL queue copy summary\n' >&2
		cat "$log_file" >&2 || true
		exit 1
	fi
}

assert_no_symcc_queue_samples() {
	local queue_dir="$1"
	local found
	found="$(find "$queue_dir" -maxdepth 1 -type f -name '*,symcc' | sort)"
	if [ -n "$found" ]; then
		printf 'ASSERT FAIL: semantic-only 选择不应生成新的 AFL ,symcc 队列样本:\n%s\n' "$found" >&2
		exit 1
	fi
}

wait_for_log_line() {
	local log_file="$1"
	local expected="$2"
	local timeout_sec="$3"
	local deadline=$((SECONDS + timeout_sec))

	while (( SECONDS < deadline )); do
		if [[ -f "$log_file" ]] && grep -Fq -- "$expected" "$log_file"; then
			return 0
		fi
		sleep 0.1
	done

	printf 'ASSERT FAIL: 等待日志超时，未看到: %s\n' "$expected" >&2
	if [[ -f "$log_file" ]]; then
		cat "$log_file" >&2
	fi
	exit 1
}

advance_manifest_mtime() {
	sleep 1.1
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

prepare_fixture() {
	local work_root="$1"
	local out_dir="$work_root/afl_out"
	local run_name="exp"
	local fuzzer_name="master"
	local fuzzer_dir="$out_dir/$run_name/$fuzzer_name"
	local queue_dir="$fuzzer_dir/queue"

	mkdir -p "$queue_dir"
	printf '%s\n' 'command_line : /usr/bin/afl-fuzz -i in -o out -- /bin/true @@' > "$fuzzer_dir/fuzzer_stats"
	printf '%s\n' "$queue_dir"
}

write_sleep_target() {
	local path="$1"
	printf '#!/usr/bin/env bash\nsleep 2.0\n' >"$path"
	chmod +x "$path"
}

write_follow_sample() {
	local follow_root="$1"
	local sample_id="$2"
	local queue_file="$3"
	local analysis_state="$4"
	local semantic_outcome="$5"
	local oracle_audit_candidate="$6"
	local needs_manual_review="$7"

	local sdir="$follow_root/$sample_id"
	mkdir -p "$sdir"
	printf '%s' "$sample_id" >"$sdir/sample.bin"
	local qreal qname qsize
	qreal="$(cd "$(dirname "$queue_file")" && pwd -P)/$(basename "$queue_file")"
	qname="$(basename "$queue_file")"
	qsize="$(stat -c%s "$queue_file")"
	jq -n --arg id "$sample_id" --arg qn "$qname" --arg qr "$qreal" --argjson qs "$qsize" --arg st "$analysis_state" '{
	  schema_version: 1,
	  contract_version: 1,
	  generated_at: "2026-03-25T00:00:00Z",
	  sample_id: $id,
	  queue_event_id: $qn,
	  source_queue_file: $qr,
	  source_resolver: "bind9",
	  sample_sha1: null,
	  sample_size: $qs,
	  is_stateful: true,
	  afl_tags: [],
	  first_seen_ts: "2026-03-25T00:00:00Z",
	  status: "completed",
	  analysis_state: $st,
	  exclude_reason: null,
	  aggregation_key: null,
	  baseline_compare_key: null
	}' >"$sdir/sample.meta.json"
	jq -n --arg id "$sample_id" --arg st "$analysis_state" --arg sem "$semantic_outcome" --argjson cand "$oracle_audit_candidate" --argjson rev "$needs_manual_review" '{
	  schema_version: 1,
	  generated_at: "2026-03-25T00:00:00Z",
	  sample_id: $id,
	  status: "completed",
	  diff_class: $sem,
	  analysis_state: $st,
	  exclude_reason: null,
	  semantic_outcome: $sem,
	  failure_taxonomy_version: 1,
	  failure_bucket_primary: (if $sem != "no_diff" then "semantic_diff" else "no_failure" end),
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
}

assert_report_wiring() {
	local text_manifest="$1"
	local json_manifest="$2"
	local low_sample="$3"
	local mid_sample="$4"
	local high_sample="$5"
	local lr mr hr
	lr="$(cd "$(dirname "$low_sample")" && pwd -P)/$(basename "$low_sample")"
	mr="$(cd "$(dirname "$mid_sample")" && pwd -P)/$(basename "$mid_sample")"
	hr="$(cd "$(dirname "$high_sample")" && pwd -P)/$(basename "$high_sample")"

	jq -e --arg h "$hr" --arg m "$mr" --arg l "$lr" '
	  (.entries | type == "array") and
	  ([.entries[] | .sample_path] == [$h, $m, $l]) and
	  ([.entries[] | .priority_tier] == [3, 2, 1]) and
	  (.generated_at | type == "string" and length > 0)
	' "$json_manifest" >/dev/null || {
		printf 'ASSERT FAIL: semantic_frontier_manifest 顺序或字段不符合预期\n' >&2
		cat "$json_manifest" >&2
		exit 1
	}

	local expected_txt actual_txt
	expected_txt="$(printf '%s\n%s\n%s' "$hr" "$mr" "$lr")"
	actual_txt="$(cat "$text_manifest")"
	[ "$actual_txt" = "$expected_txt" ] || {
		printf 'ASSERT FAIL: high_value manifest 未与 semantic frontier queue 路径对齐\n' >&2
		exit 1
	}
}

assert_close_summary_semantic_context() {
	local close_dir="$1"
	local follow_root="$2"
	local close_work="$close_dir/work"
	mkdir -p "$close_work" "$close_dir/bind9/afl_out/master/queue"
	cp -R "$follow_root" "$close_work/follow_diff"
	local copy_text="$close_dir/high_value_samples.txt"
	local copy_json="$close_dir/semantic_frontier_manifest.json"
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$close_work" \
		BIND9_WORK_DIR="$close_dir/bind9" \
		SYMCC_HIGH_VALUE_MANIFEST="$copy_text" \
		FOLLOW_DIFF_INTERVAL_SEC=0.1 \
		FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
		"$DNSLABCTL_BIN" campaign-close --budget-sec 2 >/dev/null

	local copy_text_real copy_json_real
	copy_text_real="$(cd "$(dirname "$copy_text")" && pwd -P)/$(basename "$copy_text")"
	copy_json_real="$(cd "$(dirname "$copy_json")" && pwd -P)/$(basename "$copy_json")"
	jq -e --arg tp "$copy_text_real" --arg jp "$copy_json_real" '
	  (.phase_context.semantic_frontier_manifest | type == "object") and
	  .phase_context.semantic_frontier_manifest.path == $jp and
	  .phase_context.semantic_frontier_manifest.sidecar_exists == true and
	  .phase_context.semantic_frontier_manifest.sidecar_status == "present" and
	  .phase_context.semantic_frontier_manifest.entry_count == 3 and
	  .phase_context.triage_report.high_value_manifest == $tp and
	  .phase_context.triage_report.semantic_frontier_manifest == $jp and
	  (.generated_at | type == "string" and length > 0)
	' "$close_work/campaign_close.summary.json" >/dev/null || {
		printf 'ASSERT FAIL: close summary semantic_frontier_manifest 上下文校验失败\n' >&2
		cat "$close_work/campaign_close.summary.json" >&2
		exit 1
	}
}

main() {
	local helper_bin=""
	local work_root=""
	local queue_dir=""
	local follow_root=""
	local frontier_dir=""
	local low_sample=""
	local high_sample=""
	local mid_sample=""
	local text_manifest=""
	local json_manifest=""
	local log_file=""
	local report_stdout=""
	local report_stderr=""
	local close_summary_dir=""
	local sleep_target=""
	local timeout_pid=""

	helper_bin="$(ensure_helper_bin)"
	work_root="$(mktemp -d "${TMPDIR:-/tmp}/symcc-semantic-feedback.XXXXXX")"
	trap 'rm -rf "${work_root:-}"' EXIT

	queue_dir="$(prepare_fixture "$work_root")"
	follow_root="$work_root/follow_diff"
	frontier_dir="$work_root/frontier"
	text_manifest="$frontier_dir/high_value_samples.txt"
	json_manifest="$frontier_dir/semantic_frontier_manifest.json"
	log_file="$work_root/helper.log"
	report_stdout="$work_root/report.stdout"
	report_stderr="$work_root/report.stderr"
	close_summary_dir="$work_root/close-summary"
	sleep_target="$work_root/fake_target.sh"

	mkdir -p "$follow_root" "$frontier_dir" "$close_summary_dir"
	write_sleep_target "$sleep_target"

	low_sample="$queue_dir/id:000001,src:000000,text-tier1"
	high_sample="$queue_dir/id:000002,src:000000,json-tier3"
	mid_sample="$queue_dir/id:000003,src:000000,json-tier2"

	printf 'low\n' > "$low_sample"
	printf 'high\n' > "$high_sample"
	printf 'mid\n' > "$mid_sample"
	printf '%s\n' "$low_sample" > "$text_manifest"

	write_follow_sample "$follow_root" "sample-low" "$low_sample" "excluded" "no_diff" "false" "true"
	write_follow_sample "$follow_root" "sample-high" "$high_sample" "included" "oracle_diff" "true" "true"
	write_follow_sample "$follow_root" "sample-mid" "$mid_sample" "excluded" "no_diff" "true" "false"

	env \
		SYMCC_HIGH_VALUE_MANIFEST="$text_manifest" \
		SYMCC_SEMANTIC_FRONTIER_MANIFEST="$json_manifest" \
		SYMCC_FRONTIER_RELOAD_SEC=1 \
		timeout -k 1 12 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -- "$sleep_target" @@ >"$log_file" 2>&1 &
	timeout_pid=$!

	wait_for_log_line "$log_file" "Running SymCC on request sample $low_sample" 5
	assert_file_contains "$log_file" 'Loaded semantic frontier snapshot from text manifest'
	assert_file_contains "$log_file" 'Semantic frontier snapshot state: source=text manifest, applied_at='
	assert_file_contains "$log_file" "Picked high-value request sample from text manifest (tier=1): $low_sample"

	advance_manifest_mtime
	SYMCC_HIGH_VALUE_MANIFEST="$text_manifest" \
		run_cli report --root "$follow_root" >"$report_stdout" 2>"$report_stderr"

	assert_file_exists "$text_manifest"
	assert_file_exists "$json_manifest"
	local json_manifest_real
	json_manifest_real="$(cd "$(dirname "$json_manifest")" && pwd -P)/$(basename "$json_manifest")"
	jq -e --arg jm "$json_manifest_real" --arg tm "$text_manifest" '
	  .semantic_frontier_manifest == $jm and
	  .semantic_frontier_entry_count == 3 and
	  .sample_count == 3 and
	  (.high_value_manifest | type == "string" and length > 0)
	' "$report_stdout" >/dev/null || {
		printf 'ASSERT FAIL: report stdout JSON 校验失败\n' >&2
		cat "$report_stdout" >&2
		exit 1
	}
	assert_file_not_contains "$report_stderr" '失败'
	assert_file_not_contains "$report_stderr" '无效'
	assert_report_wiring "$text_manifest" "$json_manifest" "$low_sample" "$mid_sample" "$high_sample"
	assert_close_summary_semantic_context "$close_summary_dir" "$follow_root"

	wait_for_log_line "$log_file" 'Reloaded semantic frontier snapshot from semantic JSON manifest' 5
	wait_for_log_line "$log_file" "Running SymCC on request sample $high_sample" 6
	assert_file_contains "$log_file" 'Semantic frontier snapshot state: source=semantic JSON manifest, applied_at='
	assert_file_contains "$log_file" 'manifest_generated_at='
	assert_file_contains "$log_file" "Picked high-value request sample from semantic JSON manifest (tier=3): $high_sample"

	advance_manifest_mtime
	printf '%s\n' '{"contract_name": "semantic_frontier_manifest", "entries": [' > "$json_manifest"
	wait_for_log_line "$log_file" 'Kept last-known-good semantic frontier snapshot from semantic JSON manifest' 5

	wait "$timeout_pid" || true

	assert_running_sequence "$log_file" "$low_sample" "$high_sample" "$mid_sample"
	assert_file_contains "$log_file" 'semantic frontier JSON parse error'
	assert_file_contains "$log_file" 'Semantic frontier snapshot state preserved: source=semantic JSON manifest, applied_at='
	assert_file_contains "$log_file" "Picked high-value request sample from semantic JSON manifest (tier=2): $mid_sample"
	assert_file_not_contains "$log_file" "Picked high-value request sample from text manifest (tier=1): $mid_sample"
	assert_file_not_contains "$log_file" 'Reloaded semantic frontier snapshot from text manifest'
	assert_all_copy_counts_zero "$log_file"
	assert_no_symcc_queue_samples "$queue_dir"
	assert_file_not_contains "$log_file" 'Fatal:'

	printf 'PASS: semantic feedback smoke test passed\n'
}

main "$@"
