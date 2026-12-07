#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-campaign-close-loop.XXXXXX")"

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

write_text_file() {
	local path="$1"
	local content="$2"
	mkdir -p "$(dirname "$path")"
	printf '%s' "$content" >"$path"
}

write_fake_binary() {
	local path="$1"
	local mode="$2"
	local name
	name="$(basename "$path")"
	local fixtures="$ROOT_DIR/test/fixtures/cache_semantics"
	mkdir -p "$(dirname "$path")"

	case "$mode" in
	dump_success)
		cat >"$path" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -n "\${FAKE_BINARY_LOG_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$FAKE_BINARY_LOG_PATH")"
	printf '%s\tdump_success\n' "$name" >>"\$FAKE_BINARY_LOG_PATH"
fi
if [ -n "\${UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH")"
	cp "$fixtures/unbound.cache" "\$UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"
elif [ -n "\${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH")"
	cp "$fixtures/bind.cache" "\$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"
fi
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
EOF
		;;
	timeout)
		cat >"$path" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -n "\${FAKE_BINARY_LOG_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$FAKE_BINARY_LOG_PATH")"
	printf '%s\ttimeout\n' "$name" >>"\$FAKE_BINARY_LOG_PATH"
fi
printf 'fake timeout stage\n' >&2
sleep 5
exit 0
EOF
		;;
	missing_artifact)
		cat >"$path" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -n "\${FAKE_BINARY_LOG_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$FAKE_BINARY_LOG_PATH")"
	printf '%s\tmissing_artifact\n' "$name" >>"\$FAKE_BINARY_LOG_PATH"
fi
printf 'fake missing artifact\n' >&2
exit 0
EOF
		;;
	*)
		printf 'ASSERT FAIL: unknown mode %s\n' "$mode" >&2
		exit 1
		;;
	esac
	chmod +x "$path"
}

compute_sample_id() {
	local queue_file="$1"
	"$DNSLABCTL_BIN" sample-id --input "$queue_file" --queue-event-id "${queue_file##*/}" | jq -r '.sample_id'
}

write_seed_provenance_fixture() {
	local work_dir="$1"
	local resolved_work seed_dir
	mkdir -p "$work_dir/stable_transcript_corpus"
	resolved_work="$(cd "$work_dir" && pwd -P)"
	seed_dir="$resolved_work/stable_transcript_corpus"
	jq -n --arg seed_dir "$seed_dir" '{
	  cold_start: false,
	  seed_source_dir: $seed_dir,
	  seed_materialization_method: "reused_filtered_corpus",
	  seed_snapshot_id: "1111111111111111111111111111111111111111",
	  regen_seeds: false,
	  refilter_queries: false,
	  stable_input_dir: $seed_dir,
	  transcript_format_version: 2,
	  transcript_max_responses: 3,
	  response_preserve: 20,
	  recorded_at: "2026-03-26T00:00:00Z"
	}' >"$work_dir/producer_seed_provenance.json"
}

get_latest_report_dir() {
	local report_base="$1"
	local latest
	[ -d "$report_base" ] || {
		printf 'ASSERT FAIL: campaign report 目录不存在 %s\n' "$report_base" >&2
		exit 1
	}
	latest="$(find "$report_base" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
	[ -n "$latest" ] || {
		printf 'ASSERT FAIL: %s 下报告目录为空\n' "$report_base" >&2
		exit 1
	}
	printf '%s\n' "$latest"
}

init_scenario() {
	local scenario_name="$1"
	local unbound_mode="$2"
	local bind9_mode="${3:-dump_success}"

	SCENARIO_ROOT="$WORKDIR/$scenario_name"
	SCENARIO_WORK="$SCENARIO_ROOT/work"
	QUEUE_DIR="$SCENARIO_WORK/afl_out/master/queue"
	FOLLOW_ROOT="$SCENARIO_WORK/follow_diff"
	RESPONSE_DIR="$SCENARIO_WORK/response_corpus"
	BIND9_TREE="$SCENARIO_ROOT/bind9-afl"
	UNBOUND_TREE="$SCENARIO_ROOT/unbound-afl"
	BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
	UNBOUND_BIN="$UNBOUND_TREE/.libs/unbound-fuzzme"
	NAMED_CONF_TEMPLATE="$SCENARIO_ROOT/named.conf.template"
	QUEUE_FILE="$QUEUE_DIR/id:000001,orig:seed"
	QUEUE_EVENT_ID="${QUEUE_FILE##*/}"
	SAMPLE_ID=''
	CAMPAIGN_STDOUT="$SCENARIO_ROOT/campaign-close.stdout"
	CAMPAIGN_STDERR="$SCENARIO_ROOT/campaign-close.stderr"
	CAMPAIGN_SUMMARY="$SCENARIO_WORK/campaign_close.summary.json"
	WINDOW_SUMMARY="$SCENARIO_WORK/follow_diff.window.summary.json"
	CAMPAIGN_REPORT_BASE="$SCENARIO_WORK/campaign_reports"
	HIGH_VALUE_MANIFEST="$SCENARIO_WORK/high_value_samples.txt"
	INVOCATION_LOG="$SCENARIO_ROOT/fake-binary.log"
	SEED_TIMEOUT_SEC_OVERRIDE=1
	SYMCC_HIGH_VALUE_MANIFEST_OVERRIDE=''

	mkdir -p "$QUEUE_DIR" "$FOLLOW_ROOT" "$RESPONSE_DIR"
	write_seed_provenance_fixture "$SCENARIO_WORK"
	write_text_file "$NAMED_CONF_TEMPLATE" $'options { directory "__RUNTIME_STATE_DIR__"; };\n'
	write_fake_binary "$BIND9_BIN" "$bind9_mode"
	write_fake_binary "$UNBOUND_BIN" "$unbound_mode"
	printf '\x09\x08\x07\x06' >"$QUEUE_FILE"
	SAMPLE_ID="$(compute_sample_id "$QUEUE_FILE")"
}

run_campaign_close_capture() {
	local budget_sec="$1"
	set +e
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$SCENARIO_WORK" \
		BIND9_AFL_TREE="$BIND9_TREE" \
		AFL_TREE="$UNBOUND_TREE" \
		RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
		BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
		FOLLOW_DIFF_INTERVAL_SEC=0.01 \
		SEED_TIMEOUT_SEC="$SEED_TIMEOUT_SEC_OVERRIDE" \
		SYMCC_HIGH_VALUE_MANIFEST="$SYMCC_HIGH_VALUE_MANIFEST_OVERRIDE" \
		FAKE_BINARY_LOG_PATH="$INVOCATION_LOG" \
		"$DNSLABCTL_BIN" campaign-close --budget-sec "$budget_sec" >"$CAMPAIGN_STDOUT" 2>"$CAMPAIGN_STDERR"
	CAMPAIGN_EXIT_CODE=$?
	set -e
}

assert_follow_window_phase_summary() {
	local summary_path="$1"
	local expected_queue_tail_id="$2"
	local expected_exit_reason="$3"
	local expected_exit_code="$4"
	local seed_dir
	seed_dir="$(cd "$(dirname "$summary_path")/stable_transcript_corpus" && pwd -P)"
	jq -e \
		--arg qtail "$expected_queue_tail_id" \
		--arg reason "$expected_exit_reason" \
		--argjson code "$expected_exit_code" \
		--arg seed_dir "$seed_dir" '
		has("budget_sec") and has("deadline_ts") and has("queue_tail_id") and has("run_id") and
		has("exit_reason") and has("exit_code") and has("completed_count") and has("failed_count") and
		has("last_queue_event_id") and has("seed_provenance") and
		.queue_tail_id == $qtail and
		(.run_id | type == "string" and length > 0) and
		.exit_reason == $reason and
		.exit_code == $code and
		.seed_provenance.seed_source_dir == $seed_dir
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: follow_diff.window.summary.json 校验失败\n' >&2
		exit 1
	}
}

assert_campaign_close_success_summary() {
	local summary_path="$1"
	local expected_queue_tail_id="$2"
	jq -e --arg qtail "$expected_queue_tail_id" '
		.queue_tail_id == $qtail and
		.status == "success" and
		.exit_reason == "success" and
		.exit_code == 0 and
		(.phases | type == "object") and
		(.phases["follow-diff-window"].status == "success" and .phases["follow-diff-window"].exit_code == 0 and .phases["follow-diff-window"].duration_sec >= 0) and
		(.phases["triage-report"].status == "success" and .phases["triage-report"].exit_code == 0 and .phases["triage-report"].duration_sec >= 0) and
		(.phases["campaign-report"].status == "success" and .phases["campaign-report"].exit_code == 0 and .phases["campaign-report"].duration_sec >= 0)
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: campaign_close.summary.json success 校验失败\n' >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_campaign_close_failure_summary() {
	local summary_path="$1"
	local expected_queue_tail_id="$2"
	local expected_exit_code="$3"
	local expected_exit_reason="$4"
	local expected_failed_phase="$5"
	local expected_phase_exit_reason="$6"
	local expected_message_keyword="$7"
	jq -e \
		--arg qtail "$expected_queue_tail_id" \
		--argjson code "$expected_exit_code" \
		--arg reason "$expected_exit_reason" \
		--arg fp "$expected_failed_phase" \
		--arg per "$expected_phase_exit_reason" \
		--arg kw "$expected_message_keyword" '
		.queue_tail_id == $qtail and
		.status == "failed" and
		.exit_reason == $reason and
		.exit_code == $code and
		.failed_phase == $fp and
		(.phases[$fp].status != "success") and
		.phases[$fp].exit_code == $code and
		(if $per == "__nonempty__" then (.phases[$fp].exit_reason | type == "string" and length > 0) else .phases[$fp].exit_reason == $per end) and
		(if $kw == "-" then true else (.phases[$fp].message | type == "string" and contains($kw)) end)
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: campaign_close.summary.json failure 校验失败\n' >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_campaign_close_metadata_contract() {
	local summary_path="$1"
	local scenario="$2"
	local seed_dir
	seed_dir="$(cd "$(dirname "$summary_path")/stable_transcript_corpus" && pwd -P)"
	jq -e --arg sc "$scenario" --arg seed_dir "$seed_dir" '
		(.run_id | type == "string" and length > 0) and
		.seed_provenance.seed_source_dir == $seed_dir and
		(.metric_denominators.analysis_state.included + .metric_denominators.analysis_state.excluded + .metric_denominators.analysis_state.unknown == .metric_denominators.total_samples) and
		.phase_context.follow_diff_state.run_id == .run_id and
		.phase_context.follow_diff_window_summary.run_id == .run_id and
		.phase_context.follow_diff_window_summary.seed_provenance.seed_source_dir == $seed_dir and
		(
		  if $sc == "success" then
		    .comparability.status == "comparable" and .comparability.reason == "ok" and
		    .metric_denominators == {"total_samples":1,"analysis_state":{"included":1,"excluded":0,"unknown":0},"comparable_samples":1,"non_comparable_samples":0} and
		    .phase_context.follow_diff_state.last_exit_reason == "quiescent"
		  elif $sc == "report-missing" then
		    .comparability.status == "comparable" and .comparability.reason == "ok" and
		    .metric_denominators == {"total_samples":1,"analysis_state":{"included":1,"excluded":0,"unknown":0},"comparable_samples":1,"non_comparable_samples":0}
		  else
		    ((.comparability.status == "comparable") or (.comparability.status == "non_comparable")) and
		    .phase_context.follow_diff_state.last_exit_reason == "deadline_exceeded"
		  end
		)
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: campaign_close metadata contract 校验失败 (%s)\n' "$scenario" >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_campaign_report_artifacts() {
	local latest_report_dir="$1"
	assert_file_exists "$FOLLOW_ROOT/cluster_summary.tsv"
	assert_file_exists "$FOLLOW_ROOT/status_summary.tsv"
	assert_file_exists "$FOLLOW_ROOT/triage_report.md"
	assert_file_exists "$HIGH_VALUE_MANIFEST"
	assert_file_exists "$latest_report_dir/summary.json"
	assert_file_exists "$latest_report_dir/ablation_matrix.tsv"
	assert_file_exists "$latest_report_dir/cluster_counts.tsv"
	assert_file_exists "$latest_report_dir/repro_rate.tsv"
	assert_file_contains "$FOLLOW_ROOT/status_summary.tsv" $'__total__\t1'
	jq -e '.total_samples == 1 and (.campaign_id | type == "string" and length > 0)' "$latest_report_dir/summary.json" >/dev/null
}

init_scenario "success" "dump_success"
run_campaign_close_capture 10
if [ "$CAMPAIGN_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: success 场景期望 campaign-close 返回 0，实际 %s\n' "$CAMPAIGN_EXIT_CODE" >&2
	cat "$CAMPAIGN_STDERR" >&2
	exit 1
fi
assert_file_exists "$CAMPAIGN_SUMMARY"
assert_file_exists "$WINDOW_SUMMARY"
assert_follow_window_phase_summary "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" "quiescent" 0
SUCCESS_REPORT_DIR="$(get_latest_report_dir "$CAMPAIGN_REPORT_BASE")"
assert_campaign_report_artifacts "$SUCCESS_REPORT_DIR"
assert_campaign_close_success_summary "$CAMPAIGN_SUMMARY" "$QUEUE_EVENT_ID"
assert_campaign_close_metadata_contract "$CAMPAIGN_SUMMARY" success

init_scenario "follow-timeout" "timeout"
SEED_TIMEOUT_SEC_OVERRIDE=10
run_campaign_close_capture 1
if [ "$CAMPAIGN_EXIT_CODE" -eq 0 ] || [ "$CAMPAIGN_EXIT_CODE" -eq 124 ]; then
	printf 'ASSERT FAIL: follow-timeout 场景返回码非法: %s\n' "$CAMPAIGN_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$CAMPAIGN_SUMMARY"
assert_file_exists "$WINDOW_SUMMARY"
assert_follow_window_phase_summary "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" "deadline_exceeded" "$CAMPAIGN_EXIT_CODE"
assert_campaign_close_failure_summary "$CAMPAIGN_SUMMARY" "$QUEUE_EVENT_ID" "$CAMPAIGN_EXIT_CODE" "deadline_exceeded" "follow-diff-window" "deadline_exceeded" "-"
assert_campaign_close_metadata_contract "$CAMPAIGN_SUMMARY" follow-timeout

init_scenario "report-missing" "dump_success"
SYMCC_HIGH_VALUE_MANIFEST_OVERRIDE="$SCENARIO_ROOT/high-value-manifest-as-dir"
mkdir -p "$SYMCC_HIGH_VALUE_MANIFEST_OVERRIDE"
run_campaign_close_capture 10
if [ "$CAMPAIGN_EXIT_CODE" -eq 0 ] || [ "$CAMPAIGN_EXIT_CODE" -eq 124 ]; then
	printf 'ASSERT FAIL: report-missing 场景返回码非法: %s\n' "$CAMPAIGN_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$CAMPAIGN_SUMMARY"
assert_file_exists "$WINDOW_SUMMARY"
assert_follow_window_phase_summary "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" "quiescent" 0
assert_campaign_close_failure_summary "$CAMPAIGN_SUMMARY" "$QUEUE_EVENT_ID" "$CAMPAIGN_EXIT_CODE" "phase_failed" "triage-report" "__nonempty__" "high_value_samples.txt"
assert_campaign_close_metadata_contract "$CAMPAIGN_SUMMARY" report-missing

printf 'PASS: campaign-close contract test passed\n'
