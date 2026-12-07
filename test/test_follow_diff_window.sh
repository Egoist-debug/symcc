#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-follow-diff-window.XXXXXX")"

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
	printf 'START_RRSET_CACHE\nEND_RRSET_CACHE\nSTART_MSG_CACHE\nEND_MSG_CACHE\nEOF\n' >"\$UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"
elif [ -n "\${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH")"
	printf ';\n; Cache dump of view '\''_default'\'' (cache _default)\n;\n' >"\$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"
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
		printf 'ASSERT FAIL: unknown fake binary mode: %s\n' "$mode" >&2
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
	WINDOW_STDOUT="$SCENARIO_ROOT/follow-diff-window.stdout"
	WINDOW_STDERR="$SCENARIO_ROOT/follow-diff-window.stderr"
	WINDOW_SUMMARY="$SCENARIO_WORK/follow_diff.window.summary.json"
	STATE_FILE="$SCENARIO_WORK/follow_diff.state.json"
	INVOCATION_LOG="$SCENARIO_ROOT/fake-binary.log"
	SEED_TIMEOUT_SEC_OVERRIDE=1

	mkdir -p "$QUEUE_DIR" "$FOLLOW_ROOT" "$RESPONSE_DIR"
	write_seed_provenance_fixture "$SCENARIO_WORK"
	write_text_file "$NAMED_CONF_TEMPLATE" $'options { directory "__RUNTIME_STATE_DIR__"; };\n'
	write_fake_binary "$BIND9_BIN" "$bind9_mode"
	write_fake_binary "$UNBOUND_BIN" "$unbound_mode"
	printf '\x09\x08\x07\x06' >"$QUEUE_FILE"
	SAMPLE_ID="$(compute_sample_id "$QUEUE_FILE")"
	SAMPLE_DIR="$FOLLOW_ROOT/$SAMPLE_ID"
}

assert_command_ready() {
	local stderr_path="$1"
	local command_name="$2"
	if grep -Fq -- '尚未实现' "$stderr_path"; then
		printf 'ASSERT FAIL: %s 子命令尚未实现\n' "$command_name" >&2
		cat "$stderr_path" >&2
		exit 1
	fi
}

run_follow_diff_window_capture() {
	local budget_sec="$1"
	shift || true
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
		ENABLE_DST1_MUTATOR=0 \
		ENABLE_CACHE_DELTA=1 \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC=1 \
		FAKE_BINARY_LOG_PATH="$INVOCATION_LOG" \
		"$DNSLABCTL_BIN" follow-diff-window --budget-sec "$budget_sec" "$@" >"$WINDOW_STDOUT" 2>"$WINDOW_STDERR"
	WINDOW_EXIT_CODE=$?
	set -e
	assert_command_ready "$WINDOW_STDERR" "follow-diff-window"
}

assert_follow_window_summary_contract() {
	local summary_path="$1"
	local expected_exit_reason="$2"
	local expected_exit_code="$3"
	local expected_completed_count="$4"
	local expected_failed_count="$5"
	local expected_queue_tail_id="$6"
	local expected_last_queue_event_id="$7"
	local seed_dir
	seed_dir="$(cd "$(dirname "$summary_path")/stable_transcript_corpus" && pwd -P)"

	jq -e \
		--arg reason "$expected_exit_reason" \
		--argjson code "$expected_exit_code" \
		--arg comp "$expected_completed_count" \
		--arg fail "$expected_failed_count" \
		--arg qtail "$expected_queue_tail_id" \
		--arg lqe "$expected_last_queue_event_id" \
		--arg seed_dir "$seed_dir" '
		has("budget_sec") and has("deadline_ts") and has("queue_tail_id") and has("run_id") and
		has("exit_reason") and has("exit_code") and has("completed_count") and has("failed_count") and
		has("last_queue_event_id") and has("aggregation_key") and has("baseline_compare_key") and has("seed_provenance") and
		(.budget_sec | type == "number" and . > 0) and
		(.deadline_ts | type == "string" and length > 0) and
		(.run_id | type == "string" and length > 0) and
		.queue_tail_id == $qtail and
		.exit_reason == $reason and
		.exit_code == $code and
		(if $comp == "__any__" then true else .completed_count == ($comp | tonumber) end) and
		(if $fail == "__any__" then true else .failed_count == ($fail | tonumber) end) and
		(if $lqe == "__nonempty_or_null__" then true else .last_queue_event_id == $lqe end) and
		.seed_provenance == {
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
		}
	' "$summary_path" >/dev/null || {
		printf 'ASSERT FAIL: follow_diff.window.summary.json 校验失败 (%s)\n' "$summary_path" >&2
		cat "$summary_path" >&2
		exit 1
	}
}

assert_state_contract() {
	local state_path="$1"
	local summary_path="$2"
	local expected_last_queue_event_id="$3"
	local expected_completed_count="$4"
	local expected_failed_count="$5"
	local expected_last_exit_reason="$6"
	local expected_retry_count="$7"
	local expected_source_queue_dir="$8"
	local expected_budget_sec="$9"
	local expected_seed_timeout_sec="${10}"
	local expected_variant_name="${11}"
	local expected_repeat_count="${12}"
	local seed_dir
	seed_dir="$(cd "$(dirname "$state_path")/stable_transcript_corpus" && pwd -P)"

	jq -e \
		--slurpfile sum "$summary_path" \
		--arg lqe "$expected_last_queue_event_id" \
		--arg comp "$expected_completed_count" \
		--arg fail "$expected_failed_count" \
		--arg ler "$expected_last_exit_reason" \
		--argjson retry "$expected_retry_count" \
		--arg sqd "$expected_source_queue_dir" \
		--argjson budget "$expected_budget_sec" \
		--argjson st "$expected_seed_timeout_sec" \
		--arg vname "$expected_variant_name" \
		--argjson rep "$expected_repeat_count" \
		--arg seed_dir "$seed_dir" '
		def check_agg(k):
		  (k | keys | sort) == ["ablation_status","budget_sec","contract_version","input_model","producer_profile","resolver_pair","seed_timeout_sec","source_queue_dir","variant_name"] and
		  k.resolver_pair == "bind9_vs_unbound" and
		  k.producer_profile == "poison-stateful" and
		  k.input_model == "DST1 transcript" and
		  k.source_queue_dir == $sqd and
		  k.budget_sec == $budget and
		  k.seed_timeout_sec == $st and
		  k.variant_name == $vname and
		  k.ablation_status == {"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"} and
		  k.contract_version == 1;
		def check_base(k):
		  (k | keys | sort) == ["budget_sec","contract_version","input_model","producer_profile","repeat_count","resolver_pair","seed_timeout_sec","source_queue_dir"] and
		  k.resolver_pair == "bind9_vs_unbound" and
		  k.producer_profile == "poison-stateful" and
		  k.input_model == "DST1 transcript" and
		  k.source_queue_dir == $sqd and
		  k.budget_sec == $budget and
		  k.seed_timeout_sec == $st and
		  k.repeat_count == $rep and
		  k.contract_version == 1;
		. as $st_obj | ($sum[0]) as $sm_obj |
		.schema_version == 1 and
		(.last_scan_ts | type == "string" and length > 0) and
		(.last_attempt_ts | type == "string" and length > 0) and
		(.running_sample_id == null or .running_sample_id == "") and
		.aggregation_key == $sm_obj.aggregation_key and
		.baseline_compare_key == $sm_obj.baseline_compare_key and
		check_agg(.aggregation_key) and
		check_base(.baseline_compare_key) and
		($sm_obj.seed_provenance.seed_source_dir == $seed_dir) and
		(if $lqe == "__nonempty_or_null__" then true else .last_queue_event_id == $lqe end) and
		(if $comp == "__any__" then true else .completed_count == ($comp | tonumber) end) and
		(if $fail == "__any__" then true else .failed_count == ($fail | tonumber) end) and
		(.run_id | type == "string" and length > 0 and . == $sm_obj.run_id) and
		.last_exit_reason == $ler and
		.retry_count == $retry
	' "$state_path" >/dev/null || {
		printf 'ASSERT FAIL: state contract 校验失败 (%s)\n' "$state_path" >&2
		exit 1
	}
}

assert_completed_sample_contract() {
	local sample_dir="$1"
	local expected_sample_id="$2"
	local expected_source_queue_dir="$3"
	local expected_budget_sec="$4"
	local expected_seed_timeout_sec="$5"
	local expected_variant_name="$6"
	local expected_repeat_count="$7"
	local seed_dir
	assert_file_exists "$sample_dir/sample.meta.json"
	assert_file_exists "$sample_dir/state_fingerprint.json"
	assert_file_exists "$sample_dir/cache_diff.json"
	assert_file_exists "$sample_dir/triage.json"
	seed_dir="$(cd "$(dirname "$sample_dir")/../stable_transcript_corpus" && pwd -P)"

	jq -e \
		--slurpfile tr "$sample_dir/triage.json" \
		--arg sid "$expected_sample_id" \
		--arg sqd "$expected_source_queue_dir" \
		--argjson budget "$expected_budget_sec" \
		--argjson st "$expected_seed_timeout_sec" \
		--arg vname "$expected_variant_name" \
		--argjson rep "$expected_repeat_count" \
		--arg seed_dir "$seed_dir" '
		.sample_id == $sid and
		.status == "completed" and
		(.first_seen_ts | type == "string" and length > 0) and
		.aggregation_key.source_queue_dir == $sqd and
		.aggregation_key.budget_sec == $budget and
		.aggregation_key.seed_timeout_sec == $st and
		.aggregation_key.variant_name == $vname and
		.aggregation_key.ablation_status == {"mutator":"off","cache-delta":"on","triage":"on","symcc":"on"} and
		.baseline_compare_key.repeat_count == $rep and
		.seed_provenance.seed_source_dir == $seed_dir and
		($tr[0].status | type == "string" and startswith("completed"))
	' "$sample_dir/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: completed sample contract 校验失败 (%s)\n' "$sample_dir" >&2
		exit 1
	}
}

assert_failed_sample_contract() {
	local sample_dir="$1"
	local expected_sample_id="$2"
	local expected_reason="$3"
	local expected_source_queue_dir="$4"
	local expected_budget_sec="$5"
	local expected_seed_timeout_sec="$6"
	local expected_variant_name="$7"
	local expected_repeat_count="$8"
	assert_file_exists "$sample_dir/sample.meta.json"
	assert_file_exists "$sample_dir/triage.json"

	jq -e \
		--slurpfile tr "$sample_dir/triage.json" \
		--arg sid "$expected_sample_id" \
		--arg reason "$expected_reason" \
		--arg sqd "$expected_source_queue_dir" \
		--argjson budget "$expected_budget_sec" \
		--argjson st "$expected_seed_timeout_sec" \
		--arg vname "$expected_variant_name" \
		--argjson rep "$expected_repeat_count" '
		.sample_id == $sid and
		.status == "failed" and
		.failure.kind == "replay_error" and
		.failure.reason == $reason and
		(.failure.exit_code | type == "number" and . > 0) and
		.aggregation_key.source_queue_dir == $sqd and
		.aggregation_key.budget_sec == $budget and
		.aggregation_key.seed_timeout_sec == $st and
		.aggregation_key.variant_name == $vname and
		.baseline_compare_key.repeat_count == $rep and
		$tr[0].status == "failed_replay" and
		$tr[0].diff_class == "replay_incomplete"
	' "$sample_dir/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: failed sample contract 校验失败 (%s)\n' "$sample_dir" >&2
		exit 1
	}
}

count_mode_invocations() {
	local log_path="$1"
	local expected_mode="$2"
	assert_file_exists "$log_path"
	awk -F'\t' -v mode="$expected_mode" 'NF>=2 && $NF==mode {c++} END{print c+0}' "$log_path"
}

assert_invocation_count() {
	local actual
	actual="$(count_mode_invocations "$1" "$2")"
	if [ "$actual" -ne "$3" ]; then
		printf 'ASSERT FAIL: 模式 %s 调用次数 %s != %s\n' "$2" "$actual" "$3" >&2
		exit 1
	fi
}

assert_invocation_count_at_least() {
	local actual
	actual="$(count_mode_invocations "$1" "$2")"
	if [ "$actual" -lt "$3" ]; then
		printf 'ASSERT FAIL: 模式 %s 调用次数 %s < %s\n' "$2" "$actual" "$3" >&2
		exit 1
	fi
}

retry_count_from_invocations() {
	local actual
	actual="$(count_mode_invocations "$1" "$2")"
	if [ "$actual" -lt 2 ]; then
		printf 'ASSERT FAIL: 模式 %s 至少需要 2 次调用，实际 %s\n' "$2" "$actual" >&2
		exit 1
	fi
	printf '%d\n' "$((actual - 1))"
}

init_scenario "quiescent" "dump_success"
WINDOW_LEGACY_DIR="$FOLLOW_ROOT/id:009998,orig:window-legacy__deadbeef"
(
	sleep 0.05
	mkdir -p "$WINDOW_LEGACY_DIR"
	printf '\x01\x02\x03\x04' >"$WINDOW_LEGACY_DIR/sample.bin"
) &
WINDOW_LEGACY_WRITER_PID=$!
export FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=100
run_follow_diff_window_capture 5
unset FOLLOW_DIFF_WINDOW_IDLE_ROUNDS
wait "$WINDOW_LEGACY_WRITER_PID"
if [ "$WINDOW_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: quiescent 场景期望返回 0，实际 %s\n' "$WINDOW_EXIT_CODE" >&2
	cat "$WINDOW_STDERR" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_file_exists "$WINDOW_LEGACY_DIR/sample.meta.json"
jq -e '
  .queue_event_id == "id:009998,orig:window-legacy" and
  .source_queue_file == null
' "$WINDOW_LEGACY_DIR/sample.meta.json" >/dev/null
assert_completed_sample_contract "$SAMPLE_DIR" "$SAMPLE_ID" "$QUEUE_DIR" 5 1 "no_mutator" 1
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "quiescent" 0 1 0 "$QUEUE_EVENT_ID" "$QUEUE_EVENT_ID"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" 1 0 "quiescent" 0 "$QUEUE_DIR" 5 1 "no_mutator" 1

init_scenario "timeout" "timeout"
SEED_TIMEOUT_SEC_OVERRIDE=10
run_follow_diff_window_capture 1
if [ "$WINDOW_EXIT_CODE" -eq 0 ] || [ "$WINDOW_EXIT_CODE" -eq 124 ]; then
	printf 'ASSERT FAIL: timeout 场景返回码非法: %s\n' "$WINDOW_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "deadline_exceeded" "$WINDOW_EXIT_CODE" "__any__" "__any__" "$QUEUE_EVENT_ID" "__nonempty_or_null__"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "__nonempty_or_null__" "__any__" "__any__" "deadline_exceeded" 0 "$QUEUE_DIR" 1 10 "no_mutator" 1

init_scenario "failed-sample" "missing_artifact"
run_follow_diff_window_capture 5
if [ "$WINDOW_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: failed sample 场景期望返回 0，实际 %s\n' "$WINDOW_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_failed_sample_contract "$SAMPLE_DIR" "$SAMPLE_ID" "missing_artifact" "$QUEUE_DIR" 5 1 "no_mutator" 1
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "quiescent" 0 0 1 "$QUEUE_EVENT_ID" "$QUEUE_EVENT_ID"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" 0 1 "quiescent" 0 "$QUEUE_DIR" 5 1 "no_mutator" 1
assert_invocation_count "$INVOCATION_LOG" "missing_artifact" 1

init_scenario "failed-sample-retry-enabled" "missing_artifact"
run_follow_diff_window_capture 1 --retry-failed
if [ "$WINDOW_EXIT_CODE" -eq 0 ] || [ "$WINDOW_EXIT_CODE" -eq 124 ]; then
	printf 'ASSERT FAIL: --retry-failed 场景返回码非法: %s\n' "$WINDOW_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "deadline_exceeded" "$WINDOW_EXIT_CODE" "__any__" "__any__" "$QUEUE_EVENT_ID" "__nonempty_or_null__"
EXPECTED_RETRY_COUNT="$(retry_count_from_invocations "$INVOCATION_LOG" "missing_artifact")"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "__nonempty_or_null__" "__any__" "__any__" "deadline_exceeded" "$EXPECTED_RETRY_COUNT" "$QUEUE_DIR" 1 1 "no_mutator" 1
assert_invocation_count_at_least "$INVOCATION_LOG" "missing_artifact" 2
jq -e '.retry_failed == true and (.run_id | type == "string" and length > 0)' "$WINDOW_SUMMARY" >/dev/null

init_scenario "recovery-deadline" "timeout"
jq -n --arg sid "$SAMPLE_ID" --arg sqd "$QUEUE_DIR" '{
  schema_version: 1,
  last_scan_ts: "2026-03-24T00:00:00Z",
  last_queue_event_id: null,
  running_sample_id: $sid,
  completed_count: 0,
  failed_count: 0,
  aggregation_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: $sqd,
    budget_sec: 1,
    seed_timeout_sec: 1,
    variant_name: "no_mutator",
    ablation_status: {mutator: "off", "cache-delta": "on", triage: "on", symcc: "on"},
    contract_version: 1
  },
  baseline_compare_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: $sqd,
    budget_sec: 1,
    seed_timeout_sec: 1,
    repeat_count: 1,
    contract_version: 1
  }
}' >"$STATE_FILE"
run_follow_diff_window_capture 1
if [ "$WINDOW_EXIT_CODE" -ne 6 ]; then
	printf 'ASSERT FAIL: 恢复耗尽预算后应返回 6，实际 %s\n' "$WINDOW_EXIT_CODE" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "deadline_exceeded" 6 0 1 "$QUEUE_EVENT_ID" "__nonempty_or_null__"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" 0 1 "deadline_exceeded" 0 "$QUEUE_DIR" 1 1 "no_mutator" 1
jq -e --arg sid "$SAMPLE_ID" '
  .recovery_status == "recovery_failed" and
  .recovery_detail == "sample_failed" and
  .recovery_sample_id == $sid
' "$WINDOW_SUMMARY" >/dev/null

init_scenario "interrupted-recovery" "dump_success" "timeout"
SEED_TIMEOUT_SEC_OVERRIDE=10
setsid env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$SCENARIO_WORK" \
	BIND9_AFL_TREE="$BIND9_TREE" \
	AFL_TREE="$UNBOUND_TREE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	FOLLOW_DIFF_INTERVAL_SEC=0.01 \
	SEED_TIMEOUT_SEC="$SEED_TIMEOUT_SEC_OVERRIDE" \
	ENABLE_DST1_MUTATOR=0 \
	ENABLE_CACHE_DELTA=1 \
	ENABLE_TRIAGE=1 \
	ENABLE_SYMCC=1 \
	FAKE_BINARY_LOG_PATH="$INVOCATION_LOG" \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 20 \
	>"$WINDOW_STDOUT" 2>"$WINDOW_STDERR" &
INTERRUPTED_PID=$!
RUNNING_STATE_OBSERVED=0
for _ in $(seq 1 100); do
	if [ -f "$STATE_FILE" ] && jq -e --arg sid "$SAMPLE_ID" '.running_sample_id == $sid' "$STATE_FILE" >/dev/null 2>&1; then
		RUNNING_STATE_OBSERVED=1
		break
	fi
	sleep 0.05
done
if [ "$RUNNING_STATE_OBSERVED" -ne 1 ]; then
	printf 'ASSERT FAIL: replay 运行期间未持久化 running_sample_id\n' >&2
	kill -TERM -- "-$INTERRUPTED_PID" 2>/dev/null || true
	wait "$INTERRUPTED_PID" 2>/dev/null || true
	exit 1
fi
kill -TERM -- "-$INTERRUPTED_PID" 2>/dev/null || true
wait "$INTERRUPTED_PID" 2>/dev/null || true
jq -e --arg sid "$SAMPLE_ID" '.running_sample_id == $sid' "$STATE_FILE" >/dev/null
write_fake_binary "$BIND9_BIN" "dump_success"
SEED_TIMEOUT_SEC_OVERRIDE=1
run_follow_diff_window_capture 5
if [ "$WINDOW_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: 中断恢复场景期望返回 0，实际 %s\n' "$WINDOW_EXIT_CODE" >&2
	cat "$WINDOW_STDERR" >&2
	exit 1
fi
assert_completed_sample_contract "$SAMPLE_DIR" "$SAMPLE_ID" "$QUEUE_DIR" 5 1 "no_mutator" 1
assert_follow_window_summary_contract "$WINDOW_SUMMARY" "quiescent" 0 1 0 "$QUEUE_EVENT_ID" "$QUEUE_EVENT_ID"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" 1 0 "quiescent" 0 "$QUEUE_DIR" 5 1 "no_mutator" 1
jq -e --arg sid "$SAMPLE_ID" '
  .recovery_status == "recovered" and
  .recovery_detail == "sample_processed" and
  .recovery_sample_id == $sid
' "$WINDOW_SUMMARY" >/dev/null

init_scenario "stale-running" "dump_success"
STALE_SAMPLE_ID="id:009999,orig:stale__deadbeef"
jq -n --arg sid "$STALE_SAMPLE_ID" --arg sqd "$QUEUE_DIR" '{
  schema_version: 1,
  last_scan_ts: "2026-03-24T00:00:00Z",
  last_queue_event_id: null,
  running_sample_id: $sid,
  completed_count: 0,
  failed_count: 0,
  aggregation_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: $sqd,
    budget_sec: 5,
    seed_timeout_sec: 1,
    variant_name: "no_mutator",
    ablation_status: {mutator: "off", "cache-delta": "on", triage: "on", symcc: "on"},
    contract_version: 1
  },
  baseline_compare_key: {
    resolver_pair: "bind9_vs_unbound",
    producer_profile: "poison-stateful",
    input_model: "DST1 transcript",
    source_queue_dir: $sqd,
    budget_sec: 5,
    seed_timeout_sec: 1,
    repeat_count: 1,
    contract_version: 1
  }
}' >"$STATE_FILE"
run_follow_diff_window_capture 5
if [ "$WINDOW_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: stale running 场景期望收敛返回 0，实际 %s\n' "$WINDOW_EXIT_CODE" >&2
	cat "$WINDOW_STDERR" >&2
	exit 1
fi
assert_file_exists "$WINDOW_SUMMARY"
assert_file_exists "$STATE_FILE"
assert_file_contains "$WINDOW_STDERR" "queue 中未找到待恢复样本"
assert_state_contract "$STATE_FILE" "$WINDOW_SUMMARY" "$QUEUE_EVENT_ID" 1 0 "quiescent" 0 "$QUEUE_DIR" 5 1 "no_mutator" 1
jq -e --arg sid "$STALE_SAMPLE_ID" '
  .recovery_status == "cleared" and
  .recovery_detail == "stale_missing" and
  .recovery_sample_id == $sid
' "$WINDOW_SUMMARY" >/dev/null

printf 'PASS: follow-diff-window contract test passed\n'
