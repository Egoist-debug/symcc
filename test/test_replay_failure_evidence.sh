#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-replay-failure-evidence.XXXXXX")"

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

write_text_file() {
	local path="$1"
	local content="$2"
	mkdir -p "$(dirname "$path")"
	printf '%s' "$content" >"$path"
}

write_fake_binary() {
	local path="$1"
	local mode="$2"
	mkdir -p "$(dirname "$path")"

	case "$mode" in
	dump_success)
		cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dump_path="${UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}}"
if [ -n "$dump_path" ]; then
	mkdir -p "$(dirname "$dump_path")"
	printf 'cache-entry\n' >"$dump_path"
fi
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
EOF
		;;
	timeout)
		cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'fake timeout stage\n' >&2
sleep 5
exit 0
EOF
		;;
	missing_artifact)
		cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'fake missing artifact\n' >&2
exit 0
EOF
		;;
	subprocess_failure)
		cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'fake subprocess failure\n' >&2
exit 42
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

	mkdir -p "$QUEUE_DIR" "$FOLLOW_ROOT" "$RESPONSE_DIR"
	write_text_file "$NAMED_CONF_TEMPLATE" $'options { directory "__RUNTIME_STATE_DIR__"; };\n'
	write_fake_binary "$BIND9_BIN" "$bind9_mode"
	write_fake_binary "$UNBOUND_BIN" "$unbound_mode"
	printf '\x09\x08\x07\x06' >"$QUEUE_FILE"
	SAMPLE_ID="$(compute_sample_id "$QUEUE_FILE")"
	SAMPLE_DIR="$FOLLOW_ROOT/$SAMPLE_ID"
}

run_follow_diff_once() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$SCENARIO_WORK" \
		BIND9_AFL_TREE="$BIND9_TREE" \
		AFL_TREE="$UNBOUND_TREE" \
		RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
		BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
		SEED_TIMEOUT_SEC=1 \
		"$DNSLABCTL_BIN" follow-diff-once >/dev/null
}

assert_replay_failure() {
	local sample_dir="$1"
	local expected_reason="$2"
	local expected_exit_code="$3"
	local expected_label="$4"
	local expected_message_keyword="$5"
	local expected_stage="$6"
	local expected_resolver="$7"
	local expected_returncode="$8"
	local expected_artifact="$9"
	local expected_stderr="${10}"
	local expected_executable_suffix="${11}"
	local expected_process_started="${12}"
	local expected_analysis_state="${13}"
	local expected_failure_primary="${14}"
	local expected_failure_detail="${15}"
	local expected_exclude_reason="${16}"
	local expected_semantic_outcome="${17}"

	assert_file_exists "$sample_dir/sample.bin"
	assert_file_exists "$sample_dir/sample.meta.json"
	assert_file_exists "$sample_dir/triage.json"

	if [ "$expected_stderr" != "-" ]; then
		assert_file_exists "$sample_dir/$expected_stderr"
	fi
	if [ "$expected_artifact" != "-" ] && [ -s "$sample_dir/$expected_artifact" ]; then
		printf 'ASSERT FAIL: 缺失 artifact 场景文件不应非空: %s\n' "$sample_dir/$expected_artifact" >&2
		exit 1
	fi

	jq -e \
		--arg reason "$expected_reason" \
		--argjson exit_code "$expected_exit_code" \
		--arg label "$expected_label" \
		--arg msg_kw "$expected_message_keyword" \
		--arg stage "$expected_stage" \
		--arg res "$expected_resolver" \
		--arg rc "$expected_returncode" \
		--arg art "$expected_artifact" \
		--arg se "$expected_stderr" \
		--arg exe "$expected_executable_suffix" \
		--argjson ps "$expected_process_started" '
		.status == "failed" and
		.failure.kind == "replay_error" and
		.failure.reason == $reason and
		.failure.exit_code == $exit_code and
		(.failure.message | type == "string" and contains($msg_kw)) and
		.failure.stage == $stage and
		.failure.resolver == $res and
		.failure.process_started == $ps and
		(if $rc == "-" then (.failure.returncode == null) else (.failure.returncode == ($rc | tonumber)) end) and
		(if $art == "-" then (.failure.artifact_path == null or .failure.artifact_path == "") else (.failure.artifact_path == $art) end) and
		(if $se == "-" then (.failure.stderr_path == null or .failure.stderr_path == "") else (.failure.stderr_path == $se) end) and
		(if $exe == "-" then (.failure.executable_path == null or .failure.executable_path == "") else (.failure.executable_path | type == "string" and endswith($exe)) end)
	' "$sample_dir/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: sample.meta.json failure 校验失败 (%s)\n' "$sample_dir" >&2
		cat "$sample_dir/sample.meta.json" >&2
		exit 1
	}

	jq -e \
		--arg label "$expected_label" \
		--arg astate "$expected_analysis_state" \
		--arg fp "$expected_failure_primary" \
		--arg fd "$expected_failure_detail" \
		--arg er "$expected_exclude_reason" \
		--arg so "$expected_semantic_outcome" '
		.status == "failed_replay" and
		.diff_class == "replay_incomplete" and
		.analysis_state == $astate and
		.failure_bucket_primary == $fp and
		.failure_bucket_detail == $fd and
		(if $er == "-" then .exclude_reason == null else .exclude_reason == $er end) and
		.semantic_outcome == $so and
		(.filter_labels | index("oracle_missing") != null and index($label) != null and index("oracle_parse_incomplete") == null)
	' "$sample_dir/triage.json" >/dev/null || {
		printf 'ASSERT FAIL: triage.json failure 校验失败 (%s)\n' "$sample_dir" >&2
		cat "$sample_dir/triage.json" >&2
		exit 1
	}
}

init_scenario "missing-executable" "dump_success"
chmod 0644 "$UNBOUND_BIN"
run_follow_diff_once
assert_replay_failure \
	"$SAMPLE_DIR" "missing_executable" 3 "replay_missing_executable" "不可执行" \
	"unbound.preflight" "unbound" "-" "-" "-" ".libs/unbound-fuzzme" false \
	"excluded" "infra_artifact_failure" "replay_missing_executable" "infra_failure" "infra_failure"

init_scenario "timeout" "timeout"
run_follow_diff_once
assert_replay_failure \
	"$SAMPLE_DIR" "timeout" 4 "replay_timeout" "超时" \
	"unbound.before" "unbound" 124 "-" "unbound.stderr" "-" true \
	"unknown" "target_runtime_failure" "replay_timeout" "-" "runtime_or_parse_failure"

init_scenario "missing-artifact" "missing_artifact"
run_follow_diff_once
assert_replay_failure \
	"$SAMPLE_DIR" "missing_artifact" 5 "replay_missing_artifact" "未生成有效文件" \
	"unbound.before" "unbound" "-" "unbound.before.cache.txt" "unbound.stderr" "-" true \
	"excluded" "infra_artifact_failure" "replay_missing_artifact" "infra_failure" "infra_failure"

init_scenario "subprocess-failure" "subprocess_failure"
run_follow_diff_once
assert_replay_failure \
	"$SAMPLE_DIR" "subprocess_failed" 4 "replay_subprocess_failed" "失败" \
	"unbound.before" "unbound" 42 "-" "unbound.stderr" "-" true \
	"unknown" "target_runtime_failure" "replay_subprocess_failed" "-" "runtime_or_parse_failure"

echo "PASS: replay failure evidence regression test passed"
