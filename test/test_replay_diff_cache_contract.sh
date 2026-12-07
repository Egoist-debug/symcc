#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-replay-contract.XXXXXX")"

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
	local resolver="$2"
	local mode="$3"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<SCRIPT
#!/usr/bin/env bash
set -euo pipefail
resolver="$resolver"
mode="$mode"
if [ "\$resolver" = "bind9" ]; then
	has_input=0
	for arg in "\$@"; do
		case "\$arg" in
		*input=*) has_input=1 ;;
		esac
	done
	if [ "\$has_input" -eq 1 ]; then
		stage="bind9.after"
	else
		stage="bind9.before"
	fi
else
	if [ -n "\$(head -c 1 | tr '\0' 'x')" ]; then
		stage="unbound.after"
	else
		stage="unbound.before"
	fi
fi

if [ -n "\${FAKE_BINARY_LOG_PATH:-}" ]; then
	mkdir -p "\$(dirname "\$FAKE_BINARY_LOG_PATH")"
	printf '%s\t%s\n' "\$stage" "\$mode" >>"\$FAKE_BINARY_LOG_PATH"
fi

if [ "\$mode" = "timeout" ]; then
	printf 'fake timeout\n' >&2
	sleep 5
	exit 0
fi

if [ "\$mode" = "missing_artifact" ]; then
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
	exit 0
fi

if [ "\$mode" = "dump_success" ]; then
	dump_path="\${UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-\${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}}"
	if [ -n "\$dump_path" ]; then
		mkdir -p "\$(dirname "\$dump_path")"
		case "\$stage" in
		*.before) ttl="300" ;;
		*) ttl="299" ;;
		esac
		if [ "\$resolver" = "bind9" ]; then
			printf ';\n; Cache dump of view '\''_default'\'' (cache _default)\n;\nexample.com. %s IN A 1.2.3.4\n' "\$ttl" >"\$dump_path"
		else
			cat >"\$dump_path" <<DUMP
START_RRSET_CACHE
;rrset 300 2 0 2 1
example.com. \$ttl IN A 1.2.3.4
END_RRSET_CACHE
START_MSG_CACHE
msg example.com. IN A 33152 1 \$ttl 0 1 0 0 -1
END_MSG_CACHE
EOF
DUMP
		fi
	fi
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
	exit 0
fi

printf 'unknown mode: %s\n' "\$mode" >&2
exit 1
SCRIPT
	chmod +x "$path"
}

init_scenario() {
	local scenario_name="$1"
	local unbound_mode="$2"
	local bind9_mode="${3:-dump_success}"

	SCENARIO_ROOT="$WORKDIR/$scenario_name"
	SCENARIO_WORK="$SCENARIO_ROOT/work"
	BIND9_TREE="$SCENARIO_ROOT/bind9-afl"
	UNBOUND_TREE="$SCENARIO_ROOT/unbound-afl"
	BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
	UNBOUND_BIN="$UNBOUND_TREE/.libs/unbound-fuzzme"
	RESPONSE_DIR="$SCENARIO_WORK/response_corpus"
	NAMED_CONF_TEMPLATE="$SCENARIO_ROOT/named.conf.template"
	SAMPLE_FILE="$SCENARIO_ROOT/sample.bin"

	mkdir -p "$RESPONSE_DIR" "$SCENARIO_ROOT"
	write_text_file "$NAMED_CONF_TEMPLATE" $'options { directory "__RUNTIME_STATE_DIR__"; };\n'
	printf '\x01\x02\x03\x04' >"$SAMPLE_FILE"
	write_fake_binary "$UNBOUND_BIN" "unbound" "$unbound_mode"
	write_fake_binary "$BIND9_BIN" "bind9" "$bind9_mode"
}

run_replay_cli_capture() {
	local output_dir="$1"
	local log_path="$2"
	set +e
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$SCENARIO_WORK" \
		BIND9_AFL_TREE="$BIND9_TREE" \
		AFL_TREE="$UNBOUND_TREE" \
		RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
		BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
		FAKE_BINARY_LOG_PATH="$log_path" \
		"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$output_dir" >"$output_dir.stdout" 2>"$output_dir.stderr"
	CLI_EXIT_CODE=$?
	set -e
}

assert_success_artifacts_and_meta() {
	local output_dir="$1"
	assert_file_exists "$output_dir/sample.bin"
	assert_file_exists "$output_dir/bind9/bind9.stderr"
	assert_file_exists "$output_dir/unbound/unbound.stderr"
	assert_file_exists "$output_dir/bind9/bind9.before.cache.txt"
	assert_file_exists "$output_dir/bind9/bind9.after.cache.txt"
	assert_file_exists "$output_dir/unbound/unbound.before.cache.txt"
	assert_file_exists "$output_dir/unbound/unbound.after.cache.txt"
	assert_file_exists "$output_dir/sample.meta.json"
	assert_file_exists "$output_dir/oracle.json"
	assert_file_exists "$output_dir/cache_diff.json"

	jq -e '
	  .artifacts.sample_bin == "sample.bin" and
	  .artifacts.oracle == "oracle.json" and
	  (.artifacts.bind9_stderr | type == "string" and endswith("bind9.stderr")) and
	  (.artifacts.unbound_stderr | type == "string" and endswith("unbound.stderr")) and
	  (.artifacts.bind9_before_cache | type == "string" and endswith("bind9.before.cache.txt")) and
	  (.artifacts.bind9_after_cache | type == "string" and endswith("bind9.after.cache.txt")) and
	  (.artifacts.unbound_before_cache | type == "string" and endswith("unbound.before.cache.txt")) and
	  (.artifacts.unbound_after_cache | type == "string" and endswith("unbound.after.cache.txt")) and
	  .oracle_provenance.mode == "same_replay_after_cache"
	' "$output_dir/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: sample.meta.json 校验失败\n' >&2
		cat "$output_dir/sample.meta.json" >&2
		exit 1
	}

	jq -e '
	  .["bind9.stderr_parse_status"] == "ok" and
	  .["unbound.stderr_parse_status"] == "ok" and
	  (["bind9","unbound"] | all(. as $r |
	    ["parse_ok","resolver_fetch_started","response_accepted","second_query_hit","cache_entry_created","timeout"] | all(. as $f |
	      true
	    )
	  ))
	' "$output_dir/oracle.json" >/dev/null

	jq -e '
	  ([
	    "bind9.parse_ok","bind9.resolver_fetch_started","bind9.response_accepted","bind9.second_query_hit","bind9.cache_entry_created","bind9.timeout",
	    "unbound.parse_ok","unbound.resolver_fetch_started","unbound.response_accepted","unbound.second_query_hit","unbound.cache_entry_created","unbound.timeout"
	  ] as $keys | $keys | all(. as $k | true)) and
	  (.["bind9.parse_ok"] | type == "boolean") and
	  (.["bind9.resolver_fetch_started"] | type == "boolean") and
	  (.["bind9.response_accepted"] | type == "boolean") and
	  (.["bind9.second_query_hit"] | type == "boolean") and
	  (.["bind9.cache_entry_created"] | type == "boolean") and
	  (.["bind9.timeout"] | type == "boolean") and
	  (.["unbound.parse_ok"] | type == "boolean") and
	  (.["unbound.resolver_fetch_started"] | type == "boolean") and
	  (.["unbound.response_accepted"] | type == "boolean") and
	  (.["unbound.second_query_hit"] | type == "boolean") and
	  (.["unbound.cache_entry_created"] | type == "boolean") and
	  (.["unbound.timeout"] | type == "boolean")
	' "$output_dir/oracle.json" >/dev/null || {
		printf 'ASSERT FAIL: oracle.json 字段类型校验失败\n' >&2
		cat "$output_dir/oracle.json" >&2
		exit 1
	}
}

assert_stage_order_log() {
	local log_path="$1"
	local expected
	expected="$(printf 'bind9.before\tdump_success\nbind9.after\tdump_success\nunbound.before\tdump_success\nunbound.after\tdump_success')"
	local actual
	actual="$(awk 'NF {print}' "$log_path")"
	if [ "$actual" != "$expected" ]; then
		printf 'ASSERT FAIL: replay 阶段顺序异常:\nactual=%s\nexpected=%s\n' "$actual" "$expected" >&2
		exit 1
	fi
}

assert_repeatability_and_cache_semantics() {
	local output_a="$1"
	local output_b="$2"

	jq -e --slurpfile b "$output_b/oracle.json" 'del(.generated_at) == ($b[0] | del(.generated_at))' "$output_a/oracle.json" >/dev/null || {
		printf 'ASSERT FAIL: 同样本两次 replay 的 oracle.json 不一致\n' >&2
		exit 1
	}

	jq -e --slurpfile b "$output_b/sample.meta.json" '
	  (.sample_id | type == "string" and length > 0) and
	  .sample_id == $b[0].sample_id
	' "$output_a/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: 两次 replay sample_id 不一致\n' >&2
		exit 1
	}

	jq -e --slurpfile b "$output_b/cache_diff.json" '
	  del(.generated_at) == ($b[0] | del(.generated_at)) and
	  .bind9.has_cache_diff == false and
	  .bind9.interesting_delta_count == 0 and
	  .bind9.delta_items == [] and
	  .unbound.has_cache_diff == false and
	  .unbound.interesting_delta_count == 0 and
	  .unbound.delta_items == []
	' "$output_a/cache_diff.json" >/dev/null || {
		printf 'ASSERT FAIL: 两次 replay cache_diff.json 不一致或 TTL 漂移误触发差分\n' >&2
		cat "$output_a/cache_diff.json" >&2
		exit 1
	}
}

init_scenario "happy" "dump_success" "dump_success"
SUCCESS_OUT_1="$SCENARIO_ROOT/replay_out_1"
SUCCESS_OUT_2="$SCENARIO_ROOT/replay_out_2"
SUCCESS_LOG_1="$SCENARIO_ROOT/invocation.1.log"
SUCCESS_LOG_2="$SCENARIO_ROOT/invocation.2.log"

run_replay_cli_capture "$SUCCESS_OUT_1" "$SUCCESS_LOG_1"
if [ "$CLI_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: happy 场景 replay-diff-cache 退出码应为 0，实际 %s\n' "$CLI_EXIT_CODE" >&2
	cat "$SUCCESS_OUT_1.stderr" >&2 || true
	exit 1
fi
assert_success_artifacts_and_meta "$SUCCESS_OUT_1"
assert_stage_order_log "$SUCCESS_LOG_1"

run_replay_cli_capture "$SUCCESS_OUT_2" "$SUCCESS_LOG_2"
if [ "$CLI_EXIT_CODE" -ne 0 ]; then
	printf 'ASSERT FAIL: happy-repeat 场景 replay-diff-cache 退出码应为 0，实际 %s\n' "$CLI_EXIT_CODE" >&2
	cat "$SUCCESS_OUT_2.stderr" >&2 || true
	exit 1
fi
assert_success_artifacts_and_meta "$SUCCESS_OUT_2"
assert_stage_order_log "$SUCCESS_LOG_2"
assert_repeatability_and_cache_semantics "$SUCCESS_OUT_1" "$SUCCESS_OUT_2"

init_scenario "missing-artifact" "missing_artifact" "dump_success"
MISSING_OUT="$SCENARIO_ROOT/replay_out"
set +e
env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$SCENARIO_WORK" \
	BIND9_AFL_TREE="$BIND9_TREE" \
	AFL_TREE="$UNBOUND_TREE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$MISSING_OUT" >"$MISSING_OUT.stdout" 2>"$MISSING_OUT.stderr"
MISSING_EXIT_CODE=$?
set -e
if [ "$MISSING_EXIT_CODE" -ne 5 ]; then
	printf 'ASSERT FAIL: missing_artifact 退出码应为 5，实际 %s\n' "$MISSING_EXIT_CODE" >&2
	cat "$MISSING_OUT.stderr" >&2
	exit 1
fi
jq -e '
  .failure.kind == "replay_error" and
  .failure.reason == "missing_artifact" and
  .failure.stage == "unbound.before" and
  .failure.resolver == "unbound" and
  .failure.artifact_path == "unbound.before.cache.txt" and
  .failure.exit_code == 5 and
  .failure.process_started == true
' "$MISSING_OUT/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: missing_artifact failure payload 不匹配\n' >&2
	cat "$MISSING_OUT/sample.meta.json" >&2
	exit 1
}

init_scenario "timeout" "timeout" "dump_success"
TIMEOUT_OUT="$SCENARIO_ROOT/replay_out"
set +e
env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$SCENARIO_WORK" \
	BIND9_AFL_TREE="$BIND9_TREE" \
	AFL_TREE="$UNBOUND_TREE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_DIR" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	SEED_TIMEOUT_SEC=1 \
	"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$TIMEOUT_OUT" >"$TIMEOUT_OUT.stdout" 2>"$TIMEOUT_OUT.stderr"
TIMEOUT_EXIT_CODE=$?
set -e
if [ "$TIMEOUT_EXIT_CODE" -ne 4 ]; then
	printf 'ASSERT FAIL: timeout 退出码应为 4，实际 %s\n' "$TIMEOUT_EXIT_CODE" >&2
	cat "$TIMEOUT_OUT.stderr" >&2
	exit 1
fi
jq -e '
  .failure.reason == "timeout" and
  .failure.stage == "unbound.before" and
  .failure.resolver == "unbound" and
  .failure.exit_code == 4 and
  .failure.process_started == true and
  (.failure.stderr_path == "unbound.stderr" or .failure.stderr_path == "unbound/unbound.stderr") and
  (.failure.returncode == 124 or .failure.returncode == 137)
' "$TIMEOUT_OUT/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: timeout failure payload 不匹配\n' >&2
	cat "$TIMEOUT_OUT/sample.meta.json" >&2
	exit 1
}

echo "PASS: replay/cache/oracle contract test passed"
