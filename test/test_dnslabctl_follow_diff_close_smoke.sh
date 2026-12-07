#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-follow-diff-close.XXXXXX")"
ROOT_ENV="$WORKDIR/root"
QUEUE_DIR="$WORKDIR/bind9-work/afl_out/master/queue"
WORK_STATEFUL="$WORKDIR/work"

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

assert_dir_exists() {
	local path="$1"
	if [ ! -d "$path" ]; then
		printf 'ASSERT FAIL: 缺少目录 %s\n' "$path" >&2
		exit 1
	fi
}

write_fake_bind9_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dump_path="${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}"
ttl="300"
for arg in "$@"; do
	case "$arg" in
	*input=*) ttl="299" ;;
	esac
done
printf ';\n; Cache dump of view '\''_default'\'' (cache _default)\n;\nexample.com. %s IN A 1.2.3.4\n' "$ttl" >"$dump_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
EOF
	chmod +x "$path"
}

write_fake_dnsmasq_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_dnsmasq_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cache_dump_path=""
dnsmasq_stderr_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--cache-dump-path)
		cache_dump_path="$2"
		shift 2
		;;
	--dnsmasq-stderr-path)
		dnsmasq_stderr_path="$2"
		shift 2
		;;
	--mode|--transcript|--dnsmasq-bin)
		shift 2
		;;
	*)
		shift
		;;
	esac
done
cat >"$cache_dump_path" <<'DUMP'
May 10 05:49:01 dnsmasq[250875]: Host                           Address                                  Flags      Expires                  Source
May 10 05:49:01 dnsmasq[250875]: ------------------------------ ---------------------------------------- ---------- ------------------------ ------------
May 10 05:49:01 dnsmasq[250875]: example.com                    1.2.3.4                                  4F         Sun May 10 05:50:01 2026
DUMP
printf 'dnsmasq-native\n' >"$dnsmasq_stderr_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
EOF
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
BIND9_SRC="$WORKDIR/bind9-src"
DNSMASQ_BUILD="$WORKDIR/dnsmasq-build"
DNSMASQ_BIN="$DNSMASQ_BUILD/dnsmasq"
DNSMASQ_SRC="$WORKDIR/dnsmasq-src"
DNSMASQ_HARNESS="$WORKDIR/dnsmasq-harness.sh"
NAMED_CONF_TEMPLATE="$ROOT_ENV/named_experiment/runtime/named.conf"
RESPONSE_CORPUS_DIR="$ROOT_ENV/named_experiment/work/response_corpus"
SAMPLE_FILE="$QUEUE_DIR/id:000001,orig:seed"
WINDOW_STDOUT="$WORKDIR/follow-diff-window.stdout.json"
CAMPAIGN_STDOUT="$WORKDIR/campaign-close.stdout.json"
STATE_FILE="$WORK_STATEFUL/follow_diff.state.json"
WINDOW_SUMMARY="$WORK_STATEFUL/follow_diff.window.summary.json"
CAMPAIGN_SUMMARY="$WORK_STATEFUL/campaign_close.summary.json"
FOLLOW_ROOT="$WORK_STATEFUL/follow_diff"

mkdir -p \
	"$QUEUE_DIR" \
	"$BIND9_SRC" \
	"$DNSMASQ_SRC" \
	"$RESPONSE_CORPUS_DIR" \
	"$ROOT_ENV/named_experiment/runtime"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
printf 'seed\n' >"$RESPONSE_CORPUS_DIR/seed.txt"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_dnsmasq_binary "$DNSMASQ_BIN"
write_fake_dnsmasq_harness "$DNSMASQ_HARNESS"

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
	ROOT_DIR="$ROOT_ENV" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
	BIND9_AFL_TREE="$BIND9_TREE" \
	BIND9_SRC_TREE="$BIND9_SRC" \
	DNSMASQ_BUILD_TREE="$DNSMASQ_BUILD" \
	DNSMASQ_SRC_TREE="$DNSMASQ_SRC" \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 2 >"$WINDOW_STDOUT"

assert_file_exists "$WINDOW_STDOUT"
assert_file_exists "$STATE_FILE"
assert_file_exists "$WINDOW_SUMMARY"
assert_dir_exists "$FOLLOW_ROOT"

SAMPLE_DIR="$(find "$FOLLOW_ROOT" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
assert_file_exists "$SAMPLE_DIR/sample.meta.json"
assert_file_exists "$SAMPLE_DIR/oracle.json"
assert_file_exists "$SAMPLE_DIR/cache_diff.json"
assert_file_exists "$SAMPLE_DIR/triage.json"

QUEUE_TAIL_ID="$(basename "$SAMPLE_FILE")"
jq -e '.exit_code == 0 and .exit_reason == "quiescent"' "$WINDOW_STDOUT" >/dev/null || {
	printf 'ASSERT FAIL: follow-diff-window stdout 校验失败\n' >&2
	cat "$WINDOW_STDOUT" >&2
	exit 1
}
jq -e --arg qtid "$QUEUE_TAIL_ID" '
  .exit_reason == "quiescent" and
  .exit_code == 0 and
  .queue_tail_id == $qtid and
  ((.completed_count // 0) >= 1) and
  (.run_id | type == "string" and length > 0)
' "$WINDOW_SUMMARY" >/dev/null || {
	printf 'ASSERT FAIL: window summary 校验失败\n' >&2
	cat "$WINDOW_SUMMARY" >&2
	exit 1
}
jq -e --arg qtid "$QUEUE_TAIL_ID" '
  .last_exit_reason == "quiescent" and
  .last_queue_event_id == $qtid
' "$STATE_FILE" >/dev/null || {
	printf 'ASSERT FAIL: state 校验失败\n' >&2
	cat "$STATE_FILE" >&2
	exit 1
}

env \
	DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
	ROOT_DIR="$ROOT_ENV" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
	BIND9_AFL_TREE="$BIND9_TREE" \
	BIND9_SRC_TREE="$BIND9_SRC" \
	DNSMASQ_BUILD_TREE="$DNSMASQ_BUILD" \
	DNSMASQ_SRC_TREE="$DNSMASQ_SRC" \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
	"$DNSLABCTL_BIN" campaign-close --budget-sec 2 >"$CAMPAIGN_STDOUT"

assert_file_exists "$CAMPAIGN_STDOUT"
assert_file_exists "$CAMPAIGN_SUMMARY"
assert_file_exists "$FOLLOW_ROOT/cluster_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/status_summary.tsv"
assert_file_exists "$FOLLOW_ROOT/high_value_samples.txt"
assert_file_exists "$FOLLOW_ROOT/semantic_frontier_manifest.json"
assert_file_exists "$FOLLOW_ROOT/triage_report.md"

jq -e '.exit_code == 0' "$CAMPAIGN_STDOUT" >/dev/null || {
	printf 'ASSERT FAIL: campaign-close stdout exit_code 非 0\n' >&2
	cat "$CAMPAIGN_STDOUT" >&2
	exit 1
}
jq -e '
  .status == "success" and
  .exit_reason == "success" and
  .phases["follow-diff-window"].status == "success" and
  .phases["triage-report"].status == "success" and
  .phases["campaign-report"].status == "success" and
  ((.metric_denominators.total_samples // 0) >= 1) and
  (.phase_context.triage_report.root | type == "string" and length > 0)
' "$CAMPAIGN_SUMMARY" >/dev/null || {
	printf 'ASSERT FAIL: campaign_close summary 校验失败\n' >&2
	cat "$CAMPAIGN_SUMMARY" >&2
	exit 1
}

for cache_exists in false true; do
	repair_work="$WORKDIR/repair-$cache_exists"
	repair_sample="$repair_work/follow_diff/legacy"
	mkdir -p "$repair_sample"
	cp "$SAMPLE_FILE" "$repair_sample/sample.bin"
	if [ "$cache_exists" = "true" ]; then
		cp "$SAMPLE_DIR/cache_diff.json" "$repair_sample/cache_diff.json"
	fi
	env \
		ROOT_DIR="$ROOT_ENV" \
		WORK_DIR="$repair_work" \
		BIND9_WORK_DIR="$repair_work/bind9" \
		DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
		"$DNSLABCTL_BIN" follow-diff-once >/dev/null
	if [ "$cache_exists" = "false" ]; then
		jq -e '
		  .cache_comparison_status == "unknown" and
		  .bind9.cache_comparison_reason == "missing_snapshot" and
		  .unbound.cache_comparison_reason == "missing_snapshot" and
		  .executed_resolvers == [] and
		  (.diff_detected | not) and
		  ((.resolver_diffs // []) | length == 0)
		' "$repair_sample/cache_diff.json" >/dev/null || {
			printf 'ASSERT FAIL: cache_diff missing snapshot 校验失败\n' >&2
			cat "$repair_sample/cache_diff.json" >&2
			exit 1
		}
	else
		cmp -s "$repair_sample/cache_diff.json" "$SAMPLE_DIR/cache_diff.json" || {
			printf 'ASSERT FAIL: 已存在的 cache_diff.json 不应被覆盖\n' >&2
			exit 1
		}
	fi
	jq -e '
	  .status == "failed_replay" and
	  (.case_study_candidate | not) and
	  .executed_resolvers == []
	' "$repair_sample/triage.json" >/dev/null || {
		printf 'ASSERT FAIL: legacy triage 校验失败\n' >&2
		cat "$repair_sample/triage.json" >&2
		exit 1
	}
done
printf 'PASS: C++ follow-diff 补缺不伪造空快照或执行证据\n'

printf 'PASS: dnslabctl follow-diff/campaign-close smoke test passed\n'
