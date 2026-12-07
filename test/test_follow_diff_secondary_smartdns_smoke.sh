#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-follow-diff-secondary-smartdns.XXXXXX")"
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

write_fake_smartdns_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_smartdns_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cache_dump_path=""
smartdns_log_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--cache-dump-path) cache_dump_path="$2"; shift 2 ;;
	--smartdns-log-path) smartdns_log_path="$2"; shift 2 ;;
	--mode|--transcript|--smartdns-bin) shift 2 ;;
	*) shift ;;
	esac
done
z245="$(printf '%.0s00' {1..245})"
z32="$(printf '%.0s00' {1..32})"
z16="$(printf '%.0s00' {1..16})"
hex_payload="446e536341634865"
hex_payload+="63616368652076657220312e3300000000000000000000000000000000000000"
hex_payload+="01000000000000005263526400000000"
hex_payload+="6578616d706c652e636f6d${z245}"
hex_payload+="01000000${z32}00000000580200000000000006000000ffffffff${z16}6f00000000000000de00000000000000"
hex_payload+="01000000000000002d000000000000004461546100000000"
hex_payload+="567881800001000100000000076578616d706c6503636f6d0000010001c00c0001000100000258000401020304"
printf '%s' "$hex_payload" | xxd -r -p >"$cache_dump_path"
printf 'smartdns-native\n' >"$smartdns_log_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
EOF
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
SMARTDNS_BUILD_ROOT="$WORKDIR/smartdns-build"
SMARTDNS_BUILD="$SMARTDNS_BUILD_ROOT/smartdns-build"
SMARTDNS_BIN="$SMARTDNS_BUILD/src/smartdns"
SMARTDNS_HARNESS="$WORKDIR/smartdns-harness.sh"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RESPONSE_CORPUS_DIR="$WORKDIR/response_corpus"
SAMPLE_FILE="$QUEUE_DIR/id:000001,orig:seed"

mkdir -p "$QUEUE_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_smartdns_binary "$SMARTDNS_BIN"
write_fake_smartdns_harness "$SMARTDNS_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"
printf 'seed\n' >"$RESPONSE_CORPUS_DIR/seed.txt"
printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=smartdns \
	BIND9_AFL_TREE="$BIND9_TREE" \
	SMARTDNS_BUILD_TREE="$SMARTDNS_BUILD_ROOT" \
	SMARTDNS_HARNESS_SCRIPT="$SMARTDNS_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" follow-diff-once >/dev/null

SAMPLE_META="$(find "$WORK_STATEFUL/follow_diff" -maxdepth 2 -mindepth 2 -type f -name sample.meta.json | sort | head -n 1)"
assert_file_exists "$SAMPLE_META"
SAMPLE_DIR="$(dirname "$SAMPLE_META")"
assert_file_exists "$SAMPLE_DIR/sample.meta.json"
assert_file_exists "$SAMPLE_DIR/oracle.json"
assert_file_exists "$SAMPLE_DIR/cache_diff.json"
assert_file_exists "$SAMPLE_DIR/triage.json"
assert_file_exists "$SAMPLE_DIR/smartdns/smartdns.native.log"

jq -e '
  .artifacts.smartdns_stderr == "smartdns/smartdns.stderr" and
  .aggregation_key.resolver_pair == "bind9_vs_smartdns" and
  .baseline_compare_key.resolver_pair == "bind9_vs_smartdns"
' "$SAMPLE_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: sample.meta.json 校验失败\n' >&2
	exit 1
}

jq -e '.["smartdns.parse_ok"] == true' "$SAMPLE_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle 缺少 smartdns.parse_ok\n' >&2
	exit 1
}

jq -e '.status == "completed_oracle_diff"' "$SAMPLE_DIR/triage.json" >/dev/null || {
	printf 'ASSERT FAIL: triage.status 校验失败\n' >&2
	exit 1
}

jq -e 'has("unbound")' "$SAMPLE_DIR/cache_diff.json" >/dev/null || {
	printf 'ASSERT FAIL: cache_diff 缺少 unbound 兼容槽位\n' >&2
	exit 1
}

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=smartdns \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
	BIND9_AFL_TREE="$BIND9_TREE" \
	SMARTDNS_BUILD_TREE="$SMARTDNS_BUILD_ROOT" \
	SMARTDNS_HARNESS_SCRIPT="$SMARTDNS_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 5 >/dev/null

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_smartdns" and
  .baseline_compare_key.resolver_pair == "bind9_vs_smartdns"
' "$WORK_STATEFUL/follow_diff.state.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.state.json resolver_pair 校验失败\n' >&2
	cat "$WORK_STATEFUL/follow_diff.state.json" >&2
	exit 1
}

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_smartdns" and
  .baseline_compare_key.resolver_pair == "bind9_vs_smartdns"
' "$WORK_STATEFUL/follow_diff.window.summary.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.window.summary.json resolver_pair 校验失败\n' >&2
	exit 1
}

printf 'PASS: follow diff secondary smartdns smoke test passed\n'
