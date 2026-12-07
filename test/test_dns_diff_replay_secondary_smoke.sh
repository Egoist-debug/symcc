#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-replay-secondary.XXXXXX")"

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
if [ -z "$dump_path" ]; then
	printf 'missing dump path\n' >&2
	exit 9
fi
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
	--cache-dump-path) cache_dump_path="$2"; shift 2 ;;
	--dnsmasq-stderr-path) dnsmasq_stderr_path="$2"; shift 2 ;;
	--mode|--transcript|--dnsmasq-bin) shift 2 ;;
	*) shift ;;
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
DNSMASQ_BUILD="$WORKDIR/dnsmasq-build"
DNSMASQ_BIN="$DNSMASQ_BUILD/dnsmasq"
DNSMASQ_HARNESS="$WORKDIR/dnsmasq-harness.sh"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RESPONSE_CORPUS_DIR="$WORKDIR/response_corpus"
OUTPUT_DIR="$WORKDIR/replay-out"
SAMPLE_FILE="$WORKDIR/sample.bin"

mkdir -p "$RESPONSE_CORPUS_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_dnsmasq_binary "$DNSMASQ_BIN"
write_fake_dnsmasq_harness "$DNSMASQ_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
	BIND9_AFL_TREE="$BIND9_TREE" \
	DNSMASQ_BUILD_TREE="$DNSMASQ_BUILD" \
	DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$OUTPUT_DIR" >/dev/null

assert_file_exists "$OUTPUT_DIR/bind9/bind9.stderr"
assert_file_exists "$OUTPUT_DIR/dnsmasq/dnsmasq.stderr"
assert_file_exists "$OUTPUT_DIR/bind9/bind9.before.cache.txt"
assert_file_exists "$OUTPUT_DIR/bind9/bind9.after.cache.txt"
assert_file_exists "$OUTPUT_DIR/dnsmasq/dnsmasq.before.cache.txt"
assert_file_exists "$OUTPUT_DIR/dnsmasq/dnsmasq.after.cache.txt"
assert_file_exists "$OUTPUT_DIR/sample.meta.json"
assert_file_exists "$OUTPUT_DIR/oracle.json"

jq -e '
  .artifacts.sample_bin == "sample.bin" and
  .artifacts.oracle == "oracle.json" and
  (.artifacts.bind9_stderr == "bind9.stderr" or .artifacts.bind9_stderr == "bind9/bind9.stderr") and
  (.artifacts.dnsmasq_stderr == "dnsmasq.stderr" or .artifacts.dnsmasq_stderr == "dnsmasq/dnsmasq.stderr") and
  (.artifacts.bind9_before_cache == "bind9.before.cache.txt" or .artifacts.bind9_before_cache == "bind9/bind9.before.cache.txt") and
  (.artifacts.bind9_after_cache == "bind9.after.cache.txt" or .artifacts.bind9_after_cache == "bind9/bind9.after.cache.txt") and
  (.artifacts.dnsmasq_before_cache == "dnsmasq.before.cache.txt" or .artifacts.dnsmasq_before_cache == "dnsmasq/dnsmasq.before.cache.txt") and
  (.artifacts.dnsmasq_after_cache == "dnsmasq.after.cache.txt" or .artifacts.dnsmasq_after_cache == "dnsmasq/dnsmasq.after.cache.txt")
' "$OUTPUT_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: sample.meta.json.artifacts 不匹配\n' >&2
	cat "$OUTPUT_DIR/sample.meta.json" >&2
	exit 1
}

jq -e '
  .["bind9.parse_ok"] == true and
  .["dnsmasq.parse_ok"] == true and
  .["bind9.response_accepted"] == true and
  .["dnsmasq.response_accepted"] == true and
  .["dnsmasq.second_query_hit"] == true and
  .["dnsmasq.cache_entry_created"] == true
' "$OUTPUT_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle.json 字段不匹配\n' >&2
	exit 1
}

printf 'PASS: dns diff replay secondary smoke test passed\n'

SMARTDNS_BUILD_ROOT="$WORKDIR/smartdns-build"
SMARTDNS_BUILD="$SMARTDNS_BUILD_ROOT/smartdns-build"
SMARTDNS_BIN="$SMARTDNS_BUILD/src/smartdns"
SMARTDNS_HARNESS="$WORKDIR/smartdns-harness.sh"
SMARTDNS_OUTPUT_DIR="$WORKDIR/replay-out-smartdns"

mkdir -p "$(dirname "$SMARTDNS_BIN")"
printf '#!/bin/sh\nexit 0\n' >"$SMARTDNS_BIN"
chmod +x "$SMARTDNS_BIN"

cat >"$SMARTDNS_HARNESS" <<'EOF'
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
chmod +x "$SMARTDNS_HARNESS"

env \
	ROOT_DIR="$ROOT_DIR" \
	DNS_DIFF_SECONDARY_RESOLVER=smartdns \
	BIND9_AFL_TREE="$BIND9_TREE" \
	SMARTDNS_BUILD_TREE="$SMARTDNS_BUILD_ROOT" \
	SMARTDNS_HARNESS_SCRIPT="$SMARTDNS_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$SMARTDNS_OUTPUT_DIR" >/dev/null

assert_file_exists "$SMARTDNS_OUTPUT_DIR/bind9/bind9.stderr"
assert_file_exists "$SMARTDNS_OUTPUT_DIR/smartdns/smartdns.stderr"
assert_file_exists "$SMARTDNS_OUTPUT_DIR/smartdns/smartdns.native.log"
assert_file_exists "$SMARTDNS_OUTPUT_DIR/smartdns/smartdns.after.cache.txt"

jq -e '
  .artifacts.sample_bin == "sample.bin" and
  .artifacts.oracle == "oracle.json" and
  (.artifacts.bind9_stderr == "bind9.stderr" or .artifacts.bind9_stderr == "bind9/bind9.stderr") and
  (.artifacts.smartdns_stderr == "smartdns.stderr" or .artifacts.smartdns_stderr == "smartdns/smartdns.stderr") and
  (.artifacts.bind9_before_cache == "bind9.before.cache.txt" or .artifacts.bind9_before_cache == "bind9/bind9.before.cache.txt") and
  (.artifacts.bind9_after_cache == "bind9.after.cache.txt" or .artifacts.bind9_after_cache == "bind9/bind9.after.cache.txt") and
  (.artifacts.smartdns_before_cache == "smartdns.before.cache.txt" or .artifacts.smartdns_before_cache == "smartdns/smartdns.before.cache.txt") and
  (.artifacts.smartdns_after_cache == "smartdns.after.cache.txt" or .artifacts.smartdns_after_cache == "smartdns/smartdns.after.cache.txt")
' "$SMARTDNS_OUTPUT_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: smartdns artifacts 不匹配\n' >&2
	cat "$SMARTDNS_OUTPUT_DIR/sample.meta.json" >&2
	exit 1
}

jq -e '
  .["smartdns.parse_ok"] == true and
  .["smartdns.response_accepted"] == true and
  .["smartdns.second_query_hit"] == true and
  .["smartdns.cache_entry_created"] == true
' "$SMARTDNS_OUTPUT_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: smartdns oracle.json 字段不匹配\n' >&2
	exit 1
}

printf 'PASS: dns diff replay secondary smoke test passed\n'
