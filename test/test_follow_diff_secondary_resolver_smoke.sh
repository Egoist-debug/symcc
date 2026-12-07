#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-follow-diff-secondary.XXXXXX")"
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
SAMPLE_FILE="$QUEUE_DIR/id:000001,orig:seed"

mkdir -p "$QUEUE_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_dnsmasq_binary "$DNSMASQ_BIN"
write_fake_dnsmasq_harness "$DNSMASQ_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"
printf 'seed\n' >"$RESPONSE_CORPUS_DIR/seed.txt"
printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
	BIND9_AFL_TREE="$BIND9_TREE" \
	DNSMASQ_BUILD_TREE="$DNSMASQ_BUILD" \
	DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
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

jq -e '
  .artifacts.dnsmasq_stderr == "dnsmasq/dnsmasq.stderr" and
  .aggregation_key.resolver_pair == "bind9_vs_dnsmasq" and
  .baseline_compare_key.resolver_pair == "bind9_vs_dnsmasq"
' "$SAMPLE_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: sample.meta.json 校验失败\n' >&2
	exit 1
}

jq -e '.["dnsmasq.parse_ok"] == true' "$SAMPLE_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle 缺少 dnsmasq.parse_ok\n' >&2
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
	DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
	BIND9_AFL_TREE="$BIND9_TREE" \
	DNSMASQ_BUILD_TREE="$DNSMASQ_BUILD" \
	DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 5 >/dev/null

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_dnsmasq" and
  .baseline_compare_key.resolver_pair == "bind9_vs_dnsmasq"
' "$WORK_STATEFUL/follow_diff.state.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.state.json resolver_pair 校验失败\n' >&2
	cat "$WORK_STATEFUL/follow_diff.state.json" >&2
	exit 1
}

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_dnsmasq" and
  .baseline_compare_key.resolver_pair == "bind9_vs_dnsmasq"
' "$WORK_STATEFUL/follow_diff.window.summary.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.window.summary.json resolver_pair 校验失败\n' >&2
	exit 1
}

printf 'PASS: follow diff secondary resolver smoke test passed\n'
