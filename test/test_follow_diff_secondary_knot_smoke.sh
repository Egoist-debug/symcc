#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-follow-diff-secondary-knot.XXXXXX")"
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

write_fake_knot_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_knot_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mode=""
cache_dump_path=""
kresd_log_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--mode) mode="$2"; shift 2 ;;
	--cache-dump-path) cache_dump_path="$2"; shift 2 ;;
	--kresd-log-path) kresd_log_path="$2"; shift 2 ;;
	--kresd-bin|--transcript) shift 2 ;;
	*) shift ;;
	esac
done
if [ "$mode" = "run" ]; then
	printf 'KNOT_RESOLVER_CACHE_DUMP\nCACHE_ENTRY\texample.com\tA\t_\n' >"$cache_dump_path"
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
else
	printf 'KNOT_RESOLVER_CACHE_DUMP\n' >"$cache_dump_path"
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=0 response_accepted=0 second_query_hit=0 cache_entry_created=0 timeout=0\n'
fi
printf 'knot-native\n' >"$kresd_log_path"
EOF
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
KNOT_BUILD="$WORKDIR/knot-build"
KNOT_BIN="$KNOT_BUILD/knot-build/daemon/kresd"
KNOT_HARNESS="$WORKDIR/knot-harness.sh"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RESPONSE_CORPUS_DIR="$WORKDIR/response_corpus"
SAMPLE_FILE="$QUEUE_DIR/id:000001,orig:seed"

mkdir -p "$QUEUE_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_knot_binary "$KNOT_BIN"
write_fake_knot_harness "$KNOT_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"
printf 'seed\n' >"$RESPONSE_CORPUS_DIR/seed.txt"
printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=knot-resolver \
	BIND9_AFL_TREE="$BIND9_TREE" \
	KNOT_RESOLVER_BUILD_TREE="$KNOT_BUILD" \
	KNOT_RESOLVER_HARNESS_SCRIPT="$KNOT_HARNESS" \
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
  .artifacts["knot-resolver_stderr"] == "knot-resolver/knot-resolver.stderr" and
  .aggregation_key.resolver_pair == "bind9_vs_knot-resolver" and
  .baseline_compare_key.resolver_pair == "bind9_vs_knot-resolver"
' "$SAMPLE_DIR/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: sample.meta.json 校验失败\n' >&2
	exit 1
}

jq -e '.["knot-resolver.parse_ok"] == true' "$SAMPLE_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle 缺少 knot-resolver.parse_ok\n' >&2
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
	DNS_DIFF_SECONDARY_RESOLVER=knot-resolver \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
	BIND9_AFL_TREE="$BIND9_TREE" \
	KNOT_RESOLVER_BUILD_TREE="$KNOT_BUILD" \
	KNOT_RESOLVER_HARNESS_SCRIPT="$KNOT_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 5 >/dev/null

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_knot-resolver" and
  .baseline_compare_key.resolver_pair == "bind9_vs_knot-resolver"
' "$WORK_STATEFUL/follow_diff.state.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.state.json resolver_pair 校验失败\n' >&2
	cat "$WORK_STATEFUL/follow_diff.state.json" >&2
	exit 1
}

jq -e '
  .aggregation_key.resolver_pair == "bind9_vs_knot-resolver" and
  .baseline_compare_key.resolver_pair == "bind9_vs_knot-resolver"
' "$WORK_STATEFUL/follow_diff.window.summary.json" >/dev/null || {
	printf 'ASSERT FAIL: follow_diff.window.summary.json resolver_pair 校验失败\n' >&2
	exit 1
}

printf 'PASS: follow diff secondary knot smoke test passed\n'
