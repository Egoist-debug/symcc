#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-sync-replay-knot.XXXXXX")"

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
	--mode)
		mode="$2"
		shift 2
		;;
	--cache-dump-path)
		cache_dump_path="$2"
		shift 2
		;;
	--kresd-log-path)
		kresd_log_path="$2"
		shift 2
		;;
	--kresd-bin|--transcript)
		shift 2
		;;
	*)
		shift
		;;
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
RESPONSE_CORPUS_DIR="$WORKDIR/response-corpus"
mkdir -p "$WORKDIR/bind9-source" "$WORKDIR/knot-source"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RUN_ROOT="$WORKDIR/run"
SAMPLE_FILE="$WORKDIR/sample.bin"

write_fake_bind9_binary "$BIND9_BIN"
write_fake_knot_binary "$KNOT_BIN"
write_fake_knot_harness "$KNOT_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

env \
	KNOT_RESOLVER_HARNESS_SCRIPT="$KNOT_HARNESS" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" sync-replay \
		--sample "$SAMPLE_FILE" \
		--run-root "$RUN_ROOT" \
		--bind9-build-root "$BIND9_TREE" \
		--secondary-resolver knot-resolver \
		--secondary-build-root "$KNOT_BUILD" \
		--bind9-source-root "$WORKDIR/bind9-source" \
		--secondary-source-root "$WORKDIR/knot-source" \
		--unbound-build-root "$KNOT_BUILD" \
		>"$WORKDIR/sync-replay.json"

assert_file_exists "$WORKDIR/sync-replay.json"
assert_file_exists "$RUN_ROOT/bind9/bind9.stderr"
assert_file_exists "$RUN_ROOT/knot-resolver/knot-resolver.stderr"
assert_file_exists "$RUN_ROOT/knot-resolver/knot-resolver.after.cache.txt"

jq -e '
  .secondary_resolver == "knot-resolver" and
  has("knot-resolver") and
  .["knot-resolver"].run_sample_exit_code == 0 and
  (.["knot-resolver"].oracle | type == "object" and
    .["knot-resolver.parse_ok"] == true and
    .["knot-resolver.response_accepted"] == true and
    .["knot-resolver.second_query_hit"] == true and
    .["knot-resolver.cache_entry_created"] == true)
' "$WORKDIR/sync-replay.json" >/dev/null || {
	printf 'ASSERT FAIL: sync-replay.json 校验失败\n' >&2
	cat "$WORKDIR/sync-replay.json" >&2
	exit 1
}

printf 'PASS: dnslabctl sync-replay secondary knot regression test passed\n'
