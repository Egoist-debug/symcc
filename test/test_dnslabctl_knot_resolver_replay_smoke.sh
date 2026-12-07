#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-knot-replay.XXXXXX")"
PARSED_TSV="$WORKDIR/knot.norm.tsv"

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

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$WORKDIR/sample.bin"

KNOT_BUILD="$WORKDIR/knot-build"
KNOT_BIN="$KNOT_BUILD/knot-build/daemon/kresd"
KNOT_HARNESS="$WORKDIR/knot-harness.sh"
write_fake_knot_binary "$KNOT_BIN"
write_fake_knot_harness "$KNOT_HARNESS"

env KNOT_RESOLVER_HARNESS_SCRIPT="$KNOT_HARNESS" \
	"$DNSLABCTL_BIN" adapter-replay \
		--resolver knot-resolver \
		--sample "$WORKDIR/sample.bin" \
		--build-root "$KNOT_BUILD" \
		--run-root "$WORKDIR/run" \
		>"$WORKDIR/adapter-replay.json"

assert_file_exists "$WORKDIR/run/knot-resolver.stderr"
assert_file_exists "$WORKDIR/run/knot-resolver.native.log"
assert_file_exists "$WORKDIR/run/knot-resolver.after.cache.txt"

"$DNSLABCTL_BIN" parse-cache knot-resolver \
	"$WORKDIR/run/knot-resolver.after.cache.txt" "$PARSED_TSV" >/dev/null

assert_file_exists "$PARSED_TSV"
assert_file_contains "$PARSED_TSV" $'knot-resolver\t_\texample.com\tA\tA\tCACHE\trrset\t_\t_\tsource=kresd-harness'
assert_file_contains "$WORKDIR/run/knot-resolver.stderr" "ORACLE_SUMMARY parse_ok=1"
assert_file_contains "$WORKDIR/run/knot-resolver.stderr" "second_query_hit=1"
assert_file_contains "$WORKDIR/run/knot-resolver.stderr" "cache_entry_created=1"

printf 'PASS: dnslabctl knot-resolver replay smoke test passed\n'
