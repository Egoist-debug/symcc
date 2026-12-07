#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-dnsmasq-replay.XXXXXX")"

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

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$WORKDIR/sample.bin"

(
	cd "$ROOT_DIR"
	"$DNSLABCTL_BIN" adapter-build \
		--resolver dnsmasq \
		--build-root "experiments/subjects/dnsmasq/v2.92-build" \
		>"$WORKDIR/adapter-build.json"
)

mkdir -p "$WORKDIR/run"
(
	cd "$ROOT_DIR"
	"$DNSLABCTL_BIN" adapter-replay \
		--resolver dnsmasq \
		--sample "$(realpath --relative-to="$ROOT_DIR" "$WORKDIR/sample.bin")" \
		--build-root "experiments/subjects/dnsmasq/v2.92-build" \
		--run-root "$(realpath --relative-to="$ROOT_DIR" "$WORKDIR/run")" \
		>"$WORKDIR/adapter-replay.json"
)

assert_file_exists "$WORKDIR/run/dnsmasq.stderr"
assert_file_exists "$WORKDIR/run/dnsmasq.native.stderr"
assert_file_exists "$WORKDIR/run/dnsmasq.after.cache.txt"

BUILD_ROOT_REAL="$(cd "$ROOT_DIR/experiments/subjects/dnsmasq/v2.92-build" && pwd -P)"
RUN_ROOT_REAL="$(cd "$WORKDIR/run" && pwd -P)"
jq -e --arg br "$BUILD_ROOT_REAL" '
  (.build_root == $br) and
  (.source_root | type == "string" and startswith("/"))
' "$WORKDIR/adapter-build.json" >/dev/null || {
	printf 'ASSERT FAIL: adapter-build.json 校验失败\n' >&2
	cat "$WORKDIR/adapter-build.json" >&2
	exit 1
}

jq -e --arg rr "$RUN_ROOT_REAL" '
  .resolver == "dnsmasq" and
  .dump_cache_exit_code == 0 and
  .run_sample_exit_code == 0 and
  .before_cache == ($rr + "/dnsmasq.before.cache.txt") and
  .after_cache == ($rr + "/dnsmasq.after.cache.txt") and
  .stderr == ($rr + "/dnsmasq.stderr") and
  (.logs | type == "array" and length > 0 and ([.[] | (type == "string" and startswith("/"))] | all)) and
  (.oracle | type == "object" and
    .["dnsmasq.parse_ok"] == true and
    .["dnsmasq.resolver_fetch_started"] == true and
    .["dnsmasq.response_accepted"] == true and
    .["dnsmasq.second_query_hit"] == true and
    .["dnsmasq.cache_entry_created"] == true)
' "$WORKDIR/adapter-replay.json" >/dev/null || {
	printf 'ASSERT FAIL: adapter-replay.json 校验失败\n' >&2
	cat "$WORKDIR/adapter-replay.json" >&2
	exit 1
}

grep -Fq 'cached example.com is 1.2.3.4' "$WORKDIR/run/dnsmasq.after.cache.txt" || {
	printf 'ASSERT FAIL: cache dump 缺少缓存命中证据\n' >&2
	exit 1
}

printf 'PASS: dnslabctl dnsmasq replay smoke test passed\n'
