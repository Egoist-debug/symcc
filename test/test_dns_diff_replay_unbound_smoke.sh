#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-replay-unbound-real.XXXXXX")"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/real_experiment_paths.sh"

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

SAMPLE_FILE="$WORKDIR/rootns.dst1"
OUTPUT_DIR="$WORKDIR/out"

printf 'DST1\x01\x00\x11\x00\x11\x00\x2c\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x56\x78\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x02\x00\x01\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x14\x01a\x0croot-servers\x03net\x00\x9a\xbc\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORKDIR/work" \
	BIND9_AFL_TREE="$(bind9_afl_tree)" \
	BIND9_SRC_TREE="$(resolver_src_root bind9)" \
	AFL_TREE="$(unbound_afl_tree)" \
	UNBOUND_SRC_TREE="$(resolver_src_root unbound)" \
	RESPONSE_CORPUS_DIR="$(default_response_corpus_dir)" \
	BIND9_NAMED_CONF_TEMPLATE="$ROOT_DIR/named_experiment/runtime/named.conf" \
	"$DNSLABCTL_BIN" replay-diff-cache "$SAMPLE_FILE" "$OUTPUT_DIR" >/dev/null

assert_file_exists "$OUTPUT_DIR/oracle.json"
assert_file_exists "$OUTPUT_DIR/sample.meta.json"
assert_file_exists "$OUTPUT_DIR/bind9.before.cache.txt"
assert_file_exists "$OUTPUT_DIR/bind9.after.cache.txt"
assert_file_exists "$OUTPUT_DIR/unbound.before.cache.txt"
assert_file_exists "$OUTPUT_DIR/unbound.after.cache.txt"

jq -e '
  .["bind9.parse_ok"] == true and
  .["bind9.resolver_fetch_started"] == true and
  .["bind9.response_accepted"] == true and
  .["bind9.second_query_hit"] == true and
  .["bind9.cache_entry_created"] == true and
  .["unbound.parse_ok"] == true and
  .["unbound.resolver_fetch_started"] == true and
  .["unbound.response_accepted"] == true and
  .["unbound.second_query_hit"] == true and
  .["unbound.cache_entry_created"] == true
' "$OUTPUT_DIR/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle.json 校验失败\n' >&2
	cat "$OUTPUT_DIR/oracle.json" >&2
	exit 1
}

grep -Fq 'ORACLE_SUMMARY parse_ok=1' "$OUTPUT_DIR/unbound.stderr" || {
	printf 'ASSERT FAIL: unbound.stderr 缺少 ORACLE_SUMMARY parse_ok=1\n' >&2
	exit 1
}

printf 'PASS: real bind9+unbound replay smoke test passed\n'
