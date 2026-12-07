#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAMED_WRAPPER="$ROOT_DIR/named_experiment/run_named_afl_symcc.sh"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-transcript-migration.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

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

SCENARIO_WORK="$WORKDIR/work"
SOURCE_DIR="$SCENARIO_WORK/transcript_corpus"
RESPONSE_DIR="$SCENARIO_WORK/response_corpus"
LOG_FILE="$WORKDIR/filter-seeds.log"

mkdir -p "$SOURCE_DIR" "$RESPONSE_DIR"
printf '\x00' >"$RESPONSE_DIR/id_000000_dummy"

# Legacy v0 three-part: "DST1" + count(1) + version(0) + qlen(4=0x0004) + rlen(3=0x0003) + q + r + post_check
printf 'DST1\x01\x00\x04\x00\x03\x00\x12\x34\x00\x01\xaa\xbb\xcc\xde\xad' >"$SOURCE_DIR/legacy-v0-three-part"

set +e
env \
	WORK_DIR="$SCENARIO_WORK" \
	FUZZ_PROFILE=poison-stateful \
	REGEN_SEEDS=0 \
	REFILTER_QUERIES=1 \
	bash "$NAMED_WRAPPER" filter-seeds >"$LOG_FILE" 2>&1
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
	printf 'ASSERT FAIL: 期望旧三段式 transcript seed 被 fail-fast 拒绝，但 filter-seeds 成功返回\n' >&2
	cat "$LOG_FILE" >&2
	exit 1
fi

assert_file_contains "$LOG_FILE" "version=0"
assert_file_contains "$LOG_FILE" "请删除旧语料后重新生成 transcript corpus"

printf 'PASS: named transcript seed migration regression test passed\n'
