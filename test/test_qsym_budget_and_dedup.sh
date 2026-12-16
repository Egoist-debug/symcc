#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
SYMCC_BIN="$RELEASE_DIR/symcc"

[ -x "$SYMCC_BIN" ] || { printf 'ERROR: missing %s\n' "$SYMCC_BIN" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/qsym-budget-dedup.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# ---------------------------------------------------------------------------
# 1. Process-level cumulative solver budget (SYMCC_MAX_TOTAL_SOLVER_TIME_MS)
# ---------------------------------------------------------------------------
cat >"$WORKDIR/budget.c" <<'EOF'
#include <stdint.h>
#include <unistd.h>
volatile uint64_t g_acc = 0;
int main(void) {
	uint8_t buf[64] = {0};
	ssize_t n = read(0, buf, sizeof(buf));
	if (n < 64) return 0;
	for (int i = 0; i < 48; ++i) {
		uint32_t x = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1] << 16) |
		             ((uint32_t)buf[i + 2] << 8) | (uint32_t)buf[i + 3];
		if ((x * 2654435761U + (uint32_t)i) == 0xDEADBEEFU) {
			g_acc += x;
		}
		if (((x ^ (x >> 13)) % 97U) == 53U) {
			g_acc += 1;
		}
	}
	return 0;
}
EOF
"$SYMCC_BIN" -O2 "$WORKDIR/budget.c" -o "$WORKDIR/budget_sym" >/dev/null 2>&1
dd if=/dev/zero bs=1 count=64 of="$WORKDIR/seed64.bin" status=none

mkdir -p "$WORKDIR/out_unbounded" "$WORKDIR/out_capped"
env LD_LIBRARY_PATH="$RELEASE_DIR" \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_unbounded" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_unbounded.json" \
	"$WORKDIR/budget_sym" <"$WORKDIR/seed64.bin" >"$WORKDIR/unbounded.out" 2>"$WORKDIR/unbounded.err"

env LD_LIBRARY_PATH="$RELEASE_DIR" \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_capped" \
	SYMCC_MAX_TOTAL_SOLVER_TIME_MS=1 \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_capped.json" \
	"$WORKDIR/budget_sym" <"$WORKDIR/seed64.bin" >"$WORKDIR/capped.out" 2>"$WORKDIR/capped.err"

UNBOUNDED_Q="$(grep -c '"total_time"' "$WORKDIR/unbounded.err" || echo 0)"
CAPPED_Q="$(grep -c '"total_time"' "$WORKDIR/capped.err" || echo 0)"
UNBOUNDED_OUTS="$(find "$WORKDIR/out_unbounded" -maxdepth 1 -type f | wc -l)"
CAPPED_OUTS="$(find "$WORKDIR/out_capped" -maxdepth 1 -type f | wc -l)"

if [ "$UNBOUNDED_Q" -le "$CAPPED_Q" ] || [ "$CAPPED_Q" -lt 1 ]; then
	printf 'ASSERT FAIL: SYMCC_MAX_TOTAL_SOLVER_TIME_MS=1 did not cap solver queries (unbounded=%s capped=%s)\n' \
		"$UNBOUNDED_Q" "$CAPPED_Q" >&2
	exit 1
fi
jq -e '.solver_time_us > 0' "$WORKDIR/stats_capped.json" >/dev/null || {
	printf 'ASSERT FAIL: capped run did not flush solver_time_us cleanly\n' >&2
	cat "$WORKDIR/stats_capped.json" >&2
	exit 1
}
printf '[PASS] 1. SYMCC_MAX_TOTAL_SOLVER_TIME_MS caps solver queries cleanly (unbounded=%s -> capped=%s, outs=%s -> %s)\n' \
	"$UNBOUNDED_Q" "$CAPPED_Q" "$UNBOUNDED_OUTS" "$CAPPED_OUTS"

# ---------------------------------------------------------------------------
# 2. In-process output deduplication & single-call buffered write
# ---------------------------------------------------------------------------
cat >"$WORKDIR/dedup.c" <<'EOF'
#include <stdint.h>
#include <unistd.h>
volatile int g_sink = 0;
int main(void) {
	uint8_t buf[16] = {0};
	ssize_t n = read(0, buf, sizeof(buf));
	if (n < 8) return 0;
	// Repeated identical predicates on buf[0] at distinct PCs produce identical Z3 models
	if (buf[0] == 0x42) g_sink += 1;
	if (buf[0] == 0x42) g_sink += 2;
	if (buf[0] == 0x42) g_sink += 3;
	if (buf[0] == 0x42) g_sink += 4;
	if (buf[1] == 0x99) g_sink += 5;
	return 0;
}
EOF
"$SYMCC_BIN" -O2 "$WORKDIR/dedup.c" -o "$WORKDIR/dedup_sym" >/dev/null 2>&1
dd if=/dev/zero bs=1 count=16 of="$WORKDIR/seed16.bin" status=none
mkdir -p "$WORKDIR/out_dedup"
env LD_LIBRARY_PATH="$RELEASE_DIR" \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_dedup" \
	"$WORKDIR/dedup_sym" <"$WORKDIR/seed16.bin" >/dev/null 2>&1

TOTAL_FILES="$(find "$WORKDIR/out_dedup" -maxdepth 1 -type f | wc -l)"
UNIQ_SHAS="$(find "$WORKDIR/out_dedup" -maxdepth 1 -type f -exec sha256sum {} + | awk '{print $1}' | sort -u | wc -l)"
if [ "$TOTAL_FILES" -lt 2 ] || [ "$TOTAL_FILES" -ne "$UNIQ_SHAS" ]; then
	printf 'ASSERT FAIL: duplicate files emitted in SYMCC_OUTPUT_DIR (files=%s unique=%s)\n' \
		"$TOTAL_FILES" "$UNIQ_SHAS" >&2
	exit 1
fi
printf '[PASS] 2. In-process output dedup verified (files=%s == unique_sha256=%s)\n' \
	"$TOTAL_FILES" "$UNIQ_SHAS"

# ---------------------------------------------------------------------------
# 3. SYMCC_QSYM_CONTEXT_SENSITIVE=0 suppresses context re-solving on covered edges
# ---------------------------------------------------------------------------
cat >"$WORKDIR/ctx.c" <<'EOF'
#include <stdint.h>
#include <unistd.h>
volatile int g_sink = 0;
__attribute__((noinline)) void check_val(uint8_t x) {
	if (x == 0x77) g_sink += 1;
}
int main(void) {
	uint8_t buf[16] = {0};
	ssize_t n = read(0, buf, sizeof(buf));
	if (n < 8) return 0;
	if (buf[0] == 0x11) g_sink += 10;
	if (buf[1] == 0x22) g_sink += 20;
	check_val(buf[2]);
	if (buf[3] == 0x33) g_sink += 30;
	check_val(buf[4]);
	if (buf[5] == 0x44) g_sink += 40;
	check_val(buf[6]);
	return 0;
}
EOF
"$SYMCC_BIN" -O2 "$WORKDIR/ctx.c" -o "$WORKDIR/ctx_sym" >/dev/null 2>&1
mkdir -p "$WORKDIR/out_ctx1" "$WORKDIR/out_ctx0"

# Run twice with shared bitmap: second pass with a new prefix branch activates new contexts for check_val
printf '\x00\x00\x00\x00\x00\x00\x00\x00' >"$WORKDIR/ctx_seed1.bin"
printf '\x11\x22\x00\x33\x00\x44\x00\x00' >"$WORKDIR/ctx_seed2.bin"

env LD_LIBRARY_PATH="$RELEASE_DIR" SYMCC_OUTPUT_DIR="$WORKDIR/out_ctx1" \
	SYMCC_AFL_COVERAGE_MAP="$WORKDIR/map_ctx1.bin" SYMCC_QSYM_CONTEXT_SENSITIVE=1 \
	"$WORKDIR/ctx_sym" <"$WORKDIR/ctx_seed1.bin" >/dev/null 2>"$WORKDIR/ctx1_r1.err"
env LD_LIBRARY_PATH="$RELEASE_DIR" SYMCC_OUTPUT_DIR="$WORKDIR/out_ctx1" \
	SYMCC_AFL_COVERAGE_MAP="$WORKDIR/map_ctx1.bin" SYMCC_QSYM_CONTEXT_SENSITIVE=1 \
	"$WORKDIR/ctx_sym" <"$WORKDIR/ctx_seed2.bin" >/dev/null 2>"$WORKDIR/ctx1_r2.err"

env LD_LIBRARY_PATH="$RELEASE_DIR" SYMCC_OUTPUT_DIR="$WORKDIR/out_ctx0" \
	SYMCC_AFL_COVERAGE_MAP="$WORKDIR/map_ctx0.bin" SYMCC_QSYM_CONTEXT_SENSITIVE=0 \
	"$WORKDIR/ctx_sym" <"$WORKDIR/ctx_seed1.bin" >/dev/null 2>"$WORKDIR/ctx0_r1.err"
env LD_LIBRARY_PATH="$RELEASE_DIR" SYMCC_OUTPUT_DIR="$WORKDIR/out_ctx0" \
	SYMCC_AFL_COVERAGE_MAP="$WORKDIR/map_ctx0.bin" SYMCC_QSYM_CONTEXT_SENSITIVE=0 \
	"$WORKDIR/ctx_sym" <"$WORKDIR/ctx_seed2.bin" >/dev/null 2>"$WORKDIR/ctx0_r2.err"

CTX1_Q=$(( $(grep -c '"total_time"' "$WORKDIR/ctx1_r1.err" || echo 0) + $(grep -c '"total_time"' "$WORKDIR/ctx1_r2.err" || echo 0) ))
CTX0_Q=$(( $(grep -c '"total_time"' "$WORKDIR/ctx0_r1.err" || echo 0) + $(grep -c '"total_time"' "$WORKDIR/ctx0_r2.err" || echo 0) ))
CTX0_OUTS="$(find "$WORKDIR/out_ctx0" -maxdepth 1 -type f | wc -l)"

if [ "$CTX0_Q" -ge "$CTX1_Q" ] || [ "$CTX0_OUTS" -lt 1 ]; then
	printf 'ASSERT FAIL: SYMCC_QSYM_CONTEXT_SENSITIVE=0 did not reduce redundant context queries (ctx1=%s ctx0=%s outs=%s)\n' \
		"$CTX1_Q" "$CTX0_Q" "$CTX0_OUTS" >&2
	exit 1
fi
printf '[PASS] 3. SYMCC_QSYM_CONTEXT_SENSITIVE=0 reduces context re-solving while solving uncovered edges (queries %s -> %s, outs=%s)\n' \
	"$CTX1_Q" "$CTX0_Q" "$CTX0_OUTS"
printf 'PASS: QSYM process solver budget, output dedup, and context sensitivity switch verified\n'
