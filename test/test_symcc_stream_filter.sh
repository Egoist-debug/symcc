#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
HELPER_BIN="$RELEASE_DIR/symcc_fuzzing_helper"
AFL_CC_BIN="${AFL_CC_BIN:-/usr/local/bin/afl-clang-fast}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"

[ -x "$HELPER_BIN" ] || { printf 'ERROR: missing %s\n' "$HELPER_BIN" >&2; exit 1; }
[ -x "$AFL_CC_BIN" ] || { printf 'ERROR: missing %s\n' "$AFL_CC_BIN" >&2; exit 1; }
[ -x "$AFL_SHOWMAP_BIN" ] || { printf 'ERROR: missing %s\n' "$AFL_SHOWMAP_BIN" >&2; exit 1; }

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-stream-filter.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# ---------------------------------------------------------------------------
# 1. Live persistent afl-showmap -S filtering with new edges, duplicates, and crash isolation
# ---------------------------------------------------------------------------
cat >"$WORKDIR/target.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
volatile int g_sink = 0;
int main(void) {
	uint8_t buf[32] = {0};
	ssize_t n = read(0, buf, sizeof(buf));
	if (n <= 0) return 0;
	if (buf[0] == 'N') {
		g_sink = 1;
	} else if (buf[0] == 'M') {
		g_sink = 2;
	} else if (buf[0] == 'X') {
		abort();
	}
	return 0;
}
EOF
"$AFL_CC_BIN" -O2 "$WORKDIR/target.c" -o "$WORKDIR/target_afl" >/dev/null 2>&1

STREAM_DIR="$WORKDIR/stream_case"
mkdir -p "$STREAM_DIR/bin" "$STREAM_DIR/afl_out/exp/master/queue" "$STREAM_DIR/symcc_sync/queue"
ln -sf "$AFL_SHOWMAP_BIN" "$STREAM_DIR/bin/afl-showmap"
cat >"$STREAM_DIR/bin/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$STREAM_DIR/bin/mock_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Emit: 1) duplicate of seed ('A'), 2) new edge 'N', 3) exact dup of 'N', 4) crash 'X', 5) second new edge 'M'
printf 'AAAA' >"$SYMCC_OUTPUT_DIR/000001"
printf 'NNNN' >"$SYMCC_OUTPUT_DIR/000002"
printf 'NNNN' >"$SYMCC_OUTPUT_DIR/000003"
printf 'XXXX' >"$SYMCC_OUTPUT_DIR/000004"
printf 'MMMM' >"$SYMCC_OUTPUT_DIR/000005"
EOF
chmod +x "$STREAM_DIR/bin/afl-fuzz" "$STREAM_DIR/bin/mock_symcc"

printf 'command_line : %s -i in -o out -- %s\n' "$STREAM_DIR/bin/afl-fuzz" "$WORKDIR/target_afl" \
	>"$STREAM_DIR/afl_out/exp/master/fuzzer_stats"
printf 'AAAA' >"$STREAM_DIR/afl_out/exp/master/queue/id:000000,orig:seed"

timeout -s TERM -k 2 4 "$HELPER_BIN" \
	-a master -o "$STREAM_DIR/afl_out" -n exp -v \
	--foreign-sync-only --batch-filter-outputs --edge-only-filter \
	--symcc-dir "$STREAM_DIR/symcc_sync" \
	-t "$WORKDIR/target_afl" -- "$STREAM_DIR/bin/mock_symcc" \
	>"$STREAM_DIR/helper.log" 2>&1 || true

grep -q 'Persistent streaming afl-showmap -S candidate filter enabled' "$STREAM_DIR/helper.log" || {
	printf 'ASSERT FAIL: streaming filter was not enabled\n' >&2
	cat "$STREAM_DIR/helper.log" >&2
	exit 1
}

STAGED="$(find "$STREAM_DIR/symcc_sync/queue" -maxdepth 1 -type f ! -name '.*' | wc -l)"
CRASHES="$(find "$STREAM_DIR/symcc_sync/crashes" -maxdepth 1 -type f ! -name '.*' | wc -l)"
[ "$STAGED" -eq 3 ] && [ "$CRASHES" -eq 1 ] || {
	printf 'ASSERT FAIL: expected staged=3 (N, X, M) and crashes=1, got staged=%s crashes=%s\n' "$STAGED" "$CRASHES" >&2
	cat "$STREAM_DIR/helper.log" >&2
	exit 1
}

jq -e '
	.status == "stopped" and
	.stream_filter_evaluations == 4 and
	.stream_filter_fallbacks == 0 and
	.generated_candidates == 5 and
	.staged_candidates == 3
' "$STREAM_DIR/symcc_sync/metrics.json" >/dev/null || {
	printf 'ASSERT FAIL: streaming metrics.json mismatch\n' >&2
	cat "$STREAM_DIR/symcc_sync/metrics.json" >&2
	exit 1
}
printf '[PASS] 1. Persistent afl-showmap -S streaming filter stages new edges & isolates crashes in one pass\n'

# ---------------------------------------------------------------------------
# 2. Unsupported afl-showmap (no -S) transparently falls back to batch/single-file
# ---------------------------------------------------------------------------
FALLBACK_DIR="$WORKDIR/fallback_case"
mkdir -p "$FALLBACK_DIR/bin" "$FALLBACK_DIR/afl_out/exp/master/queue" "$FALLBACK_DIR/symcc_sync/queue"
cat >"$FALLBACK_DIR/bin/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$FALLBACK_DIR/bin/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-h" ]; then
	printf 'legacy afl-showmap without streaming mode\n'
	exit 0
fi
out=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi
	shift
done
body="$(cat)"
idx="$(printf '%s' "$body" | od -An -t u1 -v | awk '{for(i=1;i<=NF;i++) s+=$i} END{print (s+0)%64}')"
dd if=/dev/zero of="$out" bs=1 count=64 status=none
printf '\x01' | dd of="$out" bs=1 seek="$idx" count=1 conv=notrunc status=none
EOF
cat >"$FALLBACK_DIR/bin/mock_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'NEW_FALLBACK_CANDIDATE' >"$SYMCC_OUTPUT_DIR/000001"
EOF
chmod +x "$FALLBACK_DIR/bin/afl-fuzz" "$FALLBACK_DIR/bin/afl-showmap" "$FALLBACK_DIR/bin/mock_symcc"

printf 'command_line : %s -i in -o out -- %s\n' "$FALLBACK_DIR/bin/afl-fuzz" "$FALLBACK_DIR/bin/mock_symcc" \
	>"$FALLBACK_DIR/afl_out/exp/master/fuzzer_stats"
printf 'SEED_ZERO' >"$FALLBACK_DIR/afl_out/exp/master/queue/id:000000,orig:seed"

timeout -s TERM -k 2 4 "$HELPER_BIN" \
	-a master -o "$FALLBACK_DIR/afl_out" -n exp -v \
	--foreign-sync-only --stream-filter-outputs --batch-filter-outputs \
	--symcc-dir "$FALLBACK_DIR/symcc_sync" \
	-- "$FALLBACK_DIR/bin/mock_symcc" \
	>"$FALLBACK_DIR/helper.log" 2>&1 || true

grep -q 'streaming mode unavailable or incompatible' "$FALLBACK_DIR/helper.log" || {
	printf 'ASSERT FAIL: expected fallback log message\n' >&2
	cat "$FALLBACK_DIR/helper.log" >&2
	exit 1
}
FB_STAGED="$(find "$FALLBACK_DIR/symcc_sync/queue" -maxdepth 1 -type f ! -name '.*' | wc -l)"
[ "$FB_STAGED" -ge 1 ] || {
	printf 'ASSERT FAIL: fallback mode did not stage candidate (staged=%s)\n' "$FB_STAGED" >&2
	cat "$FALLBACK_DIR/helper.log" >&2
	exit 1
}
jq -e '.stream_filter_evaluations == 0 and .stream_filter_fallbacks == 1' "$FALLBACK_DIR/symcc_sync/metrics.json" >/dev/null
printf '[PASS] 2. Unsupported afl-showmap cleanly falls back to batch/single-file filtering\n'
printf 'PASS: symcc streaming afl-showmap -S filter & fallback verified\n'
