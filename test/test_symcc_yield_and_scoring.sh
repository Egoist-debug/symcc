#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
HELPER_BIN="$RELEASE_DIR/symcc_fuzzing_helper"

[ -x "$HELPER_BIN" ] || { printf 'ERROR: missing %s\n' "$HELPER_BIN" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-yield-scoring.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# ---------------------------------------------------------------------------
# 1. score_testcase prioritization: fresh native AFL seed outranks sync:foreign & oversized >4096B
# ---------------------------------------------------------------------------
SDIR="$WORKDIR/scoring"
mkdir -p "$SDIR/bin" "$SDIR/afl_out/exp/master/queue" "$SDIR/symcc_sync/queue"
cat >"$SDIR/bin/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$SDIR/bin/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-h" ]; then exit 0; fi
out=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi
	shift
done
dd if=/dev/zero of="$out" bs=1 count=64 status=none
printf '\x01' | dd of="$out" bs=1 seek=1 count=1 conv=notrunc status=none
EOF
cat >"$SDIR/bin/mock_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat >/dev/null
exit 0
EOF
chmod +x "$SDIR/bin/afl-fuzz" "$SDIR/bin/afl-showmap" "$SDIR/bin/mock_symcc"
printf 'command_line : %s -i in -o out -- %s\n' "$SDIR/bin/afl-fuzz" "$SDIR/bin/mock_symcc" \
	>"$SDIR/afl_out/exp/master/fuzzer_stats"

# Create 3 eligible seeds:
# A) Tiny foreign-sync re-import with +cov (12 bytes) -> must be deprioritized
printf 'FOREIGN_SEED' >"$SDIR/afl_out/exp/master/queue/id:000001,sync:foreign_0,src:000000,+cov"
# B) Oversized native AFL +cov seed (6000 bytes > 4096 threshold) -> lower than compact native
dd if=/dev/zero bs=1 count=6000 of="$SDIR/afl_out/exp/master/queue/id:000002,src:000000,op:havoc,+cov" status=none
# C) Compact native AFL +cov seed (200 bytes) -> MUST be picked FIRST!
dd if=/dev/zero bs=1 count=200 of="$SDIR/afl_out/exp/master/queue/id:000003,src:000000,op:havoc,+cov" status=none

timeout -s TERM -k 2 3 "$HELPER_BIN" \
	-a master -o "$SDIR/afl_out" -n exp -v \
	--foreign-sync-only --symcc-dir "$SDIR/symcc_sync" \
	-- "$SDIR/bin/mock_symcc" >"$SDIR/helper.log" 2>&1 || true

mapfile -t ORDER < <(grep 'Running SymCC on request sample' "$SDIR/helper.log" | sed 's|.*/||')
if [ "${#ORDER[@]}" -lt 3 ]; then
	printf 'ASSERT FAIL: expected 3 processed seeds, got %s\n' "${#ORDER[@]}" >&2
	cat "$SDIR/helper.log" >&2
	exit 1
fi
if [[ "${ORDER[0]}" != id:000003* ]] || [[ "${ORDER[1]}" != id:000002* ]] || [[ "${ORDER[2]}" != id:000001* ]]; then
	printf 'ASSERT FAIL: wrong scoring order: [0]=%s [1]=%s [2]=%s\n' "${ORDER[0]}" "${ORDER[1]}" "${ORDER[2]}" >&2
	exit 1
fi
printf '[PASS] 1. score_testcase prioritizes compact native AFL > oversized native > sync:foreign re-import\n'

# ---------------------------------------------------------------------------
# 2. Sliding-window yield gating throttles low-yield --expand-symcc-queue automatically
# ---------------------------------------------------------------------------
YDIR="$WORKDIR/yield"
mkdir -p "$YDIR/bin" "$YDIR/afl_out/exp/master/queue" "$YDIR/symcc_sync/queue"
cp "$SDIR/bin/afl-fuzz" "$SDIR/bin/afl-showmap" "$YDIR/bin/"
cat >"$YDIR/bin/mock_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
body="$(cat)"
if [ "$body" = "INITIAL_SEED" ]; then
	# Seed 0 produces 4 distinct candidates that all trigger new edges -> 4 staged in symcc_sync/queue
	printf 'EXP_A' >"$SYMCC_OUTPUT_DIR/000001"
	printf 'EXP_B' >"$SYMCC_OUTPUT_DIR/000002"
	printf 'EXP_C' >"$SYMCC_OUTPUT_DIR/000003"
	printf 'EXP_D' >"$SYMCC_OUTPUT_DIR/000004"
else
	# Expansions produce zero new candidates -> 0% staged yield
	exit 0
fi
EOF
cat >"$YDIR/bin/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-h" ]; then exit 0; fi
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
chmod +x "$YDIR/bin/mock_symcc" "$YDIR/bin/afl-showmap"
printf 'command_line : %s -i in -o out -- %s\n' "$YDIR/bin/afl-fuzz" "$YDIR/bin/mock_symcc" \
	>"$YDIR/afl_out/exp/master/fuzzer_stats"
printf 'INITIAL_SEED' >"$YDIR/afl_out/exp/master/queue/id:000000,orig:seed"

timeout -s TERM -k 2 3 "$HELPER_BIN" \
	-a master -o "$YDIR/afl_out" -n exp -v \
	--foreign-sync-only --expand-symcc-queue --max-expand-depth 3 \
	--min-expand-yield 0.25 --expand-yield-window 2 \
	--symcc-dir "$YDIR/symcc_sync" \
	-- "$YDIR/bin/mock_symcc" >"$YDIR/helper.log" 2>&1 || true

grep -q 'Throttling --expand-symcc-queue' "$YDIR/helper.log" || {
	printf 'ASSERT FAIL: expected sliding-window expansion throttling log\n' >&2
	cat "$YDIR/helper.log" >&2
	exit 1
}
jq -e '
	.status == "stopped" and
	.symcc_queue_expansions == 2 and
	.expand_suppressed_count >= 1
' "$YDIR/symcc_sync/metrics.json" >/dev/null || {
	printf 'ASSERT FAIL: expected symcc_queue_expansions==2 and expand_suppressed_count>=1\n' >&2
	cat "$YDIR/symcc_sync/metrics.json" >&2
	exit 1
}
printf '[PASS] 2. Sliding-window yield gating throttled low-yield expansion after warmup (expansions=2, suppressed>=1)\n'
printf 'PASS: symcc yield gating and testcase scoring verified\n'
