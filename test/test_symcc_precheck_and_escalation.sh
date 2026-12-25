#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
HELPER_BIN="$RELEASE_DIR/symcc_fuzzing_helper"
SYMCC_BIN="$RELEASE_DIR/symcc"
LOCK_FILE="$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json"

[ -x "$HELPER_BIN" ] || { printf 'ERROR: missing %s\n' "$HELPER_BIN" >&2; exit 1; }
[ -x "$SYMCC_BIN" ] || { printf 'ERROR: missing %s\n' "$SYMCC_BIN" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-precheck-esc.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# Build two wire-valid DST1 files:
# 1) malformed_q.dst1 (valid DST1 header & lengths, response has QDCOUNT=1 with invalid label byte 0x40)
# 2) good_sec.dst1 (valid DST1 with valid question & answer RR)
cat >"$WORKDIR/mk_dst1.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static void put16le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)(v >> 8); }
int main(int argc, char **argv) {
	if (argc < 2) return 1;
	uint8_t q[] = {
		0x11,0x01, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
		0x03,'w','w','w', 0x04,'t','e','s','t', 0x00, 0x00,0x01, 0x00,0x01
	};
	uint8_t r_good[] = {
		0x11,0x01, 0x81,0x80, 0x00,0x01, 0x00,0x01, 0x00,0x00, 0x00,0x00,
		0x03,'w','w','w', 0x04,'t','e','s','t', 0x00, 0x00,0x01, 0x00,0x01,
		0xC0,0x0C, 0x00,0x01, 0x00,0x01, 0x00,0x00,0x01,0x2C, 0x00,0x04, 192,0,2,10
	};
	uint8_t r_badq[sizeof(r_good)];
	memcpy(r_badq, r_good, sizeof(r_good));
	r_badq[12] = 0x40; // malformed question label tag

	uint8_t buf[256];
	char path[256];
	for (int kind = 0; kind < 2; ++kind) {
		const uint8_t *resp = kind == 0 ? r_badq : r_good;
		size_t rlen = sizeof(r_good);
		memcpy(buf, "DST1", 4);
		buf[4] = 1; buf[5] = 0;
		put16le(buf + 6, (uint16_t)sizeof(q));
		put16le(buf + 8, (uint16_t)sizeof(q));
		put16le(buf + 10, (uint16_t)rlen);
		size_t cur = 12;
		memcpy(buf + cur, q, sizeof(q)); cur += sizeof(q);
		memcpy(buf + cur, resp, rlen); cur += rlen;
		memcpy(buf + cur, q, sizeof(q)); cur += sizeof(q);
		snprintf(path, sizeof(path), "%s/%s", argv[1], kind == 0 ? "malformed_q.dst1" : "good_sec.dst1");
		FILE *f = fopen(path, "wb"); fwrite(buf, 1, cur, f); fclose(f);
	}
	return 0;
}
EOF
clang -O2 "$WORKDIR/mk_dst1.c" -o "$WORKDIR/mk_dst1"
"$WORKDIR/mk_dst1" "$WORKDIR"

make_mock_env() {
	local d="$1"
	mkdir -p "$d/bin" "$d/afl_out/exp/master/queue" "$d/symcc_sync/queue"
	cat >"$d/bin/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
	cat >"$d/bin/afl-showmap" <<'EOF'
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
	cat >"$d/bin/mock_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat >/dev/null
printf '%s\n' "${SYMCC_SELECTIVE_MODE:-unset}" >>"$MODE_TRACE_FILE"
if [ "${SYMCC_SELECTIVE_MODE:-}" = "dst1_response_full" ]; then
	printf 'ESCALATED_CANDIDATE_OK' >"$SYMCC_OUTPUT_DIR/000001"
fi
EOF
	chmod +x "$d/bin/afl-fuzz" "$d/bin/afl-showmap" "$d/bin/mock_symcc"
	printf 'command_line : %s -i in -o out -- %s\n' "$d/bin/afl-fuzz" "$d/bin/mock_symcc" \
		>"$d/afl_out/exp/master/fuzzer_stats"
}

# 1. Pre-check skips guaranteed fail-closed malformed_q.dst1 without spawning SymCC
D1="$WORKDIR/case_skip"
make_mock_env "$D1"
cp "$WORKDIR/malformed_q.dst1" "$D1/afl_out/exp/master/queue/id:000000,orig:badq"
MODE_TRACE_FILE="$D1/modes.log" SYMCC_SELECTIVE_MODE="dst1_response_sections" \
timeout -s TERM -k 2 2 "$HELPER_BIN" \
	-a master -o "$D1/afl_out" -n exp -v \
	--foreign-sync-only --require-dst1-wire --symcc-dir "$D1/symcc_sync" \
	-- "$D1/bin/mock_symcc" >"$D1/helper.log" 2>&1 || true

[ ! -s "$D1/modes.log" ] || {
	printf 'ASSERT FAIL: aligned pre-check should not have spawned SymCC on malformed_q.dst1\n' >&2
	cat "$D1/helper.log" >&2
	exit 1
}
jq -e '.dst1_section_ineligible_inputs == 1 and .execution_count == 0 and .zero_gen_escalation_attempts == 0' \
	"$D1/symcc_sync/metrics.json" >/dev/null
printf '[PASS] 1. Aligned DST1 pre-check skips malformed-question input without spawning SymCC\n'

# 2. --escalate-zero-gen-mode dst1_response_full performs bounded single retry for both malformed_q & zero-gen good_sec
D2="$WORKDIR/case_escalate"
make_mock_env "$D2"
cp "$WORKDIR/malformed_q.dst1" "$D2/afl_out/exp/master/queue/id:000000,orig:badq"
cp "$WORKDIR/good_sec.dst1" "$D2/afl_out/exp/master/queue/id:000001,orig:good"
MODE_TRACE_FILE="$D2/modes.log" SYMCC_SELECTIVE_MODE="dst1_response_sections" \
timeout -s TERM -k 2 3 "$HELPER_BIN" \
	-a master -o "$D2/afl_out" -n exp -v \
	--foreign-sync-only --require-dst1-wire --escalate-zero-gen-mode dst1_response_full \
	--symcc-dir "$D2/symcc_sync" \
	-- "$D2/bin/mock_symcc" >"$D2/helper.log" 2>&1 || true

jq -e '
	.dst1_section_ineligible_inputs == 1 and
	.zero_gen_escalation_attempts == 2 and
	.zero_gen_escalation_staged >= 1
' "$D2/symcc_sync/metrics.json" >/dev/null || {
	printf 'ASSERT FAIL: zero-gen escalation metrics mismatch\n' >&2
	cat "$D2/symcc_sync/metrics.json" >&2
	exit 1
}
printf '[PASS] 2. --escalate-zero-gen-mode performs bounded single retry and records escalation telemetry\n'

# 3. Multi-interval SYMCC_SYMBOLIC_RANGES lockfile validation on libpcap (4:8,16:24,32:) and libpng (24:29,33:)
jq -e '
	.targets.libpcap.selective_config.symcc_symbolic_ranges == "4:8,16:24,32:" and
	.targets.libpcap.selective_config.unselected_prefix_bytes == 4 and
	.targets.libpng.selective_config.symcc_symbolic_ranges == "24:29,33:" and
	.targets.libpng.selective_config.unselected_prefix_bytes == 24
' "$LOCK_FILE" >/dev/null

# Verify runtime multi-interval invariant directly on actual libpcap & libpng seed files
cat >"$WORKDIR/scan.c" <<'EOF'
#include <stdint.h>
#include <unistd.h>
volatile int g_sink = 0;
int main(void) {
	uint8_t buf[512];
	ssize_t n = read(0, buf, sizeof(buf));
	for (ssize_t i = 0; i < n; ++i) {
		if (buf[i] == 0x5A) g_sink += (int)i;
	}
	return 0;
}
EOF
"$SYMCC_BIN" -O2 "$WORKDIR/scan.c" -o "$WORKDIR/scan_sym" >/dev/null 2>&1

for pair in \
	"libpcap|4:8,16:24,32:|4|3|experiments/benchmarks/seeds/libpcap/seed_01_eth_ipv4_udp_dns.pcap" \
	"libpng|24:29,33:|24|2|experiments/benchmarks/seeds/libpng/seed_01_rgb_gama.png"; do
	IFS='|' read -r tname ranges pfx expected_intervals seed_rel <<<"$pair"
	seed_path="$ROOT_DIR/$seed_rel"
	out_d="$WORKDIR/out_${tname}"
	st_f="$WORKDIR/stats_${tname}.json"
	mkdir -p "$out_d"
	env LD_LIBRARY_PATH="$RELEASE_DIR" SYMCC_OUTPUT_DIR="$out_d" \
		SYMCC_SYMBOLIC_RANGES="$ranges" SYMCC_SELECTIVE_STATS_FILE="$st_f" \
		"$WORKDIR/scan_sym" <"$seed_path" >/dev/null 2>&1
	jq -e --argjson n "$expected_intervals" '.parse_ok == true and (.resolved_intervals | length) == $n and .symbolic_bytes > 0' "$st_f" >/dev/null
	cands="$(find "$out_d" -maxdepth 1 -type f | wc -l)"
	[ "$cands" -gt 0 ] || { printf 'ASSERT FAIL: %s emitted 0 candidates\n' "$tname" >&2; exit 1; }
	# Confirm unselected prefix [0, pfx) AND every unselected gap between intervals are 100% invariant!
	for cf in "$out_d"/*; do
		cmp -n "$pfx" -s "$seed_path" "$cf" || { printf 'ASSERT FAIL: %s framing prefix mutated in %s\n' "$tname" "$cf" >&2; exit 1; }
		for ((gi = 0; gi < expected_intervals - 1; ++gi)); do
			gap_start="$(jq -r --argjson i "$gi" '.resolved_intervals[$i][1]' "$st_f")"
			gap_end="$(jq -r --argjson i "$((gi + 1))" '.resolved_intervals[$i][0]' "$st_f")"
			gap_len=$((gap_end - gap_start))
			cmp -n "$gap_len" -i "${gap_start}:${gap_start}" -s "$seed_path" "$cf" || { printf 'ASSERT FAIL: %s framing gap [%s,%s) mutated in %s\n' "$tname" "$gap_start" "$gap_end" "$cf" >&2; exit 1; }
		done
	done
done
printf '[PASS] 3. Multi-interval SYMCC_SYMBOLIC_RANGES for libpcap (4:8,16:24,32:) and libpng (24:29,33:) keep framing 100%% invariant\n'
printf 'PASS: aligned DST1 pre-checks, zero-gen escalation, and multi-interval RQ3 validation verified\n'
