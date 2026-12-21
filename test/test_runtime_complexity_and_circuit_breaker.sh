#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
SYMCC_BIN="$RELEASE_DIR/symcc"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-l2-l3-defense.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# --- Test A: Layer 2 runtime O(1) mix_score & depth auto-concretization on inlined ARX hash ---
cat >"$TMP_DIR/l2_inlined_hash.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define ROT32(x, k) (((x) << (k)) | ((x) >> (32 - (k))))

static __attribute__((always_inline)) inline uint32_t inlined_arx_hash(const uint8_t *k, size_t len) {
    uint32_t a = 0xdeadbeefU + (uint32_t)len;
    uint32_t b = a, c = a;
    for (size_t i = 0; i + 12 <= len; i += 12) {
        a += (uint32_t)k[i] | ((uint32_t)k[i+1] << 8) | ((uint32_t)k[i+2] << 16) | ((uint32_t)k[i+3] << 24);
        b += (uint32_t)k[i+4] | ((uint32_t)k[i+5] << 8) | ((uint32_t)k[i+6] << 16) | ((uint32_t)k[i+7] << 24);
        c += (uint32_t)k[i+8] | ((uint32_t)k[i+9] << 8) | ((uint32_t)k[i+10] << 16) | ((uint32_t)k[i+11] << 24);
        a -= c; a ^= ROT32(c, 4);  c += b;
        b -= a; b ^= ROT32(a, 6);  a += c;
        c -= b; c ^= ROT32(b, 8);  b += a;
        a -= c; a ^= ROT32(c, 16); c += b;
        b -= a; b ^= ROT32(a, 19); a += c;
        c -= b; c ^= ROT32(b, 4);  b += a;
    }
    return c;
}

int main(void) {
    uint8_t buf[32] = {0};
    if (read(STDIN_FILENO, buf, sizeof(buf)) < 24) return 0;

    uint32_t h = inlined_arx_hash(buf, 24);
    if (h == 0x12345678U) {
        puts("HASH_HIT");
    }

    uint16_t field = ((uint16_t)buf[0] << 8) | buf[1];
    if (field == 0x1337U) {
        puts("PROTO_HIT");
    }
    return 0;
}
EOF

SYMCC_AUTO_CONCRETIZE_NONLINEAR=0 \
"$SYMCC_BIN" -O2 "$TMP_DIR/l2_inlined_hash.c" -Wl,-rpath,"$RELEASE_DIR" -o "$TMP_DIR/l2_bin"

mkdir -p "$TMP_DIR/l2_out"
dd if=/dev/zero bs=32 count=1 2>/dev/null >"$TMP_DIR/seed32.bin"

env -u SYMCC_INPUT_FILE \
SYMCC_OUTPUT_DIR="$TMP_DIR/l2_out" \
SYMCC_MAX_EXPR_MIX_SCORE=20 \
SYMCC_MAX_EXPR_DEPTH=64 \
SYMCC_SOLVER_TIMEOUT_MS=500 \
SYMCC_SELECTIVE_STATS_FILE="$TMP_DIR/l2_stats.json" \
"$TMP_DIR/l2_bin" <"$TMP_DIR/seed32.bin" >/dev/null 2>&1

jq -e '.complexity_concretized > 0 and .testcases >= 1' "$TMP_DIR/l2_stats.json" >/dev/null || {
    printf 'FAIL: Layer 2 did not self-concretize inlined ARX hash or failed to emit linear testcase\n' >&2
    cat "$TMP_DIR/l2_stats.json" >&2
    exit 1
}

found_proto=0
for cand in "$TMP_DIR/l2_out"/*; do
    [ -f "$cand" ] || continue
    if SYMCC_NO_SYMBOLIC_INPUT=1 "$TMP_DIR/l2_bin" <"$cand" 2>/dev/null | grep -q 'PROTO_HIT'; then
        found_proto=1
        break
    fi
done
[ "$found_proto" -eq 1 ] || {
    printf 'FAIL: Layer 2 did not solve downstream linear protocol field 0x1337\n' >&2
    exit 1
}

# --- Test B: Layer 3 dependency fan-in guard + per-site timeout circuit breaker ---
cat >"$TMP_DIR/l3_circuit_breaker.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    uint8_t buf[48] = {0};
    if (read(STDIN_FILENO, buf, sizeof(buf)) < 48) return 0;

    uint32_t sum = 0;
    for (int i = 0; i < 40; ++i) {
        sum += buf[i];
    }
    if (sum == 0x999U) {
        puts("HIGH_DEP_HIT");
    }

    volatile uint32_t acc = 0;
    for (int iter = 0; iter < 8; ++iter) {
        uint64_t a = 0, b = 0;
        for (int j = 0; j < 8; ++j) {
            a = (a << 8) | buf[j];
            b = (b << 8) | buf[8 + j];
        }
        uint64_t p = (a * b) ^ ((a + 0x9e3779b97f4a7c15ULL) * (b + 0xbf58476d1ce4e5b9ULL));
        uint64_t q = ((p ^ (p >> 30)) * 0xbf58476d1ce4e5b9ULL) ^ (uint64_t)iter;
        if (q == 0x123456789abcdef0ULL) {
            acc++;
        }
    }

    uint16_t magic = ((uint16_t)buf[44] << 8) | buf[45];
    if (magic == 0x4242U) {
        puts("DOWNSTREAM_OK");
    }
    return acc ? 1 : 0;
}
EOF

SYMCC_AUTO_CONCRETIZE_NONLINEAR=0 \
"$SYMCC_BIN" -O2 "$TMP_DIR/l3_circuit_breaker.c" -Wl,-rpath,"$RELEASE_DIR" -o "$TMP_DIR/l3_bin"

mkdir -p "$TMP_DIR/l3_out"
dd if=/dev/zero bs=48 count=1 2>/dev/null >"$TMP_DIR/seed48.bin"

env -u SYMCC_INPUT_FILE \
SYMCC_OUTPUT_DIR="$TMP_DIR/l3_out" \
SYMCC_SOLVER_TIMEOUT_MS=5 \
SYMCC_SITE_TIMEOUT_LIMIT=2 \
SYMCC_MAX_CONSTRAINT_DEPS=16 \
SYMCC_SELECTIVE_STATS_FILE="$TMP_DIR/l3_stats.json" \
"$TMP_DIR/l3_bin" <"$TMP_DIR/seed48.bin" >/dev/null 2>&1

jq -e '
    .skipped_high_dep_constraints >= 1 and
    .solver_timeouts >= 2 and
    .cooled_down_sites >= 1 and
    .skipped_intractable_sites >= 1 and
    .testcases >= 1
' "$TMP_DIR/l3_stats.json" >/dev/null || {
    printf 'FAIL: Layer 3 circuit breaker or dependency fan-in guard did not trigger as expected\n' >&2
    cat "$TMP_DIR/l3_stats.json" >&2
    exit 1
}

found_downstream=0
for cand in "$TMP_DIR/l3_out"/*; do
    [ -f "$cand" ] || continue
    if SYMCC_NO_SYMBOLIC_INPUT=1 "$TMP_DIR/l3_bin" <"$cand" 2>/dev/null | grep -q 'DOWNSTREAM_OK'; then
        found_downstream=1
        break
    fi
done
[ "$found_downstream" -eq 1 ] || {
    printf 'FAIL: Layer 3 failed to solve tractable downstream branch 0x4242\n' >&2
    exit 1
}

printf 'PASS: Layer 2 runtime complexity auto-concretization and Layer 3 site circuit breaker + dep fan-in guard verified\n'
