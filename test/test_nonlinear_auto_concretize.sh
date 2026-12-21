#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
SYMCC_BIN="$RELEASE_DIR/symcc"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-l1-nonlinear.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

cat >"$TMP_DIR/sample.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define ROT(x, k) (((x) << (k)) | ((x) >> (32 - (k))))

/* 1. lookup3-style ARX mixing loop */
__attribute__((noinline))
uint32_t lookup3_style_hash(const uint8_t *k, size_t length, uint32_t initval) {
    uint32_t a, b, c;
    a = b = c = 0xdeadbeefU + (uint32_t)length + initval;
    while (length > 12) {
        a += (uint32_t)k[0] | ((uint32_t)k[1] << 8) | ((uint32_t)k[2] << 16) | ((uint32_t)k[3] << 24);
        b += (uint32_t)k[4] | ((uint32_t)k[5] << 8) | ((uint32_t)k[6] << 16) | ((uint32_t)k[7] << 24);
        c += (uint32_t)k[8] | ((uint32_t)k[9] << 8) | ((uint32_t)k[10] << 16) | ((uint32_t)k[11] << 24);
        a -= c; a ^= ROT(c, 4);  c += b;
        b -= a; b ^= ROT(a, 6);  a += c;
        c -= b; c ^= ROT(b, 8);  b += a;
        a -= c; a ^= ROT(c, 16); c += b;
        b -= a; b ^= ROT(a, 19); a += c;
        c -= b; c ^= ROT(b, 4);  b += a;
        length -= 12;
        k += 12;
    }
    c ^= b; c -= ROT(b, 14);
    a ^= c; a -= ROT(c, 11);
    b ^= a; b -= ROT(a, 25);
    c ^= b; c -= ROT(b, 16);
    a ^= c; a -= ROT(c, 4);
    b ^= a; b -= ROT(a, 14);
    c ^= b; c -= ROT(b, 24);
    return c;
}

/* 2. Constant-table XOR loop (CRC32-style) */
static const uint32_t kCrcTable[256] = {
    0x00000000U, 0x77073096U, 0xee0e612cU, 0x990951baU, 0x076dc419U, 0x706af48fU, 0xe963a535U, 0x9e6495a3U,
    0x0edb8832U, 0x79dcb8a4U, 0xe0d5e91eU, 0x97d2d988U, 0x09b64c2bU, 0x7eb17cbdU, 0xe7b82d07U, 0x90bf1d91U,
    0x1db71064U, 0x6ab020f2U, 0xf3b97148U, 0x84be41deU, 0x1adad47dU, 0x6ddde4ebU, 0xf4d4b551U, 0x83d385c7U,
    0x136c9856U, 0x646ba8c0U, 0xfd62f97aU, 0x8a65c9ecU, 0x14015c4fU, 0x63066cd9U, 0xfa0f3d63U, 0x8d080df5U
};

__attribute__((noinline))
uint32_t crc32_table_style(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; ++i) {
        crc = kCrcTable[(crc ^ buf[i]) & 0x1fU] ^ (crc >> 8);
    }
    return crc ^ 0xffffffffU;
}

/* 3. Bitwise CRC32 loop */
__attribute__((noinline))
uint32_t crc32_bitwise_style(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xedb88320U & mask);
        }
    }
    return crc ^ 0xffffffffU;
}

/* 4. Protocol parser with masks/shifts/big-endian decode & helper call: MUST stay symbolized */
__attribute__((noinline))
int check_dns_opcode(uint16_t flags) {
    uint16_t opcode = (flags >> 11) & 0x0fU;
    return opcode == 5U;
}

__attribute__((noinline))
int parse_dns_protocol(const uint8_t *buf, size_t len) {
    if (len < 16) return 0;
    uint16_t flags = ((uint16_t)buf[2] << 8) | buf[3];
    uint16_t qtype = ((uint16_t)buf[12] << 8) | buf[13];
    if (check_dns_opcode(flags) && qtype == 0x002eU) {
        return 1;
    }
    return 0;
}

/* 5. Bytecode VM switch (bpf_filter-style): MUST stay symbolized */
__attribute__((noinline))
uint32_t vm_switch_eval(const uint8_t *prog, size_t n, uint32_t init) {
    uint32_t acc = init;
    for (size_t i = 0; i < n; ++i) {
        switch (prog[i] & 0x0fU) {
        case 0: acc += 1; break;
        case 1: acc -= 3; break;
        case 2: acc ^= 0x55U; break;
        case 3: acc <<= 1; break;
        case 4: acc >>= 1; break;
        case 5: acc *= 7; break;
        case 6: acc |= 0x10U; break;
        case 7: acc &= 0xff00U; break;
        case 8: acc += prog[i]; break;
        case 9: acc ^= prog[i]; break;
        case 10: acc -= prog[i]; break;
        case 11: acc = (acc << 3) | (acc >> 29); break;
        case 12: acc += 17; break;
        case 13: acc ^= 0xaaU; break;
        case 14: acc += 99; break;
        default: acc ^= 1; break;
        }
    }
    return acc;
}

int main(void) {
    uint8_t buf[32] = {0};
    ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
    if (n < 16) return 0;
    uint32_t h1 = lookup3_style_hash(buf, (size_t)n, 0);
    uint32_t h2 = crc32_table_style(buf, (size_t)n);
    uint32_t h3 = crc32_bitwise_style(buf, (size_t)n);
    uint32_t v = vm_switch_eval(buf, 8, h1 ^ h2 ^ h3);
    int parsed = parse_dns_protocol(buf, (size_t)n);
    if (parsed && v != 0xdeadbeefU) {
        puts("PARSED");
    }
    return 0;
}
EOF

REPORT_AUTO="$TMP_DIR/auto_report.tsv"
SYMCC_AUTO_CONCRETIZE_NONLINEAR=1 \
SYMCC_AUTO_CONCRETIZE_REPORT="$REPORT_AUTO" \
"$SYMCC_BIN" -O2 -S -emit-llvm "$TMP_DIR/sample.c" -o "$TMP_DIR/auto.ll"

grep -q $'\tlookup3_style_hash\t' "$REPORT_AUTO" || { printf 'FAIL: lookup3_style_hash not auto-concretized\n' >&2; cat "$REPORT_AUTO" >&2; exit 1; }
grep -q $'\tcrc32_table_style\t' "$REPORT_AUTO" || { printf 'FAIL: crc32_table_style not auto-concretized\n' >&2; cat "$REPORT_AUTO" >&2; exit 1; }
grep -q $'\tcrc32_bitwise_style\t' "$REPORT_AUTO" || { printf 'FAIL: crc32_bitwise_style not auto-concretized\n' >&2; cat "$REPORT_AUTO" >&2; exit 1; }

! grep -q $'\tparse_dns_protocol\t' "$REPORT_AUTO" || { printf 'FAIL: parse_dns_protocol over-concretized\n' >&2; exit 1; }
! grep -q $'\tcheck_dns_opcode\t' "$REPORT_AUTO" || { printf 'FAIL: check_dns_opcode over-concretized\n' >&2; exit 1; }
! grep -q $'\tvm_switch_eval\t' "$REPORT_AUTO" || { printf 'FAIL: vm_switch_eval over-concretized\n' >&2; exit 1; }

awk '/^define .* @lookup3_style_hash\(/,/^}/' "$TMP_DIR/auto.ll" >"$TMP_DIR/fn_l3.ll"
if grep -q '_sym_push_path_constraint' "$TMP_DIR/fn_l3.ll"; then
    printf 'FAIL: lookup3_style_hash still contains symbolic constraints\n' >&2
    exit 1
fi
awk '/^define .* @parse_dns_protocol\(/,/^}/' "$TMP_DIR/auto.ll" >"$TMP_DIR/fn_dns.ll"
grep -q '_sym_push_path_constraint' "$TMP_DIR/fn_dns.ll" || {
    printf 'FAIL: parse_dns_protocol lost symbolic instrumentation\n' >&2
    exit 1
}

REPORT_DEFAULT="$TMP_DIR/default_report.tsv"
SYMCC_AUTO_CONCRETIZE_NONLINEAR=0 \
SYMCC_AUTO_CONCRETIZE_REPORT="$REPORT_DEFAULT" \
"$SYMCC_BIN" -O2 -S -emit-llvm "$TMP_DIR/sample.c" -o "$TMP_DIR/default.ll"
[ ! -s "$REPORT_DEFAULT" ] || { printf 'FAIL: default mode auto-concretized unexpectedly\n' >&2; exit 1; }
awk '/^define .* @lookup3_style_hash\(/,/^}/' "$TMP_DIR/default.ll" >"$TMP_DIR/fn_def.ll"
grep -q '_sym_push_path_constraint' "$TMP_DIR/fn_def.ll" || {
    printf 'FAIL: default mode did not symbolize lookup3_style_hash\n' >&2
    exit 1
}

REPORT_OVERRIDE="$TMP_DIR/override_report.tsv"
SYMCC_AUTO_CONCRETIZE_NONLINEAR=1 \
SYMCC_FORCE_SYMBOLIZE_FUNCTIONS="lookup3_style_hash" \
SYMCC_AUTO_CONCRETIZE_REPORT="$REPORT_OVERRIDE" \
"$SYMCC_BIN" -O2 -S -emit-llvm "$TMP_DIR/sample.c" -o "$TMP_DIR/override.ll"
! grep -q $'\tlookup3_style_hash\t' "$REPORT_OVERRIDE" || { printf 'FAIL: force-symbolize override ignored\n' >&2; exit 1; }
awk '/^define .* @lookup3_style_hash\(/,/^}/' "$TMP_DIR/override.ll" >"$TMP_DIR/fn_ovr.ll"
grep -q '_sym_push_path_constraint' "$TMP_DIR/fn_ovr.ll" || {
    printf 'FAIL: force-symbolize override did not symbolize lookup3_style_hash\n' >&2
    exit 1
}

SYMCC_AUTO_CONCRETIZE_NONLINEAR=1 \
"$SYMCC_BIN" -O2 "$TMP_DIR/sample.c" -Wl,-rpath,"$RELEASE_DIR" -o "$TMP_DIR/sample_bin"
mkdir -p "$TMP_DIR/out_cands"
printf '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >"$TMP_DIR/seed.bin"
env -u SYMCC_INPUT_FILE \
SYMCC_OUTPUT_DIR="$TMP_DIR/out_cands" \
"$TMP_DIR/sample_bin" <"$TMP_DIR/seed.bin" >/dev/null 2>&1
[ "$(find "$TMP_DIR/out_cands" -maxdepth 1 -type f | wc -l)" -ge 1 ] || {
    printf 'FAIL: downstream protocol branches generated zero SymCC candidates\n' >&2
    exit 1
}

printf 'PASS: Layer 1 compile-time automatic non-linear concretization, purity guard, VM guard, and overrides verified\n'
