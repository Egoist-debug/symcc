#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build/linux/x86_64/release"
SYMCC_BIN="$BUILD_DIR/symcc"
CLANG_BIN="${CLANG_BIN:-/usr/lib/llvm-21/bin/clang}"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-runtime-selective.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

[ -x "$SYMCC_BIN" ] || { printf 'SKIP: missing %s\n' "$SYMCC_BIN" >&2; exit 77; }
[ -x "$CLANG_BIN" ] || { printf 'SKIP: missing %s\n' "$CLANG_BIN" >&2; exit 77; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

cat >"$WORKDIR/shadow_probe.c" <<'EOF'
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern void *_sym_read_memory(uint8_t *addr, size_t length, bool little_endian);

int sym_probe_byte_is_symbolic(uint8_t *addr) {
	return _sym_read_memory(addr, 1, true) != NULL ? 1 : 0;
}
EOF

cat >"$WORKDIR/selective_target.c" <<'EOF'
#define _LARGEFILE64_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>

extern int sym_probe_byte_is_symbolic(uint8_t *addr);

int main(int argc, char **argv) {
	const char *mode = argc > 1 ? argv[1] : "stdin";
	uint8_t buf[512];
	ssize_t n = 0;

	if (strcmp(mode, "stdin") == 0 || strcmp(mode, "stdin_exit") == 0) {
		n = read(STDIN_FILENO, buf, sizeof(buf));
	} else if (strcmp(mode, "fgetc") == 0) {
		int c;
		while (n < (ssize_t)sizeof(buf) && (c = fgetc(stdin)) != EOF) {
			buf[n++] = (uint8_t)c;
		}
	} else if (strcmp(mode, "read_split") == 0 && argc > 2) {
		int fd = STDIN_FILENO;
		if (argc > 3) {
			fd = open(argv[3], O_RDONLY);
			if (fd < 0)
				return 2;
		}
		ssize_t first_target = (ssize_t)atoi(argv[2]);
		if (first_target <= 0 || first_target > (ssize_t)sizeof(buf)) {
			if (fd != STDIN_FILENO) close(fd);
			return 4;
		}
		while (n < first_target) {
			ssize_t r = read(fd, buf + n, (size_t)(first_target - n));
			if (r <= 0)
				break;
			n += r;
		}
		/* Trigger symbolic branching BEFORE reading the remaining bytes! */
		volatile uint32_t early_hits = 0;
		for (ssize_t i = 0; i < n; ++i) {
			if (buf[i] == (uint8_t)(0xB0U + ((unsigned)i & 0x0FU))) {
				early_hits = early_hits + (uint32_t)i + 1U;
			}
		}
		if (early_hits == 0x7FFFFFFFU) {
			if (fd != STDIN_FILENO) close(fd);
			return 8;
		}
		while (n < (ssize_t)sizeof(buf)) {
			ssize_t r = read(fd, buf + n, sizeof(buf) - (size_t)n);
			if (r <= 0)
				break;
			n += r;
		}
		if (fd != STDIN_FILENO)
			close(fd);
	} else if (strcmp(mode, "file") == 0 && argc > 2) {
		int fd = open(argv[2], O_RDONLY);
		if (fd < 0)
			return 2;
		n = read(fd, buf, sizeof(buf));
		close(fd);
	} else if (strcmp(mode, "mmap") == 0 && argc > 2) {
		int fd = open(argv[2], O_RDONLY);
		if (fd < 0)
			return 2;
		uint8_t *mapped = (uint8_t *)mmap64(NULL, 16, PROT_READ, MAP_PRIVATE, fd, 4096);
		if (mapped == MAP_FAILED) {
			close(fd);
			return 3;
		}
		memcpy(buf, mapped, 16);
		n = 16;
		munmap(mapped, 16);
		close(fd);
	} else {
		return 4;
	}

	if (n <= 0)
		return 5;

	printf("MASK:");
	for (ssize_t i = 0; i < n; ++i) {
		putchar(sym_probe_byte_is_symbolic(&buf[i]) ? '1' : '0');
	}
	putchar('\n');
	fflush(stdout);

	/* Branch over every byte so QSYM solves any byte that is actually symbolic. */
	volatile uint32_t g_branch_hits = 0;
	for (ssize_t i = 0; i < n; ++i) {
		if (buf[i] == (uint8_t)(0xA0U + ((unsigned)i & 0x0FU))) {
			g_branch_hits = g_branch_hits + (uint32_t)i + 1U;
		}
	}
	if (g_branch_hits == 0x7FFFFFFFU) {
		return 9;
	}

	if (strcmp(mode, "stdin_exit") == 0) {
		_exit(0);
	}
	return 0;
}
EOF

cat >"$WORKDIR/flockfile_selective_target.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

extern int sym_probe_byte_is_symbolic(uint8_t *addr);

static pthread_barrier_t g_eval_bar;
static uint8_t g_bytes[8];
static int g_masks[8];

static void *locked_reader(void *arg) {
	(void)arg;
	flockfile(stdin);
	int c = fgetc(stdin);
	if (c != EOF) {
		g_bytes[0] = (uint8_t)c;
		g_masks[0] = sym_probe_byte_is_symbolic(&g_bytes[0]);
	}
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 40000000L };
	nanosleep(&ts, NULL);
	for (int i = 1; i < 4; ++i) {
		c = fgetc(stdin);
		if (c != EOF) {
			g_bytes[i] = (uint8_t)c;
			g_masks[i] = sym_probe_byte_is_symbolic(&g_bytes[i]);
		}
	}
	funlockfile(stdin);
	pthread_barrier_wait(&g_eval_bar);
	return NULL;
}

static void *contending_reader(void *arg) {
	(void)arg;
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
	nanosleep(&ts, NULL);
	for (int i = 4; i < 8; ++i) {
		int c = fgetc(stdin);
		if (c != EOF) {
			g_bytes[i] = (uint8_t)c;
			g_masks[i] = sym_probe_byte_is_symbolic(&g_bytes[i]);
		}
	}
	pthread_barrier_wait(&g_eval_bar);
	return NULL;
}

int main(void) {
	pthread_t t1, t2;
	pthread_barrier_init(&g_eval_bar, NULL, 2);
	if (pthread_create(&t1, NULL, locked_reader, NULL) != 0 ||
	    pthread_create(&t2, NULL, contending_reader, NULL) != 0) {
		return 2;
	}
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	pthread_barrier_destroy(&g_eval_bar);

	int hits = 0;
	for (int i = 0; i < 8; ++i) {
		if (g_bytes[i] == (uint8_t)('Z' - i)) {
			hits++;
		}
	}
	printf("FLOCK_BYTES:%.*s\nMASK:%d%d%d%d%d%d%d%d\nHITS:%d\n",
	       8, (const char *)g_bytes,
	       g_masks[0], g_masks[1], g_masks[2], g_masks[3],
	       g_masks[4], g_masks[5], g_masks[6], g_masks[7], hits);
	return 0;
}
EOF

"$CLANG_BIN" -c -O2 -fPIC "$WORKDIR/shadow_probe.c" -o "$WORKDIR/shadow_probe.o"
"$SYMCC_BIN" -O2 "$WORKDIR/selective_target.c" "$WORKDIR/shadow_probe.o" -o "$WORKDIR/selective_target"
"$SYMCC_BIN" -O2 -pthread "$WORKDIR/flockfile_selective_target.c" "$WORKDIR/shadow_probe.o" -o "$WORKDIR/flockfile_selective_target"

# Build deterministic multi-response DST1 binary & non-DST1 binary fixtures via C.
cat >"$WORKDIR/mk_fixtures.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_u16le(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static size_t build_query(uint8_t *out, uint16_t txid, const char *label1, const char *label2, uint16_t qtype) {
	size_t n1 = strlen(label1), n2 = strlen(label2);
	size_t p = 0;
	out[p++] = (uint8_t)(txid >> 8); out[p++] = (uint8_t)(txid & 0xFF);
	out[p++] = 0x01; out[p++] = 0x00;
	out[p++] = 0x00; out[p++] = 0x01; // QDCOUNT=1
	out[p++] = 0x00; out[p++] = 0x00;
	out[p++] = 0x00; out[p++] = 0x00;
	out[p++] = 0x00; out[p++] = 0x00;
	out[p++] = (uint8_t)n1; memcpy(out + p, label1, n1); p += n1;
	out[p++] = (uint8_t)n2; memcpy(out + p, label2, n2); p += n2;
	out[p++] = 0x00;
	out[p++] = (uint8_t)(qtype >> 8); out[p++] = (uint8_t)(qtype & 0xFF);
	out[p++] = 0x00; out[p++] = 0x01; // IN
	return p;
}

static size_t build_response_a(uint8_t *out, uint16_t txid, const char *label1, const char *label2, uint8_t ip4,
                               size_t *qend_out, size_t *rdata_off_out, size_t *rdata_len_out) {
	size_t p = build_query(out, txid, label1, label2, 1);
	out[2] = 0x81; out[3] = 0x80;
	out[6] = 0x00; out[7] = 0x01; // ANCOUNT=1
	*qend_out = p;
	// Answer name pointer 0xC00C
	out[p++] = 0xC0; out[p++] = 0x0C;
	out[p++] = 0x00; out[p++] = 0x01; // TYPE A
	out[p++] = 0x00; out[p++] = 0x01; // CLASS IN
	out[p++] = 0x00; out[p++] = 0x00; out[p++] = 0x01; out[p++] = 0x2C; // TTL=300
	out[p++] = 0x00; out[p++] = 0x04; // RDLENGTH=4
	*rdata_off_out = p;
	*rdata_len_out = 4;
	out[p++] = 192; out[p++] = 0; out[p++] = 2; out[p++] = ip4;
	return p;
}

int main(int argc, char **argv) {
	if (argc < 2) return 1;
	const char *dir = argv[1];
	uint8_t q1[64], r0[128], r1[128], q2[64];
	size_t qend0=0, rd0_off=0, rd0_len=0;
	size_t qend1=0, rd1_off=0, rd1_len=0;
	size_t q1_len = build_query(q1, 0x1234, "www", "test", 1);
	size_t r0_len = build_response_a(r0, 0x1234, "www", "test", 10, &qend0, &rd0_off, &rd0_len);
	size_t r1_len = build_response_a(r1, 0x1234, "www", "test", 20, &qend1, &rd1_off, &rd1_len);
	size_t q2_len = build_query(q2, 0x1335, "www", "test", 1);

	uint8_t dst1[512];
	size_t header_len = 10 + 2 * 2;
	memcpy(dst1, "DST1", 4);
	dst1[4] = 2; // response_count=2
	dst1[5] = 0;
	put_u16le(dst1 + 6, (uint16_t)q1_len);
	put_u16le(dst1 + 8, (uint16_t)q2_len);
	put_u16le(dst1 + 10, (uint16_t)r0_len);
	put_u16le(dst1 + 12, (uint16_t)r1_len);
	size_t cur = header_len;
	memcpy(dst1 + cur, q1, q1_len); cur += q1_len;
	size_t r0_start = cur;
	memcpy(dst1 + cur, r0, r0_len); cur += r0_len;
	size_t r1_start = cur;
	memcpy(dst1 + cur, r1, r1_len); cur += r1_len;
	memcpy(dst1 + cur, q2, q2_len); cur += q2_len;

	char path[256];
	snprintf(path, sizeof(path), "%s/multi.dst1", dir);
	FILE *f = fopen(path, "wb"); fwrite(dst1, 1, cur, f); fclose(f);

	snprintf(path, sizeof(path), "%s/truncated.dst1", dir);
	f = fopen(path, "wb"); fwrite(dst1, 1, cur - 6, f); fclose(f);

	snprintf(path, sizeof(path), "%s/late_invalid.dst1", dir);
	dst1[r1_start + rd1_off - 2] = 0xFF;
	dst1[r1_start + rd1_off - 1] = 0xFF;
	f = fopen(path, "wb"); fwrite(dst1, 1, cur, f); fclose(f);

	/* Wire-valid DST1 whose response 0 has a malformed question label tag (0x40). */
	uint8_t badq_dst1[512];
	size_t badq_hdr = 10 + 2;
	memcpy(badq_dst1, "DST1", 4);
	badq_dst1[4] = 1;
	badq_dst1[5] = 0;
	put_u16le(badq_dst1 + 6, (uint16_t)q1_len);
	put_u16le(badq_dst1 + 8, (uint16_t)q2_len);
	put_u16le(badq_dst1 + 10, (uint16_t)r0_len);
	size_t bcur = badq_hdr;
	memcpy(badq_dst1 + bcur, q1, q1_len); bcur += q1_len;
	size_t b_r0_start = bcur;
	memcpy(badq_dst1 + bcur, r0, r0_len);
	badq_dst1[b_r0_start + 12] = 0x40; /* invalid label tag */
	bcur += r0_len;
	memcpy(badq_dst1 + bcur, q2, q2_len); bcur += q2_len;
	snprintf(path, sizeof(path), "%s/malformed_question.dst1", dir);
	f = fopen(path, "wb"); fwrite(badq_dst1, 1, bcur, f); fclose(f);

	/* Wire-valid DST1 whose response 0 has a valid question and zero post-question bytes. */
	uint8_t emptysec_dst1[512];
	memcpy(emptysec_dst1, "DST1", 4);
	emptysec_dst1[4] = 1;
	emptysec_dst1[5] = 0;
	put_u16le(emptysec_dst1 + 6, (uint16_t)q1_len);
	put_u16le(emptysec_dst1 + 8, (uint16_t)q2_len);
	put_u16le(emptysec_dst1 + 10, (uint16_t)qend0);
	size_t ecur = badq_hdr;
	memcpy(emptysec_dst1 + ecur, q1, q1_len); ecur += q1_len;
	size_t e_r0_start = ecur;
	memcpy(emptysec_dst1 + ecur, r0, qend0);
	emptysec_dst1[e_r0_start + 6] = 0; emptysec_dst1[e_r0_start + 7] = 0; /* ANCOUNT=0 */
	ecur += qend0;
	memcpy(emptysec_dst1 + ecur, q2, q2_len); ecur += q2_len;
	snprintf(path, sizeof(path), "%s/empty_sections.dst1", dir);
	f = fopen(path, "wb"); fwrite(emptysec_dst1, 1, ecur, f); fclose(f);

	snprintf(path, sizeof(path), "%s/non_dst1.bin", dir);
	f = fopen(path, "wb"); fwrite("HELLO_NOT_DST1_PACKET", 1, 21, f); fclose(f);

	snprintf(path, sizeof(path), "%s/raw32.bin", dir);
	uint8_t raw[32];
	for (size_t i = 0; i < 32; ++i) raw[i] = (uint8_t)(0x10U + i);
	f = fopen(path, "wb"); fwrite(raw, 1, 32, f); fclose(f);

	snprintf(path, sizeof(path), "%s/mmap4112.bin", dir);
	f = fopen(path, "wb");
	uint8_t zero[4096]; memset(zero, 0x22, sizeof(zero));
	fwrite(zero, 1, sizeof(zero), f);
	fwrite(raw, 1, 16, f);
	fclose(f);

	printf("TOTAL=%zu R0_START=%zu R0_END=%zu R0_QEND=%zu R0_RDSTART=%zu R0_RDEND=%zu "
	       "R1_START=%zu R1_END=%zu R1_QEND=%zu R1_RDSTART=%zu R1_RDEND=%zu "
	       "BADQ_TOTAL=%zu BADQ_R0_START=%zu BADQ_R0_END=%zu "
	       "EMPTYSEC_TOTAL=%zu EMPTYSEC_R0_START=%zu EMPTYSEC_R0_END=%zu\n",
	       cur,
	       r0_start, r0_start + r0_len, r0_start + qend0, r0_start + rd0_off, r0_start + rd0_off + rd0_len,
	       r1_start, r1_start + r1_len, r1_start + qend1, r1_start + rd1_off, r1_start + rd1_off + rd1_len,
	       bcur, b_r0_start, b_r0_start + r0_len,
	       ecur, e_r0_start, e_r0_start + qend0);
	return 0;
}
EOF

"$CLANG_BIN" -O2 "$WORKDIR/mk_fixtures.c" -o "$WORKDIR/mk_fixtures"
eval "$("$WORKDIR/mk_fixtures" "$WORKDIR")"
printf '[INFO] multi.dst1 layout: total=%s r0=[%s,%s) rd0=[%s,%s) r1=[%s,%s) rd1=[%s,%s)\n' \
	"$TOTAL" "$R0_START" "$R0_END" "$R0_RDSTART" "$R0_RDEND" "$R1_START" "$R1_END" "$R1_RDSTART" "$R1_RDEND"

make_expected_mask() {
	local total="$1"
	shift
	local out=""
	local i=0
	while [ "$i" -lt "$total" ]; do
		local hit="0"
		local spec
		for spec in "$@"; do
			local s="${spec%:*}"
			local e="${spec#*:}"
			if [ "$i" -ge "$s" ] && [ "$i" -lt "$e" ]; then
				hit="1"
				break
			fi
		done
		out+="$hit"
		i=$((i + 1))
	done
	printf '%s' "$out"
}

assert_emitted_unchanged_outside() {
	local seed_file="$1"
	local out_dir="$2"
	local expected_mask="$3"
	local files=()
	local f
	while IFS= read -r f; do
		files+=("$f")
	done < <(find "$out_dir" -maxdepth 1 -type f ! -name '*.tmp.*' | sort)
	if [ "${#files[@]}" -eq 0 ]; then
		printf 'ASSERT FAIL: %s 未产生 solver 候选\n' "$out_dir" >&2
		exit 1
	fi
	local seed_len
	seed_len="$(wc -c <"$seed_file")"
	for f in "${files[@]}"; do
		local cand_len
		cand_len="$(wc -c <"$f")"
		if [ "$cand_len" -ne "$seed_len" ]; then
			printf 'ASSERT FAIL: 候选 %s 长度被截断或改变 (got=%s, expected=%s)\n' "$f" "$cand_len" "$seed_len" >&2
			exit 1
		fi
		local diff_positions
		diff_positions="$(cmp -l "$seed_file" "$f" || true)"
		while IFS= read -r line; do
			[ -n "$line" ] || continue
			local pos1 pos0 ch
			pos1="$(awk '{print $1}' <<<"$line")"
			pos0=$((pos1 - 1))
			ch="${expected_mask:$pos0:1}"
			if [ "$ch" != "1" ]; then
				printf 'ASSERT FAIL: 非符号偏移 %s 被求解器改写 (file=%s)\n' "$pos0" "$f" >&2
				exit 1
			fi
		done <<<"$diff_positions"
	done
}

# 1. Explicit SYMCC_SYMBOLIC_RANGES on stdin and file input
mkdir -p "$WORKDIR/out_ranges_stdin" "$WORKDIR/out_ranges_file"
MASK_EXPLICIT="$(make_expected_mask 32 2:5 10:15 20:21)"
ACTUAL_MASK="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_ranges_stdin" \
	SYMCC_SYMBOLIC_RANGES="2:5,10-14,20" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" \
	2>"$WORKDIR/err_ranges_stdin" | sed -n 's/^MASK://p')"
if [ "$ACTUAL_MASK" != "$MASK_EXPLICIT" ]; then
	printf 'ASSERT FAIL: SYMCC_SYMBOLIC_RANGES stdin mask 不匹配\nexp: %s\nact: %s\n' \
		"$MASK_EXPLICIT" "$ACTUAL_MASK" >&2
	exit 1
fi
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_ranges_stdin" "$MASK_EXPLICIT"
if grep -qE 'selective-debug|SymCC selective warning' "$WORKDIR/err_ranges_stdin"; then
	printf 'ASSERT FAIL: 默认运行时不应向 stderr 输出 selective 调试告警\n' >&2
	exit 1
fi

ACTUAL_FILE_MASK="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_ranges_file" \
	SYMCC_INPUT_FILE="$WORKDIR/raw32.bin" \
	SYMCC_SYMBOLIC_RANGES="2:5,10-14,20" \
	"$WORKDIR/selective_target" file "$WORKDIR/raw32.bin" \
	2>"$WORKDIR/err_ranges_file" | sed -n 's/^MASK://p')"
[ "$ACTUAL_FILE_MASK" = "$MASK_EXPLICIT" ] || {
	printf 'ASSERT FAIL: FileInput mask 不匹配\nexp: %s\nact: %s\n' \
		"$MASK_EXPLICIT" "$ACTUAL_FILE_MASK" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_ranges_file" "$MASK_EXPLICIT"
printf '[PASS] 1. SYMCC_SYMBOLIC_RANGES (stdin + FileInput)\n'

# 2. All three SYMCC_SELECTIVE_MODE granularities on multi.dst1
mkdir -p "$WORKDIR/out_rdata" "$WORKDIR/out_sections" "$WORKDIR/out_full"
MASK_RDATA="$(make_expected_mask "$TOTAL" "$R0_RDSTART:$R0_RDEND" "$R1_RDSTART:$R1_RDEND")"
MASK_SECTIONS="$(make_expected_mask "$TOTAL" "$R0_QEND:$R0_END" "$R1_QEND:$R1_END")"
MASK_FULL="$(make_expected_mask "$TOTAL" "$R0_START:$R0_END" "$R1_START:$R1_END")"

ACT_RDATA="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_rdata" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_RDATA" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: dst1_response_rdata mask 不匹配\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_RDATA" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_rdata" "$MASK_RDATA"

ACT_SECTIONS="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_sections" SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_SECTIONS" = "$MASK_SECTIONS" ] || {
	printf 'ASSERT FAIL: dst1_response_sections mask 不匹配\nexp: %s\nact: %s\n' "$MASK_SECTIONS" "$ACT_SECTIONS" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_sections" "$MASK_SECTIONS"

ACT_FULL="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_full" SYMCC_SELECTIVE_MODE="dst1_response_full" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_FULL" = "$MASK_FULL" ] || {
	printf 'ASSERT FAIL: dst1_response_full mask 不匹配\nexp: %s\nact: %s\n' "$MASK_FULL" "$ACT_FULL" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_full" "$MASK_FULL"
printf '[PASS] 2. DST1 selective modes (rdata, sections, full)\n'

# 2b. Pipe fgetc, chunked pipe split-read, and early-branch full-length candidate preservation
mkdir -p "$WORKDIR/out_fgetc_file" "$WORKDIR/out_fgetc_pipe" "$WORKDIR/out_split_file" "$WORKDIR/out_split_pipe"
ACT_FGETC_FILE="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_fgetc_file" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" fgetc <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_FGETC_FILE" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: regular-file fgetc mask mismatch\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_FGETC_FILE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_fgetc_file" "$MASK_RDATA"

ACT_FGETC_PIPE="$(cat "$WORKDIR/multi.dst1" | SYMCC_OUTPUT_DIR="$WORKDIR/out_fgetc_pipe" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" fgetc 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_FGETC_PIPE" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: pipe fgetc mask mismatch\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_FGETC_PIPE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_fgetc_pipe" "$MASK_RDATA"

ACT_SPLIT_FILE="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_split_file" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" read_split 82 <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_SPLIT_FILE" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: regular-file split-read mask mismatch\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_SPLIT_FILE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_split_file" "$MASK_RDATA"

ACT_SPLIT_PIPE="$((dd if="$WORKDIR/multi.dst1" bs=82 count=1 status=none; sleep 0.05; dd if="$WORKDIR/multi.dst1" bs=82 skip=1 status=none) | \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_split_pipe" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" read_split 82 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_SPLIT_PIPE" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: chunked pipe split-read mask mismatch\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_SPLIT_PIPE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_split_pipe" "$MASK_RDATA"

mkdir -p "$WORKDIR/out_split_fileinput"
ACT_SPLIT_FILEINPUT="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_split_fileinput" SYMCC_INPUT_FILE="$WORKDIR/multi.dst1" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" read_split 82 "$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_SPLIT_FILEINPUT" = "$MASK_RDATA" ] || {
	printf 'ASSERT FAIL: FileInput split-read mask mismatch\nexp: %s\nact: %s\n' "$MASK_RDATA" "$ACT_SPLIT_FILEINPUT" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_split_fileinput" "$MASK_RDATA"
printf '[PASS] 2b. Pipe fgetc, chunked pipe split-read, and early-branch non-truncated candidates\n'

# 3. SYMCC_SELECTIVE_RESPONSE_INDEX=1
mkdir -p "$WORKDIR/out_idx1"
MASK_IDX1="$(make_expected_mask "$TOTAL" "$R1_RDSTART:$R1_RDEND")"
ACT_IDX1="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_idx1" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	SYMCC_SELECTIVE_RESPONSE_INDEX="1" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_IDX1" = "$MASK_IDX1" ] || {
	printf 'ASSERT FAIL: SYMCC_SELECTIVE_RESPONSE_INDEX=1 mask 不匹配\nexp: %s\nact: %s\n' "$MASK_IDX1" "$ACT_IDX1" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_idx1" "$MASK_IDX1"
printf '[PASS] 3. SYMCC_SELECTIVE_RESPONSE_INDEX=1\n'

# 4. Fail-closed validation (bad config & non-DST1 / truncated DST1)
mkdir -p "$WORKDIR/out_bad"
for bad_range in "5:2" "-1:4" "abc" "1:2," "3:3" "" ":12" ":" "12::" "-1:" "12-" "12:abc" "18446744073709551615:"; do
	if SYMCC_OUTPUT_DIR="$WORKDIR/out_bad" SYMCC_SYMBOLIC_RANGES="$bad_range" \
		"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" >"$WORKDIR/bad_out" 2>"$WORKDIR/bad_err"
	then
		printf 'ASSERT FAIL: 非法 SYMCC_SYMBOLIC_RANGES="%s" 未 fail-closed 退出\n' "$bad_range" >&2
		exit 1
	fi
done

if SYMCC_OUTPUT_DIR="$WORKDIR/out_bad" SYMCC_SELECTIVE_MODE="bogus_mode" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" >/dev/null 2>&1
then
	printf 'ASSERT FAIL: 非法 SYMCC_SELECTIVE_MODE 未 fail-closed 退出\n' >&2
	exit 1
fi

for bad_timeout in "0" "-5" "abc" "600001" ""; do
	if SYMCC_OUTPUT_DIR="$WORKDIR/out_bad" SYMCC_SOLVER_TIMEOUT_MS="$bad_timeout" \
		"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" >/dev/null 2>&1
	then
		printf 'ASSERT FAIL: 非法 SYMCC_SOLVER_TIMEOUT_MS="%s" 未 fail-closed 退出\n' "$bad_timeout" >&2
		exit 1
	fi
done

SYMCC_OUTPUT_DIR="$WORKDIR/out_bad" SYMCC_SOLVER_TIMEOUT_MS="500" SYMCC_SYMBOLIC_RANGES="4:8" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" >/dev/null 2>&1 || {
	printf 'ASSERT FAIL: 合法 SYMCC_SOLVER_TIMEOUT_MS=500 执行失败\n' >&2
	exit 1
}

for bad_dst1 in "$WORKDIR/non_dst1.bin" "$WORKDIR/truncated.dst1"; do
	rm -rf "$WORKDIR/out_nondst1" && mkdir -p "$WORKDIR/out_nondst1"
	MASK_NON="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nondst1" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
		"$WORKDIR/selective_target" stdin <"$bad_dst1" 2>"$WORKDIR/err_nondst1" | sed -n 's/^MASK://p')"
	if printf '%s' "$MASK_NON" | grep -q '1'; then
		printf 'ASSERT FAIL: 非法/截断 DST1 (%s) 不应产生符号偏移: %s\n' "$bad_dst1" "$MASK_NON" >&2
		exit 1
	fi
	if [ -n "$(find "$WORKDIR/out_nondst1" -maxdepth 1 -type f)" ]; then
		printf 'ASSERT FAIL: 非法/截断 DST1 不应生成 candidate\n' >&2
		exit 1
	fi
	grep -q 'SymCC selective warning' "$WORKDIR/err_nondst1" || {
		printf 'ASSERT FAIL: 非法 DST1 (%s) 缺少诊断告警\n' "$bad_dst1" >&2
		exit 1
	}
done
printf '[PASS] 4. Fail-closed malformed ranges and invalid/truncated DST1\n'

# 5. _exit(0)-safe telemetry via SYMCC_SELECTIVE_STATS_FILE
mkdir -p "$WORKDIR/out_stats"
STATS_JSON="$WORKDIR/selective_stats.json"
SYMCC_OUTPUT_DIR="$WORKDIR/out_stats" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	SYMCC_SELECTIVE_STATS_FILE="$STATS_JSON" \
	"$WORKDIR/selective_target" stdin_exit <"$WORKDIR/multi.dst1" >/dev/null 2>"$WORKDIR/err_stats"
[ -s "$STATS_JSON" ] || { printf 'ASSERT FAIL: _exit(0) 未落盘 %s\n' "$STATS_JSON" >&2; exit 1; }
jq -e --argjson total "$TOTAL" '
	.mode == "dst1_response_rdata" and
	.parse_ok == true and
	.total_bytes == $total and
	.symbolic_bytes == 8 and
	(.resolved_intervals | length) == 2 and
	.constraints >= 1 and
	.testcases >= 1
' "$STATS_JSON" >/dev/null || {
	printf 'ASSERT FAIL: %s JSON 字段不符合预期:\n' "$STATS_JSON" >&2
	cat "$STATS_JSON" >&2
	exit 1
}
printf '[PASS] 5. _exit(0)-safe SYMCC_SELECTIVE_STATS_FILE telemetry\n'

# 6. Selective + mmap64 nonzero offset (4096) & flockfile interleaving
mkdir -p "$WORKDIR/out_mmap" "$WORKDIR/out_flock"
MASK_MMAP="$(make_expected_mask 16 4:8)"
ACT_MMAP="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_mmap" \
	SYMCC_INPUT_FILE="$WORKDIR/mmap4112.bin" \
	SYMCC_SYMBOLIC_RANGES="4100:4104" \
	"$WORKDIR/selective_target" mmap "$WORKDIR/mmap4112.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_MMAP" = "$MASK_MMAP" ] || {
	printf 'ASSERT FAIL: mmap64 + selective offset 不匹配\nexp: %s\nact: %s\n' "$MASK_MMAP" "$ACT_MMAP" >&2
	exit 1
}

FLOCK_OUT="$(printf 'ABCDEFGH' | timeout -k 2 10 \
	env SYMCC_OUTPUT_DIR="$WORKDIR/out_flock" SYMCC_SYMBOLIC_RANGES="1:3,6" \
	"$WORKDIR/flockfile_selective_target" 2>"$WORKDIR/err_flock")"
ACT_FLOCK_MASK="$(sed -n 's/^MASK://p' <<<"$FLOCK_OUT")"
[ "$ACT_FLOCK_MASK" = "01100010" ] || {
	printf 'ASSERT FAIL: flockfile + selective mask 不匹配: %s (expected 01100010)\n' "$ACT_FLOCK_MASK" >&2
	exit 1
}
printf '[PASS] 6. Selective + mmap64(4096) & multi-threaded flockfile interleaving\n'

# 7 & 8. Streaming blocking pipe (no pre-main hang or EOF wait) & O_NONBLOCK pipe (no EAGAIN loss / EPIPE)
cat >"$WORKDIR/streaming_pipe_target.c" <<'EOF'
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int sym_probe_byte_is_symbolic(uint8_t *addr);

int main(int argc, char **argv) {
	const char *mode = argc > 1 ? argv[1] : "";
	if (strcmp(mode, "ready_read1") == 0) {
		puts("READY");
		fflush(stdout);
		uint8_t c = 0;
		ssize_t n = read(STDIN_FILENO, &c, 1);
		if (n != 1) {
			return 2;
		}
		printf("GOT:%c MASK:%d\n", (char)c, sym_probe_byte_is_symbolic(&c));
		fflush(stdout);
		return 0;
	}
	if (strcmp(mode, "ready_read_msg") == 0) {
		puts("READY");
		fflush(stdout);
		uint8_t buf[512];
		ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
		if (n <= 0) {
			return 2;
		}
		printf("LEN:%zd MASK:", n);
		for (ssize_t i = 0; i < n; ++i) {
			putchar(sym_probe_byte_is_symbolic(&buf[i]) ? '1' : '0');
		}
		putchar('\n');
		fflush(stdout);
		return 0;
	}
	if (strcmp(mode, "nonblock_two") == 0) {
		uint8_t buf[2] = {0, 0};
		ssize_t got = 0;
		for (int attempt = 0; attempt < 200 && got < 1; ++attempt) {
			ssize_t r = read(STDIN_FILENO, &buf[0], 1);
			if (r == 1) {
				got = 1;
				break;
			}
			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
				poll(&pfd, 1, 50);
				continue;
			}
			return 3;
		}
		if (got != 1) {
			return 4;
		}
		/* Confirm temporary unavailability returns EAGAIN rather than EOF. */
		ssize_t probe = read(STDIN_FILENO, &buf[1], 1);
		if (probe == 1) {
			got = 2;
		} else if (probe == 0) {
			fprintf(stderr, "unexpected premature EOF after first byte\n");
			return 5;
		} else if (errno != EAGAIN && errno != EWOULDBLOCK) {
			fprintf(stderr, "unexpected errno after first byte: %d\n", errno);
			return 6;
		}
		printf("GOT1:%c\n", (char)buf[0]);
		fflush(stdout);
		for (int attempt = 0; attempt < 200 && got < 2; ++attempt) {
			ssize_t r = read(STDIN_FILENO, &buf[1], 1);
			if (r == 1) {
				got = 2;
				break;
			}
			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
				poll(&pfd, 1, 50);
				continue;
			}
			fprintf(stderr, "second read failed: r=%zd errno=%d\n", r, errno);
			return 7;
		}
		if (got != 2) {
			return 8;
		}
		printf("GOT2:%c%c MASK:%d%d\n",
		       (char)buf[0], (char)buf[1],
		       sym_probe_byte_is_symbolic(&buf[0]),
		       sym_probe_byte_is_symbolic(&buf[1]));
		fflush(stdout);
		return 0;
	}
	if (strcmp(mode, "nonblock_dst1") == 0 && argc > 2) {
		ssize_t want = (ssize_t)atoi(argv[2]);
		uint8_t buf[512];
		if (want <= 0 || want > (ssize_t)sizeof(buf)) {
			return 9;
		}
		ssize_t probe = read(STDIN_FILENO, buf, sizeof(buf));
		if (probe >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
			fprintf(stderr, "expected initial EAGAIN, got probe=%zd errno=%d\n", probe, errno);
			return 10;
		}
		puts("EAGAIN_OK");
		fflush(stdout);
		ssize_t got = 0;
		for (int attempt = 0; attempt < 200 && got < want; ++attempt) {
			ssize_t r = read(STDIN_FILENO, buf + got, (size_t)(want - got));
			if (r > 0) {
				got += r;
				continue;
			}
			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
				poll(&pfd, 1, 50);
				continue;
			}
			return 11;
		}
		if (got != want) {
			return 12;
		}
		printf("LEN:%zd MASK:", got);
		for (ssize_t i = 0; i < got; ++i) {
			putchar(sym_probe_byte_is_symbolic(&buf[i]) ? '1' : '0');
		}
		putchar('\n');
		fflush(stdout);
		return 0;
	}
	if (strcmp(mode, "nonblock_split") == 0 && argc > 3) {
		ssize_t first_want = (ssize_t)atoi(argv[2]);
		ssize_t total_want = (ssize_t)atoi(argv[3]);
		uint8_t buf[512];
		if (first_want <= 0 || total_want <= first_want || total_want > (ssize_t)sizeof(buf)) {
			return 13;
		}
		ssize_t got = 0;
		for (int attempt = 0; attempt < 200 && got < first_want; ++attempt) {
			ssize_t r = read(STDIN_FILENO, buf + got, (size_t)(first_want - got));
			if (r > 0) {
				got += r;
				continue;
			}
			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
				poll(&pfd, 1, 50);
				continue;
			}
			return 14;
		}
		if (got != first_want) {
			return 15;
		}
		ssize_t probe = read(STDIN_FILENO, buf + got, (size_t)(total_want - got));
		if (probe >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
			fprintf(stderr, "expected EAGAIN after chunk1, got probe=%zd errno=%d\n", probe, errno);
			return 16;
		}
		printf("CHUNK1:%zd\n", got);
		fflush(stdout);
		for (int attempt = 0; attempt < 200 && got < total_want; ++attempt) {
			ssize_t r = read(STDIN_FILENO, buf + got, (size_t)(total_want - got));
			if (r > 0) {
				got += r;
				continue;
			}
			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
				poll(&pfd, 1, 50);
				continue;
			}
			return 17;
		}
		if (got != total_want) {
			return 18;
		}
		printf("LEN:%zd MASK:", got);
		for (ssize_t i = 0; i < got; ++i) {
			putchar(sym_probe_byte_is_symbolic(&buf[i]) ? '1' : '0');
		}
		putchar('\n');
		fflush(stdout);
		return 0;
	}
	if (strcmp(mode, "read1_then_poll") == 0 && argc > 2) {
		ssize_t total_want = (ssize_t)atoi(argv[2]);
		uint8_t buf[512];
		if (total_want <= 1 || total_want > (ssize_t)sizeof(buf)) {
			return 19;
		}
		puts("READY");
		fflush(stdout);
		ssize_t r0 = read(STDIN_FILENO, buf, 1);
		if (r0 != 1) {
			return 20;
		}
		struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
		int pr = poll(&pfd, 1, 500);
		if (pr <= 0 || (pfd.revents & POLLIN) == 0) {
			fprintf(stderr, "FAIL: poll(POLLIN, 500ms) after 1-byte read did not report readable (pr=%d revents=%d)\n",
			        pr, pfd.revents);
			return 21;
		}
		puts("POLL_OK");
		fflush(stdout);
		ssize_t got = 1;
		while (got < total_want) {
			ssize_t r = read(STDIN_FILENO, buf + got, (size_t)(total_want - got));
			if (r <= 0) {
				return 22;
			}
			got += r;
		}
		printf("LEN:%zd MASK:", got);
		for (ssize_t i = 0; i < got; ++i) {
			putchar(sym_probe_byte_is_symbolic(&buf[i]) ? '1' : '0');
		}
		putchar('\n');
		fflush(stdout);
		return 0;
	}
	return 1;
}
EOF

cat >"$WORKDIR/pipe_driver.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int64_t monotonic_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
}

static int read_until_substr(int fd, char *buf, size_t cap, size_t *len_io,
                             const char *needle, int timeout_ms) {
	int64_t deadline = monotonic_ms() + timeout_ms;
	for (;;) {
		buf[*len_io] = '\0';
		if (strstr(buf, needle) != NULL) {
			return 0;
		}
		int64_t rem = deadline - monotonic_ms();
		if (rem <= 0) {
			return -1;
		}
		int wait_ms = rem > 50 ? 50 : (int)rem;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, wait_ms);
		if (pr < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (pr == 0) {
			continue;
		}
		if (*len_io + 1 >= cap) {
			return -1;
		}
		ssize_t n = read(fd, buf + *len_io, cap - 1 - *len_io);
		if (n <= 0) {
			break;
		}
		*len_io += (size_t)n;
		buf[*len_io] = '\0';
		if (strstr(buf, needle) != NULL) {
			return 0;
		}
	}
	return -1;
}

static int wait_child_and_drain(pid_t pid, int out_fd, char *buf, size_t cap,
                                size_t *len_io, int timeout_ms, int *status_out) {
	int64_t deadline = monotonic_ms() + timeout_ms;
	int out_eof = 0;
	for (;;) {
		if (!out_eof) {
			struct pollfd pfd = { .fd = out_fd, .events = POLLIN };
			int pr = poll(&pfd, 1, 20);
			if (pr > 0) {
				if (*len_io + 1 < cap) {
					ssize_t n = read(out_fd, buf + *len_io, cap - 1 - *len_io);
					if (n > 0) {
						*len_io += (size_t)n;
						buf[*len_io] = '\0';
					} else if (n == 0) {
						out_eof = 1;
					}
				} else {
					out_eof = 1;
				}
			}
		} else {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
			nanosleep(&ts, NULL);
		}
		pid_t w = waitpid(pid, status_out, WNOHANG);
		if (w == pid) {
			while (!out_eof && *len_io + 1 < cap) {
				struct pollfd ep = { .fd = out_fd, .events = POLLIN };
				if (poll(&ep, 1, 20) <= 0) break;
				ssize_t n = read(out_fd, buf + *len_io, cap - 1 - *len_io);
				if (n <= 0) break;
				*len_io += (size_t)n;
				buf[*len_io] = '\0';
			}
			return 0;
		}
		if (monotonic_ms() >= deadline) {
			break;
		}
	}
	kill(pid, SIGKILL);
	waitpid(pid, status_out, 0);
	return -1;
}

static int write_all(int fd, const uint8_t *data, size_t len) {
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}

int main(int argc, char **argv) {
	signal(SIGPIPE, SIG_IGN);
	if (argc < 3) return 2;
	const char *mode = argv[1];
	const char *target = argv[2];

	int in_pipe[2], out_pipe[2];
	if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) return 3;

	uint8_t file_buf[4096];
	size_t file_len = 0;
	size_t split_len = 0;
	char len_arg[32] = "";
	char split_arg[32] = "";
	if (strcmp(mode, "interactive_file") == 0 || strcmp(mode, "nonblock_file") == 0 ||
	    strcmp(mode, "nonblock_split_file") == 0 || strcmp(mode, "interactive_read1_poll") == 0) {
		if (argc < 4) return 2;
		FILE *f = fopen(argv[3], "rb");
		if (!f) return 4;
		file_len = fread(file_buf, 1, sizeof(file_buf), f);
		fclose(f);
		snprintf(len_arg, sizeof(len_arg), "%zu", file_len);
	}
	if (strcmp(mode, "nonblock_split_file") == 0) {
		if (argc < 5) return 2;
		split_len = (size_t)atoi(argv[4]);
		if (split_len == 0 || split_len >= file_len) return 2;
		snprintf(split_arg, sizeof(split_arg), "%zu", split_len);
	}

	if (strcmp(mode, "nonblock_two") == 0 || strcmp(mode, "nonblock_file") == 0 ||
	    strcmp(mode, "nonblock_split_file") == 0) {
		int fl = fcntl(in_pipe[0], F_GETFL);
		if (fl < 0 || fcntl(in_pipe[0], F_SETFL, fl | O_NONBLOCK) != 0) return 5;
	}
	if (strcmp(mode, "nonblock_two") == 0) {
		/* Seed 'A' BEFORE fork/exec so _sym_initialize sees data + EAGAIN. */
		if (write_all(in_pipe[1], (const uint8_t *)"A", 1) != 0) return 6;
	} else if (strcmp(mode, "nonblock_split_file") == 0) {
		if (write_all(in_pipe[1], file_buf, split_len) != 0) return 6;
	}

	pid_t pid = fork();
	if (pid < 0) return 7;
	if (pid == 0) {
		dup2(in_pipe[0], STDIN_FILENO);
		dup2(out_pipe[1], STDOUT_FILENO);
		close(in_pipe[0]); close(in_pipe[1]);
		close(out_pipe[0]); close(out_pipe[1]);
		if (strcmp(mode, "interactive_byte") == 0) {
			execl(target, target, "ready_read1", (char *)NULL);
		} else if (strcmp(mode, "interactive_file") == 0) {
			execl(target, target, "ready_read_msg", (char *)NULL);
		} else if (strcmp(mode, "nonblock_two") == 0) {
			execl(target, target, "nonblock_two", (char *)NULL);
		} else if (strcmp(mode, "nonblock_file") == 0) {
			execl(target, target, "nonblock_dst1", len_arg, (char *)NULL);
		} else if (strcmp(mode, "nonblock_split_file") == 0) {
			execl(target, target, "nonblock_split", split_arg, len_arg, (char *)NULL);
		} else if (strcmp(mode, "interactive_read1_poll") == 0) {
			execl(target, target, "read1_then_poll", len_arg, (char *)NULL);
		}
		_exit(127);
	}

	close(in_pipe[0]);
	close(out_pipe[1]);

	char out_buf[4096];
	size_t out_len = 0;
	out_buf[0] = '\0';

	if (strcmp(mode, "interactive_byte") == 0) {
		if (argc < 4) return 2;
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, "READY\n", 4000) != 0) {
			fprintf(stderr, "FAIL: target did not emit READY before input (blocked pre-main?)\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 20;
		}
		uint8_t b = (uint8_t)argv[3][0];
		if (write_all(in_pipe[1], &b, 1) != 0) {
			fprintf(stderr, "FAIL: write byte failed errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 21;
		}
		/* Deliberately keep in_pipe[1] OPEN until child exits! */
	} else if (strcmp(mode, "interactive_file") == 0) {
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, "READY\n", 4000) != 0) {
			fprintf(stderr, "FAIL: target did not emit READY before DST1 frame\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 22;
		}
		if (write_all(in_pipe[1], file_buf, file_len) != 0) {
			fprintf(stderr, "FAIL: write DST1 frame failed errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 23;
		}
		/* Deliberately keep in_pipe[1] OPEN until child exits! */
	} else if (strcmp(mode, "nonblock_two") == 0) {
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, "GOT1:A\n", 4000) != 0) {
			fprintf(stderr, "FAIL: child did not report GOT1:A (out=%s)\n", out_buf);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 24;
		}
		ssize_t w = write(in_pipe[1], "B", 1);
		if (w != 1) {
			fprintf(stderr, "FAIL: second write 'B' failed (rc=%zd errno=%d: %s)\n",
			        w, errno, strerror(errno));
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 25;
		}
	} else if (strcmp(mode, "nonblock_file") == 0) {
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, "EAGAIN_OK\n", 4000) != 0) {
			fprintf(stderr, "FAIL: child did not report EAGAIN_OK (out=%s)\n", out_buf);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 26;
		}
		if (write_all(in_pipe[1], file_buf, file_len) != 0) {
			fprintf(stderr, "FAIL: write DST1 on nonblock pipe failed errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 27;
		}
	} else if (strcmp(mode, "nonblock_split_file") == 0) {
		char marker[64];
		snprintf(marker, sizeof(marker), "CHUNK1:%zu\n", split_len);
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, marker, 4000) != 0) {
			fprintf(stderr, "FAIL: child did not report %s (out=%s)\n", marker, out_buf);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 30;
		}
		if (write_all(in_pipe[1], file_buf + split_len, file_len - split_len) != 0) {
			fprintf(stderr, "FAIL: second chunk write failed errno=%d (%s)\n", errno, strerror(errno));
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 31;
		}
	} else if (strcmp(mode, "interactive_read1_poll") == 0) {
		if (read_until_substr(out_pipe[0], out_buf, sizeof(out_buf), &out_len, "READY\n", 4000) != 0) {
			fprintf(stderr, "FAIL: target did not emit READY\n");
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 32;
		}
		if (write_all(in_pipe[1], file_buf, file_len) != 0) {
			fprintf(stderr, "FAIL: write full DST1 failed errno=%d\n", errno);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			return 33;
		}
		/* Keep pipe write-end open while child reads 1 byte and polls for the remaining 149 bytes! */
	}

	int status = 0;
	if (wait_child_and_drain(pid, out_pipe[0], out_buf, sizeof(out_buf), &out_len, 4000, &status) != 0) {
		fprintf(stderr, "FAIL: child timed out waiting to exit (out=%s)\n", out_buf);
		close(in_pipe[1]);
		close(out_pipe[0]);
		return 28;
	}
	close(in_pipe[1]);
	close(out_pipe[0]);

	fputs(out_buf, stdout);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: child exited abnormally (status=%d)\n", status);
		return 29;
	}
	return 0;
}
EOF

"$SYMCC_BIN" -O2 "$WORKDIR/streaming_pipe_target.c" "$WORKDIR/shadow_probe.o" -o "$WORKDIR/streaming_pipe_target"
"$CLANG_BIN" -O2 -Wall -Wextra "$WORKDIR/pipe_driver.c" -o "$WORKDIR/pipe_driver"

mkdir -p "$WORKDIR/out_stream_7a" "$WORKDIR/out_stream_7b" "$WORKDIR/out_stream_7c"
OUT_7A="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_stream_7a" SYMCC_SYMBOLIC_RANGES="0:1" \
	"$WORKDIR/pipe_driver" interactive_byte "$WORKDIR/streaming_pipe_target" X 2>"$WORKDIR/err_7a")"
grep -qx 'READY' <<<"$OUT_7A" && grep -qx 'GOT:X MASK:1' <<<"$OUT_7A" || {
	printf 'ASSERT FAIL: 7a interactive pipe with SYMCC_SYMBOLIC_RANGES=0:1 failed:\n%s\n' "$OUT_7A" >&2
	cat "$WORKDIR/err_7a" >&2
	exit 1
}

OUT_7B="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_stream_7b" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" interactive_byte "$WORKDIR/streaming_pipe_target" X 2>"$WORKDIR/err_7b")"
grep -qx 'READY' <<<"$OUT_7B" && grep -qx 'GOT:X MASK:0' <<<"$OUT_7B" || {
	printf 'ASSERT FAIL: 7b interactive pipe with dst1_response_rdata + non-DST1 byte failed:\n%s\n' "$OUT_7B" >&2
	cat "$WORKDIR/err_7b" >&2
	exit 1
}

OUT_7C="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_stream_7c" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" interactive_file "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 2>"$WORKDIR/err_7c")"
grep -qx 'READY' <<<"$OUT_7C" && grep -qx "LEN:${TOTAL} MASK:${MASK_RDATA}" <<<"$OUT_7C" || {
	printf 'ASSERT FAIL: 7c interactive pipe with dst1_response_rdata + open-pipe DST1 failed:\n%s\n' "$OUT_7C" >&2
	cat "$WORKDIR/err_7c" >&2
	exit 1
}
printf '[PASS] 7. Interactive streaming pipe (no pre-main hang or forced EOF wait)\n'

mkdir -p "$WORKDIR/out_nb_def" "$WORKDIR/out_nb_01" "$WORKDIR/out_nb_12" "$WORKDIR/out_nb_dst1" "$WORKDIR/out_nb_dst1_valid"
OUT_8_DEF="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nb_def" \
	"$WORKDIR/pipe_driver" nonblock_two "$WORKDIR/streaming_pipe_target" 2>"$WORKDIR/err_8_def")"
grep -qx 'GOT2:AB MASK:11' <<<"$OUT_8_DEF" || {
	printf 'ASSERT FAIL: 8a default O_NONBLOCK pipe failed:\n%s\n' "$OUT_8_DEF" >&2
	cat "$WORKDIR/err_8_def" >&2
	exit 1
}

OUT_8_01="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nb_01" SYMCC_SYMBOLIC_RANGES="0:1" \
	"$WORKDIR/pipe_driver" nonblock_two "$WORKDIR/streaming_pipe_target" 2>"$WORKDIR/err_8_01")"
grep -qx 'GOT2:AB MASK:10' <<<"$OUT_8_01" || {
	printf 'ASSERT FAIL: 8b SYMCC_SYMBOLIC_RANGES=0:1 O_NONBLOCK pipe failed:\n%s\n' "$OUT_8_01" >&2
	cat "$WORKDIR/err_8_01" >&2
	exit 1
}

OUT_8_12="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nb_12" SYMCC_SYMBOLIC_RANGES="1:2" \
	"$WORKDIR/pipe_driver" nonblock_two "$WORKDIR/streaming_pipe_target" 2>"$WORKDIR/err_8_12")"
grep -qx 'GOT2:AB MASK:01' <<<"$OUT_8_12" || {
	printf 'ASSERT FAIL: 8c SYMCC_SYMBOLIC_RANGES=1:2 O_NONBLOCK pipe failed:\n%s\n' "$OUT_8_12" >&2
	cat "$WORKDIR/err_8_12" >&2
	exit 1
}

OUT_8_DST1="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nb_dst1" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" nonblock_two "$WORKDIR/streaming_pipe_target" 2>"$WORKDIR/err_8_dst1")"
grep -qx 'GOT2:AB MASK:00' <<<"$OUT_8_DST1" || {
	printf 'ASSERT FAIL: 8d dst1_response_rdata O_NONBLOCK pipe failed:\n%s\n' "$OUT_8_DST1" >&2
	cat "$WORKDIR/err_8_dst1" >&2
	exit 1
}

OUT_8_DST1_VALID="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_nb_dst1_valid" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" nonblock_file "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 2>"$WORKDIR/err_8_dst1_valid")"
grep -qx 'EAGAIN_OK' <<<"$OUT_8_DST1_VALID" && grep -qx "LEN:${TOTAL} MASK:${MASK_RDATA}" <<<"$OUT_8_DST1_VALID" || {
	printf 'ASSERT FAIL: 8e dst1_response_rdata O_NONBLOCK valid DST1 failed:\n%s\n' "$OUT_8_DST1_VALID" >&2
	cat "$WORKDIR/err_8_dst1_valid" >&2
	exit 1
}
printf '[PASS] 8. Non-blocking O_NONBLOCK pipe preserves EAGAIN and subsequent writes without EPIPE\n'

# 9. Regression tests for explicit-range pipe tail completion, DST1 prefix 1-byte read,
#    non-blocking segmented DST1 symbolization (100+50 & 80+70), poll(POLLIN) readiness,
#    and truncated DST1 fail-closed on closed pipe.
mkdir -p "$WORKDIR/out_9a_pipe" "$WORKDIR/out_9a_file" "$WORKDIR/out_9b_d" \
	"$WORKDIR/out_9c_100_50" "$WORKDIR/out_9c_80_70" "$WORKDIR/out_9d_def" \
	"$WORKDIR/out_9d_rdata" "$WORKDIR/out_9e_trunc_pipe"

# 9a. Explicit SYMCC_SYMBOLIC_RANGES=78:82 on 150B split pipe: early-branch candidates get full 150B tail
MASK_R0_ONLY="$(make_expected_mask "$TOTAL" "$R0_RDSTART:$R0_RDEND")"
ACT_9A_FILE="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9a_file" \
	SYMCC_SYMBOLIC_RANGES="${R0_RDSTART}:${R0_RDEND}" \
	"$WORKDIR/selective_target" read_split 82 <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_9A_FILE" = "$MASK_R0_ONLY" ] || {
	printf 'ASSERT FAIL: 9a regular-file explicit-range split mask mismatch\nexp: %s\nact: %s\n' "$MASK_R0_ONLY" "$ACT_9A_FILE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_9a_file" "$MASK_R0_ONLY"

ACT_9A_PIPE="$((dd if="$WORKDIR/multi.dst1" bs=82 count=1 status=none; sleep 0.05; dd if="$WORKDIR/multi.dst1" bs=82 skip=1 status=none) | \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_9a_pipe" \
	SYMCC_SYMBOLIC_RANGES="${R0_RDSTART}:${R0_RDEND}" \
	"$WORKDIR/selective_target" read_split 82 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_9A_PIPE" = "$MASK_R0_ONLY" ] || {
	printf 'ASSERT FAIL: 9a pipe explicit-range split mask mismatch\nexp: %s\nact: %s\n' "$MASK_R0_ONLY" "$ACT_9A_PIPE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_9a_pipe" "$MASK_R0_ONLY"

# 9b. DST1 mode single-byte read with matching 'D' prefix and open pipe must NOT block
OUT_9B="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9b_d" SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" interactive_byte "$WORKDIR/streaming_pipe_target" D 2>"$WORKDIR/err_9b")"
grep -qx 'READY' <<<"$OUT_9B" && grep -qx 'GOT:D MASK:0' <<<"$OUT_9B" || {
	printf 'ASSERT FAIL: 9b dst1_response_rdata blocked or failed on single "D" prefix byte:\n%s\n' "$OUT_9B" >&2
	cat "$WORKDIR/err_9b" >&2
	exit 1
}

# 9c. O_NONBLOCK segmented DST1 (100+50 and mid-RDATA 80+70) must symbolize ALL 8 RDATA bytes
STATS_9C="$WORKDIR/stats_9c_100_50.json"
OUT_9C_100="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9c_100_50" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	SYMCC_SELECTIVE_STATS_FILE="$STATS_9C" \
	"$WORKDIR/pipe_driver" nonblock_split_file "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 100 2>"$WORKDIR/err_9c_100")"
grep -qx 'CHUNK1:100' <<<"$OUT_9C_100" && grep -qx "LEN:${TOTAL} MASK:${MASK_RDATA}" <<<"$OUT_9C_100" || {
	printf 'ASSERT FAIL: 9c O_NONBLOCK 100+50 DST1 lost symbolic bytes:\n%s\n' "$OUT_9C_100" >&2
	cat "$WORKDIR/err_9c_100" >&2
	exit 1
}
jq -e --argjson total "$TOTAL" '
	.parse_ok == true and
	.total_bytes == $total and
	.symbolic_bytes == 8 and
	(.resolved_intervals | length) == 2
' "$STATS_9C" >/dev/null || {
	printf 'ASSERT FAIL: 9c stats mismatch:\n' >&2
	cat "$STATS_9C" >&2
	exit 1
}

OUT_9C_80="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9c_80_70" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/pipe_driver" nonblock_split_file "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 80 2>"$WORKDIR/err_9c_80")"
grep -qx 'CHUNK1:80' <<<"$OUT_9C_80" && grep -qx "LEN:${TOTAL} MASK:${MASK_RDATA}" <<<"$OUT_9C_80" || {
	printf 'ASSERT FAIL: 9c O_NONBLOCK mid-RDATA 80+70 DST1 lost symbolic bytes:\n%s\n' "$OUT_9C_80" >&2
	cat "$WORKDIR/err_9c_80" >&2
	exit 1
}

# 9d. Reading 1 byte of complete DST1 on open pipe must preserve kernel poll(POLLIN) readiness
OUT_9D_DEF="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9d_def" \
	"$WORKDIR/pipe_driver" interactive_read1_poll "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 2>"$WORKDIR/err_9d_def")"
grep -qx 'READY' <<<"$OUT_9D_DEF" && grep -qx 'POLL_OK' <<<"$OUT_9D_DEF" && grep -q "^LEN:${TOTAL} MASK:1" <<<"$OUT_9D_DEF" || {
	printf 'ASSERT FAIL: 9d default read1+poll failed:\n%s\n' "$OUT_9D_DEF" >&2
	cat "$WORKDIR/err_9d_def" >&2
	exit 1
}

STATS_9D="$WORKDIR/stats_9d_rdata.json"
OUT_9D_RDATA="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_9d_rdata" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	SYMCC_SELECTIVE_STATS_FILE="$STATS_9D" \
	"$WORKDIR/pipe_driver" interactive_read1_poll "$WORKDIR/streaming_pipe_target" "$WORKDIR/multi.dst1" 2>"$WORKDIR/err_9d_rdata")"
grep -qx 'READY' <<<"$OUT_9D_RDATA" && grep -qx 'POLL_OK' <<<"$OUT_9D_RDATA" && grep -qx "LEN:${TOTAL} MASK:${MASK_RDATA}" <<<"$OUT_9D_RDATA" || {
	printf 'ASSERT FAIL: 9d dst1_response_rdata read1+poll failed:\n%s\n' "$OUT_9D_RDATA" >&2
	cat "$WORKDIR/err_9d_rdata" >&2
	exit 1
}
jq -e --argjson total "$TOTAL" '.parse_ok == true and .total_bytes == $total and .symbolic_bytes == 8' "$STATS_9D" >/dev/null || {
	printf 'ASSERT FAIL: 9d stats mismatch:\n' >&2
	cat "$STATS_9D" >&2
	exit 1
}

# 9e. Truncated DST1 on closed pipe still fails closed to concrete
MASK_9E="$(cat "$WORKDIR/truncated.dst1" | SYMCC_OUTPUT_DIR="$WORKDIR/out_9e_trunc_pipe" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	"$WORKDIR/selective_target" stdin 2>"$WORKDIR/err_9e" | sed -n 's/^MASK://p')"
if printf '%s' "$MASK_9E" | grep -q '1'; then
	printf 'ASSERT FAIL: 9e truncated DST1 over pipe should remain concrete: %s\n' "$MASK_9E" >&2
	exit 1
fi
if [ -n "$(find "$WORKDIR/out_9e_trunc_pipe" -maxdepth 1 -type f)" ]; then
	printf 'ASSERT FAIL: 9e truncated DST1 over pipe should not emit candidates\n' >&2
	exit 1
fi
printf '[PASS] 9. Pipe explicit-range tail completion, DST1 "D"-prefix 1B read, O_NONBLOCK 100+50/80+70 DST1, and poll(POLLIN) readiness\n'

# 10. Selective candidates must be complete for both files and callbacks, and
# later framing failures must invalidate shadow already copied by the target.
cat >"$WORKDIR/candidate_lifecycle_target.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int sym_probe_byte_is_symbolic(uint8_t *addr);
extern void _sym_flush_selective_stats(void);
typedef void (*TestCaseHandler)(const void *, size_t);
extern void symcc_set_test_case_handler(TestCaseHandler handler);

static const char *callback_path;
static size_t callback_length;
static int callbacks;

static void capture(const void *data, size_t length) {
	FILE *out = fopen(callback_path, "wb");
	if (!out || fwrite(data, 1, length, out) != length || fclose(out) != 0)
		exit(20);
	callback_length = length;
	++callbacks;
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	const int use_callback = argc > 2;
	if (use_callback) {
		callback_path = argv[2];
		symcc_set_test_case_handler(capture);
	}
	const int early = strncmp(argv[1], "early", 5) == 0;
	const int byte_reads = strcmp(argv[1], "early_fgetc") == 0 || !early;
	uint8_t buf[512];
	size_t got = 0;
	while (got < 82) {
		if (byte_reads) {
			const int c = fgetc(stdin);
			if (c == EOF) return 3;
			buf[got++] = (uint8_t)c;
			continue;
		}
		const ssize_t n = read(0, buf + got, 82 - got);
		if (n <= 0) return 3;
		got += (size_t)n;
	}
	const uint8_t saved = buf[81];
	if (saved == 99) puts("HIT");
	if (use_callback && callbacks != 0) return 4;
	if (early) {
		if (strcmp(argv[1], "early_flush") == 0) {
			_sym_flush_selective_stats();
			_exit(0);
		}
		return 0;
	}
	int c;
	while (got < sizeof(buf) && (c = fgetc(stdin)) != EOF)
		buf[got++] = (uint8_t)c;
	volatile uint8_t copied_after_eof = saved;
	if (saved == 88) puts("SAVED_HIT");
	size_t symbolic = 0;
	for (size_t i = 0; i < got; ++i)
		symbolic += sym_probe_byte_is_symbolic(buf + i);
	printf("LEN:%zu SYMBOLIC:%zu SAVED:%d CALLBACKS:%d CALLBACK_LEN:%zu\n",
	       got, symbolic,
	       sym_probe_byte_is_symbolic((uint8_t *)&copied_after_eof),
	       callbacks, callback_length);
	return 0;
}
EOF
"$SYMCC_BIN" -O2 "$WORKDIR/candidate_lifecycle_target.c" "$WORKDIR/shadow_probe.o" -o "$WORKDIR/candidate_lifecycle_target"

for early_mode in early early_fgetc early_flush; do
	out="$WORKDIR/out_10_$early_mode"
	mkdir -p "$out"
	cat "$WORKDIR/multi.dst1" | SYMCC_OUTPUT_DIR="$out" SYMCC_SYMBOLIC_RANGES="78:82" \
		timeout 10 "$WORKDIR/candidate_lifecycle_target" "$early_mode" 2>"$WORKDIR/err_10_$early_mode"
	assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$out" "$MASK_R0_ONLY"
done

mkdir -p "$WORKDIR/out_10_callback" "$WORKDIR/callback_10"
OUT_10_CALLBACK="$(cat "$WORKDIR/multi.dst1" | SYMCC_OUTPUT_DIR="$WORKDIR/out_10_callback" \
	SYMCC_SYMBOLIC_RANGES="78:82" timeout 10 "$WORKDIR/candidate_lifecycle_target" callback \
	"$WORKDIR/callback_10/candidate" 2>"$WORKDIR/err_10_callback")"
grep -qx "LEN:$TOTAL SYMBOLIC:4 SAVED:1 CALLBACKS:2 CALLBACK_LEN:$TOTAL" <<<"$OUT_10_CALLBACK" || {
	printf 'ASSERT FAIL: deferred callback received incomplete input: %s\n' "$OUT_10_CALLBACK" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/callback_10" "$MASK_R0_ONLY"

for bad_seed in truncated late_invalid; do
	for sink in file callback; do
		out="$WORKDIR/out_10_${bad_seed}_$sink"
		stats="$WORKDIR/stats_10_${bad_seed}_$sink.json"
		mkdir -p "$out"
		callback_args=()
		[ "$sink" != callback ] || callback_args+=("$out/callback")
		actual="$(cat "$WORKDIR/$bad_seed.dst1" | SYMCC_OUTPUT_DIR="$out" \
			SYMCC_SELECTIVE_MODE=dst1_response_rdata SYMCC_SELECTIVE_STATS_FILE="$stats" \
			timeout 10 "$WORKDIR/candidate_lifecycle_target" failure "${callback_args[@]}" 2>"$WORKDIR/err_10_${bad_seed}_$sink")"
		grep -qx "LEN:$(wc -c <"$WORKDIR/$bad_seed.dst1") SYMBOLIC:0 SAVED:0 CALLBACKS:0 CALLBACK_LEN:0" <<<"$actual" || {
			printf 'ASSERT FAIL: invalid stream retained symbolic state: %s\n' "$actual" >&2
			exit 1
		}
		[ -z "$(find "$out" -type f)" ] || { printf 'ASSERT FAIL: invalid stream emitted candidates\n' >&2; exit 1; }
		jq -e '.parse_ok == false and .symbolic_bytes == 0 and .testcases == 0 and .constraints == 0' "$stats" >/dev/null
	done
done
printf '[PASS] 10. Closed-pipe early exits, complete callbacks, and invalid-stream shadow/candidate rejection\n'

# 11. Open-ended tail intervals `start:` (stdin, pipe, FileInput, variable-length EOF, mmap64, DST1 intersection)
dd if="$WORKDIR/raw32.bin" of="$WORKDIR/raw16.bin" bs=16 count=1 status=none
cat "$WORKDIR/raw32.bin" "$WORKDIR/raw16.bin" >"$WORKDIR/raw48.bin"

mkdir -p "$WORKDIR/out_open_stdin" "$WORKDIR/out_open_pipe" "$WORKDIR/out_open_file" \
	"$WORKDIR/out_open_var16" "$WORKDIR/out_open_var48" "$WORKDIR/out_open_zero" \
	"$WORKDIR/out_open_mix" "$WORKDIR/out_open_overlap" "$WORKDIR/out_open_past_eof" \
	"$WORKDIR/out_open_mmap" "$WORKDIR/out_open_dst1"

MASK_OPEN_32="$(make_expected_mask 32 12:32)"
ACT_OPEN_STDIN="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_stdin" \
	SYMCC_SYMBOLIC_RANGES="12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_stdin.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_STDIN" = "$MASK_OPEN_32" ] || {
	printf 'ASSERT FAIL: open-ended 12: stdin mask mismatch\nexp: %s\nact: %s\n' "$MASK_OPEN_32" "$ACT_OPEN_STDIN" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_open_stdin" "$MASK_OPEN_32"
jq -e '.parse_ok == true and .total_bytes == 32 and .symbolic_bytes == 20 and .resolved_intervals == [[12, 32]]' \
	"$WORKDIR/stats_open_stdin.json" >/dev/null || {
	printf 'ASSERT FAIL: stats_open_stdin.json mismatch:\n' >&2
	cat "$WORKDIR/stats_open_stdin.json" >&2
	exit 1
}

ACT_OPEN_PIPE="$(cat "$WORKDIR/raw32.bin" | SYMCC_OUTPUT_DIR="$WORKDIR/out_open_pipe" \
	SYMCC_SYMBOLIC_RANGES="12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_pipe.json" \
	"$WORKDIR/selective_target" stdin 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_PIPE" = "$MASK_OPEN_32" ] || {
	printf 'ASSERT FAIL: open-ended 12: pipe mask mismatch\nexp: %s\nact: %s\n' "$MASK_OPEN_32" "$ACT_OPEN_PIPE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_open_pipe" "$MASK_OPEN_32"
jq -e '.parse_ok == true and .total_bytes == 32 and .symbolic_bytes == 20 and .resolved_intervals == [[12, 32]]' \
	"$WORKDIR/stats_open_pipe.json" >/dev/null || {
	printf 'ASSERT FAIL: stats_open_pipe.json mismatch:\n' >&2
	cat "$WORKDIR/stats_open_pipe.json" >&2
	exit 1
}

ACT_OPEN_FILE="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_file" \
	SYMCC_INPUT_FILE="$WORKDIR/raw32.bin" \
	SYMCC_SYMBOLIC_RANGES="12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_file.json" \
	"$WORKDIR/selective_target" file "$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_FILE" = "$MASK_OPEN_32" ] || {
	printf 'ASSERT FAIL: open-ended 12: FileInput mask mismatch\nexp: %s\nact: %s\n' "$MASK_OPEN_32" "$ACT_OPEN_FILE" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_open_file" "$MASK_OPEN_32"
jq -e '.parse_ok == true and .total_bytes == 32 and .symbolic_bytes == 20 and .resolved_intervals == [[12, 32]]' \
	"$WORKDIR/stats_open_file.json" >/dev/null

MASK_OPEN_16="$(make_expected_mask 16 12:16)"
ACT_OPEN_16="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_var16" SYMCC_SYMBOLIC_RANGES="12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_16.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw16.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_16" = "$MASK_OPEN_16" ] || {
	printf 'ASSERT FAIL: open-ended 12: on 16B input mismatch\nexp: %s\nact: %s\n' "$MASK_OPEN_16" "$ACT_OPEN_16" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw16.bin" "$WORKDIR/out_open_var16" "$MASK_OPEN_16"
jq -e '.total_bytes == 16 and .symbolic_bytes == 4 and .resolved_intervals == [[12, 16]]' "$WORKDIR/stats_open_16.json" >/dev/null

MASK_OPEN_48="$(make_expected_mask 48 12:48)"
ACT_OPEN_48="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_var48" SYMCC_SYMBOLIC_RANGES="12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_48.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw48.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_48" = "$MASK_OPEN_48" ] || {
	printf 'ASSERT FAIL: open-ended 12: on 48B input mismatch\nexp: %s\nact: %s\n' "$MASK_OPEN_48" "$ACT_OPEN_48" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/raw48.bin" "$WORKDIR/out_open_var48" "$MASK_OPEN_48"
jq -e '.total_bytes == 48 and .symbolic_bytes == 36 and .resolved_intervals == [[12, 48]]' "$WORKDIR/stats_open_48.json" >/dev/null

MASK_OPEN_ZERO="$(make_expected_mask 32 0:32)"
ACT_OPEN_ZERO="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_zero" SYMCC_SYMBOLIC_RANGES="0:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_zero.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_ZERO" = "$MASK_OPEN_ZERO" ]
jq -e '.total_bytes == 32 and .symbolic_bytes == 32 and .resolved_intervals == [[0, 32]]' "$WORKDIR/stats_open_zero.json" >/dev/null

MASK_OPEN_MIX="$(make_expected_mask 32 2:5 20:32)"
ACT_OPEN_MIX="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_mix" SYMCC_SYMBOLIC_RANGES="2:5,20:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_mix.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_MIX" = "$MASK_OPEN_MIX" ]
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_open_mix" "$MASK_OPEN_MIX"
jq -e '.symbolic_bytes == 15 and .resolved_intervals == [[2, 5], [20, 32]]' "$WORKDIR/stats_open_mix.json" >/dev/null

MASK_OPEN_OVERLAP="$(make_expected_mask 32 2:32)"
ACT_OPEN_OVERLAP="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_overlap" SYMCC_SYMBOLIC_RANGES="2:15,12:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_overlap.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_OVERLAP" = "$MASK_OPEN_OVERLAP" ]
assert_emitted_unchanged_outside "$WORKDIR/raw32.bin" "$WORKDIR/out_open_overlap" "$MASK_OPEN_OVERLAP"
jq -e '.symbolic_bytes == 30 and .resolved_intervals == [[2, 32]]' "$WORKDIR/stats_open_overlap.json" >/dev/null

MASK_OPEN_PAST="$(make_expected_mask 32)"
ACT_OPEN_PAST="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_past_eof" SYMCC_SYMBOLIC_RANGES="100:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_past.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/raw32.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_PAST" = "$MASK_OPEN_PAST" ]
[ -z "$(find "$WORKDIR/out_open_past_eof" -maxdepth 1 -type f)" ]
jq -e '.parse_ok == true and .total_bytes == 32 and .symbolic_bytes == 0 and .resolved_intervals == []' \
	"$WORKDIR/stats_open_past.json" >/dev/null

MASK_OPEN_MMAP="$(make_expected_mask 16 4:16)"
ACT_OPEN_MMAP="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_mmap" \
	SYMCC_INPUT_FILE="$WORKDIR/mmap4112.bin" \
	SYMCC_SYMBOLIC_RANGES="4100:" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_open_mmap.json" \
	"$WORKDIR/selective_target" mmap "$WORKDIR/mmap4112.bin" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_MMAP" = "$MASK_OPEN_MMAP" ]
jq -e '.symbolic_bytes == 12 and .resolved_intervals == [[4100, 4112]]' "$WORKDIR/stats_open_mmap.json" >/dev/null

ACT_OPEN_DST1="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_open_dst1" \
	SYMCC_SELECTIVE_MODE="dst1_response_rdata" \
	SYMCC_SYMBOLIC_RANGES="${R1_START}:" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/multi.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_OPEN_DST1" = "$MASK_IDX1" ] || {
	printf 'ASSERT FAIL: open-ended DST1 intersection mismatch\nexp: %s\nact: %s\n' "$MASK_IDX1" "$ACT_OPEN_DST1" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/multi.dst1" "$WORKDIR/out_open_dst1" "$MASK_IDX1"
printf '[PASS] 11. Open-ended tail intervals start: (stdin, pipe, FileInput, variable EOF, mmap64, DST1 intersection)\n'

# 12. Opt-in SYMCC_SELECTIVE_FALLBACK_MODE=dst1_response_full vs default fail-closed
mkdir -p "$WORKDIR/out_badq_default" "$WORKDIR/out_badq_fb" "$WORKDIR/out_emptysec_default" "$WORKDIR/out_emptysec_fb" "$WORKDIR/out_trunc_fb"
MASK_BADQ_ZERO="$(make_expected_mask "$BADQ_TOTAL")"
MASK_BADQ_FB="$(make_expected_mask "$BADQ_TOTAL" "$BADQ_R0_START:$BADQ_R0_END")"
MASK_EMPTYSEC_ZERO="$(make_expected_mask "$EMPTYSEC_TOTAL")"
MASK_EMPTYSEC_FB="$(make_expected_mask "$EMPTYSEC_TOTAL" "$EMPTYSEC_R0_START:$EMPTYSEC_R0_END")"

# 12a. Default (unset) fails closed on malformed_question.dst1
ACT_BADQ_DEF="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_badq_default" \
	SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_badq_def.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/malformed_question.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_BADQ_DEF" = "$MASK_BADQ_ZERO" ] || {
	printf 'ASSERT FAIL: default malformed_question.dst1 must fail closed\nexp: %s\nact: %s\n' "$MASK_BADQ_ZERO" "$ACT_BADQ_DEF" >&2
	exit 1
}
[ -z "$(find "$WORKDIR/out_badq_default" -maxdepth 1 -type f)" ]
jq -e '.parse_ok == false and .parse_error == "malformed_dns_question" and .fallback_triggered == false' "$WORKDIR/stats_badq_def.json" >/dev/null

# 12b. Opt-in fallback escalates malformed_question.dst1 to full response payload while freezing framing
ACT_BADQ_FB="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_badq_fb" \
	SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	SYMCC_SELECTIVE_FALLBACK_MODE="dst1_response_full" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_badq_fb.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/malformed_question.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_BADQ_FB" = "$MASK_BADQ_FB" ] || {
	printf 'ASSERT FAIL: fallback malformed_question.dst1 mask mismatch\nexp: %s\nact: %s\n' "$MASK_BADQ_FB" "$ACT_BADQ_FB" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/malformed_question.dst1" "$WORKDIR/out_badq_fb" "$MASK_BADQ_FB"
jq -e '.parse_ok == true and .fallback_triggered == true and .symbolic_bytes > 0' "$WORKDIR/stats_badq_fb.json" >/dev/null

# 12c. Default yields 0 symbolic bytes on empty_sections.dst1; opt-in fallback escalates response payload
ACT_ES_DEF="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_emptysec_default" \
	SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_es_def.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/empty_sections.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_ES_DEF" = "$MASK_EMPTYSEC_ZERO" ]
jq -e '.parse_ok == true and .symbolic_bytes == 0 and .fallback_triggered == false' "$WORKDIR/stats_es_def.json" >/dev/null

ACT_ES_FB="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_emptysec_fb" \
	SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	SYMCC_SELECTIVE_FALLBACK_MODE="dst1_response_full" \
	SYMCC_SELECTIVE_STATS_FILE="$WORKDIR/stats_es_fb.json" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/empty_sections.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
[ "$ACT_ES_FB" = "$MASK_EMPTYSEC_FB" ] || {
	printf 'ASSERT FAIL: fallback empty_sections.dst1 mask mismatch\nexp: %s\nact: %s\n' "$MASK_EMPTYSEC_FB" "$ACT_ES_FB" >&2
	exit 1
}
assert_emitted_unchanged_outside "$WORKDIR/empty_sections.dst1" "$WORKDIR/out_emptysec_fb" "$MASK_EMPTYSEC_FB"
jq -e '.parse_ok == true and .fallback_triggered == true and .symbolic_bytes > 0' "$WORKDIR/stats_es_fb.json" >/dev/null

# 12d. Non-wire-valid truncated DST1 STILL fails closed even with SYMCC_SELECTIVE_FALLBACK_MODE=dst1_response_full
ACT_TRUNC_FB="$(SYMCC_OUTPUT_DIR="$WORKDIR/out_trunc_fb" \
	SYMCC_SELECTIVE_MODE="dst1_response_sections" \
	SYMCC_SELECTIVE_FALLBACK_MODE="dst1_response_full" \
	"$WORKDIR/selective_target" stdin <"$WORKDIR/truncated.dst1" 2>/dev/null | sed -n 's/^MASK://p')"
if printf '%s' "$ACT_TRUNC_FB" | grep -q '1'; then
	printf 'ASSERT FAIL: truncated.dst1 must stay fail-closed even with fallback mode\n' >&2
	exit 1
fi
printf '[PASS] 12. Opt-in SYMCC_SELECTIVE_FALLBACK_MODE=dst1_response_full vs default fail-closed\n'

printf 'PASS: runtime selective symbolization suite passed\n'
