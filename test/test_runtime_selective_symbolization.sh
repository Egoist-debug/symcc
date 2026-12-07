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
	       "R1_START=%zu R1_END=%zu R1_QEND=%zu R1_RDSTART=%zu R1_RDEND=%zu\n",
	       cur,
	       r0_start, r0_start + r0_len, r0_start + qend0, r0_start + rd0_off, r0_start + rd0_off + rd0_len,
	       r1_start, r1_start + r1_len, r1_start + qend1, r1_start + rd1_off, r1_start + rd1_off + rd1_len);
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
for bad_range in "5:2" "-1:4" "abc" "1:2," "3:3" ""; do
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

printf 'PASS: runtime selective symbolization suite passed\n'
