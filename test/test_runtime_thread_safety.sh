#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build/linux/x86_64/release"
SYMCC_BIN="$BUILD_DIR/symcc"
CLANG_BIN="${CLANG_BIN:-/usr/lib/llvm-21/bin/clang}"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-runtime-ts.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

[ -x "$SYMCC_BIN" ] || { printf 'SKIP: missing %s\n' "$SYMCC_BIN" >&2; exit 77; }
[ -x "$CLANG_BIN" ] || { printf 'SKIP: missing %s\n' "$CLANG_BIN" >&2; exit 77; }

cat >"$WORKDIR/mt_test.c" <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint8_t g_input[32];

__attribute__((noinline))
static uint32_t mix_bytes(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
	return ((uint32_t)a << 24) ^ ((uint32_t)b << 16) ^
	       ((uint32_t)c << 8) ^ (uint32_t)d;
}

static void *concrete_worker(void *arg) {
	int id = *(const int *)arg;
	char buf[32];
	for (int i = 0; i < 64; i++) {
		memset(buf, 'a' + (id + i) % 26, sizeof(buf));
		if (mix_bytes((uint8_t)buf[0], (uint8_t)buf[1],
			      (uint8_t)buf[2], (uint8_t)buf[3]) == 0u) {
			return (void *)1;
		}
	}
	return NULL;
}

static void *worker1(void *arg) {
	(void)arg;
	uint8_t local[16];
	for (int i = 0; i < 200; i++) {
		memcpy(local, g_input, 16);
		uint32_t val = mix_bytes(local[0], local[1], local[2], local[3]);
		if (i == 0 && val == 0x41424344u) {
			fprintf(stderr, "HIT_T1\n");
		}
	}
	return NULL;
}

static void *worker2(void *arg) {
	(void)arg;
	uint8_t local[16];
	for (int i = 0; i < 200; i++) {
		memcpy(local, g_input + 16, 16);
		uint32_t val = mix_bytes(local[0], local[1], local[2], local[3]);
		if (i == 0 && val == 0x55667788u) {
			fprintf(stderr, "HIT_T2\n");
		}
	}
	return NULL;
}

int main(void) {
	pthread_t c1, c2, t1, t2;
	int id1 = 1, id2 = 2;

	/* Concrete multi-threaded execution before symbolic input arrives */
	if (pthread_create(&c1, NULL, concrete_worker, &id1) != 0 ||
	    pthread_create(&c2, NULL, concrete_worker, &id2) != 0) {
		return 2;
	}
	pthread_join(c1, NULL);
	pthread_join(c2, NULL);

	ssize_t n = read(STDIN_FILENO, g_input, sizeof(g_input));
	if (n != (ssize_t)sizeof(g_input)) {
		return 3;
	}

	if (pthread_create(&t1, NULL, worker1, NULL) != 0 ||
	    pthread_create(&t2, NULL, worker2, NULL) != 0) {
		return 4;
	}
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	printf("OK\n");
	return 0;
}
EOF

cat >"$WORKDIR/mmap_test.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) {
		return 2;
	}
	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		return 3;
	}
	void *ptr = mmap64(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 4096);
	if (ptr == MAP_FAILED) {
		close(fd);
		return 4;
	}
	uint32_t v = 0;
	memcpy(&v, ptr, sizeof(v));
	if (v == 0x12345678u) {
		fprintf(stderr, "MMAP_HIT\n");
	}
	munmap(ptr, 4096);
	close(fd);
	return 0;
}
EOF

"$SYMCC_BIN" -O1 -pthread "$WORKDIR/mt_test.c" -o "$WORKDIR/mt.sym"
"$CLANG_BIN" -O1 -pthread "$WORKDIR/mt_test.c" -o "$WORKDIR/mt.plain"
"$SYMCC_BIN" -O0 "$WORKDIR/mmap_test.c" -o "$WORKDIR/mmap.sym"
"$CLANG_BIN" -O0 "$WORKDIR/mmap_test.c" -o "$WORKDIR/mmap.plain"

# Run concurrent pthread stress + symbolic solving
python_free_seed() {
	dd if=/dev/zero bs=32 count=1 status=none | tr '\000' '\001'
}
python_free_seed >"$WORKDIR/mt_seed.bin"
mkdir -p "$WORKDIR/out_mt"
timeout -k 2 20 env SYMCC_OUTPUT_DIR="$WORKDIR/out_mt" SYMCC_RANDOM_SEED=1 \
	"$WORKDIR/mt.sym" <"$WORKDIR/mt_seed.bin" >"$WORKDIR/mt.stdout" 2>"$WORKDIR/mt.stderr"
grep -Fxq "OK" "$WORKDIR/mt.stdout"

hit_t1=0
hit_t2=0
for cand in "$WORKDIR/out_mt"/*; do
	[ -f "$cand" ] || continue
	[ "$(wc -c <"$cand")" -eq 32 ] || continue
	stderr_replay="$("$WORKDIR/mt.plain" <"$cand" 2>&1 >/dev/null || true)"
	if printf '%s\n' "$stderr_replay" | grep -Fxq "HIT_T1"; then
		hit_t1=1
	fi
	if printf '%s\n' "$stderr_replay" | grep -Fxq "HIT_T2"; then
		hit_t2=1
	fi
done

if [ "$hit_t1" -ne 1 ] || [ "$hit_t2" -ne 1 ]; then
	printf 'ASSERT FAIL: multi-thread solver failed to solve both thread branches (hit_t1=%d hit_t2=%d)\n' \
		"$hit_t1" "$hit_t2" >&2
	cat "$WORKDIR/mt.stderr" >&2
	exit 1
fi

# Run mmap64 nonzero-offset accuracy test
dd if=/dev/zero bs=8192 count=1 status=none | tr '\000' '\005' >"$WORKDIR/mmap_seed.bin"
mkdir -p "$WORKDIR/out_mmap"
timeout -k 2 20 env SYMCC_INPUT_FILE="$WORKDIR/mmap_seed.bin" \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_mmap" SYMCC_RANDOM_SEED=1 \
	"$WORKDIR/mmap.sym" "$WORKDIR/mmap_seed.bin" >"$WORKDIR/mmap.stdout" 2>"$WORKDIR/mmap.stderr"

mmap_hit=0
for cand in "$WORKDIR/out_mmap"/*; do
	[ -f "$cand" ] || continue
	[ "$(wc -c <"$cand")" -eq 8192 ] || continue
	if "$WORKDIR/mmap.plain" "$cand" 2>&1 | grep -Fxq "MMAP_HIT"; then
		slice_hex="$(od -An -tx1 -j 4096 -N 4 "$cand" | tr -d ' \n')"
		if [ "$slice_hex" = "78563412" ]; then
			mmap_hit=1
			break
		fi
	fi
done

if [ "$mmap_hit" -ne 1 ]; then
	printf 'ASSERT FAIL: mmap64 nonzero offset did not solve exact bytes at offset 4096..4099\n' >&2
	cat "$WORKDIR/mmap.stderr" >&2
	exit 1
fi

# Test 3: Deterministic delayed concurrent read() must keep input byte -> offset order ("AB")
cat >"$WORKDIR/delay_read_preload.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <unistd.h>

ssize_t read(int fd, void *buf, size_t count) {
	static ssize_t (*real_read)(int, void *, size_t) = NULL;
	if (!real_read)
		real_read = (ssize_t (*)(int, void *, size_t))dlsym(RTLD_NEXT, "read");
	ssize_t n = real_read(fd, buf, count);
	if (fd == STDIN_FILENO && n == 1 && buf != NULL && *(const uint8_t *)buf == 'A') {
		usleep(80000);
	}
	return n;
}
EOF

cat >"$WORKDIR/uninstrumented_targets.c" <<'EOF'
#include <stdint.h>

uint8_t target_for_ab(uint8_t b) {
	if (b == 'A')
		return 'X';
	if (b == 'B')
		return 'Y';
	return 'Z';
}

uint8_t target_for_alpha16(uint8_t b) {
	if (b >= 'A' && b <= 'P')
		return (uint8_t)(0x80u + (unsigned)(b - 'A'));
	return 0xffu;
}
EOF

cat >"$WORKDIR/delayed_read_test.c" <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

uint8_t target_for_ab(uint8_t b);
static pthread_barrier_t g_start_bar;
static pthread_barrier_t g_eval_bar;

static void *read_worker(void *arg) {
	(void)arg;
	pthread_barrier_wait(&g_start_bar);
	uint8_t b = 0;
	if (read(STDIN_FILENO, &b, 1) != 1)
		return (void *)1;
	/* Wait until both concurrent reads complete so QSYM emits full 2-byte candidates. */
	pthread_barrier_wait(&g_eval_bar);
	uint8_t want = target_for_ab(b);
	if (b == want)
		fprintf(stderr, "READ_HIT_%c\n", want);
	return NULL;
}

int main(void) {
	pthread_t t1, t2;
	if (pthread_barrier_init(&g_start_bar, NULL, 2) != 0 ||
	    pthread_barrier_init(&g_eval_bar, NULL, 2) != 0)
		return 2;
	if (pthread_create(&t1, NULL, read_worker, NULL) != 0 ||
	    pthread_create(&t2, NULL, read_worker, NULL) != 0)
		return 3;
	void *r1 = NULL;
	void *r2 = NULL;
	pthread_join(t1, &r1);
	pthread_join(t2, &r2);
	pthread_barrier_destroy(&g_eval_bar);
	pthread_barrier_destroy(&g_start_bar);
	if (r1 != NULL || r2 != NULL)
		return 4;
	printf("DELAYED_READ_OK\n");
	return 0;
}
EOF

"$CLANG_BIN" -O2 -shared -fPIC "$WORKDIR/delay_read_preload.c" -ldl -o "$WORKDIR/libdelay_read.so"
"$CLANG_BIN" -O2 -c "$WORKDIR/uninstrumented_targets.c" -o "$WORKDIR/uninstrumented_targets.o"
"$SYMCC_BIN" -O1 -pthread "$WORKDIR/delayed_read_test.c" "$WORKDIR/uninstrumented_targets.o" -o "$WORKDIR/delayed_read.sym"

printf 'AB' >"$WORKDIR/ab_seed.bin"
mkdir -p "$WORKDIR/out_delayed_read"
timeout -k 2 20 env LD_PRELOAD="$WORKDIR/libdelay_read.so" \
	SYMCC_OUTPUT_DIR="$WORKDIR/out_delayed_read" SYMCC_RANDOM_SEED=1 \
	"$WORKDIR/delayed_read.sym" <"$WORKDIR/ab_seed.bin" >"$WORKDIR/delayed_read.stdout" 2>"$WORKDIR/delayed_read.stderr"
grep -Fxq "DELAYED_READ_OK" "$WORKDIR/delayed_read.stdout"

saw_xb=0
saw_ay=0
for cand in "$WORKDIR/out_delayed_read"/*; do
	[ -f "$cand" ] || continue
	[ "$(wc -c <"$cand")" -eq 2 ] || continue
	cand_str="$(od -An -tx1 "$cand" | tr -d ' \n')"
	if [ "$cand_str" = "4158" ] || [ "$cand_str" = "5942" ]; then
		printf 'ASSERT FAIL: concurrent read offset mismatch candidate=%s\n' "$cand_str" >&2
		cat "$WORKDIR/delayed_read.stderr" >&2
		exit 1
	fi
	[ "$cand_str" = "5842" ] && saw_xb=1
	[ "$cand_str" = "4159" ] && saw_ay=1
done
if [ "$saw_xb" -ne 1 ] || [ "$saw_ay" -ne 1 ]; then
	printf 'ASSERT FAIL: delayed concurrent read did not solve expected offsets (saw_xb=%d saw_ay=%d)\n' \
		"$saw_xb" "$saw_ay" >&2
	ls -la "$WORKDIR/out_delayed_read" >&2
	exit 1
fi

# Test 4: Concurrent fread() across 16 bytes must bind each byte strictly to its file offset
cat >"$WORKDIR/fread_test.c" <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

uint8_t target_for_alpha16(uint8_t b);
static pthread_barrier_t g_start_bar;
static pthread_barrier_t g_eval_bar;

static void *fread_worker(void *arg) {
	(void)arg;
	uint8_t seen[16];
	int count = 0;
	pthread_barrier_wait(&g_start_bar);
	uint8_t b = 0;
	while (count < 16 && fread(&b, 1, 1, stdin) == 1) {
		seen[count++] = b;
	}
	pthread_barrier_wait(&g_eval_bar);
	for (int i = 0; i < count; i++) {
		uint8_t want = target_for_alpha16(seen[i]);
		if (seen[i] == want)
			fprintf(stderr, "FREAD_HIT_%u\n", (unsigned)want);
	}
	return NULL;
}

int main(void) {
	pthread_t t1, t2;
	if (pthread_barrier_init(&g_start_bar, NULL, 2) != 0 ||
	    pthread_barrier_init(&g_eval_bar, NULL, 2) != 0)
		return 2;
	if (pthread_create(&t1, NULL, fread_worker, NULL) != 0 ||
	    pthread_create(&t2, NULL, fread_worker, NULL) != 0)
		return 3;
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	pthread_barrier_destroy(&g_eval_bar);
	pthread_barrier_destroy(&g_start_bar);
	printf("FREAD_MT_OK\n");
	return 0;
}
EOF

"$SYMCC_BIN" -O1 -pthread "$WORKDIR/fread_test.c" "$WORKDIR/uninstrumented_targets.o" -o "$WORKDIR/fread_mt.sym"
printf 'ABCDEFGHIJKLMNOP' >"$WORKDIR/alpha16_seed.bin"
mkdir -p "$WORKDIR/out_fread"
timeout -k 2 20 env SYMCC_OUTPUT_DIR="$WORKDIR/out_fread" SYMCC_RANDOM_SEED=1 \
	"$WORKDIR/fread_mt.sym" <"$WORKDIR/alpha16_seed.bin" >"$WORKDIR/fread_mt.stdout" 2>"$WORKDIR/fread_mt.stderr"
grep -Fxq "FREAD_MT_OK" "$WORKDIR/fread_mt.stdout"

fread_solved_mask=0
fread_solved_count=0
for cand in "$WORKDIR/out_fread"/*; do
	[ -f "$cand" ] || continue
	[ "$(wc -c <"$cand")" -eq 16 ] || continue
	cand_hex="$(od -An -tx1 -v "$cand" | tr -s ' \n' ' ')"
	idx=0
	for byte_hex in $cand_hex; do
		expected_orig="$(printf '%02x' $((0x41 + idx)))"
		expected_solved="$(printf '%02x' $((0x80 + idx)))"
		if [ "$byte_hex" != "$expected_orig" ]; then
			if [ "$byte_hex" != "$expected_solved" ]; then
				printf 'ASSERT FAIL: concurrent fread offset mismatch idx=%d got=%s want=%s (cand=%s)\n' \
					"$idx" "$byte_hex" "$expected_solved" "$cand_hex" >&2
				exit 1
			fi
			bit=$((1 << idx))
			if [ "$((fread_solved_mask & bit))" -eq 0 ]; then
				fread_solved_mask=$((fread_solved_mask | bit))
				fread_solved_count=$((fread_solved_count + 1))
			fi
		fi
		idx=$((idx + 1))
	done
done
if [ "$((fread_solved_mask & 3))" -ne 3 ] || [ "$fread_solved_count" -lt 4 ]; then
	printf 'ASSERT FAIL: concurrent fread solved insufficient offsets (mask=%#x count=%d)\n' \
		"$fread_solved_mask" "$fread_solved_count" >&2
	exit 1
fi

# Test 5: Blocking symbolic read() must not hold runtimeMutex() or deadlock symbolic work on another thread
cat >"$WORKDIR/blocking_read_test.c" <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

static int g_pipe[2] = {-1, -1};
static uint8_t g_first = 0;

static void *blocking_reader(void *arg) {
	(void)arg;
	uint8_t second = 0;
	if (read(STDIN_FILENO, &second, 1) != 1)
		return (void *)1;
	if (second == 'W')
		fprintf(stderr, "SECOND_W\n");
	return NULL;
}

static void *symbolic_unblocker(void *arg) {
	(void)arg;
	usleep(50000);
	/* Must acquire runtimeMutex() cleanly while blocking_reader is blocked in read() */
	if (g_first == 'Z')
		fprintf(stderr, "FIRST_Z\n");
	uint8_t b = 'B';
	if (write(g_pipe[1], &b, 1) != 1)
		return (void *)2;
	return NULL;
}

int main(void) {
	if (pipe(g_pipe) != 0)
		return 2;
	if (dup2(g_pipe[0], STDIN_FILENO) < 0)
		return 3;
	uint8_t a = 'A';
	if (write(g_pipe[1], &a, 1) != 1)
		return 4;
	if (read(STDIN_FILENO, &g_first, 1) != 1)
		return 5;

	pthread_t t_reader, t_unblocker;
	if (pthread_create(&t_reader, NULL, blocking_reader, NULL) != 0 ||
	    pthread_create(&t_unblocker, NULL, symbolic_unblocker, NULL) != 0)
		return 6;
	void *r1 = NULL;
	void *r2 = NULL;
	pthread_join(t_reader, &r1);
	pthread_join(t_unblocker, &r2);
	close(g_pipe[1]);
	close(g_pipe[0]);
	if (r1 != NULL || r2 != NULL)
		return 7;
	printf("BLOCKING_READ_NO_DEADLOCK_OK\n");
	return 0;
}
EOF

"$SYMCC_BIN" -O1 -pthread "$WORKDIR/blocking_read_test.c" -o "$WORKDIR/blocking_read.sym"
mkdir -p "$WORKDIR/out_blocking_read"
timeout -k 2 10 env SYMCC_OUTPUT_DIR="$WORKDIR/out_blocking_read" SYMCC_RANDOM_SEED=1 \
	"$WORKDIR/blocking_read.sym" >"$WORKDIR/blocking_read.stdout" 2>"$WORKDIR/blocking_read.stderr"
grep -Fxq "BLOCKING_READ_NO_DEADLOCK_OK" "$WORKDIR/blocking_read.stdout"

saw_z=0
saw_aw=0
for cand in "$WORKDIR/out_blocking_read"/*; do
	[ -f "$cand" ] || continue
	cand_hex="$(od -An -tx1 "$cand" | tr -d ' \n')"
	if [ "$cand_hex" = "5a" ] || [ "$cand_hex" = "5a42" ]; then
		saw_z=1
	fi
	[ "$cand_hex" = "4157" ] && saw_aw=1
done
if [ "$saw_z" -ne 1 ] || [ "$saw_aw" -ne 1 ]; then
	printf 'ASSERT FAIL: blocking read test failed to solve both inputs (saw_z=%d saw_aw=%d)\n' \
		"$saw_z" "$saw_aw" >&2
	cat "$WORKDIR/blocking_read.stderr" >&2
	exit 1
fi

# Test 6: flockfile(stdin) interleaving with fgetc() and fread() must not deadlock (FILE* -> inputIoMutex -> runtimeMutex)
cat >"$WORKDIR/flockfile_test.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

uint8_t target_for_ab(uint8_t b);
static pthread_barrier_t g_eval_bar;
static atomic_int g_stage = 0;

static void sleep_ms(long ms) {
	struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
	nanosleep(&ts, NULL);
}

static int read_one(int use_fread, uint8_t *out) {
	if (use_fread) {
		return fread(out, 1, 1, stdin) == 1;
	}
	int ch = fgetc(stdin);
	if (ch == EOF)
		return 0;
	*out = (uint8_t)ch;
	return 1;
}

static void *flock_holder(void *arg) {
	int use_fread = *(const int *)arg;
	flockfile(stdin);
	atomic_store_explicit(&g_stage, 1, memory_order_release);
	sleep_ms(60);
	uint8_t b = 0;
	int ok = read_one(use_fread, &b);
	funlockfile(stdin);
	if (!ok)
		return (void *)1;
	pthread_barrier_wait(&g_eval_bar);
	uint8_t want = target_for_ab(b);
	if (b == want)
		fprintf(stderr, "FLOCK_HIT_A_%c\n", want);
	return NULL;
}

static void *flock_waiter(void *arg) {
	int use_fread = *(const int *)arg;
	while (atomic_load_explicit(&g_stage, memory_order_acquire) == 0) {
		sleep_ms(1);
	}
	uint8_t b = 0;
	if (!read_one(use_fread, &b))
		return (void *)2;
	pthread_barrier_wait(&g_eval_bar);
	uint8_t want = target_for_ab(b);
	if (b == want)
		fprintf(stderr, "FLOCK_HIT_B_%c\n", want);
	return NULL;
}

int main(int argc, char **argv) {
	int use_fread = (argc > 1) ? atoi(argv[1]) : 0;
	pthread_t t_a, t_b;
	if (pthread_barrier_init(&g_eval_bar, NULL, 2) != 0)
		return 2;
	if (pthread_create(&t_a, NULL, flock_holder, &use_fread) != 0 ||
	    pthread_create(&t_b, NULL, flock_waiter, &use_fread) != 0)
		return 3;
	void *ra = NULL;
	void *rb = NULL;
	pthread_join(t_a, &ra);
	pthread_join(t_b, &rb);
	pthread_barrier_destroy(&g_eval_bar);
	if (ra != NULL || rb != NULL)
		return 4;
	printf("FLOCKFILE_NO_DEADLOCK_OK_%d\n", use_fread);
	return 0;
}
EOF

"$CLANG_BIN" -O1 -pthread "$WORKDIR/flockfile_test.c" "$WORKDIR/uninstrumented_targets.o" -o "$WORKDIR/flockfile.plain"
"$SYMCC_BIN" -O1 -pthread "$WORKDIR/flockfile_test.c" "$WORKDIR/uninstrumented_targets.o" -o "$WORKDIR/flockfile.sym"

for mode in 0 1; do
	timeout -k 2 5 "$WORKDIR/flockfile.plain" "$mode" <"$WORKDIR/ab_seed.bin" >"$WORKDIR/flock_${mode}.plain.out"
	grep -Fxq "FLOCKFILE_NO_DEADLOCK_OK_${mode}" "$WORKDIR/flock_${mode}.plain.out"

	mkdir -p "$WORKDIR/out_flock_${mode}"
	timeout -k 2 10 env SYMCC_OUTPUT_DIR="$WORKDIR/out_flock_${mode}" SYMCC_RANDOM_SEED=1 \
		"$WORKDIR/flockfile.sym" "$mode" <"$WORKDIR/ab_seed.bin" >"$WORKDIR/flock_${mode}.sym.out" 2>"$WORKDIR/flock_${mode}.sym.err"
	grep -Fxq "FLOCKFILE_NO_DEADLOCK_OK_${mode}" "$WORKDIR/flock_${mode}.sym.out"

	flock_xb=0
	flock_ay=0
	for cand in "$WORKDIR/out_flock_${mode}"/*; do
		[ -f "$cand" ] || continue
		[ "$(wc -c <"$cand")" -eq 2 ] || continue
		cand_hex="$(od -An -tx1 "$cand" | tr -d ' \n')"
		if [ "$cand_hex" = "4158" ] || [ "$cand_hex" = "5942" ]; then
			printf 'ASSERT FAIL: flockfile mode=%d offset mismatch candidate=%s\n' "$mode" "$cand_hex" >&2
			cat "$WORKDIR/flock_${mode}.sym.err" >&2
			exit 1
		fi
		[ "$cand_hex" = "5842" ] && flock_xb=1
		[ "$cand_hex" = "4159" ] && flock_ay=1
	done
	if [ "$flock_xb" -ne 1 ] || [ "$flock_ay" -ne 1 ]; then
		printf 'ASSERT FAIL: flockfile mode=%d failed to solve both offsets (xb=%d ay=%d)\n' \
			"$mode" "$flock_xb" "$flock_ay" >&2
		cat "$WORKDIR/flock_${mode}.sym.err" >&2
		exit 1
	fi
done

printf 'PASS: runtime thread-safety, mmap64 offset, concurrent read/fread order, flockfile interleaving, and non-blocking runtimeMutex verified\n'
