#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HELPER_BIN="$ROOT_DIR/build/linux/x86_64/release/symcc_fuzzing_helper"
SYMCC_BIN="$ROOT_DIR/build/linux/x86_64/release/symcc"
AFL_CC_BIN="${AFL_CC_BIN:-/usr/local/bin/afl-clang-fast}"
AFL_FUZZ_BIN="${AFL_FUZZ_BIN:-/usr/local/bin/afl-fuzz}"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-foreign-sync-only.XXXXXX")"

cleanup() {
	if [ -n "${AFL_PID:-}" ]; then kill "$AFL_PID" 2>/dev/null || true; wait "$AFL_PID" 2>/dev/null || true; fi
	if [ -n "${HELPER_PID_LIVE:-}" ]; then kill "$HELPER_PID_LIVE" 2>/dev/null || true; wait "$HELPER_PID_LIVE" 2>/dev/null || true; fi
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

[ -x "$HELPER_BIN" ] || { printf 'ERROR: missing %s\n' "$HELPER_BIN" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

# ---------------------------------------------------------------------------
# 1. Fixture test: --foreign-sync-only vs legacy mode & pre-created skeleton
# ---------------------------------------------------------------------------
write_fixture_tools() {
	local bin_dir="$1"
	mkdir -p "$bin_dir"
	cat >"$bin_dir/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
	cat >"$bin_dir/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
bitmap_out=""
last=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then
		bitmap_out="$2"
		shift 2
		continue
	fi
	last="$1"
	shift
done
idx="$(od -An -t u1 -v "$last" | awk '{for(i=1;i<=NF;i++) s+=$i} END{print (s+0)%64}')"
dd if=/dev/zero of="$bitmap_out" bs=1 count=64 status=none
printf '\x01' | dd of="$bitmap_out" bs=1 seek="$idx" count=1 conv=notrunc status=none
EOF
	cat >"$bin_dir/symcc-target" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'NEW_SOLVED_CANDIDATE\n' >"$SYMCC_OUTPUT_DIR/id:000001"
EOF
	chmod +x "$bin_dir/afl-fuzz" "$bin_dir/afl-showmap" "$bin_dir/symcc-target"
}

run_fixture_mode() {
	local case_dir="$1"
	local mode="$2"
	local bin_dir="$case_dir/bin"
	local queue_dir="$case_dir/afl_out/exp/master/queue"
	write_fixture_tools "$bin_dir"
	mkdir -p "$queue_dir"
	printf 'command_line : %s -i in -o out -- %s @@\n' \
		"$bin_dir/afl-fuzz" "$bin_dir/symcc-target" \
		>"$case_dir/afl_out/exp/master/fuzzer_stats"
	printf 'SEED_A\n' >"$queue_dir/id:000001,orig:seed"

	local -a extra=()
	local expected_symcc_queue="$case_dir/afl_out/exp/exp_symcc/queue"
	if [ "$mode" = "foreign_precreated" ]; then
		expected_symcc_queue="$case_dir/foreign_symcc/queue"
		mkdir -p "$expected_symcc_queue"
		extra=(--foreign-sync-only --symcc-dir "$case_dir/foreign_symcc")
	elif [ "$mode" = "foreign_default" ]; then
		extra=(--foreign-sync-only)
	fi

	timeout -k 1 2 "$HELPER_BIN" \
		-a master -o "$case_dir/afl_out" -n exp -v "${extra[@]}" -- \
		"$bin_dir/symcc-target" @@ >"$case_dir/helper.log" 2>&1 || true

	local symcc_files afl_symcc_files
	symcc_files="$(find "$expected_symcc_queue" -maxdepth 1 -type f ! -name '.*' | wc -l)"
	afl_symcc_files="$(find "$queue_dir" -maxdepth 1 -type f -name '*,symcc' | wc -l)"

	if [ "$mode" = "legacy" ]; then
		[ "$symcc_files" -ge 1 ] && [ "$afl_symcc_files" -ge 1 ] || {
			printf 'ASSERT FAIL: legacy mode expected candidates in both queues (symcc=%s afl=%s)\n' \
				"$symcc_files" "$afl_symcc_files" >&2
			cat "$case_dir/helper.log" >&2
			exit 1
		}
	else
		[ "$symcc_files" -ge 1 ] && [ "$afl_symcc_files" -eq 0 ] || {
			printf 'ASSERT FAIL: %s expected symcc>=1 and master ,symcc==0 (got symcc=%s afl=%s)\n' \
				"$mode" "$symcc_files" "$afl_symcc_files" >&2
			cat "$case_dir/helper.log" >&2
			exit 1
		}
	fi
}

run_fixture_mode "$WORKDIR/fx_legacy" legacy
run_fixture_mode "$WORKDIR/fx_foreign_default" foreign_default
run_fixture_mode "$WORKDIR/fx_foreign_precreated" foreign_precreated

# Verify non-empty / populated symcc_dir still fails closed (resuming unsupported)
if "$HELPER_BIN" -a master -o "$WORKDIR/fx_foreign_precreated/afl_out" -n exp \
	--foreign-sync-only --symcc-dir "$WORKDIR/fx_foreign_precreated/foreign_symcc" -- \
	"$WORKDIR/fx_foreign_precreated/bin/symcc-target" @@ >/dev/null 2>&1
then
	printf 'ASSERT FAIL: populated symcc_dir should fail closed against resume\n' >&2
	exit 1
fi
printf '[PASS] 1. symcc_fuzzing_helper --foreign-sync-only vs legacy mode & resume fail-closed\n'

# ---------------------------------------------------------------------------
# 2. Live AFL++ -M master -F <foreign_queue> + symcc_fuzzing_helper --foreign-sync-only
# ---------------------------------------------------------------------------
if [ -x "$SYMCC_BIN" ] && [ -x "$AFL_CC_BIN" ] && [ -x "$AFL_FUZZ_BIN" ]; then
	LIVE_DIR="$WORKDIR/live"
	mkdir -p "$LIVE_DIR/in" "$LIVE_DIR/afl_out" "$LIVE_DIR/symcc_sync/queue"
	cat >"$LIVE_DIR/magic.c" <<'EOF'
#include <stdint.h>
#include <unistd.h>
volatile int g_sink = 0;
int main(void) {
	uint8_t buf[16] = {0};
	ssize_t n = read(0, buf, sizeof(buf));
	if (n < 8) return 0;
	uint32_t v = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) |
	             ((uint32_t)buf[6] << 8) | (uint32_t)buf[7];
	if (v == 0xCAFEBABEU) {
		g_sink = 42;
	}
	return 0;
}
EOF
	"$AFL_CC_BIN" -O2 "$LIVE_DIR/magic.c" -o "$LIVE_DIR/magic_afl" >/dev/null 2>&1
	"$SYMCC_BIN" -O2 "$LIVE_DIR/magic.c" -o "$LIVE_DIR/magic_sym" >/dev/null 2>&1
	printf 'HEAD0000' >"$LIVE_DIR/in/seed0"

	env AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 \
		AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1 \
		"$AFL_FUZZ_BIN" -M master -F "$LIVE_DIR/symcc_sync/queue" -s 7 \
		-i "$LIVE_DIR/in" -o "$LIVE_DIR/afl_out" -m none -- "$LIVE_DIR/magic_afl" \
		>"$LIVE_DIR/afl.log" 2>&1 &
	AFL_PID=$!

	for _ in $(seq 1 100); do
		[ -f "$LIVE_DIR/afl_out/master/fuzzer_stats" ] && break
		sleep 0.1
	done
	[ -f "$LIVE_DIR/afl_out/master/fuzzer_stats" ] || {
		printf 'ASSERT FAIL: live afl-fuzz did not initialize\n' >&2
		cat "$LIVE_DIR/afl.log" >&2
		exit 1
	}

	env SYMCC_SYMBOLIC_RANGES="4:" \
		"$HELPER_BIN" -o "$LIVE_DIR" -n afl_out -a master -v \
		--foreign-sync-only --symcc-dir "$LIVE_DIR/symcc_sync" \
		-t "$LIVE_DIR/magic_afl" -- "$LIVE_DIR/magic_sym" \
		>"$LIVE_DIR/helper.log" 2>&1 &
	HELPER_PID_LIVE=$!

	# Wait for SymCC to solve 0xCAFEBABE and AFL -F to import it as sync:foreign_0
	IMPORTED=0
	for _ in $(seq 1 150); do
		if find "$LIVE_DIR/afl_out/master/queue" -maxdepth 1 -type f -name '*sync:foreign_0*' | grep -q .; then
			IMPORTED=1
			break
		fi
		sleep 0.2
	done

	kill "$HELPER_PID_LIVE" 2>/dev/null || true
	wait "$HELPER_PID_LIVE" 2>/dev/null || true
	HELPER_PID_LIVE=""
	if [ ! -s "$LIVE_DIR/symcc_sync/metrics.json" ] ||
		[ "$(jq -r '.status' "$LIVE_DIR/symcc_sync/metrics.json")" != "stopped" ] ||
		[ "$(jq -r '.execution_count > 0' "$LIVE_DIR/symcc_sync/metrics.json")" != "true" ] ||
		[ "$(jq -r '.solver_query_count > 0' "$LIVE_DIR/symcc_sync/metrics.json")" != "true" ]; then
		printf 'ASSERT FAIL: helper did not publish complete machine-readable metrics\n' >&2
		cat "$LIVE_DIR/helper.log" >&2 || true
		exit 1
	fi
	kill -INT "$AFL_PID" 2>/dev/null || true
	wait "$AFL_PID" 2>/dev/null || true
	AFL_PID=""

	if [ "$IMPORTED" -ne 1 ]; then
		# Check final sync too
		if find "$LIVE_DIR/afl_out/master/queue" -maxdepth 1 -type f -name '*sync:foreign_0*' | grep -q .; then
			IMPORTED=1
		fi
	fi

	SYMCC_STAGED="$(find "$LIVE_DIR/symcc_sync/queue" -maxdepth 1 -type f ! -name '.*' | wc -l)"
	UNTRACKED_SYMCC="$(find "$LIVE_DIR/afl_out/master/queue" -maxdepth 1 -type f -name '*,symcc' | wc -l)"
	CORPUS_IMPORTED="$(awk -F: '/^corpus_imported/{gsub(/ /,"",$2); print $2}' "$LIVE_DIR/afl_out/master/fuzzer_stats" || echo 0)"

	if [ "$SYMCC_STAGED" -lt 1 ] || [ "$UNTRACKED_SYMCC" -ne 0 ] || [ "$IMPORTED" -ne 1 ] || [ "${CORPUS_IMPORTED:-0}" -lt 1 ]; then
		printf 'ASSERT FAIL: live -F sync check failed (staged=%s untracked=%s imported_file=%s corpus_imported=%s)\n' \
			"$SYMCC_STAGED" "$UNTRACKED_SYMCC" "$IMPORTED" "$CORPUS_IMPORTED" >&2
		ls -la "$LIVE_DIR/symcc_sync/queue" "$LIVE_DIR/afl_out/master/queue" >&2 || true
		tail -n 30 "$LIVE_DIR/helper.log" >&2 || true
		exit 1
	fi
	printf '[PASS] 2. Live AFL++ -M master -F + symcc_fuzzing_helper --foreign-sync-only (staged=%s, corpus_imported=%s, untracked_symcc=0)\n' \
		"$SYMCC_STAGED" "$CORPUS_IMPORTED"
fi

# ---------------------------------------------------------------------------
# 3. Producer script wiring (-F, AFL_SYNC_TIME=1, AFL_FINAL_SYNC=1, 2-core CPU accounting)
# ---------------------------------------------------------------------------
run_producer_accounting_case() {
	local work="$1"
	local enable_symcc="$2"
	local enable_secondary="$3"
	mkdir -p "$work"
	cat >"$work/stub" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
role="symcc"
for a in "$@"; do
	case "$a" in
		-M) role="master"; break ;;
		-S) role="secondary" ;;
	esac
done
argv_json="$(printf '%s\0' "$@" | jq -Rs 'split("\u0000")[:-1]')"
jq -n \
	--argjson argv "$argv_json" \
	--arg sync_time "${AFL_SYNC_TIME-}" \
	--arg final_sync "${AFL_FINAL_SYNC-}" \
	'{argv: $argv, sync_time: $sync_time, final_sync: $final_sync}' >"$WORK_DIR/$role.json"
if [ "$role" = "master" ]; then
	mkdir -p "$WORK_DIR/afl_out/master/queue"
	printf 'seed' >"$WORK_DIR/afl_out/master/queue/id:000000"
	printf 'fixture\n' >"$WORK_DIR/afl_out/master/fuzzer_stats"
fi
# Burn a tiny bit of measurable CPU
i=0; while [ "$i" -lt 2000 ]; do i=$((i + 1)); done
trap 'exit 0' TERM INT
while :; do sleep 0.1; done
SH
	chmod +x "$work/stub"

	env WORK_DIR="$work" BIND9_WORK_DIR="$work" USE_TMUX=0 SHOW_AFL_UI=0 \
		PRODUCER_RANDOM_SEED=98765 FUZZ_PROFILE=poison-stateful \
		ENABLE_SYMCC="$enable_symcc" ENABLE_SECONDARY="$enable_secondary" \
		bash -c '
set -euo pipefail
source "$1/named_experiment/run_named_afl_symcc.sh"
AFL_FUZZ_BIN="$WORK_DIR/stub"
HELPER_BIN="$WORK_DIR/stub"
AFL_TREE="$WORK_DIR/afl"
SYMCC_TREE="$WORK_DIR/symcc"
DST1_MUTATOR_LIBRARY="$WORK_DIR/mutator.so"
prepare_all() {
	mkdir -p "$LOG_DIR" "$PID_DIR" "$STABLE_TRANSCRIPT_CORPUS_DIR"
	printf seed >"$STABLE_TRANSCRIPT_CORPUS_DIR/seed"
}
afl_ld_library_path() { printf "%s" "$WORK_DIR/libs"; }
status_all() { :; }
attach_master_ui() { :; }
wait_for_master_queue() {
	for _ in $(seq 1 100); do
		[ ! -f "$AFL_OUT_DIR/master/fuzzer_stats" ] || return 0
		sleep 0.01
	done
	return 1
}
load_profile
validate_component_switches
start_all
sleep 0.3
stop_all
finish_execution_manifest success 0
' _ "$ROOT_DIR"
}

W_HYB="$WORKDIR/prod_hybrid"
run_producer_accounting_case "$W_HYB" 1 0
jq -e --arg fq "$W_HYB/symcc_sync/queue" '
	.sync_time == "1" and
	.final_sync == "1" and
	(.argv | index("-F") != null) and
	(.argv[(.argv | index("-F")) + 1] == $fq)
' "$W_HYB/master.json" >/dev/null || {
	printf 'ASSERT FAIL: hybrid master missing -F / AFL_SYNC_TIME / AFL_FINAL_SYNC\n' >&2
	cat "$W_HYB/master.json" >&2
	exit 1
}
jq -e --arg sdir "$W_HYB/symcc_sync" '
	(.argv | index("--foreign-sync-only") != null) and
	(.argv | index("--symcc-dir") != null) and
	(.argv[(.argv | index("--symcc-dir")) + 1] == $sdir)
' "$W_HYB/symcc.json" >/dev/null || {
	printf 'ASSERT FAIL: hybrid helper missing --foreign-sync-only / --symcc-dir\n' >&2
	cat "$W_HYB/symcc.json" >&2
	exit 1
}
jq -e '
	.status == "success" and
	(.cpu_accounting.wall_sec | type == "number" and . > 0) and
	(.cpu_accounting.total_measured_cpu_sec | type == "number" and . >= 0) and
	.cpu_accounting.components.afl_master.measured == true and
	.cpu_accounting.components.afl_secondary.measured == false and
	.cpu_accounting.components.symcc_helper.measured == true and
	.variant_switches.ENABLE_DST1_MUTATOR == "1" and
	.variant_switches.ENABLE_SYMCC == "1" and
	.variant_switches.SYMCC_SELECTIVE_MODE == "dst1_response_sections" and
	.variant_switches.SYMCC_SOLVER_TIMEOUT_MS == "500" and
	.variant_switches.HELPER_FOREIGN_SYNC_ONLY == "1"
' "$W_HYB/producer_execution_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: hybrid manifest cpu_accounting/variant_switches invalid\n' >&2
	cat "$W_HYB/producer_execution_manifest.json" >&2
	exit 1
}

W_GREY="$WORKDIR/prod_greybox"
run_producer_accounting_case "$W_GREY" 0 1
jq -e '(.argv | index("-F") == null)' "$W_GREY/master.json" >/dev/null || {
	printf 'ASSERT FAIL: greybox master should not pass -F when ENABLE_SYMCC=0\n' >&2
	cat "$W_GREY/master.json" >&2
	exit 1
}
jq -e '
	.status == "success" and
	(.cpu_accounting.wall_sec | type == "number" and . > 0) and
	(.cpu_accounting.total_measured_cpu_sec | type == "number" and . >= 0) and
	.cpu_accounting.components.afl_master.measured == true and
	.cpu_accounting.components.afl_secondary.measured == true and
	.cpu_accounting.components.symcc_helper.measured == false and
	.variant_switches.ENABLE_SYMCC == "0"
' "$W_GREY/producer_execution_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: greybox manifest cpu_accounting invalid\n' >&2
	cat "$W_GREY/producer_execution_manifest.json" >&2
	exit 1
}
printf '[PASS] 3. Producer 2-core equal-wall CPU accounting and -F wiring verified\n'

printf 'PASS: symcc foreign-sync-only and process-tree CPU accounting suite passed\n'
