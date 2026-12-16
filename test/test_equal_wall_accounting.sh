#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT_DIR/build/linux/x86_64/release"
TMP_ROOT="$(mktemp -d "$ROOT_DIR/build/linux/x86_64/release/equal-wall-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

BIN_DIR="$TMP_ROOT/bin"
SEED_DIR="$TMP_ROOT/seeds"
mkdir -p "$BIN_DIR" "$SEED_DIR"
printf 'seed\n' >"$SEED_DIR/seed"
for binary in afl cmplog symcc target; do
	printf '#!/usr/bin/env bash\nexit 0\n' >"$BIN_DIR/$binary"
	chmod +x "$BIN_DIR/$binary"
done

cat >"$BIN_DIR/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
output=""
instance=""
wall_sec=1
while [ "$#" -gt 0 ]; do
	case "$1" in
		-o) output="$2"; shift 2 ;;
		-M|-S) instance="$2"; shift 2 ;;
		-V) wall_sec="$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
mkdir -p "$output/$instance/queue"
printf 'input\n' >"$output/$instance/queue/id_000000"
cat >"$output/$instance/fuzzer_stats" <<'STATS'
execs_done : 12
corpus_imported : 0
STATS
if [ -n "${AFL_ACTIVE_MARKER:-}" ] && [ "$instance" = "master" ]; then
	touch "$AFL_ACTIVE_MARKER"
fi
child_pid=""
if [ "${SPAWN_PERSISTENT_CHILD:-0}" = "1" ] && [ "$instance" = "master" ]; then
	# Simulate an AFL++ persistent child that burns CPU and is killed without parent wait()
	awk 'BEGIN { s=0; for (i=0; i<35000000; ++i) s += i; while (1) { s++ } }' >/dev/null 2>&1 &
	child_pid=$!
fi
if [ "${MOCK_GROWING_CORPUS:-0}" = "1" ] && [ "$instance" = "master" ]; then
	sleep 2
	printf 'input2\n' >"$output/$instance/queue/id_000001"
	remaining=$((wall_sec - 2))
	[ "$remaining" -gt 0 ] && sleep "$remaining"
else
	sleep "$wall_sec"
fi
if [ -n "$child_pid" ]; then
	kill -KILL "$child_pid" 2>/dev/null || true
fi
if [ -n "${AFL_ACTIVE_MARKER:-}" ] && [ "$instance" = "master" ]; then
	rm -f "$AFL_ACTIVE_MARKER"
fi
EOF
chmod +x "$BIN_DIR/afl-fuzz"

cat >"$BIN_DIR/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
input_dir=""
output=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-i) input_dir="$2"; shift 2 ;;
		-o) output="$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
if [ -n "${AFL_ACTIVE_MARKER:-}" ] && [ -f "$AFL_ACTIVE_MARKER" ] && [ -n "${SHOWMAP_DURING_RUN_FLAG:-}" ]; then
	touch "$SHOWMAP_DURING_RUN_FLAG"
fi
if [ -d "$output" ]; then
	if [ "${MOCK_SHOWMAP_PERFILE:-0}" = "1" ] && [ -d "$input_dir" ]; then
		for f in "$input_dir"/*; do
			[ -f "$f" ] || continue
			base="$(basename "$f")"
			if [[ "$base" == *id_000001* ]]; then
				printf '00000001:1\n00000003:1\n' >"$output/$base"
			else
				printf '00000001:1\n00000002:1\n' >"$output/$base"
			fi
		done
		awk 'BEGIN { total=0; for (i=0; i<1500000; ++i) total += i }' >/dev/null
	fi
	exit 0
fi
printf '00000001:1\n00000002:1\n' >"$output"
awk 'BEGIN { total=0; for (i=0; i<2000000; ++i) total += i }' >/dev/null
EOF
chmod +x "$BIN_DIR/afl-showmap"

cat >"$BIN_DIR/helper" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
symcc_dir=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "--symcc-dir" ]; then
		symcc_dir="$2"
		shift 2
	else
		printf '%s\n' "$1" >>"$HELPER_ARGS_LOG"
		shift
	fi
done
mkdir -p "$symcc_dir"
write_metrics() {
	local status="$1"
	local intr="${MOCK_INTERRUPTED_EXECS:-0}"
	local intr_ms="${MOCK_INTERRUPTED_MS:-0}"
	cat >"$symcc_dir/metrics.json" <<JSON
{"schema_version":1,"status":"$status","execution_count":2,"successful_executions":1,"failed_executions":0,"interrupted_executions":$intr,"interrupted_time_ms":$intr_ms,"solver_time_us":123456,"solver_time_observations":1,"solver_query_count":4,"solver_outcome_status":"not_emitted_by_qsym_backend"}
JSON
}
trap 'write_metrics stopped; exit 0' TERM INT
write_metrics running
while true; do
	sleep 0.1
done
EOF
chmod +x "$BIN_DIR/helper"

relative_tmp="${TMP_ROOT#"$ROOT_DIR"/}"
relative_seed="${SEED_DIR#"$ROOT_DIR"/}"
LOCK_FILE="$TMP_ROOT/benchmarks.lock.json"
jq -n \
	--arg seed_dir "$relative_seed" \
	--arg afl "$relative_tmp/bin/afl" \
	--arg cmplog "$relative_tmp/bin/cmplog" \
	--arg symcc "$relative_tmp/bin/symcc" \
	'{
		targets: {
			"libpcap": {
				commit_sha: "test-commit",
				seed_dir: $seed_dir,
				selective_config: {symcc_symbolic_ranges:"40:"},
				build_recipes: {
					afl: {binary_relpath:$afl, ld_library_paths_rel:[]},
					cmplog: {binary_relpath:$cmplog, ld_library_paths_rel:[]},
					symcc: {binary_relpath:$symcc, ld_library_paths_rel:[]}
				}
			}
		}
	}' >"$LOCK_FILE"

source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
experiment_load_allowed_cpus "$$"
CPU_SET="$(experiment_cpu_pair 0)"
OUTPUT_DIR="$TMP_ROOT/run"

ACTIVE_MARKER="$TMP_ROOT/afl_active"
SHOWMAP_FLAG="$TMP_ROOT/showmap_during_run"
SPAWN_PERSISTENT_CHILD=1 \
AFL_ACTIVE_MARKER="$ACTIVE_MARKER" \
SHOWMAP_DURING_RUN_FLAG="$SHOWMAP_FLAG" \
LOCK_FILE="$LOCK_FILE" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm afl_pp \
	--wall-sec 4 \
	--repeat-index 1 \
	--sample-interval-sec 1 \
	--seed 1337 \
	--cpu-set "$CPU_SET" \
	--output-dir "$OUTPUT_DIR"

[ ! -f "$SHOWMAP_FLAG" ] || {
	printf 'ASSERT FAIL: offline timeseries mode invoked afl-showmap during active fuzzing window\n' >&2
	exit 1
}

jq -e --arg cpu_set "$CPU_SET" '
	.status == "ok" and
	.timeseries_mode == "offline" and
	.cpu_breakdown.cpu_set == $cpu_set and
	(.cpu_breakdown.accounting_method == "cgroup_v2" or .cpu_breakdown.accounting_method == "proc_tree_rusage") and
	.cpu_breakdown.worker1_cpu_sec > 0.1 and
	.metrics.sampling_cpu_sec > 0 and
	.metrics.evaluation_cpu_sec > 0 and
	((.metrics.total_measured_cpu_sec - (.metrics.worker_cpu_sec + .metrics.sampling_cpu_sec + .metrics.evaluation_cpu_sec)) | fabs) < 0.002
' "$OUTPUT_DIR/run_result.json" >/dev/null

grep -q '^elapsed_sec.*sampling_cpu_sec$' "$OUTPUT_DIR/timeseries.tsv"
grep -q $'\t[0-9][0-9]*\.[0-9][0-9][0-9]$' "$OUTPUT_DIR/timeseries.tsv"

# Verify proc_tree_rusage fallback backend captures persistent child CPU AND fast per-file offline replay works
PROC_DIR="$TMP_ROOT/run_proc_perfile"
rm -f "$SHOWMAP_FLAG"
EXPERIMENT_CPU_BACKEND_OVERRIDE=proc_tree_rusage \
SPAWN_PERSISTENT_CHILD=1 \
MOCK_GROWING_CORPUS=1 \
MOCK_SHOWMAP_PERFILE=1 \
AFL_ACTIVE_MARKER="$ACTIVE_MARKER" \
SHOWMAP_DURING_RUN_FLAG="$SHOWMAP_FLAG" \
LOCK_FILE="$LOCK_FILE" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm afl_pp \
	--wall-sec 4 \
	--repeat-index 1 \
	--sample-interval-sec 1 \
	--seed 1337 \
	--cpu-set "$CPU_SET" \
	--output-dir "$PROC_DIR"
[ ! -f "$SHOWMAP_FLAG" ] || {
	printf 'ASSERT FAIL: per-file offline replay invoked afl-showmap during active fuzzing window\n' >&2
	exit 1
}
jq -e '
	.cpu_breakdown.accounting_method == "proc_tree_rusage" and
	.cpu_breakdown.worker1_cpu_sec > 0.1 and
	.metrics.sampling_cpu_sec > 0 and
	((.metrics.total_measured_cpu_sec - (.metrics.worker_cpu_sec + .metrics.sampling_cpu_sec + .metrics.evaluation_cpu_sec)) | fabs) < 0.002
' "$PROC_DIR/run_result.json" >/dev/null
awk -F'\t' 'NR > 1 { if ($2 == 2) saw2=1; if ($2 == 3) saw3=1 } END { exit !(saw2 && saw3) }' "$PROC_DIR/timeseries.tsv" || {
	printf 'ASSERT FAIL: per-file offline prefix-union did not recover growing edges (2 -> 3)\n' >&2
	cat "$PROC_DIR/timeseries.tsv" >&2
	exit 1
}

# Verify explicit --timeseries-mode online still runs afl-showmap during fuzzing window
ONLINE_DIR="$TMP_ROOT/run_online"
rm -f "$SHOWMAP_FLAG"
AFL_ACTIVE_MARKER="$ACTIVE_MARKER" \
SHOWMAP_DURING_RUN_FLAG="$SHOWMAP_FLAG" \
LOCK_FILE="$LOCK_FILE" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm afl_pp \
	--wall-sec 4 \
	--repeat-index 1 \
	--sample-interval-sec 1 \
	--timeseries-mode online \
	--seed 1337 \
	--cpu-set "$CPU_SET" \
	--output-dir "$ONLINE_DIR"
[ -f "$SHOWMAP_FLAG" ] || {
	printf 'ASSERT FAIL: online timeseries mode did not run afl-showmap during fuzzing window\n' >&2
	exit 1
}
jq -e '.timeseries_mode == "online" and .metrics.sampling_cpu_sec > 0' "$ONLINE_DIR/run_result.json" >/dev/null

# Verify tail-interrupted helper preserves completed solver_time_sec with explicit status
INTR_DIR="$TMP_ROOT/tail_interrupted"
MOCK_INTERRUPTED_EXECS=1 \
MOCK_INTERRUPTED_MS=450 \
HELPER_ARGS_LOG="$INTR_DIR/helper_args.log" \
HELPER_BIN="$BIN_DIR/helper" \
LOCK_FILE="$LOCK_FILE" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm selective_symcc_afl \
	--wall-sec 1 \
	--repeat-index 1 \
	--seed 1438 \
	--cpu-set "$CPU_SET" \
	--output-dir "$INTR_DIR"
jq -e '
	.metric_status.solver_time == "completed_only_tail_interrupted" and
	.metrics.solver_time_sec == 0.123456 and
	.metrics.interrupted_executions == 1 and
	.metrics.interrupted_wall_sec == 0.45
' "$INTR_DIR/run_result.json" >/dev/null

for arm_profile in \
	"full_symcc_afl optimized 1" \
	"full_symcc_afl_legacy legacy 0" \
	"selective_symcc_afl optimized 1" \
	"selective_symcc_afl_legacy legacy 0"; do
	read -r arm profile switch_value <<<"$arm_profile"
	run_dir="$TMP_ROOT/${arm}"
	HELPER_ARGS_LOG="$run_dir/helper_args.log" \
	HELPER_BIN="$BIN_DIR/helper" \
	LOCK_FILE="$LOCK_FILE" \
	AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
	AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
	bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
		--target libpcap \
		--arm "$arm" \
		--producer-profile "$profile" \
		--wall-sec 1 \
		--repeat-index 1 \
		--seed 1438 \
		--cpu-set "$CPU_SET" \
		--output-dir "$run_dir"
	jq -e --arg profile "$profile" --argjson switch "$switch_value" '
		.producer_profile == $profile and
		.metric_status.solver_time == "complete" and
		.metrics.solver_time_sec == 0.123456 and
		.metrics.solver_query_count == 4 and
		.metric_status.solver_outcomes == "not_emitted_by_qsym_backend" and
		([.producer_switches[]] | all(. == $switch))
	' "$run_dir/run_result.json" >/dev/null
	if [ "$switch_value" = "1" ]; then
		grep -qx -- '--fast-afl-bitmap' "$run_dir/helper_args.log"
		grep -qx -- '--batch-filter-outputs' "$run_dir/helper_args.log"
		grep -qx -- '--edge-only-filter' "$run_dir/helper_args.log"
		grep -qx -- '--expand-symcc-queue' "$run_dir/helper_args.log"
	else
		! grep -Eq '^--(fast-afl-bitmap|batch-filter-outputs|edge-only-filter|expand-symcc-queue)$' \
			"$run_dir/helper_args.log"
	fi
done

printf 'PASS: equal-wall workers and showmap scoring use recorded CPU affinity and accounting\n'
