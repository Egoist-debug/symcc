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
sleep "$wall_sec"
EOF
chmod +x "$BIN_DIR/afl-fuzz"

cat >"$BIN_DIR/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
output=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-o) output="$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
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
	cat >"$symcc_dir/metrics.json" <<JSON
{"schema_version":1,"status":"$status","execution_count":1,"solver_time_us":123456,"solver_time_observations":1,"solver_query_count":4,"solver_outcome_status":"not_emitted_by_qsym_backend"}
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

LOCK_FILE="$LOCK_FILE" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm afl_pp \
	--wall-sec 6 \
	--repeat-index 1 \
	--sample-interval-sec 1 \
	--seed 1337 \
	--cpu-set "$CPU_SET" \
	--output-dir "$OUTPUT_DIR"

jq -e --arg cpu_set "$CPU_SET" '
	.status == "ok" and
	.cpu_breakdown.cpu_set == $cpu_set and
	.metrics.sampling_cpu_sec > 0 and
	.metrics.evaluation_cpu_sec > 0 and
	.metrics.total_measured_cpu_sec ==
		(.metrics.worker_cpu_sec + .metrics.sampling_cpu_sec + .metrics.evaluation_cpu_sec)
' "$OUTPUT_DIR/run_result.json" >/dev/null

grep -q '^elapsed_sec.*sampling_cpu_sec$' "$OUTPUT_DIR/timeseries.tsv"
grep -q $'\t[0-9][0-9]*\.[0-9][0-9][0-9]$' "$OUTPUT_DIR/timeseries.tsv"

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
