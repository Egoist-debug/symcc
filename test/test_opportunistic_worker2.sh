#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"
HELPER_BIN="$RELEASE_DIR/symcc_fuzzing_helper"

[ -x "$HELPER_BIN" ] || { printf 'ERROR: missing %s\n' "$HELPER_BIN" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

mkdir -p "$RELEASE_DIR"
TMP_ROOT="$(mktemp -d "$RELEASE_DIR/opp-worker2-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

BIN_DIR="$TMP_ROOT/bin"
SEED_DIR="$TMP_ROOT/seeds"
mkdir -p "$BIN_DIR" "$SEED_DIR"
printf 'SEED0' >"$SEED_DIR/seed0"

cat >"$BIN_DIR/target_afl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$BIN_DIR/target_symcc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cat >/dev/null
# Burn 150ms so we can verify companion is paused during SymCC run
sleep 0.15
printf '[STAT] SMT: { "solving_time": 12000, "total_time": 150000 }\n' >&2
EOF
cat >"$BIN_DIR/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-h" ]; then exit 0; fi
out=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi
	shift
done
if [ -d "$out" ]; then exit 0; fi
printf '00000001:1\n' >"$out"
EOF

COMP_TICK_LOG="$TMP_ROOT/companion_ticks.log"
cat >"$BIN_DIR/afl-fuzz" <<EOF
#!/usr/bin/env bash
set -euo pipefail
output=""
instance=""
wall_sec=5
while [ "\$#" -gt 0 ]; do
	case "\$1" in
		-o) output="\$2"; shift 2 ;;
		-M|-S) instance="\$2"; shift 2 ;;
		-V) wall_sec="\$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
mkdir -p "\$output/\$instance/queue"
printf 'SEED0' >"\$output/\$instance/queue/id:000000,orig:seed0"
cat >"\$output/\$instance/fuzzer_stats" <<STATS
command_line : $BIN_DIR/afl-fuzz -i $SEED_DIR -o \$output -- $BIN_DIR/target_afl
execs_done : 25
corpus_imported : 0
STATS
if [ "\$instance" = "master" ]; then
	# Let SymCC finish seed0 and sit idle >2s so companion resumes, then drop a fresh seed at t=3.5s
	sleep 3.5
	printf 'FRESH_SEED_1' >"\$output/\$instance/queue/id:000001,src:000000,op:havoc,+cov"
	sleep 2.0
else
	trap 'exit 0' TERM INT
	while true; do
		printf 'tick\n' >>"$COMP_TICK_LOG"
		sleep 0.1
	done
fi
EOF
chmod +x "$BIN_DIR/target_afl" "$BIN_DIR/target_symcc" "$BIN_DIR/afl-showmap" "$BIN_DIR/afl-fuzz"

relative_tmp="${TMP_ROOT#"$ROOT_DIR"/}"
relative_seed="${SEED_DIR#"$ROOT_DIR"/}"
LOCK_FILE="$TMP_ROOT/benchmarks.lock.json"
jq -n \
	--arg seed_dir "$relative_seed" \
	--arg afl "$relative_tmp/bin/target_afl" \
	--arg symcc "$relative_tmp/bin/target_symcc" \
	'{
		targets: {
			"libpcap": {
				commit_sha: "test-commit",
				seed_dir: $seed_dir,
				selective_config: {symcc_symbolic_ranges:"40:"},
				build_recipes: {
					afl: {binary_relpath:$afl, ld_library_paths_rel:[]},
					cmplog: {binary_relpath:$afl, ld_library_paths_rel:[]},
					symcc: {binary_relpath:$symcc, ld_library_paths_rel:[]}
				}
			}
		}
	}' >"$LOCK_FILE"

experiment_load_allowed_cpus "$$"
CPU_SET="$(experiment_cpu_pair 0)"
RUN_DIR="$TMP_ROOT/run"

OPPORTUNISTIC_IDLE_RESUME_MS=500 \
LOCK_FILE="$LOCK_FILE" \
HELPER_BIN="$HELPER_BIN" \
AFL_FUZZ_BIN="$BIN_DIR/afl-fuzz" \
AFL_SHOWMAP_BIN="$BIN_DIR/afl-showmap" \
timeout -k 5 30 bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target libpcap \
	--arm selective_symcc_afl \
	--opportunistic-worker2 \
	--wall-sec 6 \
	--repeat-index 1 \
	--seed 1337 \
	--cpu-set "$CPU_SET" \
	--output-dir "$RUN_DIR"

[ -s "$COMP_TICK_LOG" ] || {
	printf 'ASSERT FAIL: companion AFL secondary never ran during SymCC idle\n' >&2
	cat "$RUN_DIR/helper.log" >&2
	exit 1
}

grep -q 'resumed companion AFL worker' "$RUN_DIR/helper.log" || {
	printf 'ASSERT FAIL: missing idle resume log in helper.log\n' >&2
	cat "$RUN_DIR/helper.log" >&2
	exit 1
}
grep -q 'paused companion AFL worker' "$RUN_DIR/helper.log" || {
	printf 'ASSERT FAIL: missing immediate pause on new seed in helper.log\n' >&2
	cat "$RUN_DIR/helper.log" >&2
	exit 1
}

jq -e '
	.status == "ok" and
	.opportunistic_worker2 == true and
	.helper_metrics.status == "stopped" and
	.helper_metrics.opportunistic_afl_active_ms > 500 and
	.helper_metrics.opportunistic_resume_count >= 1 and
	.helper_metrics.opportunistic_pause_count >= 1
' "$RUN_DIR/run_result.json" >/dev/null || {
	printf 'ASSERT FAIL: opportunistic Worker-2 metrics invalid\n' >&2
	cat "$RUN_DIR/run_result.json" >&2
	exit 1
}

printf 'PASS: opportunistic Worker-2 idle resume, new-seed preemption, and deadlock-free shutdown verified\n'
