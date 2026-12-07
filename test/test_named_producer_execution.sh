#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-execution.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

make_component_stub() {
	local stub="$1"
	cat >"$stub" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

role="symcc"
for a in "$@"; do
	case "$a" in
		-M) role="master"; break ;;
		-S) role="secondary" ;;
	esac
done

work="$WORK_DIR"
argv_json="$(printf '%s\0' "$@" | jq -Rs 'split("\u0000")[:-1]')"
jq -n \
	--argjson argv "$argv_json" \
	--argjson pid "$$" \
	--arg mut "${AFL_CUSTOM_MUTATOR_LIBRARY-}" --arg mut_set "${AFL_CUSTOM_MUTATOR_LIBRARY+set}" \
	--arg monly "${AFL_CUSTOM_MUTATOR_ONLY-}" --arg monly_set "${AFL_CUSTOM_MUTATOR_ONLY+set}" \
	--arg sseed "${SYMCC_RANDOM_SEED-}" --arg sseed_set "${SYMCC_RANDOM_SEED+set}" \
	--arg f1 "${SYMCC_HIGH_VALUE_MANIFEST-}" --arg f1s "${SYMCC_HIGH_VALUE_MANIFEST+set}" \
	--arg f2 "${SYMCC_SEMANTIC_FRONTIER_MANIFEST-}" --arg f2s "${SYMCC_SEMANTIC_FRONTIER_MANIFEST+set}" \
	--arg f3 "${SYMCC_FRONTIER_RELOAD_SEC-}" --arg f3s "${SYMCC_FRONTIER_RELOAD_SEC+set}" \
	--arg f4 "${SYMCC_FRONTIER_RETRY_LIMIT-}" --arg f4s "${SYMCC_FRONTIER_RETRY_LIMIT+set}" \
	'{
	  argv: $argv,
	  pid: $pid,
	  mutator: (if $mut_set == "set" then $mut else null end),
	  mutator_only: (if $monly_set == "set" then $monly else null end),
	  symcc_random_seed: (if $sseed_set == "set" then $sseed else null end),
	  feedback: {
	    SYMCC_HIGH_VALUE_MANIFEST: (if $f1s == "set" then $f1 else null end),
	    SYMCC_SEMANTIC_FRONTIER_MANIFEST: (if $f2s == "set" then $f2 else null end),
	    SYMCC_FRONTIER_RELOAD_SEC: (if $f3s == "set" then $f3 else null end),
	    SYMCC_FRONTIER_RETRY_LIMIT: (if $f4s == "set" then $f4 else null end)
	  }
	}' >"$work/$role.json"

if [ "$role" = "master" ]; then
	qdir="$work/afl_out/master/queue"
	mkdir -p "$qdir"
	printf 'DST1-fixture' >"$qdir/id:000000"
	printf '{"run": 1}\n' >"$qdir/id:000000.meta.json"
	if [ "${FAIL_COMPONENT:-}" != "master-no-stats" ]; then
		printf 'fixture\n' >"$work/afl_out/master/fuzzer_stats"
	fi
fi

trap 'exit 0' TERM INT
while :; do
	sleep 1
done
SH
	chmod +x "$stub"
}

run_driver() {
	bash -c '
set -euo pipefail
source "$1/named_experiment/run_named_afl_symcc.sh"
AFL_FUZZ_BIN="$WORK_DIR/component"
HELPER_BIN="$WORK_DIR/component"
AFL_TREE="$WORK_DIR/afl"
SYMCC_TREE="$WORK_DIR/symcc"
DST1_MUTATOR_LIBRARY="$WORK_DIR/dst1-mutator.so"
prepare_all() {
	mkdir -p "$LOG_DIR" "$PID_DIR" "$STABLE_TRANSCRIPT_CORPUS_DIR"
	printf seed >"$STABLE_TRANSCRIPT_CORPUS_DIR/seed"
}
afl_ld_library_path() { printf "%s" "$WORK_DIR/libs"; }
status_all() { :; }
attach_master_ui() { :; }
stop_all() {
	local file pid
	for file in "$HELPER_PID" "$SECONDARY_PID" "$MASTER_PID"; do
		if [ -f "$file" ]; then
			pid="$(cat "$file")"
			kill "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
			rm -f "$file"
		fi
	done
}
trap stop_all EXIT
trap '\''handle_execution_error "$?"'\'' ERR
if [ -n "${FAIL_COMPONENT:-}" ]; then
	eval "$(declare -f launch_in_background | sed "1s/launch_in_background/launch_component/")"
	launch_in_background() {
		if [ "$2" = "$PID_DIR/$FAIL_COMPONENT" ]; then
			return 23
		fi
		launch_component "$@"
	}
fi
tmux_enabled() { [ "$USE_TMUX" = 1 ]; }
tmux_session_alive() { return 1; }
launch_in_tmux() {
	local session="$1" logfile="$2" pidfile
	shift 2
	case "$session" in
		"$MASTER_SESSION") pidfile="$MASTER_PID" ;;
		"$SECONDARY_SESSION") pidfile="$SECONDARY_PID" ;;
		"$HELPER_SESSION") pidfile="$HELPER_PID" ;;
	esac
	launch_in_background "$logfile" "$pidfile" bash -c "exec $(quote_cmd "$@")"
}
wait_for_master_queue() {
	local i
	for i in $(seq 1 200); do
		[ ! -f "$AFL_OUT_DIR/master/fuzzer_stats" ] || return 0
		sleep 0.01
	done
	return 1
}
load_profile
validate_component_switches
start_all
for role in master secondary symcc; do
	[ "$role" != secondary ] || [ "$ENABLE_SECONDARY" = 1 ] || continue
	[ "$role" != symcc ] || [ "$ENABLE_SYMCC" = 1 ] || continue
	for i in $(seq 1 200); do
		[ ! -f "$WORK_DIR/$role.json" ] || break
		sleep 0.01
	done
	[ -f "$WORK_DIR/$role.json" ]
done
write_execution_manifest running ""
cp "$EXECUTION_MANIFEST_FILE" "$WORK_DIR/running.json"
printf '\''{"run": 2}\n'\'' >"$AFL_OUT_DIR/master/queue/id:000000.meta.json"
write_execution_manifest running ""
cp "$EXECUTION_MANIFEST_FILE" "$WORK_DIR/metadata-change.json"
stop_all
finish_execution_manifest success 0
' _ "$ROOT_DIR"
}

assert_manifest_audit_contract() {
	local manifest="$1" expected_mode="$2"
	jq -e --arg em "$expected_mode" '
	  .execution_mode == "independent_producer_generation" and
	  .status == "success" and
	  (.finished_at | type == "string" and length > 0) and
	  (.producer_run_id | type == "string" and length > 0) and
	  (.random_seed | type == "number") and
	  .queue_snapshot.algorithm == "sha256-relative-path-size-content-v2" and
	  .queue_snapshot.file_count == 1 and
	  .queue_snapshot.size_bytes == 12 and
	  (.queue_snapshot.sha256 | type == "string" and length == 64) and
	  (.components.afl_master | type == "object") and
	  (.components.afl_secondary | type == "object") and
	  (.components.symcc | type == "object")
	' "$manifest" >/dev/null || {
		printf 'ASSERT FAIL: manifest contract invalid (%s): %s\n' "$expected_mode" "$manifest" >&2
		cat "$manifest" >&2
		exit 1
	}
}

RUN_IDS=""
QUEUE_HASHES=""
FULL_CMDS=""
FULL_FEEDBACK=""

cases=(
	"full:0:1:1:1:1:"
	"afl-only:0:0:0:1:0:"
	"no-mutator:0:1:1:0:1:"
	"tmux-full:1:1:1:1:1:"
	"no-cache-delta:0:1:1:1:1:"
	"no-triage:0:1:1:1:1:"
	"wide-seed:0:1:1:1:1:"
	"zero-seed:0:1:1:1:1:"
	"leading-zero-seed:0:1:1:1:1:"
	"failed-master:0:1:1:1:1:afl_master.pid"
	"failed-helper:1:1:1:1:1:helper.pid"
	"master-not-ready:1:0:1:1:1:master-no-stats"
)

for spec in "${cases[@]}"; do
	IFS=':' read -r name tmux symcc secondary mutator only failure <<<"$spec"
	work="$WORKDIR/$name quoted path"
	mkdir -p "$work"
	stub="$work/component"
	make_component_stub "$stub"

	producer_seed="4294967295"
	case "$name" in
		wide-seed) producer_seed="4294967296" ;;
		zero-seed) producer_seed="0" ;;
		leading-zero-seed) producer_seed="0007" ;;
	esac
	cache_delta=1; [ "$name" = "no-cache-delta" ] && cache_delta=0
	triage=1; [ "$name" = "no-triage" ] && triage=0

	set +e
	stderr_out="$work/driver.stderr"
	(
		export \
			WORK_DIR="$work" \
			BIND9_WORK_DIR="$work" \
			PRODUCER_RANDOM_SEED="$producer_seed" \
			USE_TMUX="$tmux" \
			SYMCC_RANDOM_SEED=19 \
			SYMCC_HIGH_VALUE_MANIFEST="$work/high_value_samples.txt" \
			SYMCC_SEMANTIC_FRONTIER_MANIFEST="$work/semantic_frontier_manifest.json" \
			PRODUCER_REPEAT_INDEX=1 \
			PRODUCER_VARIANT_NAME="" \
			VARIANT_NAME="" \
			ENABLE_SYMCC="$symcc" \
			ENABLE_SECONDARY="$secondary" \
			ENABLE_DST1_MUTATOR="$mutator" \
			DST1_MUTATOR_ONLY="$only" \
			ENABLE_CACHE_DELTA="$cache_delta" \
			ENABLE_TRIAGE="$triage" \
			SHOW_AFL_UI=0 \
			RESET_OUTPUT=1 \
			FUZZ_PROFILE=poison-stateful \
			FAIL_COMPONENT="$failure" \
			AFL_CUSTOM_MUTATOR_LIBRARY="/must-not-leak.so" \
			AFL_CUSTOM_MUTATOR_ONLY=1
		run_driver
	) >"$work/driver.stdout" 2>"$stderr_out"
	rc=$?
	set -e

	if [ -n "$failure" ]; then
		expected_rc=23
		[ "$failure" = "master-no-stats" ] && expected_rc=1
		[ "$rc" -eq "$expected_rc" ] || {
			printf 'ASSERT FAIL: %s rc=%s != %s\n' "$name" "$rc" "$expected_rc" >&2
			cat "$stderr_out" >&2
			exit 1
		}
		master_started=true
		[ "$failure" = "afl_master.pid" ] && master_started=false
		jq -e --argjson erc "$expected_rc" --argjson ms "$master_started" '
		  .status == "failed" and
		  .exit_code == $erc and
		  .components.symcc.started == false and
		  .components.afl_master.started == $ms
		' "$work/producer_execution_manifest.json" >/dev/null || {
			printf 'ASSERT FAIL: %s failed manifest invalid\n' "$name" >&2
			cat "$work/producer_execution_manifest.json" >&2
			exit 1
		}
		printf 'PASS: %s\n' "$name"
		continue
	fi

	[ "$rc" -eq 0 ] || {
		printf 'ASSERT FAIL: %s failed rc=%s\n' "$name" "$rc" >&2
		cat "$stderr_out" >&2
		exit 1
	}
	if [ "$name" = "no-cache-delta" ] || [ "$name" = "no-triage" ]; then
		grep -Fq '不是生成消融' "$stderr_out" || {
			printf 'ASSERT FAIL: %s stderr missing 不是生成消融\n' "$name" >&2
			cat "$stderr_out" >&2
			exit 1
		}
	fi

	expected_solver_seed="4294967295"
	case "$name" in
		wide-seed|zero-seed) expected_solver_seed="0" ;;
		leading-zero-seed) expected_solver_seed="7" ;;
	esac

	for role_spec in "master:afl_master:1" "secondary:afl_secondary:$secondary" "symcc:symcc:$symcc"; do
		IFS=':' read -r role key enabled_flag <<<"$role_spec"
		enabled_json=false; [ "$enabled_flag" = 1 ] && enabled_json=true
		jq -e --arg k "$key" --argjson en "$enabled_json" '
		  .components[$k].enabled == $en and .components[$k].started == $en
		' "$work/running.json" >/dev/null || {
			printf 'ASSERT FAIL: %s %s enabled/started mismatch\n' "$name" "$key" >&2
			exit 1
		}
		rec="$work/$role.json"
		if [ "$enabled_flag" = 0 ]; then
			[ ! -e "$rec" ]
			jq -e --arg k "$key" '.components[$k].pid == null and .components[$k].command_summary == null' "$work/running.json" >/dev/null
			continue
		fi
		[ -f "$rec" ]
		jq -e --slurpfile r "$rec" --arg k "$key" '.components[$k].pid == $r[0].pid' "$work/running.json" >/dev/null || {
			printf 'ASSERT FAIL: %s %s pid mismatch\n' "$name" "$key" >&2
			exit 1
		}
		if [ "$role" != "symcc" ]; then
			exp_mut_json="null"
			exp_only_json="null"
			if [ "$mutator" = 1 ]; then
				exp_mut_json="$(jq -Rn --arg v "$work/dst1-mutator.so" '$v')"
				if [ "$only" = 1 ]; then
					exp_only_json='"1"'
				fi
			fi
			jq -e --arg s "$producer_seed" --argjson em "$exp_mut_json" --argjson eo "$exp_only_json" '
			  ([.argv[] | .] | indices("-s") | length > 0) and
			  (.argv[([.argv[] | .] | index("-s")) + 1] == $s) and
			  .mutator == $em and
			  .mutator_only == $eo
			' "$rec" >/dev/null || {
				printf 'ASSERT FAIL: %s %s record invalid\n' "$name" "$role" >&2
				cat "$rec" >&2
				exit 1
			}
		else
			jq -e --arg es "$expected_solver_seed" '.symcc_random_seed == $es' "$rec" >/dev/null || {
				printf 'ASSERT FAIL: %s symcc seed mismatch\n' "$name" >&2
				cat "$rec" >&2
				exit 1
			}
		fi

		cmd_summary="$(jq -r --arg k "$key" '.components[$k].command_summary' "$work/running.json")"
		eval "cmd_arr=($cmd_summary)"
		stub_idx=-1
		for i in "${!cmd_arr[@]}"; do
			if [ "${cmd_arr[$i]}" = "$stub" ]; then
				stub_idx=$i
				break
			fi
		done
		[ "$stub_idx" -ge 0 ] || {
			printf 'ASSERT FAIL: %s %s command_summary missing stub: %s\n' "$name" "$role" "$cmd_summary" >&2
			exit 1
		}
		tail_json="$(printf '%s\0' "${cmd_arr[@]:$((stub_idx + 1))}" | jq -Rs 'split("\u0000")[:-1]')"
		jq -e --argjson tj "$tail_json" '.argv == $tj' "$rec" >/dev/null || {
			printf 'ASSERT FAIL: %s %s command tail mismatch\n' "$name" "$role" >&2
			exit 1
		}
	done

	expected_seed_num="$((10#$producer_seed))"
	run_id="$(jq -r '.producer_run_id' "$work/running.json")"
	if printf '%s\n' "$RUN_IDS" | grep -Fxq -- "$run_id"; then
		printf 'ASSERT FAIL: duplicate producer_run_id %s\n' "$run_id" >&2
		exit 1
	fi
	RUN_IDS="$RUN_IDS"$'\n'"$run_id"

	"$DNSLABCTL_BIN" producer-manifest --check-running --manifest "$work/running.json" >/dev/null
	jq -e --argjson rs "$expected_seed_num" '
	  .execution_mode == "independent_producer_generation" and
	  .random_seed == $rs and
	  .queue_snapshot.algorithm == "sha256-relative-path-size-content-v2" and
	  .queue_snapshot.file_count == 1 and
	  .queue_snapshot.size_bytes == 12
	' "$work/running.json" >/dev/null
	qhash="$(jq -r '.queue_snapshot.sha256' "$work/running.json")"
	QUEUE_HASHES="$QUEUE_HASHES"$'\n'"$qhash"

	jq -e --slurpfile run "$work/running.json" '.queue_snapshot == $run[0].queue_snapshot' "$work/metadata-change.json" >/dev/null
	jq -e --slurpfile run "$work/running.json" '
	  .status == "success" and
	  (.finished_at | type == "string" and length > 0) and
	  .producer_run_id == $run[0].producer_run_id and
	  .components.afl_master.command_summary == $run[0].components.afl_master.command_summary and
	  .components.afl_master.exit_status == null and
	  .components.afl_secondary.command_summary == $run[0].components.afl_secondary.command_summary and
	  .components.afl_secondary.exit_status == null and
	  .components.symcc.command_summary == $run[0].components.symcc.command_summary and
	  .components.symcc.exit_status == null
	' "$work/producer_execution_manifest.json" >/dev/null

	assert_manifest_audit_contract "$work/producer_execution_manifest.json" "independent_producer_generation"

	work_q="$(printf '%q' "$work")"
	norm_cmds="$(jq -c --arg w "$work" --arg wq "$work_q" '.components | with_entries(.value |= (.command_summary // "" | split($wq) | join("<work>") | split($w) | join("<work>")))' "$work/running.json")"
	norm_fb=""
	if [ "$symcc" = 1 ]; then
		norm_fb="$(jq -c --arg w "$work" --arg wq "$work_q" '.feedback | with_entries(.value |= (if . == null then null else (split($wq) | join("<work>") | split($w) | join("<work>")) end))' "$work/symcc.json")"
	fi
	if [ "$name" = "full" ]; then
		FULL_CMDS="$norm_cmds"
		FULL_FEEDBACK="$norm_fb"
	elif [ "$name" = "no-cache-delta" ] || [ "$name" = "no-triage" ]; then
		[ "$norm_cmds" = "$FULL_CMDS" ] || {
			printf 'ASSERT FAIL: %s commands != full\n%s\n!=\n%s\n' "$name" "$norm_cmds" "$FULL_CMDS" >&2
			exit 1
		}
		[ "$norm_fb" = "$FULL_FEEDBACK" ] || {
			printf 'ASSERT FAIL: %s feedback != full\n' "$name" >&2
			exit 1
		}
	fi

	# stop 可以在另一个 shell 运行；其默认开关/seed 不能改写原执行事实。
	cp "$work/running.json" "$work/producer_execution_manifest.json"
	cp "$work/producer_execution_manifest.json" "$work/final.expected.json"
	inverted_symcc=1; [ "$symcc" = 1 ] && inverted_symcc=0
	env \
		WORK_DIR="$work" \
		BIND9_WORK_DIR="$work" \
		PRODUCER_RANDOM_SEED=17 \
		ENABLE_SYMCC="$inverted_symcc" \
		ENABLE_SECONDARY=0 \
		ENABLE_DST1_MUTATOR="$mutator" \
		DST1_MUTATOR_ONLY="$only" \
		FUZZ_PROFILE=poison-stateful \
		bash -c 'source "$1/named_experiment/run_named_afl_symcc.sh"; load_profile; finish_execution_manifest success 0' _ "$ROOT_DIR"

	jq -e --slurpfile run "$work/running.json" --slurpfile fin "$work/final.expected.json" '
	  .random_seed == $run[0].random_seed and
	  .components == $fin[0].components
	' "$work/producer_execution_manifest.json" >/dev/null || {
		printf 'ASSERT FAIL: %s stop rewrote manifest fields\n' "$name" >&2
		exit 1
	}

	legacy_json="$(jq -c 'del(.execution_mode) | .queue_snapshot.algorithm = "sha256-relative-path-size-content-v1"' "$work/running.json")"
	printf '%s' "$legacy_json" >"$work/producer_execution_manifest.json"
	env \
		WORK_DIR="$work" \
		BIND9_WORK_DIR="$work" \
		PRODUCER_RANDOM_SEED="$producer_seed" \
		ENABLE_SYMCC="$symcc" \
		ENABLE_SECONDARY="$secondary" \
		ENABLE_DST1_MUTATOR="$mutator" \
		DST1_MUTATOR_ONLY="$only" \
		FUZZ_PROFILE=poison-stateful \
		bash -c 'source "$1/named_experiment/run_named_afl_symcc.sh"; load_profile; finish_execution_manifest success 0' _ "$ROOT_DIR"
	[ "$(cat "$work/producer_execution_manifest.json")" = "$legacy_json" ] || {
		printf 'ASSERT FAIL: %s legacy manifest modified\n' "$name" >&2
		exit 1
	}
	printf 'PASS: %s\n' "$name"
done

unique_run_ids="$(printf '%s\n' "$RUN_IDS" | sed '/^$/d' | sort -u | wc -l)"
unique_hashes="$(printf '%s\n' "$QUEUE_HASHES" | sed '/^$/d' | sort -u | wc -l)"
[ "$unique_run_ids" -eq 9 ] && [ "$unique_hashes" -eq 1 ] || {
	printf 'ASSERT FAIL: run_ids=%s queue_hashes=%s\n' "$unique_run_ids" "$unique_hashes" >&2
	exit 1
}
printf 'PASS: 等价生成配置的命令/反馈参数；writer -> dnslabctl（仅替身合同联调）\n'

shutdown_work="$WORKDIR/shutdown"
env WORK_DIR="$shutdown_work" BIND9_WORK_DIR="$shutdown_work" USE_TMUX=0 ENABLE_SYMCC=0 bash -c '
	set -euo pipefail
	source "$1/named_experiment/run_named_afl_symcc.sh"
	AFL_TREE="$WORK_DIR/afl"
	SYMCC_TREE="$WORK_DIR/symcc"
	mkdir -p "$PID_DIR"
	sleep 60 &
	old_helper=$!
	trap "kill \"$old_helper\" 2>/dev/null || true; wait \"$old_helper\" 2>/dev/null || true" EXIT
	echo "$old_helper" >"$HELPER_PID"
	stop_all
	if kill -0 "$old_helper" 2>/dev/null; then
		printf "ASSERT FAIL: ENABLE_SYMCC=0 遗留上一轮 helper\n" >&2
		exit 1
	fi
' _ "$ROOT_DIR"
printf 'PASS: disabled-symcc-stops-old-helper\n'
