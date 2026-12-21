#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
CVE_LOCK_FILE="${CVE_LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/cve_defects.lock.json}"
AFL_FUZZ_BIN="${AFL_FUZZ_BIN:-$(command -v afl-fuzz || echo /usr/local/bin/afl-fuzz)}"
HELPER_BIN="${HELPER_BIN:-$RELEASE_DIR/symcc_fuzzing_helper}"
MUTATOR_LIB="${MUTATOR_LIB:-$RELEASE_DIR/libafl_dst1_mutator.so}"

VERIFY_ONLY=0
SUMMARIZE_ONLY=0
REUSE_COMPLETED=0
PARALLEL_SLOTS=1
DEFECT_IDS_CSV=""
WALL_SEC=3600
REPEATS=5
SOLVER_TIMEOUT_MS=500
POLL_INTERVAL_SEC=2
OUT_DIR="$ROOT_DIR/experiments/results/cve_ttt"
CPU_SET=""

usage() {
	cat <<'EOF'
Usage: scripts/run_cve_ttt_benchmark.sh [options]
  --lock-file <path>         Path to cve_defects.lock.json (default: experiments/benchmarks/cve_defects.lock.json)
  --defects <csv>            Comma-separated defect IDs (default: all in lockfile)
  --verify-only              Validate 40-char commit SHA, seed SHA-256, PoC trigger, and clean initial seeds (fail-closed)
  --summarize-only           Summarize existing runs under --output-dir into cve_ttt_summary.{json,tsv}
  --wall-sec <sec>           Equal-wall budget per repeat (default: 3600)
  --repeats <N>              Independent repeats per (defect, arm) (default: 5)
  --parallel-slots <K>       Concurrent 2-core slots (default: 1; requires >= 2*K CPUs)
  --reuse-completed          Skip (defect, arm, repeat) with existing ttt_result.json matching wall_sec
  --solver-timeout-ms <MS>   SymCC per-query solver timeout ms (default: 500)
  --cpu-set <CPU,CPU>        Two CPU IDs for 2-core equal-wall execution (single-slot mode)
  --output-dir <dir>         Output directory (default: experiments/results/cve_ttt)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--lock-file) CVE_LOCK_FILE="$2"; shift 2 ;;
		--defects) DEFECT_IDS_CSV="$2"; shift 2 ;;
		--verify-only) VERIFY_ONLY=1; shift ;;
		--summarize-only) SUMMARIZE_ONLY=1; shift ;;
		--wall-sec) WALL_SEC="$2"; shift 2 ;;
		--repeats) REPEATS="$2"; shift 2 ;;
		--parallel-slots) PARALLEL_SLOTS="$2"; shift 2 ;;
		--reuse-completed) REUSE_COMPLETED=1; shift ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--cpu-set) CPU_SET="$2"; shift 2 ;;
		--output-dir) OUT_DIR="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[cve-ttt] %s\n' "$*"; }
die() { printf '[cve-ttt][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

resolve_path() {
	local p="$1"
	if [[ "$p" = /* ]]; then
		printf '%s' "$p"
	else
		printf '%s' "$ROOT_DIR/$p"
	fi
}

check_trigger_oracle() {
	local oracle_bin="$1" oracle_ld="$2" predicate_type="$3" predicate_regex="$4" input_file="$5" reuse_err_file="${6:-}"
	local err_file rc=0 cleanup_err=0
	if [ -n "$reuse_err_file" ]; then
		err_file="$reuse_err_file"
		: >"$err_file"
	else
		err_file="$(mktemp)"
		cleanup_err=1
	fi
	if [ -n "$oracle_ld" ]; then
		timeout -k 2 15 env LD_LIBRARY_PATH="$oracle_ld" "$oracle_bin" <"$input_file" >/dev/null 2>"$err_file" || rc=$?
	else
		timeout -k 2 15 "$oracle_bin" <"$input_file" >/dev/null 2>"$err_file" || rc=$?
	fi
	local triggered=0
	case "$predicate_type" in
		crash_signal)
			if [ "$rc" -ge 128 ]; then
				if [ -z "$predicate_regex" ] || grep -qE "$predicate_regex" "$err_file"; then
					triggered=1
				fi
			fi
			;;
		sanitizer_or_crash)
			if [ "$rc" -ne 0 ]; then
				if [ -z "$predicate_regex" ] || grep -qE "$predicate_regex" "$err_file"; then
					triggered=1
				fi
			fi
			;;
		stderr_regex)
			if [ -n "$predicate_regex" ] && grep -qE "$predicate_regex" "$err_file"; then
				triggered=1
			fi
			;;
		exit_nonzero)
			[ "$rc" -ne 0 ] && triggered=1
			;;
		*)
			[ "$cleanup_err" -eq 1 ] && rm -f "$err_file"
			die "unsupported trigger_predicate.type: $predicate_type"
			;;
	esac
	[ "$cleanup_err" -eq 1 ] && rm -f "$err_file"
	[ "$triggered" -eq 1 ]
}

summarize_ttt_results() {
	local results_root="$1"
	local runs_ndjson="$results_root/ttt_runs.ndjson"
	: >"$runs_ndjson"
	while IFS= read -r rf; do
		[ -s "$rf" ] || continue
		jq -c . "$rf" >>"$runs_ndjson"
	done < <(find "$results_root/runs" -type f -name 'ttt_result.json' 2>/dev/null | LC_ALL=C sort)

	local summary_json="$results_root/cve_ttt_summary.json"
	local summary_tsv="$results_root/cve_ttt_summary.tsv"

	jq -n \
		--arg schema_version "cve-ttt-summary/v1" \
		--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		--slurpfile runs "$runs_ndjson" \
		'
		def format_censored($val; $limit):
			if $val == null then (">" + ($limit | tostring))
			else (($val * 1000 | round) / 1000)
			end;
		def censored_median($arr; $limit):
			($arr | length) as $n |
			if $n == 0 then null
			else
				($arr | sort_by(if . == null then ($limit + 1000000000) else . end)) as $s |
				if ($n % 2) == 1 then
					format_censored($s[(($n - 1) / 2)]; $limit)
				else
					($s[($n / 2) - 1]) as $a |
					($s[($n / 2)]) as $b |
					if ($a == null) or ($b == null) then (">" + ($limit | tostring))
					else (((($a + $b) / 2.0) * 1000 | round) / 1000)
					end
				end
			end;
		($runs | group_by([.defect_id, .arm]) | map(
			(.[0].defect_id) as $did |
			(.[0].arm) as $arm |
			(.[0].wall_budget_sec) as $T |
			(length) as $n |
			([.[] | select(.triggered == true)]) as $hits |
			($hits | length) as $hcnt |
			([.[] | if .triggered == true then .ttt_sec else null end]) as $times |
			{
				defect_id: $did,
				arm: $arm,
				wall_budget_sec: $T,
				total_repeats: $n,
				triggered_count: $hcnt,
				trigger_rate: (if $n > 0 then ((($hcnt / $n) * 10000 | round) / 10000) else 0 end),
				median_ttt_sec: censored_median($times; $T),
				min_ttt_sec: (if $hcnt > 0 then ([($hits[].ttt_sec)] | min) else (">" + ($T | tostring)) end),
				triggering_input_sha256s: [$hits[] | .triggering_input_sha256]
			}
		)) as $groups |
		{
			schema_version: $schema_version,
			generated_utc: $generated_utc,
			groups: $groups,
			runs: $runs
		}' >"$summary_json"

	{
		printf 'defect_id\tarm\twall_budget_sec\ttriggered_count\ttotal_repeats\ttrigger_rate\tmedian_ttt_sec\tmin_ttt_sec\ttriggering_input_sha256s\n'
		jq -r '.groups[] | [.defect_id, .arm, .wall_budget_sec, .triggered_count, .total_repeats, .trigger_rate, (.median_ttt_sec | tostring), (.min_ttt_sec | tostring), ((.triggering_input_sha256s // []) | if length == 0 then "_" else join(",") end)] | @tsv' "$summary_json"
	} >"$summary_tsv"

	log "Wrote CVE TTT summaries: $summary_json and $summary_tsv"
}

if [ "$SUMMARIZE_ONLY" -eq 1 ]; then
	mkdir -p "$OUT_DIR"
	summarize_ttt_results "$OUT_DIR"
	exit 0
fi

[ -f "$CVE_LOCK_FILE" ] || die "missing CVE defect lockfile: $CVE_LOCK_FILE"
jq empty "$CVE_LOCK_FILE" || die "invalid JSON in $CVE_LOCK_FILE"

if [ -n "$DEFECT_IDS_CSV" ]; then
	IFS=',' read -r -a DEFECT_IDS <<<"$DEFECT_IDS_CSV"
else
	mapfile -t DEFECT_IDS < <(jq -r '.defects | keys[]' "$CVE_LOCK_FILE")
fi
[ "${#DEFECT_IDS[@]}" -gt 0 ] || die "no defect entries found in $CVE_LOCK_FILE"

verify_defect_entry() {
	local did="$1"
	local commit_sha seed_rel expected_seed_sha poc_rel expected_poc_sha
	local oracle_rel oracle_ld_csv pred_type pred_regex

	commit_sha="$(jq -er --arg d "$did" '.defects[$d].commit_sha' "$CVE_LOCK_FILE")"
	[[ "$commit_sha" =~ ^[0-9a-fA-F]{40}$ ]] || die "[$did] commit_sha must be a full 40-char hex SHA (got: $commit_sha)"

	seed_rel="$(jq -er --arg d "$did" '.defects[$d].seed_dir' "$CVE_LOCK_FILE")"
	expected_seed_sha="$(jq -er --arg d "$did" '.defects[$d].seed_corpus_sha256' "$CVE_LOCK_FILE")"
	poc_rel="$(jq -er --arg d "$did" '.defects[$d].poc_path' "$CVE_LOCK_FILE")"
	expected_poc_sha="$(jq -er --arg d "$did" '.defects[$d].poc_sha256' "$CVE_LOCK_FILE")"
	oracle_rel="$(jq -er --arg d "$did" '.defects[$d].oracle_binary_relpath' "$CVE_LOCK_FILE")"
	oracle_ld_csv="$(jq -r --arg d "$did" '(.defects[$d].oracle_ld_library_paths_rel // []) | join(":")' "$CVE_LOCK_FILE")"
	pred_type="$(jq -er --arg d "$did" '.defects[$d].trigger_predicate.type' "$CVE_LOCK_FILE")"
	pred_regex="$(jq -r --arg d "$did" '.defects[$d].trigger_predicate.regex // ""' "$CVE_LOCK_FILE")"

	local seed_dir poc_path oracle_bin oracle_ld=""
	seed_dir="$(resolve_path "$seed_rel")"
	poc_path="$(resolve_path "$poc_rel")"
	oracle_bin="$(resolve_path "$oracle_rel")"

	[ -d "$seed_dir" ] || die "[$did] missing seed_dir: $seed_dir"
	[ -f "$poc_path" ] || die "[$did] missing poc_path: $poc_path"
	[ -x "$oracle_bin" ] || die "[$did] missing executable oracle binary: $oracle_bin"

	local got_seed_sha got_poc_sha
	got_seed_sha="$(cd "$seed_dir" && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')"
	[ "$got_seed_sha" = "$expected_seed_sha" ] || die "[$did] seed_corpus_sha256 mismatch: got $got_seed_sha, expected $expected_seed_sha"
	got_poc_sha="$(sha256sum "$poc_path" | awk '{print $1}')"
	[ "$got_poc_sha" = "$expected_poc_sha" ] || die "[$did] poc_sha256 mismatch: got $got_poc_sha, expected $expected_poc_sha"

	if [ -n "$oracle_ld_csv" ]; then
		local IFS_SAVE="$IFS" p
		IFS=':'
		for p in $oracle_ld_csv; do
			[ -n "$p" ] || continue
			oracle_ld="${oracle_ld:+$oracle_ld:}$(resolve_path "$p")"
		done
		IFS="$IFS_SAVE"
	fi

	# 1) Known PoC MUST trigger the predicate
	if ! check_trigger_oracle "$oracle_bin" "$oracle_ld" "$pred_type" "$pred_regex" "$poc_path"; then
		die "[$did] known PoC failed to trigger oracle predicate ($pred_type): $poc_path"
	fi

	# 2) Every initial seed MUST stay clean (not trigger)
	local sf
	for sf in "$seed_dir"/*; do
		[ -f "$sf" ] || continue
		if check_trigger_oracle "$oracle_bin" "$oracle_ld" "$pred_type" "$pred_regex" "$sf"; then
			die "[$did] initial seed unexpectedly triggered oracle predicate: $sf"
		fi
	done

	log "[$did] VERIFIED: 40-char commit=$commit_sha, seed_sha=$got_seed_sha, PoC triggers cleanly, all initial seeds clean"
}

for did in "${DEFECT_IDS[@]}"; do
	verify_defect_entry "$did"
done

if [ "$VERIFY_ONLY" -eq 1 ]; then
	log "ALL ${#DEFECT_IDS[@]} DEFECT(S) VERIFIED SUCCESSFULLY (--verify-only)"
	exit 0
fi

experiment_load_allowed_cpus "$$" || die "cannot read CPU affinity"
[[ "$PARALLEL_SLOTS" =~ ^[1-9][0-9]*$ ]] || die "--parallel-slots must be a positive integer"
CPU_PAIR_COUNT=$((${#EXPERIMENT_ALLOWED_CPUS[@]} / 2))
[ "$PARALLEL_SLOTS" -le "$CPU_PAIR_COUNT" ] || die "requested $PARALLEL_SLOTS two-CPU slots, only $CPU_PAIR_COUNT available"
if [ -z "$CPU_SET" ]; then
	CPU_SET="$(experiment_cpu_pair 0)" || die "fewer than 2 CPUs available"
fi
mkdir -p "$OUT_DIR/runs"

run_single_ttt() {
	local did="$1" arm="$2" rep="$3" run_cpu_set="${4:-$CPU_SET}"
	local run_dir="$OUT_DIR/runs/${did}/${arm}/r${rep}"
	if [ "$REUSE_COMPLETED" -eq 1 ] && [ -s "$run_dir/ttt_result.json" ] && \
	   jq -e --argjson w "$WALL_SEC" '.wall_budget_sec == $w' "$run_dir/ttt_result.json" >/dev/null 2>&1; then
		log "[$did][$arm][r$rep] reusing completed ttt_result.json"
		return 0
	fi
	rm -rf "$run_dir"
	mkdir -p "$run_dir/afl_out" "$run_dir/symcc_sync/queue"

	local afl_bin cmplog_bin symcc_bin oracle_bin seed_dir pred_type pred_regex sel_mode sel_ranges
	afl_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.afl' "$CVE_LOCK_FILE")")"
	cmplog_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.cmplog' "$CVE_LOCK_FILE")")"
	symcc_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.symcc' "$CVE_LOCK_FILE")")"
	oracle_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].oracle_binary_relpath' "$CVE_LOCK_FILE")")"
	seed_dir="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].seed_dir' "$CVE_LOCK_FILE")")"
	pred_type="$(jq -er --arg d "$did" '.defects[$d].trigger_predicate.type' "$CVE_LOCK_FILE")"
	pred_regex="$(jq -r --arg d "$did" '.defects[$d].trigger_predicate.regex // ""' "$CVE_LOCK_FILE")"
	sel_mode="$(jq -r --arg d "$did" '.defects[$d].selective_config.symcc_selective_mode // "all"' "$CVE_LOCK_FILE")"
	sel_ranges="$(jq -r --arg d "$did" '.defects[$d].selective_config.symcc_symbolic_ranges // ""' "$CVE_LOCK_FILE")"

	local rseed=$((1337 + rep * 101))
	local is_hybrid=0
	local -a mut_env=() cmplog_args=() foreign_args=() sync_env=() helper_env=(SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS" SYMCC_RANDOM_SEED="$rseed")
	case "$arm" in
		afl_pp) ;;
		afl_cmplog) cmplog_args=(-c "$cmplog_bin") ;;
		afl_dst1_mutator) mut_env=(AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR_LIB" DST1_POST_PROCESS_MODE=passthrough) ;;
		full_symcc_afl)
			is_hybrid=1
			foreign_args=(-F "$run_dir/symcc_sync/queue")
			sync_env=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
			helper_env+=(SYMCC_SELECTIVE_MODE=all)
			;;
		selective_symcc_afl)
			is_hybrid=1
			foreign_args=(-F "$run_dir/symcc_sync/queue")
			sync_env=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
			[ -n "$sel_mode" ] && helper_env+=(SYMCC_SELECTIVE_MODE="$sel_mode")
			[ -n "$sel_ranges" ] && helper_env+=(SYMCC_SYMBOLIC_RANGES="$sel_ranges")
			;;
		selective_symcc_afl_mutator)
			is_hybrid=1
			mut_env=(AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR_LIB" DST1_POST_PROCESS_MODE=passthrough)
			foreign_args=(-F "$run_dir/symcc_sync/queue")
			sync_env=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
			[ -n "$sel_mode" ] && helper_env+=(SYMCC_SELECTIVE_MODE="$sel_mode")
			[ -n "$sel_ranges" ] && helper_env+=(SYMCC_SYMBOLIC_RANGES="$sel_ranges")
			;;
		*) die "unsupported TTT arm: $arm" ;;
	esac

	local start_ts m_pid="" w2_pid=""
	start_ts="$(date +%s)"

	(
		exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
			AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
			"${mut_env[@]}" "${sync_env[@]}" \
			taskset -c "$run_cpu_set" "$AFL_FUZZ_BIN" -M master "${cmplog_args[@]}" "${foreign_args[@]}" \
			-V "$WALL_SEC" -s "$rseed" -i "$seed_dir" -o "$run_dir/afl_out" -m none -t 2000 -- "$afl_bin" \
			>"$run_dir/master.log" 2>&1
	) &
	m_pid=$!

	local w=0
	while [ ! -f "$run_dir/afl_out/master/fuzzer_stats" ] && [ "$w" -lt 40 ]; do
		kill -0 "$m_pid" 2>/dev/null || break
		sleep 0.5
		w=$((w + 1))
	done

	if [ "$is_hybrid" -eq 1 ]; then
		(
			exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE -u DST1_POST_PROCESS_MODE \
				"${helper_env[@]}" \
				taskset -c "$run_cpu_set" "$HELPER_BIN" -o "$run_dir" -n "afl_out" -a master -v \
				--foreign-sync-only --symcc-dir "$run_dir/symcc_sync" \
				--fast-afl-bitmap --batch-filter-outputs --edge-only-filter --expand-symcc-queue -- "$symcc_bin" \
				>"$run_dir/helper.log" 2>&1
		) &
		w2_pid=$!
	else
		(
			exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
				AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
				"${mut_env[@]}" \
				taskset -c "$run_cpu_set" "$AFL_FUZZ_BIN" -S secondary \
				-V "$WALL_SEC" -s $((rseed + 1)) -i "$seed_dir" -o "$run_dir/afl_out" -m none -t 2000 -- "$afl_bin" \
				>"$run_dir/secondary.log" 2>&1
		) &
		w2_pid=$!
	fi

	local triggered=0 ttt_sec="null" hit_path="" hit_sha=""
	local oracle_err="$run_dir/.oracle_err"
	local -A seen_map=()
	: >"$oracle_err"

	while true; do
		local now elapsed
		now="$(date +%s)"
		elapsed=$((now - start_ts))

		local cand
		for cand in "$run_dir"/afl_out/*/crashes/id:* "$run_dir"/afl_out/*/queue/id:* "$run_dir"/symcc_sync/queue/*; do
			[ -f "$cand" ] || continue
			[[ -n "${seen_map[$cand]+x}" ]] && continue
			seen_map["$cand"]=1
			if check_trigger_oracle "$oracle_bin" "" "$pred_type" "$pred_regex" "$cand" "$oracle_err"; then
				triggered=1
				ttt_sec="$elapsed"
				hit_path="$run_dir/triggering_poc"
				cp -f "$cand" "$hit_path"
				hit_sha="$(sha256sum "$hit_path" | awk '{print $1}')"
				break
			fi
		done

		if [ "$triggered" -eq 1 ] || [ "$elapsed" -ge "$WALL_SEC" ] || ! kill -0 "$m_pid" 2>/dev/null; then
			break
		fi
		sleep "$POLL_INTERVAL_SEC"
	done
	rm -f "$oracle_err"

	kill -TERM "$m_pid" "$w2_pid" 2>/dev/null || true
	sleep 1
	kill -KILL "$m_pid" "$w2_pid" 2>/dev/null || true
	wait "$m_pid" "$w2_pid" 2>/dev/null || true

	jq -n \
		--arg defect_id "$did" \
		--arg arm "$arm" \
		--argjson repeat_index "$rep" \
		--argjson random_seed "$rseed" \
		--argjson wall_budget_sec "$WALL_SEC" \
		--argjson triggered "$([ "$triggered" -eq 1 ] && echo true || echo false)" \
		--argjson ttt_sec "$ttt_sec" \
		--arg triggering_input_path "$hit_path" \
		--arg triggering_input_sha256 "$hit_sha" \
		'{
			defect_id: $defect_id,
			arm: $arm,
			repeat_index: $repeat_index,
			random_seed: $random_seed,
			wall_budget_sec: $wall_budget_sec,
			triggered: $triggered,
			ttt_sec: $ttt_sec,
			triggering_input_path: (if $triggered then $triggering_input_path else null end),
			triggering_input_sha256: (if $triggered then $triggering_input_sha256 else null end)
		}' >"$run_dir/ttt_result.json"

	log "[$did][$arm][r$rep] triggered=$triggered ttt_sec=$ttt_sec sha256=${hit_sha:-none}"
}

ACTIVE_PIDS=()
reap_ttt_slots() {
	local slot pid
	for ((slot = 0; slot < PARALLEL_SLOTS; slot++)); do
		pid="${ACTIVE_PIDS[$slot]:-}"
		[ -n "$pid" ] || continue
		if ! kill -0 "$pid" 2>/dev/null; then
			wait "$pid"
			unset 'ACTIVE_PIDS[slot]'
		fi
	done
}

wait_for_ttt_slot() {
	local slot
	while true; do
		reap_ttt_slots
		for ((slot = 0; slot < PARALLEL_SLOTS; slot++)); do
			if [ -z "${ACTIVE_PIDS[$slot]:-}" ]; then
				TTT_SLOT="$slot"
				if [ "$PARALLEL_SLOTS" -eq 1 ] && [ -n "$CPU_SET" ]; then
					TTT_CPU_SET="$CPU_SET"
				else
					TTT_CPU_SET="$(experiment_cpu_pair "$slot")"
				fi
				return 0
			fi
		done
		sleep 0.5
	done
}

for did in "${DEFECT_IDS[@]}"; do
	is_dns="$(jq -r --arg d "$did" '.defects[$d].is_dns_target // false' "$CVE_LOCK_FILE")"
	arms=(afl_pp afl_cmplog full_symcc_afl selective_symcc_afl)
	if [ "$is_dns" = "true" ]; then
		arms=(afl_pp afl_cmplog afl_dst1_mutator full_symcc_afl selective_symcc_afl selective_symcc_afl_mutator)
	fi
	for arm in "${arms[@]}"; do
		for rep in $(seq 1 "$REPEATS"); do
			if [ "$PARALLEL_SLOTS" -eq 1 ]; then
				run_single_ttt "$did" "$arm" "$rep" "$CPU_SET"
			else
				wait_for_ttt_slot
				run_single_ttt "$did" "$arm" "$rep" "$TTT_CPU_SET" &
				ACTIVE_PIDS[$TTT_SLOT]=$!
			fi
		done
	done
done

for ((slot = 0; slot < PARALLEL_SLOTS; slot++)); do
	pid="${ACTIVE_PIDS[$slot]:-}"
	[ -z "$pid" ] || wait "$pid"
done

summarize_ttt_results "$OUT_DIR"
