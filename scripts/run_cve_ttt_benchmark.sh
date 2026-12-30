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
ARMS_CSV=""
WALL_SEC=3600
REPEATS=5
SOLVER_TIMEOUT_MS=500
MAX_TOTAL_SOLVER_TIME_MS="${SYMCC_MAX_TOTAL_SOLVER_TIME_MS:-4000}"
SYMCC_RUN_TIMEOUT_SEC_VAL="${SYMCC_RUN_TIMEOUT_SEC:-20}"
OPPORTUNISTIC_WORKER2="${OPPORTUNISTIC_WORKER2:-0}"
OPPORTUNISTIC_IDLE_RESUME_MS="${OPPORTUNISTIC_IDLE_RESUME_MS:-2000}"
OPPORTUNISTIC_MIN_ACTIVE_MS="${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}"
MAX_SYMCC_INPUT_BYTES="${MAX_SYMCC_INPUT_BYTES:-0}"
POLL_INTERVAL_SEC=2
OUT_DIR="$ROOT_DIR/experiments/results/cve_ttt"
CPU_SET=""
TRACE_LINEAGE_RUN_DIR=""
TRACE_LINEAGE_FILE=""

usage() {
	cat <<'EOF'
Usage: scripts/run_cve_ttt_benchmark.sh [options]
  --lock-file <path>              Path to cve_defects.lock.json (default: experiments/benchmarks/cve_defects.lock.json)
  --defects <csv>                 Comma-separated defect IDs (default: all in lockfile)
  --arms <csv>                    Optional comma-separated arm filter (default: all arms for defect input_format)
  --verify-only                   Validate 40-char commit SHA, seed SHA-256, PoC trigger, and clean initial seeds (fail-closed)
  --summarize-only                Summarize existing runs under --output-dir into cve_ttt_summary.{json,tsv}
  --trace-lineage <run_dir> <file>
                                  Trace AFL/SymCC queue ancestry for one triggering file and print JSON
  --wall-sec <sec>                Equal-wall budget per repeat (default: 3600)
  --repeats <N>                   Independent repeats per (defect, arm) (default: 5)
  --parallel-slots <K>            Concurrent 2-core slots (default: 1; requires >= 2*K CPUs)
  --reuse-completed               Skip (defect, arm, repeat) with existing ttt_result.json matching wall_sec
  --solver-timeout-ms <MS>        SymCC per-query solver timeout ms (default: 500)
  --max-total-solver-time-ms <MS> Per-seed cumulative SymCC solver budget ms (default: 4000)
  --symcc-run-timeout-sec <S>     Per-seed SymCC process wall timeout sec (default: 20)
  --opportunistic-worker2         Share Worker 2 with SIGSTOP/SIGCONT companion AFL secondary during SymCC idle
  --opportunistic-min-active-ms <MS>
                                  Minimum companion AFL active burst ms before pausing (default: 0)
  --max-symcc-input-bytes <N>     Optional SymCC helper input-size cap in bytes (default: 0 = unlimited)
  --cpu-set <CPU,CPU>             Two CPU IDs for 2-core equal-wall execution (single-slot mode)
  --output-dir <dir>              Output directory (default: experiments/results/cve_ttt)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--lock-file) CVE_LOCK_FILE="$2"; shift 2 ;;
		--defects) DEFECT_IDS_CSV="$2"; shift 2 ;;
		--arms) ARMS_CSV="$2"; shift 2 ;;
		--verify-only) VERIFY_ONLY=1; shift ;;
		--summarize-only) SUMMARIZE_ONLY=1; shift ;;
		--trace-lineage) TRACE_LINEAGE_RUN_DIR="$2"; TRACE_LINEAGE_FILE="$3"; shift 3 ;;
		--wall-sec) WALL_SEC="$2"; shift 2 ;;
		--repeats) REPEATS="$2"; shift 2 ;;
		--parallel-slots) PARALLEL_SLOTS="$2"; shift 2 ;;
		--reuse-completed) REUSE_COMPLETED=1; shift ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--max-total-solver-time-ms) MAX_TOTAL_SOLVER_TIME_MS="$2"; shift 2 ;;
		--symcc-run-timeout-sec) SYMCC_RUN_TIMEOUT_SEC_VAL="$2"; shift 2 ;;
		--opportunistic-worker2) OPPORTUNISTIC_WORKER2=1; shift ;;
		--opportunistic-idle-resume-ms) OPPORTUNISTIC_IDLE_RESUME_MS="$2"; shift 2 ;;
		--opportunistic-min-active-ms) OPPORTUNISTIC_MIN_ACTIVE_MS="$2"; shift 2 ;;
		--max-symcc-input-bytes) MAX_SYMCC_INPUT_BYTES="$2"; shift 2 ;;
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
	if [ "$p" = "@RELEASE_DIR@" ]; then
		printf '%s' "$RELEASE_DIR"
	elif [[ "$p" = /* ]]; then
		printf '%s' "$p"
	else
		printf '%s' "$ROOT_DIR/$p"
	fi
}

resolve_ld_csv() {
	local raw_csv="$1" out="" p resolved
	if [ -z "$raw_csv" ]; then
		return 0
	fi
	local IFS_SAVE="$IFS"
	IFS=':'
	for p in $raw_csv; do
		[ -n "$p" ] || continue
		resolved="$(resolve_path "$p")"
		out="${out:+$out:}$resolved"
	done
	IFS="$IFS_SAVE"
	printf '%s' "$out"
}

defect_uses_dst1_mutator() {
	local did="$1" input_fmt is_dns
	input_fmt="$(jq -r --arg d "$did" '.defects[$d].input_format // ""' "$CVE_LOCK_FILE")"
	is_dns="$(jq -r --arg d "$did" '.defects[$d].is_dns_target // false' "$CVE_LOCK_FILE")"
	if [ "$input_fmt" = "dst1_transcript" ]; then
		return 0
	fi
	if [ -z "$input_fmt" ] && [ "$is_dns" = "true" ]; then
		return 0
	fi
	return 1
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

trace_trigger_lineage() {
	local run_dir="$1" win_path="$2"
	local win_base
	win_base="$(basename "$win_path")"

	if [[ "$win_path" == *"/symcc_sync/queue/"* ]] || [[ "$win_base" == *"sync:foreign"* ]]; then
		jq -cn --arg b "$win_base" \
			'{trigger_lineage:"direct_symcc", symcc_ancestor_count:1, lineage_chain:[$b]}'
		return 0
	fi

	# Determine initial AFL instance from path (master or secondary)
	local start_inst="master"
	if [[ "$win_path" == *"/afl_out/secondary/"* ]]; then
		start_inst="secondary"
	elif [[ "$win_path" == *"/afl_out/master/"* ]]; then
		start_inst="master"
	fi

	local -A visited=()
	local -a q_inst=("$start_inst")
	local -a q_name=("$win_base")
	local -a chain=()
	local symcc_anc=0
	local head=0
	local max_nodes=256

	visited["${start_inst}:${win_base}"]=1
	while [ "$head" -lt "${#q_name[@]}" ] && [ "$head" -lt "$max_nodes" ]; do
		local cur_inst="${q_inst[$head]}"
		local cur_name="${q_name[$head]}"
		head=$((head + 1))

		if [ "${#chain[@]}" -lt 64 ]; then
			chain+=("${cur_inst}/${cur_name}")
		fi
		if [[ "$cur_name" == *"sync:foreign"* ]]; then
			symcc_anc=$((symcc_anc + 1))
			continue
		fi

		# Determine which instance owns the parent IDs referenced in src:
		local parent_inst="$cur_inst"
		if [[ "$cur_name" =~ sync:([a-zA-Z0-9_-]+) ]]; then
			local sync_src="${BASH_REMATCH[1]}"
			if [ "$sync_src" = "master" ] || [ "$sync_src" = "secondary" ]; then
				parent_inst="$sync_src"
			fi
		fi

		# Extract src:XXXXXX or src:XXXXXX+YYYYYY
		if [[ "$cur_name" =~ ,src:([0-9+]+) ]]; then
			local raw_srcs="${BASH_REMATCH[1]}"
			local IFS_SAVE="$IFS"
			IFS='+'
			local -a src_ids=()
			read -r -a src_ids <<<"$raw_srcs"
			IFS="$IFS_SAVE"
			local sid
			for sid in "${src_ids[@]}"; do
				[ -n "$sid" ] || continue
				local pdir="$run_dir/afl_out/$parent_inst/queue"
				[ -d "$pdir" ] || continue
				local match=""
				for cand_f in "$pdir/id:${sid}" "$pdir/id:${sid},"*; do
					if [ -f "$cand_f" ]; then
						match="$(basename "$cand_f")"
						break
					fi
				done
				if [ -n "$match" ]; then
					local vkey="${parent_inst}:${match}"
					if [[ -z "${visited[$vkey]+x}" ]]; then
						visited["$vkey"]=1
						q_inst+=("$parent_inst")
						q_name+=("$match")
					fi
				fi
			done
		fi
	done

	local lineage="afl_native_only"
	if [ "$symcc_anc" -gt 0 ]; then
		lineage="symcc_derived"
	fi
	local chain_json="[]"
	if [ "${#chain[@]}" -gt 0 ]; then
		chain_json="$(printf '%s\n' "${chain[@]}" | jq -R . | jq -s .)"
	fi
	jq -cn \
		--arg lineage "$lineage" \
		--argjson symcc_anc "$symcc_anc" \
		--argjson chain "$chain_json" \
		'{trigger_lineage:$lineage, symcc_ancestor_count:$symcc_anc, lineage_chain:$chain}'
}

if [ -n "$TRACE_LINEAGE_RUN_DIR" ] && [ -n "$TRACE_LINEAGE_FILE" ]; then
	trace_trigger_lineage "$TRACE_LINEAGE_RUN_DIR" "$TRACE_LINEAGE_FILE"
	exit 0
fi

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
				direct_symcc_count: ([$hits[] | select((.trigger_lineage // "") == "direct_symcc")] | length),
				symcc_derived_count: ([$hits[] | select((.trigger_lineage // "") == "symcc_derived")] | length),
				afl_native_only_count: ([$hits[] | select((.trigger_lineage // "") == "afl_native_only")] | length),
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
		printf 'defect_id\tarm\twall_budget_sec\ttriggered_count\ttotal_repeats\ttrigger_rate\tmedian_ttt_sec\tmin_ttt_sec\tdirect_symcc_count\tsymcc_derived_count\tafl_native_only_count\ttriggering_input_sha256s\n'
		jq -r '.groups[] | [.defect_id, .arm, .wall_budget_sec, .triggered_count, .total_repeats, .trigger_rate, (.median_ttt_sec | tostring), (.min_ttt_sec | tostring), .direct_symcc_count, .symcc_derived_count, .afl_native_only_count, ((.triggering_input_sha256s // []) | if length == 0 then "_" else join(",") end)] | @tsv' "$summary_json"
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

	oracle_ld="$(resolve_ld_csv "$oracle_ld_csv")"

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
	local oracle_ld_csv oracle_ld="" afl_ld_csv cmplog_ld_csv symcc_ld_csv afl_ld="" cmplog_ld="" symcc_ld=""
	afl_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.afl' "$CVE_LOCK_FILE")")"
	cmplog_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.cmplog' "$CVE_LOCK_FILE")")"
	symcc_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].binaries.symcc' "$CVE_LOCK_FILE")")"
	oracle_bin="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].oracle_binary_relpath' "$CVE_LOCK_FILE")")"
	oracle_ld_csv="$(jq -r --arg d "$did" '(.defects[$d].oracle_ld_library_paths_rel // []) | join(":")' "$CVE_LOCK_FILE")"
	afl_ld_csv="$(jq -r --arg d "$did" '(.defects[$d].binaries_ld_library_paths_rel.afl // []) | join(":")' "$CVE_LOCK_FILE")"
	cmplog_ld_csv="$(jq -r --arg d "$did" '(.defects[$d].binaries_ld_library_paths_rel.cmplog // []) | join(":")' "$CVE_LOCK_FILE")"
	symcc_ld_csv="$(jq -r --arg d "$did" '(.defects[$d].binaries_ld_library_paths_rel.symcc // []) | join(":")' "$CVE_LOCK_FILE")"
	seed_dir="$(resolve_path "$(jq -er --arg d "$did" '.defects[$d].seed_dir' "$CVE_LOCK_FILE")")"
	pred_type="$(jq -er --arg d "$did" '.defects[$d].trigger_predicate.type' "$CVE_LOCK_FILE")"
	pred_regex="$(jq -r --arg d "$did" '.defects[$d].trigger_predicate.regex // ""' "$CVE_LOCK_FILE")"
	sel_mode="$(jq -r --arg d "$did" '.defects[$d].selective_config.symcc_selective_mode // "all"' "$CVE_LOCK_FILE")"
	sel_ranges="$(jq -r --arg d "$did" '.defects[$d].selective_config.symcc_symbolic_ranges // ""' "$CVE_LOCK_FILE")"

	oracle_ld="$(resolve_ld_csv "$oracle_ld_csv")"
	afl_ld="$(resolve_ld_csv "$afl_ld_csv")"
	cmplog_ld="$(resolve_ld_csv "$cmplog_ld_csv")"
	symcc_ld="$(resolve_ld_csv "$symcc_ld_csv")"
	if [ -n "$symcc_ld" ] && [[ ":$symcc_ld:" != *":$RELEASE_DIR:"* ]]; then
		symcc_ld="$symcc_ld:$RELEASE_DIR"
	fi

	local use_dst1=0
	if defect_uses_dst1_mutator "$did"; then
		use_dst1=1
	fi

	local rseed=$((1337 + rep * 101))
	local is_hybrid=0
	local master_afl_bin="$afl_bin" master_afl_ld="$afl_ld"
	local secondary_afl_bin="$afl_bin" secondary_afl_ld="$afl_ld"
	local -a mut_env=() cmplog_args=() foreign_args=() sync_env=() helper_env=(SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS" SYMCC_RANDOM_SEED="$rseed")
	[ -n "$MAX_TOTAL_SOLVER_TIME_MS" ] && helper_env+=(SYMCC_MAX_TOTAL_SOLVER_TIME_MS="$MAX_TOTAL_SOLVER_TIME_MS")
	[ -n "$SYMCC_RUN_TIMEOUT_SEC_VAL" ] && helper_env+=(SYMCC_RUN_TIMEOUT_SEC="$SYMCC_RUN_TIMEOUT_SEC_VAL")
	[ -n "${SYMCC_MAX_EXPR_MIX_SCORE:-}" ] && helper_env+=(SYMCC_MAX_EXPR_MIX_SCORE="$SYMCC_MAX_EXPR_MIX_SCORE")
	[ -n "${SYMCC_MAX_EXPR_DEPTH:-}" ] && helper_env+=(SYMCC_MAX_EXPR_DEPTH="$SYMCC_MAX_EXPR_DEPTH")
	[ -n "${SYMCC_SITE_TIMEOUT_LIMIT:-}" ] && helper_env+=(SYMCC_SITE_TIMEOUT_LIMIT="$SYMCC_SITE_TIMEOUT_LIMIT")
	[ -n "${SYMCC_MAX_CONSTRAINT_DEPS:-}" ] && helper_env+=(SYMCC_MAX_CONSTRAINT_DEPS="$SYMCC_MAX_CONSTRAINT_DEPS")

	case "$arm" in
		afl_pp) ;;
		afl_cmplog)
			if [ -n "$cmplog_ld" ]; then
				# Shared-library targets (e.g. BIND9): use -c 0 on master with cmplog LD_LIBRARY_PATH
				# to keep libdns/libisc CmpLog instrumentation consistent without cross-polluting secondary.
				master_afl_bin="$cmplog_bin"
				master_afl_ld="$cmplog_ld"
				cmplog_args=(-c 0)
			else
				cmplog_args=(-c "$cmplog_bin")
			fi
			;;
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

	local start_ts m_pid="" w2_pid="" comp_pid=""
	start_ts="$(date +%s)"

	(
		exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
			AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
			${master_afl_ld:+LD_LIBRARY_PATH="$master_afl_ld"} \
			"${mut_env[@]}" "${sync_env[@]}" \
			taskset -c "$run_cpu_set" "$AFL_FUZZ_BIN" -M master "${cmplog_args[@]}" "${foreign_args[@]}" \
			-V "$WALL_SEC" -s "$rseed" -i "$seed_dir" -o "$run_dir/afl_out" -m none -t 2000 -- "$master_afl_bin" \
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
		local -a extra_helper_args=()
		[ "$use_dst1" -eq 1 ] && extra_helper_args+=(--require-dst1-wire)
		[ "${MAX_SYMCC_INPUT_BYTES:-0}" -gt 0 ] && extra_helper_args+=(--max-symcc-input-bytes "$MAX_SYMCC_INPUT_BYTES")
		if [ "$OPPORTUNISTIC_WORKER2" -eq 1 ]; then
			(
				exec setsid env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
					AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
					${secondary_afl_ld:+LD_LIBRARY_PATH="$secondary_afl_ld"} \
					"${mut_env[@]}" \
					taskset -c "$run_cpu_set" "$AFL_FUZZ_BIN" -S secondary \
					-V "$WALL_SEC" -s $((rseed + 1)) -i "$seed_dir" -o "$run_dir/afl_out" -m none -t 2000 -- "$secondary_afl_bin" \
					>"$run_dir/secondary.log" 2>&1
			) &
			comp_pid=$!
			extra_helper_args+=(--opportunistic-secondary-pid "$comp_pid" --idle-resume-ms "$OPPORTUNISTIC_IDLE_RESUME_MS")
			[ "${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}" -gt 0 ] && extra_helper_args+=(--opportunistic-min-active-ms "$OPPORTUNISTIC_MIN_ACTIVE_MS")
		fi
		(
			exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE -u DST1_POST_PROCESS_MODE \
				-u SYMCC_SELECTIVE_MODE -u SYMCC_SYMBOLIC_RANGES -u SYMCC_MAX_TOTAL_SOLVER_TIME_MS -u SYMCC_RUN_TIMEOUT_SEC \
				-u SYMCC_MAX_EXPR_MIX_SCORE -u SYMCC_MAX_EXPR_DEPTH -u SYMCC_SITE_TIMEOUT_LIMIT -u SYMCC_MAX_CONSTRAINT_DEPS \
				${secondary_afl_ld:+LD_LIBRARY_PATH="$secondary_afl_ld"} \
				${symcc_ld:+SYMCC_TARGET_LD_LIBRARY_PATH="$symcc_ld"} \
				"${helper_env[@]}" \
				taskset -c "$run_cpu_set" "$HELPER_BIN" -o "$run_dir" -n "afl_out" -a master -v \
				--foreign-sync-only --symcc-dir "$run_dir/symcc_sync" \
				--fast-afl-bitmap --batch-filter-outputs --edge-only-filter --expand-symcc-queue "${extra_helper_args[@]}" -- "$symcc_bin" \
				>"$run_dir/helper.log" 2>&1
		) &
		w2_pid=$!
	else
		(
			exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
				AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
				${secondary_afl_ld:+LD_LIBRARY_PATH="$secondary_afl_ld"} \
				"${mut_env[@]}" \
				taskset -c "$run_cpu_set" "$AFL_FUZZ_BIN" -S secondary \
				-V "$WALL_SEC" -s $((rseed + 1)) -i "$seed_dir" -o "$run_dir/afl_out" -m none -t 2000 -- "$secondary_afl_bin" \
				>"$run_dir/secondary.log" 2>&1
		) &
		w2_pid=$!
	fi

	local triggered=0 ttt_sec="null" hit_path="" hit_sha="" hit_queue_path=""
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
			if check_trigger_oracle "$oracle_bin" "$oracle_ld" "$pred_type" "$pred_regex" "$cand" "$oracle_err"; then
				triggered=1
				ttt_sec="$elapsed"
				hit_queue_path="$cand"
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

	if [ -n "$comp_pid" ]; then
		kill -CONT "-$comp_pid" 2>/dev/null || kill -CONT "$comp_pid" 2>/dev/null || true
	fi
	kill -TERM "$m_pid" "$w2_pid" ${comp_pid:+"$comp_pid"} 2>/dev/null || true
	sleep 1
	kill -KILL "$m_pid" "$w2_pid" ${comp_pid:+"$comp_pid"} 2>/dev/null || true
	wait "$m_pid" "$w2_pid" ${comp_pid:+"$comp_pid"} 2>/dev/null || true

	local lineage_json='{"trigger_lineage":null,"symcc_ancestor_count":0,"lineage_chain":[]}'
	if [ "$triggered" -eq 1 ] && [ -n "$hit_queue_path" ]; then
		lineage_json="$(trace_trigger_lineage "$run_dir" "$hit_queue_path")"
	fi

	jq -n \
		--arg defect_id "$did" \
		--arg arm "$arm" \
		--argjson repeat_index "$rep" \
		--argjson random_seed "$rseed" \
		--argjson wall_budget_sec "$WALL_SEC" \
		--argjson solver_timeout_ms "$SOLVER_TIMEOUT_MS" \
		--arg max_total_solver_time_ms "$MAX_TOTAL_SOLVER_TIME_MS" \
		--arg symcc_run_timeout_sec "$SYMCC_RUN_TIMEOUT_SEC_VAL" \
		--argjson opportunistic_worker2 "$OPPORTUNISTIC_WORKER2" \
		--argjson opportunistic_min_active_ms "$OPPORTUNISTIC_MIN_ACTIVE_MS" \
		--argjson max_symcc_input_bytes "$MAX_SYMCC_INPUT_BYTES" \
		--arg max_expr_mix_score "${SYMCC_MAX_EXPR_MIX_SCORE:-}" \
		--arg max_expr_depth "${SYMCC_MAX_EXPR_DEPTH:-}" \
		--arg site_timeout_limit "${SYMCC_SITE_TIMEOUT_LIMIT:-}" \
		--arg max_constraint_deps "${SYMCC_MAX_CONSTRAINT_DEPS:-}" \
		--argjson triggered "$([ "$triggered" -eq 1 ] && echo true || echo false)" \
		--argjson ttt_sec "$ttt_sec" \
		--arg triggering_input_path "$hit_path" \
		--arg triggering_queue_path "$hit_queue_path" \
		--arg triggering_input_sha256 "$hit_sha" \
		--argjson lineage "$lineage_json" \
		'{
			defect_id: $defect_id,
			arm: $arm,
			repeat_index: $repeat_index,
			random_seed: $random_seed,
			wall_budget_sec: $wall_budget_sec,
			runtime_config: {
				solver_timeout_ms: $solver_timeout_ms,
				max_total_solver_time_ms: (if $max_total_solver_time_ms == "" then null else ($max_total_solver_time_ms | tonumber) end),
				symcc_run_timeout_sec: (if $symcc_run_timeout_sec == "" then null else ($symcc_run_timeout_sec | tonumber) end),
				opportunistic_worker2: ($opportunistic_worker2 == 1),
				opportunistic_min_active_ms: $opportunistic_min_active_ms,
				max_symcc_input_bytes: $max_symcc_input_bytes,
				max_expr_mix_score: (if $max_expr_mix_score == "" then null else ($max_expr_mix_score | tonumber) end),
				max_expr_depth: (if $max_expr_depth == "" then null else ($max_expr_depth | tonumber) end),
				site_timeout_limit: (if $site_timeout_limit == "" then null else ($site_timeout_limit | tonumber) end),
				max_constraint_deps: (if $max_constraint_deps == "" then null else ($max_constraint_deps | tonumber) end)
			},
			triggered: $triggered,
			ttt_sec: $ttt_sec,
			triggering_input_path: (if $triggered then $triggering_input_path else null end),
			triggering_queue_path: (if $triggered then $triggering_queue_path else null end),
			triggering_input_sha256: (if $triggered then $triggering_input_sha256 else null end),
			trigger_lineage: $lineage.trigger_lineage,
			symcc_ancestor_count: $lineage.symcc_ancestor_count,
			lineage_chain: $lineage.lineage_chain
		}' >"$run_dir/ttt_result.json"

	log "[$did][$arm][r$rep] triggered=$triggered ttt_sec=$ttt_sec lineage=$(jq -r '.trigger_lineage // "none"' "$run_dir/ttt_result.json") sha256=${hit_sha:-none}"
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
	if [ -n "$ARMS_CSV" ]; then
		IFS=',' read -r -a arms <<<"$ARMS_CSV"
	elif defect_uses_dst1_mutator "$did"; then
		arms=(afl_pp afl_cmplog afl_dst1_mutator full_symcc_afl selective_symcc_afl selective_symcc_afl_mutator)
	else
		arms=(afl_pp afl_cmplog full_symcc_afl selective_symcc_afl)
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
