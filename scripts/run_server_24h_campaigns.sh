#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
DNSLABCTL_BIN="${DNSLABCTL_BIN:-$RELEASE_DIR/dnslabctl}"
EQUAL_WALL_RUNNER="${EQUAL_WALL_RUNNER:-$ROOT_DIR/scripts/run_equal_wall_benchmark.sh}"
THIRD_PARTY_RUNNER="${THIRD_PARTY_RUNNER:-$ROOT_DIR/scripts/run_third_party_baseline.sh}"

SUITE=""
WALL_SEC=86400
REPEATS=3
SAMPLE_INTERVAL_SEC=1800
PARALLEL_SLOTS=1
OUT_ROOT=""
SOLVER_TIMEOUT_MS=500
MAX_TOTAL_SOLVER_TIME_MS="${SYMCC_MAX_TOTAL_SOLVER_TIME_MS:-}"
SYMCC_RUN_TIMEOUT_SEC_VAL="${SYMCC_RUN_TIMEOUT_SEC:-}"
OPPORTUNISTIC_WORKER2="${OPPORTUNISTIC_WORKER2:-0}"
OPPORTUNISTIC_MIN_ACTIVE_MS="${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}"
MAX_SYMCC_INPUT_BYTES="${MAX_SYMCC_INPUT_BYTES:-0}"
REUSE_COMPLETED=0
INCLUDE_THIRD_PARTY=0
INCLUDE_PRODUCER_ABLATION=0
INCLUDE_COMBINED_MUTATOR_ARM=0
RQ2_TARGETS_CSV="bind9,unbound"
RQ3_TARGETS_CSV="c-ares,libpcap,libpng,zlib"
ARMS_OVERRIDE_CSV=""
SMOKE_PREGATE_REPORT="${SMOKE_PREGATE_REPORT:-$ROOT_DIR/experiments/benchmarks/smoke_pregate_report.json}"

usage() {
	cat <<'EOF'
Usage: scripts/run_server_24h_campaigns.sh --suite <rq2|rq3> [options]
  --suite <rq2|rq3>               Campaign suite:
                                    rq2 -> bind9,unbound x {afl_pp,afl_cmplog,afl_dst1_mutator,full_symcc_afl,selective_symcc_afl}
                                           (+ selective_symcc_afl_mutator when --include-combined-mutator-arm is set)
                                           (+ resolverfuzz, resolfuzz when --include-third-party is set and ready)
                                    rq3 -> c-ares,libpcap,libpng,zlib x {afl_pp,afl_cmplog,full_symcc_afl,selective_symcc_afl}
                                           (+ symqemu_afl when --include-third-party is set and ready)
  --wall-sec <sec>                Equal wall-clock budget per arm (default: 86400 = 24h)
  --repeats <N>                   Independent repeats per (target, arm) (default: 3; use 5 if cores permit)
  --sample-interval-sec <S>       Periodic timeseries sampling interval (default: 1800 = 30m)
  --parallel-slots <K>            Concurrent 2-core run slots (default: 1; requires >= 2*K free cores)
  --output-dir <dir>              Output directory (default: experiments/results/<suite>)
  --rq2-targets <csv>             Override RQ2 target list (default: bind9,unbound)
  --rq3-targets <csv>             Override RQ3 target list (default: c-ares,libpcap,libpng,zlib)
  --solver-timeout-ms <MS>        SymCC per-query solver timeout ms (default: 500)
  --max-total-solver-time-ms <MS> Optional per-seed cumulative SymCC solver budget ms
  --symcc-run-timeout-sec <S>     Optional per-seed SymCC wall timeout sec
  --opportunistic-worker2         Share Worker 2 with companion AFL secondary during SymCC idle
  --opportunistic-min-active-ms <MS>
                                  Optional minimum companion AFL active burst window in ms before pausing
  --max-symcc-input-bytes <N>     Optional hard input-size cap in bytes for SymCC helper
  --include-combined-mutator-arm  Add the combined selective_symcc_afl_mutator 6th arm to RQ2
  --include-third-party           Execute ready third-party container baselines (SymQEMU / ResolverFuzz / ResolFuzz)
  --include-producer-ablation     Add Full/Selective legacy-profile arms for a paired 2x2 producer ablation
  --arms <csv>                    Optional explicit comma-separated subset of arms to run and aggregate
  --reuse-completed               Skip (target, arm, repeat) runs with existing run_result.json
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--suite) SUITE="$2"; shift 2 ;;
		--wall-sec) WALL_SEC="$2"; shift 2 ;;
		--repeats) REPEATS="$2"; shift 2 ;;
		--sample-interval-sec) SAMPLE_INTERVAL_SEC="$2"; shift 2 ;;
		--parallel-slots) PARALLEL_SLOTS="$2"; shift 2 ;;
		--output-dir) OUT_ROOT="$2"; shift 2 ;;
		--rq2-targets) RQ2_TARGETS_CSV="$2"; shift 2 ;;
		--rq3-targets) RQ3_TARGETS_CSV="$2"; shift 2 ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--max-total-solver-time-ms) MAX_TOTAL_SOLVER_TIME_MS="$2"; shift 2 ;;
		--symcc-run-timeout-sec) SYMCC_RUN_TIMEOUT_SEC_VAL="$2"; shift 2 ;;
		--opportunistic-worker2) OPPORTUNISTIC_WORKER2=1; shift ;;
		--opportunistic-min-active-ms) OPPORTUNISTIC_MIN_ACTIVE_MS="$2"; shift 2 ;;
		--max-symcc-input-bytes) MAX_SYMCC_INPUT_BYTES="$2"; shift 2 ;;
		--include-combined-mutator-arm) INCLUDE_COMBINED_MUTATOR_ARM=1; shift ;;
		--include-third-party) INCLUDE_THIRD_PARTY=1; shift ;;
		--include-producer-ablation) INCLUDE_PRODUCER_ABLATION=1; shift ;;
		--arms) ARMS_OVERRIDE_CSV="$2"; shift 2 ;;
		--reuse-completed) REUSE_COMPLETED=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

case "$SUITE" in
	rq2|rq3) ;;
	*) printf 'ERROR: --suite must be rq2 or rq3\n' >&2; exit 2 ;;
esac

[ -n "$OUT_ROOT" ] || OUT_ROOT="$ROOT_DIR/experiments/results/$SUITE"
mkdir -p "$OUT_ROOT/runs" "$OUT_ROOT/baselines" "$OUT_ROOT/exclusive"

[[ "$PARALLEL_SLOTS" =~ ^[1-9][0-9]*$ ]] || {
	printf 'ERROR: --parallel-slots must be a positive integer\n' >&2
	exit 2
}
experiment_load_allowed_cpus "$$" || {
	printf 'ERROR: cannot read available CPU affinity\n' >&2
	exit 1
}
CPU_PAIR_COUNT=$((${#EXPERIMENT_ALLOWED_CPUS[@]} / 2))
[ "$PARALLEL_SLOTS" -le "$CPU_PAIR_COUNT" ] || {
	printf 'ERROR: requested %s two-CPU slots, only %s are available in the current CPU affinity\n' \
		"$PARALLEL_SLOTS" "$CPU_PAIR_COUNT" >&2
	exit 2
}

log() { printf '[campaign-%s] %s\n' "$SUITE" "$*"; }

verify_symcc_pre_gates() {
	[ -s "$SMOKE_PREGATE_REPORT" ] ||
		{ printf 'ERROR: missing smoke pre-gate report: %s\n' "$SMOKE_PREGATE_REPORT" >&2; return 1; }
	[ "$(jq -r '.all_targets_passed // false' "$SMOKE_PREGATE_REPORT")" = "true" ] ||
		{ printf 'ERROR: smoke pre-gate did not pass\n' >&2; return 1; }

	local target binary_rel binary_path binary_sha artifact_sha smoke_sha smoke_artifact_sha smoke_pass
	for target in "${TARGETS[@]}"; do
		binary_rel="$(jq -er --arg t "$target" '.targets[$t].build_recipes.symcc.binary_relpath' "$LOCK_FILE")"
		binary_path="$ROOT_DIR/$binary_rel"
		[ -x "$binary_path" ] || {
			printf 'ERROR: [%s] missing SymCC binary: %s\n' "$target" "$binary_path" >&2
			return 1
		}
		binary_sha="$(sha256sum "$binary_path" | awk '{print $1}')"
		artifact_sha="$(experiment_locked_binary_digest "$binary_path" "$target")"
		smoke_sha="$(jq -r --arg t "$target" \
			'.targets[] | select(.target == $t) | .symcc_binary_sha256 // ""' "$SMOKE_PREGATE_REPORT")"
		smoke_artifact_sha="$(jq -r --arg t "$target" \
			'.targets[] | select(.target == $t) | .symcc_artifact_sha256 // ""' "$SMOKE_PREGATE_REPORT")"
		smoke_pass="$(jq -r --arg t "$target" \
			'.targets[] | select(.target == $t) | .passed' "$SMOKE_PREGATE_REPORT")"
		[ "$smoke_pass" = "true" ] && \
			[ "$smoke_sha" = "$binary_sha" ] && \
			[ "$smoke_artifact_sha" = "$artifact_sha" ] || {
			printf 'ERROR: [%s] smoke report is missing or does not match the current SymCC binary\n' "$target" >&2
			return 1
		}
	done
	log "current smoke reports and SymCC binaries verified for ${#TARGETS[@]} target(s)"
}

if [ "$SUITE" = "rq2" ]; then
	IFS=',' read -r -a TARGETS <<< "$RQ2_TARGETS_CSV"
	ARMS=(afl_pp afl_cmplog afl_dst1_mutator full_symcc_afl selective_symcc_afl)
	if [ "$INCLUDE_COMBINED_MUTATOR_ARM" -eq 1 ]; then
		ARMS+=(selective_symcc_afl_mutator)
	fi
else
	IFS=',' read -r -a TARGETS <<< "$RQ3_TARGETS_CSV"
	ARMS=(afl_pp afl_cmplog full_symcc_afl selective_symcc_afl)
fi

verify_symcc_pre_gates

# 1. Probe locked third-party baselines honestly (fail-closed if unavailable on host)
bash "$THIRD_PARTY_RUNNER" \
	--baseline all \
	--output-dir "$OUT_ROOT/baselines" \
	--probe-only

SYMQEMU_ACTIVE=0
RESOLVERFUZZ_ACTIVE=0
RESOLFUZZ_ACTIVE=0

if [ "$SUITE" = "rq2" ]; then
	if [ "$INCLUDE_THIRD_PARTY" -eq 1 ]; then
		if [ "$(jq -r '.status' "$OUT_ROOT/baselines/resolverfuzz_status.json")" = "ready_for_container_execution" ]; then
			RESOLVERFUZZ_ACTIVE=1
		fi
		if [ "$(jq -r '.status' "$OUT_ROOT/baselines/resolfuzz_status.json")" = "ready_for_container_execution" ]; then
			RESOLFUZZ_ACTIVE=1
		fi
	fi
else
	if [ "$INCLUDE_THIRD_PARTY" -eq 1 ]; then
		sq_status="$(jq -r '.status' "$OUT_ROOT/baselines/symqemu_status.json")"
		if [ "$sq_status" = "ready_for_container_execution" ] || [ "$sq_status" = "ready_for_native_build" ]; then
			log "ensuring SymQEMU container image and plain RQ3 targets are built..."
			bash "$THIRD_PARTY_RUNNER" \
				--baseline symqemu --mode build --output-dir "$OUT_ROOT/baselines/symqemu_build"
			ARMS+=(symqemu_afl)
			SYMQEMU_ACTIVE=1
		fi
	fi
fi

if [ "$INCLUDE_PRODUCER_ABLATION" -eq 1 ]; then
	ARMS+=(full_symcc_afl_legacy selective_symcc_afl_legacy)
fi
if [ -n "$ARMS_OVERRIDE_CSV" ]; then
	IFS=',' read -r -a ARMS <<< "$ARMS_OVERRIDE_CSV"
fi

# 2. Launch 2-core equal-wall matrix with bounded parallelism (each slot uses 2 cores + disjoint ports)
ACTIVE_PIDS=()
SLOT_INDEX=0

reap_finished_slots() {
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

wait_for_any_slot() {
	local slot
	while true; do
		reap_finished_slots
		for ((slot = 0; slot < PARALLEL_SLOTS; slot++)); do
			if [ -z "${ACTIVE_PIDS[$slot]:-}" ]; then
				CURRENT_SLOT="$slot"
				RUN_CPU_SET="$(experiment_cpu_pair "$slot")"
				return 0
			fi
		done
		sleep 0.5
	done
}

RUN_JSONS=()

for target in "${TARGETS[@]}"; do
	for arm in "${ARMS[@]}"; do
		for rep in $(seq 1 "$REPEATS"); do
			run_dir="$OUT_ROOT/runs/${target}/${arm}/r${rep}"
			res_json="$run_dir/run_result.json"
			RUN_JSONS+=("$res_json")
			wait_for_any_slot
			cpu_set="$RUN_CPU_SET"
			port_base=$((52000 + (SLOT_INDEX % 100) * 120))
			seed=$((1337 + rep * 101))
			producer_profile="optimized"
			[[ "$arm" == *_legacy ]] && producer_profile="legacy"
			expected_dir="$OUT_ROOT/.expected_manifests/${target}_${arm}_r${rep}"
			rm -rf "$expected_dir"
			extra_runner_args=()
			[ -n "$MAX_TOTAL_SOLVER_TIME_MS" ] && extra_runner_args+=(--max-total-solver-time-ms "$MAX_TOTAL_SOLVER_TIME_MS")
			[ -n "$SYMCC_RUN_TIMEOUT_SEC_VAL" ] && extra_runner_args+=(--symcc-run-timeout-sec "$SYMCC_RUN_TIMEOUT_SEC_VAL")
			[ "$OPPORTUNISTIC_WORKER2" -eq 1 ] && extra_runner_args+=(--opportunistic-worker2)
			[ "${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}" -gt 0 ] && extra_runner_args+=(--opportunistic-min-active-ms "$OPPORTUNISTIC_MIN_ACTIVE_MS")
			[ "${MAX_SYMCC_INPUT_BYTES:-0}" -gt 0 ] && extra_runner_args+=(--max-symcc-input-bytes "$MAX_SYMCC_INPUT_BYTES")
			bash "$EQUAL_WALL_RUNNER" \
				--target "$target" \
				--arm "$arm" \
				--wall-sec "$WALL_SEC" \
				--repeat-index "$rep" \
				--sample-interval-sec "$SAMPLE_INTERVAL_SEC" \
				--port-base "$port_base" \
				--seed "$seed" \
				--solver-timeout-ms "$SOLVER_TIMEOUT_MS" \
				"${extra_runner_args[@]}" \
				--producer-profile "$producer_profile" \
				--cpu-set "$cpu_set" \
				--manifest-only \
				--output-dir "$expected_dir"
			expected_fingerprint="$(jq -r '.fingerprint' "$expected_dir/run_manifest.json")"
			if [ "$REUSE_COMPLETED" -eq 1 ] &&
				experiment_run_manifest_matches "$run_dir" "$res_json" "$expected_fingerprint"; then
				log "reusing matching completed run: $res_json"
				rm -rf "$expected_dir"
				continue
			fi
			if [ "$REUSE_COMPLETED" -eq 1 ] && [ "${REUSE_COMPATIBLE_MANIFEST:-0}" -eq 1 ] &&
				experiment_compatible_run_manifest_matches "$run_dir" "$res_json" "$expected_dir/run_manifest.json"; then
				prior_rev="$(jq -r '.source_revision // "unknown"' "$run_dir/run_manifest.json")"
				prior_cpu="$(jq -r '.cpu_set // "unknown"' "$run_dir/run_manifest.json")"
				log "reusing compatible completed run (identical binaries/runner/config; prior source_revision=$prior_rev cpu_set=$prior_cpu): $res_json"
				rm -rf "$expected_dir"
				continue
			fi
			if [ "$REUSE_COMPLETED" -eq 1 ] && [ "${REUSE_PURE_AFL_BASELINES:-0}" -eq 1 ] &&
				experiment_pure_afl_baseline_matches "$run_dir" "$res_json" "$expected_dir/run_manifest.json"; then
				prior_rev="$(jq -r '.source_revision // "unknown"' "$run_dir/run_manifest.json")"
				log "reusing verified pure-AFL baseline (identical AFL/CmpLog/Mutator binaries & config; prior source_revision=$prior_rev): $res_json"
				rm -rf "$expected_dir"
				continue
			fi
			if [ -d "$run_dir" ]; then
				stale_dir="$OUT_ROOT/stale_runs/${target}_${arm}_r${rep}_$(date -u +%Y%m%dT%H%M%SZ%N)_${SLOT_INDEX}"
				mkdir -p "$(dirname "$stale_dir")"
				mv "$run_dir" "$stale_dir"
				log "isolated prior run at $stale_dir because it is incomplete or has a different fingerprint"
			fi
			rm -rf "$expected_dir"
			SLOT_INDEX=$((SLOT_INDEX + 1))
			log "launching target=$target arm=$arm repeat=$rep slot=$CURRENT_SLOT cpu_set=$cpu_set wall=${WALL_SEC}s port_base=$port_base seed=$seed"
			bash "$EQUAL_WALL_RUNNER" \
				--target "$target" \
				--arm "$arm" \
				--wall-sec "$WALL_SEC" \
				--repeat-index "$rep" \
				--sample-interval-sec "$SAMPLE_INTERVAL_SEC" \
				--port-base "$port_base" \
				--seed "$seed" \
				--solver-timeout-ms "$SOLVER_TIMEOUT_MS" \
				"${extra_runner_args[@]}" \
				--producer-profile "$producer_profile" \
				--cpu-set "$cpu_set" \
				--output-dir "$run_dir" &
			ACTIVE_PIDS[$CURRENT_SLOT]=$!
		done
	done
done

for ((slot = 0; slot < PARALLEL_SLOTS; slot++)); do
	pid="${ACTIVE_PIDS[$slot]:-}"
	[ -z "$pid" ] || wait "$pid"
done

# 2b. Optionally execute ready third-party DNS container baselines for RQ2 (sequential to avoid container network clashes)
if [ "$SUITE" = "rq2" ] && [ "$INCLUDE_THIRD_PARTY" -eq 1 ]; then
	for b in resolverfuzz resolfuzz; do
		b_active=0
		[ "$b" = "resolverfuzz" ] && [ "$RESOLVERFUZZ_ACTIVE" -eq 1 ] && b_active=1
		[ "$b" = "resolfuzz" ] && [ "$RESOLFUZZ_ACTIVE" -eq 1 ] && b_active=1
		[ "$b_active" -eq 1 ] || continue
		for rep in $(seq 1 "$REPEATS"); do
			b_run_dir="$OUT_ROOT/runs/_third_party/${b}/r${rep}"
			if [ -d "$b_run_dir" ]; then
				stale_dir="$OUT_ROOT/stale_runs/third_party_${b}_r${rep}_$(date -u +%Y%m%dT%H%M%SZ)"
				mkdir -p "$(dirname "$stale_dir")"
				mv "$b_run_dir" "$stale_dir"
				log "isolated third-party run without a validated fingerprint at $stale_dir"
			fi
			log "running third-party baseline=$b repeat=$rep wall=${WALL_SEC}s"
			bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
				--baseline "$b" --mode run --wall-sec "$WALL_SEC" \
				--repeat-index "$rep" --port-base $((57100 + rep * 100)) \
				--output-dir "$b_run_dir"
			for t in "${TARGETS[@]}"; do
				[ -f "$b_run_dir/${t}/run_result.json" ] || continue
				mkdir -p "$OUT_ROOT/runs/${t}/${b}/r${rep}"
				cp -f "$b_run_dir/${t}/run_result.json" "$OUT_ROOT/runs/${t}/${b}/r${rep}/run_result.json"
				[ -f "$b_run_dir/${t}/timeseries.tsv" ] && cp -f "$b_run_dir/${t}/timeseries.tsv" "$OUT_ROOT/runs/${t}/${b}/r${rep}/timeseries.tsv"
				ef_src="$(jq -er '.denoised_edges_file // empty' "$b_run_dir/${t}/run_result.json" || true)"
				[ -n "$ef_src" ] && [ -f "$ef_src" ] && cp -f "$ef_src" "$OUT_ROOT/runs/${t}/${b}/r${rep}/denoised_edges.txt"
			done
		done
		ARMS+=("$b")
	done
fi

# 3. Compute per-run exclusive_edges = arm_edges \ union(all other arms' edges for same target)
log "computing per-target exclusive de-noised edge sets for RQ4 & summary tables"
UPDATED_RUNS_NDJSON="$OUT_ROOT/runs_updated.ndjson"
: >"$UPDATED_RUNS_NDJSON"

for target in "${TARGETS[@]}"; do
	for arm in "${ARMS[@]}"; do
		# Build union of all OTHER arms across all repeats for this target
		other_union="$OUT_ROOT/exclusive/${target}_other_than_${arm}.edges"
		: >"$other_union"
		for oarm in "${ARMS[@]}"; do
			if [ "$oarm" = "$arm" ]; then
				continue
			fi
			for orep in $(seq 1 "$REPEATS"); do
				oef="$OUT_ROOT/runs/${target}/${oarm}/r${orep}/denoised_edges.txt"
				if [ -f "$oef" ]; then
					cat "$oef" >>"$other_union"
				fi
			done
		done
		sort -u "$other_union" -o "$other_union"

		# Also save Selective \ (Greybox U CmpLog U Mutator) unions for RQ4 case studies
		if [ "$arm" = "selective_symcc_afl" ] || [ "$arm" = "selective_symcc_afl_mutator" ]; then
			sel_tag="selective"
			[ "$arm" = "selective_symcc_afl_mutator" ] && sel_tag="selective_mutator"
			sel_union="$OUT_ROOT/exclusive/${target}_${sel_tag}_union.edges"
			: >"$sel_union"
			for srep in $(seq 1 "$REPEATS"); do
				sef="$OUT_ROOT/runs/${target}/${arm}/r${srep}/denoised_edges.txt"
				if [ -f "$sef" ]; then
					cat "$sef" >>"$sel_union"
				fi
			done
			sort -u "$sel_union" -o "$sel_union"

			non_sel_greybox="$OUT_ROOT/exclusive/${target}_greybox_cmplog_mutator_union.edges"
			: >"$non_sel_greybox"
			for garm in afl_pp afl_cmplog afl_dst1_mutator; do
				for grep_i in $(seq 1 "$REPEATS"); do
					gef="$OUT_ROOT/runs/${target}/${garm}/r${grep_i}/denoised_edges.txt"
					if [ -f "$gef" ]; then
						cat "$gef" >>"$non_sel_greybox"
					fi
				done
			done
			sort -u "$non_sel_greybox" -o "$non_sel_greybox"
			comm -23 "$sel_union" "$non_sel_greybox" >"$OUT_ROOT/exclusive/${target}_${sel_tag}_exclusive_vs_greybox.edges"
		fi

		for rep in $(seq 1 "$REPEATS"); do
			res_json="$OUT_ROOT/runs/${target}/${arm}/r${rep}/run_result.json"
			[ -f "$res_json" ] || continue
			ef="$OUT_ROOT/runs/${target}/${arm}/r${rep}/denoised_edges.txt"
			excl_cnt=0
			if [ -f "$ef" ]; then
				excl_cnt="$(comm -23 "$ef" "$other_union" | wc -l)"
			fi
			jq -c --argjson excl "$excl_cnt" '.metrics.exclusive_edges = $excl' "$res_json" >>"$UPDATED_RUNS_NDJSON"
		done
	done

	# Append fail-closed third-party baseline status entries only for baselines not actively executed
	if [ "$SUITE" = "rq2" ]; then
		if [ "$RESOLVERFUZZ_ACTIVE" -eq 0 ]; then
			jq -c --arg t "$target" --arg b "resolverfuzz" \
				'{target:$t, arm:$b, repeat_index:1, status:.status, diagnostic:.reason}' \
				"$OUT_ROOT/baselines/resolverfuzz_status.json" >>"$UPDATED_RUNS_NDJSON"
		fi
		if [ "$RESOLFUZZ_ACTIVE" -eq 0 ]; then
			jq -c --arg t "$target" --arg b "resolfuzz" \
				'{target:$t, arm:$b, repeat_index:1, status:.status, diagnostic:.reason}' \
				"$OUT_ROOT/baselines/resolfuzz_status.json" >>"$UPDATED_RUNS_NDJSON"
		fi
	elif [ "$SYMQEMU_ACTIVE" -eq 0 ]; then
		jq -c --arg t "$target" \
			'{target:$t, arm:"symqemu", repeat_index:1, status:.status, diagnostic:.reason}' \
			"$OUT_ROOT/baselines/symqemu_status.json" >>"$UPDATED_RUNS_NDJSON"
	fi
done

MANIFEST_JSON="$OUT_ROOT/runs_manifest.json"
jq -n \
	--arg campaign_name "paper_${SUITE}_equal_wall" \
	--argjson wall_budget_sec "$WALL_SEC" \
	--argjson cores_per_arm 2 \
	--arg baseline_arm "afl_pp" \
	--slurpfile runs "$UPDATED_RUNS_NDJSON" \
	'{
		campaign_name: $campaign_name,
		wall_budget_sec: $wall_budget_sec,
		cores_per_arm: $cores_per_arm,
		baseline_arm: $baseline_arm,
		runs: $runs
	}' >"$MANIFEST_JSON"

# 4. Aggregate with C++17 dnslabctl equal-wall-aggregate (CI95, Mann-Whitney U, A12, timeseries.tsv)
"$DNSLABCTL_BIN" equal-wall-aggregate \
	--input "$MANIFEST_JSON" \
	--output-dir "$OUT_ROOT"

log "COMPLETE! Outputs written to $OUT_ROOT/{summary.json,summary.tsv,statistical_tests.json,delta_vs_baseline.tsv,timeseries.tsv}"
