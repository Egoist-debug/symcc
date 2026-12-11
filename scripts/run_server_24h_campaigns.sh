#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"

SUITE=""
WALL_SEC=86400
REPEATS=3
SAMPLE_INTERVAL_SEC=1800
PARALLEL_SLOTS=1
OUT_ROOT=""
SOLVER_TIMEOUT_MS=500
REUSE_COMPLETED=0
INCLUDE_THIRD_PARTY=0
RQ2_TARGETS_CSV="bind9,unbound"
RQ3_TARGETS_CSV="c-ares,libpcap,libpng,zlib"

usage() {
	cat <<'EOF'
Usage: scripts/run_server_24h_campaigns.sh --suite <rq2|rq3> [options]
  --suite <rq2|rq3>          Campaign suite:
                               rq2 -> bind9,unbound x {afl_pp,afl_cmplog,afl_dst1_mutator,full_symcc_afl,selective_symcc_afl}
                                      (+ resolverfuzz, resolfuzz when --include-third-party is set and ready)
                               rq3 -> c-ares,libpcap,libpng,zlib x {afl_pp,afl_cmplog,full_symcc_afl,selective_symcc_afl}
                                      (+ symqemu_afl when --include-third-party is set and ready)
  --wall-sec <sec>           Equal wall-clock budget per arm (default: 86400 = 24h)
  --repeats <N>              Independent repeats per (target, arm) (default: 3; use 5 if cores permit)
  --sample-interval-sec <S>  Periodic timeseries sampling interval (default: 1800 = 30m)
  --parallel-slots <K>       Concurrent 2-core run slots (default: 1; requires >= 2*K free cores)
  --output-dir <dir>         Output directory (default: experiments/results/<suite>)
  --rq2-targets <csv>        Override RQ2 target list (default: bind9,unbound)
  --rq3-targets <csv>        Override RQ3 target list (default: c-ares,libpcap,libpng,zlib)
  --solver-timeout-ms <MS>   SymCC per-query solver timeout ms (default: 500)
  --include-third-party      Execute ready third-party container baselines (SymQEMU / ResolverFuzz / ResolFuzz)
  --reuse-completed          Skip (target, arm, repeat) runs with existing run_result.json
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
		--include-third-party) INCLUDE_THIRD_PARTY=1; shift ;;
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

log() { printf '[campaign-%s] %s\n' "$SUITE" "$*"; }

# 1. Probe locked third-party baselines honestly (fail-closed if unavailable on host)
bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
	--baseline all \
	--output-dir "$OUT_ROOT/baselines" \
	--probe-only

SYMQEMU_ACTIVE=0
RESOLVERFUZZ_ACTIVE=0
RESOLFUZZ_ACTIVE=0

if [ "$SUITE" = "rq2" ]; then
	IFS=',' read -r -a TARGETS <<< "$RQ2_TARGETS_CSV"
	ARMS=(afl_pp afl_cmplog afl_dst1_mutator full_symcc_afl selective_symcc_afl)
	if [ "$INCLUDE_THIRD_PARTY" -eq 1 ]; then
		if [ "$(jq -r '.status' "$OUT_ROOT/baselines/resolverfuzz_status.json")" = "ready_for_container_execution" ]; then
			RESOLVERFUZZ_ACTIVE=1
		fi
		if [ "$(jq -r '.status' "$OUT_ROOT/baselines/resolfuzz_status.json")" = "ready_for_container_execution" ]; then
			RESOLFUZZ_ACTIVE=1
		fi
	fi
else
	IFS=',' read -r -a TARGETS <<< "$RQ3_TARGETS_CSV"
	ARMS=(afl_pp afl_cmplog full_symcc_afl selective_symcc_afl)
	if [ "$INCLUDE_THIRD_PARTY" -eq 1 ]; then
		sq_status="$(jq -r '.status' "$OUT_ROOT/baselines/symqemu_status.json")"
		if [ "$sq_status" = "ready_for_container_execution" ] || [ "$sq_status" = "ready_for_native_build" ]; then
			log "ensuring SymQEMU container image and plain RQ3 targets are built..."
			bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
				--baseline symqemu --mode build --output-dir "$OUT_ROOT/baselines/symqemu_build"
			ARMS+=(symqemu_afl)
			SYMQEMU_ACTIVE=1
		fi
	fi
fi

# 2. Launch 2-core equal-wall matrix with bounded parallelism (each slot uses 2 cores + disjoint ports)
ACTIVE_PIDS=()
SLOT_INDEX=0

wait_for_slot() {
	while [ "${#ACTIVE_PIDS[@]}" -ge "$PARALLEL_SLOTS" ]; do
		local next_pids=() p
		for p in "${ACTIVE_PIDS[@]}"; do
			if kill -0 "$p" 2>/dev/null; then
				next_pids+=("$p")
			else
				wait "$p"
			fi
		done
		ACTIVE_PIDS=("${next_pids[@]+"${next_pids[@]}"}")
		if [ "${#ACTIVE_PIDS[@]}" -ge "$PARALLEL_SLOTS" ]; then
			sleep 2
		fi
	done
	return 0
}

RUN_JSONS=()

for target in "${TARGETS[@]}"; do
	for arm in "${ARMS[@]}"; do
		for rep in $(seq 1 "$REPEATS"); do
			run_dir="$OUT_ROOT/runs/${target}/${arm}/r${rep}"
			res_json="$run_dir/run_result.json"
			RUN_JSONS+=("$res_json")
			if [ "$REUSE_COMPLETED" -eq 1 ] && [ -s "$res_json" ]; then
				log "reusing completed run: $res_json"
				continue
			fi
			wait_for_slot
			port_base=$((52000 + (SLOT_INDEX % 100) * 120))
			seed=$((1337 + rep * 101))
			SLOT_INDEX=$((SLOT_INDEX + 1))
			log "launching target=$target arm=$arm repeat=$rep wall=${WALL_SEC}s port_base=$port_base seed=$seed"
			bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
				--target "$target" \
				--arm "$arm" \
				--wall-sec "$WALL_SEC" \
				--repeat-index "$rep" \
				--sample-interval-sec "$SAMPLE_INTERVAL_SEC" \
				--port-base "$port_base" \
				--seed "$seed" \
				--solver-timeout-ms "$SOLVER_TIMEOUT_MS" \
				--output-dir "$run_dir" &
			ACTIVE_PIDS+=("$!")
		done
	done
done

for p in "${ACTIVE_PIDS[@]}"; do
	wait "$p"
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
			if [ "$REUSE_COMPLETED" -eq 1 ] && [ -s "$b_run_dir/bind9/run_result.json" ] && [ -s "$b_run_dir/unbound/run_result.json" ]; then
				log "reusing completed third-party run: $b r$rep"
			else
				log "running third-party baseline=$b repeat=$rep wall=${WALL_SEC}s"
				bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
					--baseline "$b" --mode run --wall-sec "$WALL_SEC" \
					--repeat-index "$rep" --port-base $((57100 + rep * 100)) \
					--output-dir "$b_run_dir"
			fi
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

		# Also save Selective \ (Greybox U CmpLog U Mutator) union for RQ4 case studies
		if [ "$arm" = "selective_symcc_afl" ]; then
			sel_union="$OUT_ROOT/exclusive/${target}_selective_union.edges"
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
			comm -23 "$sel_union" "$non_sel_greybox" >"$OUT_ROOT/exclusive/${target}_selective_exclusive_vs_greybox.edges"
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
