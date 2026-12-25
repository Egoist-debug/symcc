#!/usr/bin/env bash
set -euo pipefail

# Pure Bash + jq P1a layer-by-layer microbenchmark ablation on Unbound's 15 locked calibration seeds
# (5 curated seeds + 10 archived 90s hangs).
# Compares: Baseline (no L1/L2/L3) -> +L1 -> +L1+L2 -> +L1+L2+L3 under identical solver & wall bounds.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
OUT_DIR="$ROOT_DIR/experiments/results/p1a_layer_ablation"
CURATED_DIR="$ROOT_DIR/experiments/benchmarks/seeds/unbound"
HANGS_DIR="${HANGS_DIR:-$ROOT_DIR/experiments/results/arm64_20261216/rq2/stale_runs/unbound_selective_symcc_afl_r1_20261223T004711Z464822385_12/symcc_sync/hangs}"
BASELINE_BIN="${BASELINE_BIN:-$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-symcc-nol1/unbound-fuzzme}"
L1_BIN="${L1_BIN:-$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-symcc/unbound-fuzzme}"

SOLVER_TIMEOUT_MS=500
MAX_TOTAL_SOLVER_TIME_MS=4000
RUN_TIMEOUT_SEC=20
MAX_HANG_SEEDS=10
RANDOM_SEED=11
L2_MIX_SCORE=64
L2_DEPTH=48
L3_SITE_TIMEOUT_LIMIT=2
L3_MAX_DEPS=24

usage() {
	cat <<'EOF'
Usage: scripts/run_p1a_layer_ablation.sh [options]
  --output-dir <dir>              Output directory (default: experiments/results/p1a_layer_ablation)
  --baseline-bin <path>           Unbound SymCC binary built WITHOUT SYMCC_AUTO_CONCRETIZE_NONLINEAR
  --l1-bin <path>                 Unbound SymCC binary built WITH SYMCC_AUTO_CONCRETIZE_NONLINEAR=1
  --hangs-dir <dir>               Directory containing archived Unbound hang seeds
  --solver-timeout-ms <MS>        Per-query Z3 timeout ms (default: 500)
  --max-total-solver-time-ms <MS> Cumulative per-seed solver budget ms (default: 4000)
  --run-timeout-sec <S>           Per-seed hard wall timeout sec (default: 20)
  --seed <N>                      SYMCC_RANDOM_SEED (default: 11)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--output-dir) OUT_DIR="$2"; shift 2 ;;
		--baseline-bin) BASELINE_BIN="$2"; shift 2 ;;
		--l1-bin) L1_BIN="$2"; shift 2 ;;
		--hangs-dir) HANGS_DIR="$2"; shift 2 ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--max-total-solver-time-ms) MAX_TOTAL_SOLVER_TIME_MS="$2"; shift 2 ;;
		--run-timeout-sec) RUN_TIMEOUT_SEC="$2"; shift 2 ;;
		--seed) RANDOM_SEED="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[p1a-ablation] %s\n' "$*"; }
die() { printf '[p1a-ablation][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
[ -x "$BASELINE_BIN" ] || die "missing non-L1 baseline binary: $BASELINE_BIN"
[ -x "$L1_BIN" ] || die "missing L1 auto-concretized binary: $L1_BIN"
[ -d "$CURATED_DIR" ] || die "missing curated seed dir: $CURATED_DIR"
[ -d "$HANGS_DIR" ] || die "missing archived hangs dir: $HANGS_DIR"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "$OUT_DIR/.work.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

# Collect 5 curated seeds + first 10 archived hangs (deterministic lexicographic order)
SEED_SPECS=()
while IFS= read -r f; do
	[ -f "$f" ] && SEED_SPECS+=("curated:$f")
done < <(find "$CURATED_DIR" -maxdepth 1 -type f | LC_ALL=C sort)

hang_added=0
while IFS= read -r f; do
	[ -f "$f" ] || continue
	SEED_SPECS+=("archived_hang:$f")
	hang_added=$((hang_added + 1))
	[ "$hang_added" -ge "$MAX_HANG_SEEDS" ] && break
done < <(find "$HANGS_DIR" -maxdepth 1 -type f | LC_ALL=C sort)

[ "${#SEED_SPECS[@]}" -gt 0 ] || die "no calibration seeds found"
log "loaded ${#SEED_SPECS[@]} calibration seeds (curated + $hang_added archived hangs)"

TRIALS_NDJSON="$OUT_DIR/trials.ndjson"
: >"$TRIALS_NDJSON"
SUMMARY_NDJSON="$WORK_DIR/summary.ndjson"
: >"$SUMMARY_NDJSON"

run_config() {
	local cfg_name="$1" bin_path="$2" use_l2="$3" use_l3="$4"
	log "running config=$cfg_name bin=$bin_path l2=$use_l2 l3=$use_l3 ..."

	local cfg_trials="$WORK_DIR/trials_${cfg_name}.ndjson"
	: >"$cfg_trials"

	local spec
	for spec in "${SEED_SPECS[@]}"; do
		local kind="${spec%%:*}"
		local sf="${spec#*:}"
		local sname
		sname="$(basename "$sf")"
		local t_out="$WORK_DIR/out_${cfg_name}_${sname}"
		local stats_f="$WORK_DIR/stats_${cfg_name}_${sname}.json"
		local err_f="$WORK_DIR/err_${cfg_name}_${sname}.log"
		rm -rf "$t_out" "$stats_f" "$err_f"
		mkdir -p "$t_out"

		local -a run_env=(
			env
			-u SYMCC_SYMBOLIC_RANGES
			-u SYMCC_MAX_EXPR_MIX_SCORE -u SYMCC_MAX_EXPR_DEPTH
			-u SYMCC_SITE_TIMEOUT_LIMIT -u SYMCC_MAX_CONSTRAINT_DEPS
			SYMCC_SELECTIVE_MODE=dst1_response_sections
			SYMCC_OUTPUT_DIR="$t_out"
			SYMCC_ENABLE_LINEARIZATION=1
			SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS"
			SYMCC_MAX_TOTAL_SOLVER_TIME_MS="$MAX_TOTAL_SOLVER_TIME_MS"
			SYMCC_RANDOM_SEED="$RANDOM_SEED"
			SYMCC_SELECTIVE_STATS_FILE="$stats_f"
		)
		if [ "$use_l2" -eq 1 ]; then
			run_env+=(SYMCC_MAX_EXPR_MIX_SCORE="$L2_MIX_SCORE" SYMCC_MAX_EXPR_DEPTH="$L2_DEPTH")
		fi
		if [ "$use_l3" -eq 1 ]; then
			run_env+=(SYMCC_SITE_TIMEOUT_LIMIT="$L3_SITE_TIMEOUT_LIMIT" SYMCC_MAX_CONSTRAINT_DEPS="$L3_MAX_DEPS")
		fi

		local t0 t1 wall_ms rc=0 timed_out=false
		t0="$(date +%s%3N)"
		timeout -k 2 "$RUN_TIMEOUT_SEC" "${run_env[@]}" "$bin_path" <"$sf" >/dev/null 2>"$err_f" || rc=$?
		t1="$(date +%s%3N)"
		wall_ms=$((t1 - t0))
		if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
			timed_out=true
		fi

		local cands=0
		cands="$(find "$t_out" -maxdepth 1 -type f | wc -l)"
		local solver_us=0 comp_conc=0 skip_sites=0 skip_deps=0 solver_tos=0
		if [ -s "$stats_f" ]; then
			solver_us="$(jq -r '.solver_time_us // 0' "$stats_f" 2>/dev/null || echo 0)"
			comp_conc="$(jq -r '.complexity_concretized // 0' "$stats_f" 2>/dev/null || echo 0)"
			skip_sites="$(jq -r '.skipped_intractable_sites // 0' "$stats_f" 2>/dev/null || echo 0)"
			skip_deps="$(jq -r '.skipped_high_dep_constraints // 0' "$stats_f" 2>/dev/null || echo 0)"
			solver_tos="$(jq -r '.solver_timeouts // 0' "$stats_f" 2>/dev/null || echo 0)"
		fi
		if [ "$solver_us" -eq 0 ] && [ -s "$err_f" ]; then
			local parsed_us
			parsed_us="$(grep '\[STAT\] SMT:' "$err_f" | tail -n 1 | sed -n 's/.*"solving_time"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
			[ -n "$parsed_us" ] && solver_us="$parsed_us"
		fi

		jq -cn \
			--arg config "$cfg_name" \
			--arg kind "$kind" \
			--arg seed_name "$sname" \
			--argjson rc "$rc" \
			--argjson timed_out "$timed_out" \
			--argjson wall_ms "$wall_ms" \
			--argjson solver_time_us "$solver_us" \
			--argjson candidates "$cands" \
			--argjson complexity_concretized "$comp_conc" \
			--argjson skipped_intractable_sites "$skip_sites" \
			--argjson skipped_high_dep_constraints "$skip_deps" \
			--argjson solver_timeouts "$solver_tos" \
			'{
				config:$config, kind:$kind, seed_name:$seed_name, rc:$rc, timed_out:$timed_out,
				wall_ms:$wall_ms, solver_time_us:$solver_time_us, candidates:$candidates,
				complexity_concretized:$complexity_concretized,
				skipped_intractable_sites:$skipped_intractable_sites,
				skipped_high_dep_constraints:$skipped_high_dep_constraints,
				solver_timeouts:$solver_timeouts
			}' | tee -a "$cfg_trials" >>"$TRIALS_NDJSON"
	done

	jq -s --arg cfg "$cfg_name" '
		def median($arr):
			($arr | sort) as $s | ($s | length) as $n |
			if $n == 0 then 0
			elif ($n % 2) == 1 then $s[(($n - 1) / 2)]
			else (($s[($n / 2) - 1] + $s[$n / 2]) / 2.0)
			end;
		{
			config: $cfg,
			seed_count: length,
			timeout_count: ([.[] | select(.timed_out == true)] | length),
			mean_wall_sec: (([.[].wall_ms] | add / length) / 1000 * 1000 | round / 1000),
			median_wall_sec: (median([.[].wall_ms]) / 1000 * 1000 | round / 1000),
			max_wall_sec: (([.[].wall_ms] | max) / 1000 * 1000 | round / 1000),
			mean_solver_sec: (([.[].solver_time_us] | add / length) / 1000000 * 1000 | round / 1000),
			mean_candidates: (([.[].candidates] | add / length) * 100 | round / 100),
			total_candidates: ([.[].candidates] | add),
			total_complexity_concretized: ([.[].complexity_concretized] | add),
			total_skipped_intractable_sites: ([.[].skipped_intractable_sites] | add),
			total_skipped_high_dep_constraints: ([.[].skipped_high_dep_constraints] | add),
			total_solver_timeouts: ([.[].solver_timeouts] | add)
		}
	' "$cfg_trials" >>"$SUMMARY_NDJSON"
}

run_config "Baseline" "$BASELINE_BIN" 0 0
run_config "+L1" "$L1_BIN" 0 0
run_config "+L1+L2" "$L1_BIN" 1 0
run_config "+L1+L2+L3" "$L1_BIN" 1 1

JSON_OUT="$OUT_DIR/p1a_layer_ablation.json"
TSV_OUT="$OUT_DIR/p1a_layer_ablation.tsv"
jq -n \
	--arg schema_version "p1a-layer-ablation/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg baseline_bin "$BASELINE_BIN" \
	--arg l1_bin "$L1_BIN" \
	--argjson solver_timeout_ms "$SOLVER_TIMEOUT_MS" \
	--argjson max_total_solver_time_ms "$MAX_TOTAL_SOLVER_TIME_MS" \
	--argjson run_timeout_sec "$RUN_TIMEOUT_SEC" \
	--argjson l2_mix_score "$L2_MIX_SCORE" \
	--argjson l2_depth "$L2_DEPTH" \
	--argjson l3_site_timeout_limit "$L3_SITE_TIMEOUT_LIMIT" \
	--argjson l3_max_deps "$L3_MAX_DEPS" \
	--slurpfile summary "$SUMMARY_NDJSON" \
	--slurpfile trials "$TRIALS_NDJSON" \
	'{
		schema_version:$schema_version,
		generated_utc:$generated_utc,
		baseline_bin:$baseline_bin,
		l1_bin:$l1_bin,
		bounds: {
			solver_timeout_ms:$solver_timeout_ms,
			max_total_solver_time_ms:$max_total_solver_time_ms,
			run_timeout_sec:$run_timeout_sec,
			l2_mix_score:$l2_mix_score,
			l2_depth:$l2_depth,
			l3_site_timeout_limit:$l3_site_timeout_limit,
			l3_max_deps:$l3_max_deps
		},
		summary:$summary,
		trials:$trials
	}' >"$JSON_OUT"

{
	printf 'config\tseed_count\ttimeout_count\tmean_wall_sec\tmedian_wall_sec\tmax_wall_sec\tmean_solver_sec\tmean_candidates\ttotal_candidates\tcomplexity_concretized\tskipped_sites\tskipped_high_dep\tsolver_timeouts\n'
	jq -r '.summary[] | [.config, .seed_count, .timeout_count, .mean_wall_sec, .median_wall_sec, .max_wall_sec, .mean_solver_sec, .mean_candidates, .total_candidates, .total_complexity_concretized, .total_skipped_intractable_sites, .total_skipped_high_dep_constraints, .total_solver_timeouts] | @tsv' "$JSON_OUT"
} >"$TSV_OUT"

log "Wrote $JSON_OUT and $TSV_OUT"
cat "$TSV_OUT"
