#!/usr/bin/env bash
set -euo pipefail

# Pure Bash + jq selective byte-range granularity sweep for libpcap (RQ3 calibration).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"

OUT_DIR="$ROOT_DIR/experiments/results/libpcap_range_sweep"
RANGES_CSV="full,4:,4:8;16:24;32:,16:24;32:,20:24;32:,20:24;40:"
SOLVER_TIMEOUT_MS=500
MAX_TOTAL_SOLVER_TIME_MS=4000
RUN_TIMEOUT_SEC=20
SEEDS_CSV="11,23,37"

usage() {
	cat <<'EOF'
Usage: scripts/run_libpcap_range_sweep.sh [options]
  --output-dir <dir>              Output directory (default: experiments/results/libpcap_range_sweep)
  --ranges <csv>                  Comma-separated policies; use ';' within a multi-interval policy (default: full,4:,4:8;16:24;32:,16:24;32:,20:24;32:,20:24;40:)
  --seeds <csv>                   Paired random seeds (default: 11,23,37)
  --solver-timeout-ms <MS>        Per-query Z3 timeout ms (default: 500)
  --max-total-solver-time-ms <MS> Cumulative per-seed solver budget ms (default: 4000)
  --run-timeout-sec <S>           Per-seed process wall timeout sec (default: 20)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--output-dir) OUT_DIR="$2"; shift 2 ;;
		--ranges) RANGES_CSV="$2"; shift 2 ;;
		--seeds) SEEDS_CSV="$2"; shift 2 ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--max-total-solver-time-ms) MAX_TOTAL_SOLVER_TIME_MS="$2"; shift 2 ;;
		--run-timeout-sec) RUN_TIMEOUT_SEC="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[libpcap-sweep] %s\n' "$*"; }
die() { printf '[libpcap-sweep][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
[ -x "$AFL_SHOWMAP_BIN" ] || die "afl-showmap missing: $AFL_SHOWMAP_BIN"

AFL_BIN="$ROOT_DIR/$(jq -er '.targets.libpcap.build_recipes.afl.binary_relpath' "$LOCK_FILE")"
SYMCC_BIN="$ROOT_DIR/$(jq -er '.targets.libpcap.build_recipes.symcc.binary_relpath' "$LOCK_FILE")"
SEED_DIR="$ROOT_DIR/$(jq -er '.targets.libpcap.seed_dir' "$LOCK_FILE")"
[ -x "$AFL_BIN" ] || die "libpcap AFL binary missing: $AFL_BIN"
[ -x "$SYMCC_BIN" ] || die "libpcap SymCC binary missing: $SYMCC_BIN"
[ -d "$SEED_DIR" ] || die "libpcap seed dir missing: $SEED_DIR"

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "$OUT_DIR/.work.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

denoised_edge_count() {
	local corpus_dir="$1"
	local w="$WORK_DIR/sm_$$"
	rm -rf "$w"
	mkdir -p "$w"
	local r
	for r in 1 2 3; do
		"$AFL_SHOWMAP_BIN" -q -e -m none -t 2000 -C -i "$corpus_dir" -o "$w/r${r}.map" -- "$AFL_BIN" >/dev/null 2>&1 || true
		if [ -f "$w/r${r}.map" ]; then
			cut -d: -f1 "$w/r${r}.map" | sort -u >"$w/r${r}.edges"
		else
			: >"$w/r${r}.edges"
		fi
	done
	local cnt
	cnt="$(sort "$w/r1.edges" "$w/r2.edges" "$w/r3.edges" | uniq -c | awk '$1==3 {c++} END {print c+0}')"
	rm -rf "$w"
	printf '%s' "$cnt"
}

IFS=',' read -r -a RAW_POLICIES <<<"$RANGES_CSV"
IFS=',' read -r -a SEEDS <<<"$SEEDS_CSV"
mapfile -t SEED_FILES < <(find "$SEED_DIR" -maxdepth 1 -type f | LC_ALL=C sort)
[ "${#SEED_FILES[@]}" -gt 0 ] || die "no seed files found in $SEED_DIR"

BASELINE_SEED_EDGES="$(denoised_edge_count "$SEED_DIR")"
log "baseline seed-only stable edges = $BASELINE_SEED_EDGES (${#SEED_FILES[@]} seeds)"

TRIALS_NDJSON="$OUT_DIR/trials.ndjson"
: >"$TRIALS_NDJSON"
SUMMARY_NDJSON="$WORK_DIR/summary.ndjson"
: >"$SUMMARY_NDJSON"

for raw_pol in "${RAW_POLICIES[@]}"; do
	pol="${raw_pol//;/,}"
	pol_slug="${pol//[:,]/_}"
	[ "$pol" = "full" ] && pol_slug="full"
	pol_corpus="$OUT_DIR/corpus_${pol_slug}"
	rm -rf "$pol_corpus"
	mkdir -p "$pol_corpus"
	cp "$SEED_DIR"/* "$pol_corpus"/

	total_wall_ms=0
	total_solver_us=0
	total_cands=0
	total_sym_bytes=0
	total_input_bytes=0
	timeouts=0
	trial_count=0
	cand_idx=0

	for rseed in "${SEEDS[@]}"; do
		for sf in "${SEED_FILES[@]}"; do
			trial_count=$((trial_count + 1))
			sname="$(basename "$sf")"
			t_out="$WORK_DIR/out_${pol_slug}_${rseed}_${sname}"
			stats_f="$WORK_DIR/stats_${pol_slug}_${rseed}_${sname}.json"
			err_f="$WORK_DIR/err_${pol_slug}_${rseed}_${sname}.log"
			rm -rf "$t_out" "$stats_f" "$err_f"
			mkdir -p "$t_out"

			local_env=(
				env -u SYMCC_SYMBOLIC_RANGES -u SYMCC_SELECTIVE_MODE
				SYMCC_OUTPUT_DIR="$t_out"
				SYMCC_ENABLE_LINEARIZATION=1
				SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS"
				SYMCC_MAX_TOTAL_SOLVER_TIME_MS="$MAX_TOTAL_SOLVER_TIME_MS"
				SYMCC_RANDOM_SEED="$rseed"
				SYMCC_SELECTIVE_STATS_FILE="$stats_f"
			)
			if [ "$pol" != "full" ]; then
				local_env+=(SYMCC_SELECTIVE_MODE=all SYMCC_SYMBOLIC_RANGES="$pol")
			else
				local_env+=(SYMCC_SELECTIVE_MODE=all)
			fi

			t0="$(date +%s%3N)"
			rc=0
			timeout -k 2 "$RUN_TIMEOUT_SEC" "${local_env[@]}" "$SYMCC_BIN" <"$sf" >/dev/null 2>"$err_f" || rc=$?
			t1="$(date +%s%3N)"
			wall_ms=$((t1 - t0))
			timed_out=false
			if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
				timed_out=true
				timeouts=$((timeouts + 1))
			fi

			cands=0
			for cf in "$t_out"/*; do
				[ -f "$cf" ] || continue
				cands=$((cands + 1))
				cand_idx=$((cand_idx + 1))
				cp -f "$cf" "$pol_corpus/c_${cand_idx}"
			done

			solver_us=0
			if [ -s "$stats_f" ]; then
				solver_us="$(jq -r '.solver_time_us // 0' "$stats_f" 2>/dev/null || echo 0)"
				sbytes="$(jq -r '.symbolic_bytes // 0' "$stats_f" 2>/dev/null || echo 0)"
				ibytes="$(jq -r '.total_bytes // 0' "$stats_f" 2>/dev/null || echo 0)"
			else
				sbytes=0
				ibytes="$(stat -c%s "$sf")"
			fi
			if [ "$solver_us" -eq 0 ] && [ -s "$err_f" ]; then
				parsed_us="$(grep '\[STAT\] SMT:' "$err_f" | tail -n 1 | sed -n 's/.*"solving_time"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')"
				[ -n "$parsed_us" ] && solver_us="$parsed_us"
			fi

			total_wall_ms=$((total_wall_ms + wall_ms))
			total_solver_us=$((total_solver_us + solver_us))
			total_cands=$((total_cands + cands))
			total_sym_bytes=$((total_sym_bytes + sbytes))
			total_input_bytes=$((total_input_bytes + ibytes))

			jq -cn \
				--arg policy "$pol" \
				--arg seed_file "$sname" \
				--argjson random_seed "$rseed" \
				--argjson rc "$rc" \
				--argjson timed_out "$timed_out" \
				--argjson wall_ms "$wall_ms" \
				--argjson solver_time_us "$solver_us" \
				--argjson candidates "$cands" \
				--argjson symbolic_bytes "$sbytes" \
				--argjson total_bytes "$ibytes" \
				'{policy:$policy, seed_file:$seed_file, random_seed:$random_seed, rc:$rc, timed_out:$timed_out, wall_ms:$wall_ms, solver_time_us:$solver_time_us, candidates:$candidates, symbolic_bytes:$symbolic_bytes, total_bytes:$total_bytes}' >>"$TRIALS_NDJSON"
		done
	done

	edges="$(denoised_edge_count "$pol_corpus")"
	gain=$((edges - BASELINE_SEED_EDGES))
	log "policy=$pol trials=$trial_count edges=$edges (+$gain) cands=$total_cands timeouts=$timeouts wall_ms=$total_wall_ms solver_s=$(awk -v u="$total_solver_us" 'BEGIN{printf "%.3f", u/1e6}')"

	jq -cn \
		--arg policy "$pol" \
		--argjson trials "$trial_count" \
		--argjson baseline_seed_edges "$BASELINE_SEED_EDGES" \
		--argjson stable_unique_edges "$edges" \
		--argjson edge_gain_over_seeds "$gain" \
		--argjson total_candidates "$total_cands" \
		--argjson timeouts "$timeouts" \
		--argjson total_wall_ms "$total_wall_ms" \
		--argjson total_solver_us "$total_solver_us" \
		--argjson total_symbolic_bytes "$total_sym_bytes" \
		--argjson total_input_bytes "$total_input_bytes" \
		'{
			policy: $policy,
			trials: $trials,
			baseline_seed_edges: $baseline_seed_edges,
			stable_unique_edges: $stable_unique_edges,
			edge_gain_over_seeds: $edge_gain_over_seeds,
			total_candidates: $total_candidates,
			candidates_per_trial: (($total_candidates / $trials) * 100 | round / 100),
			timeouts: $timeouts,
			mean_wall_ms: (($total_wall_ms / $trials) * 100 | round / 100),
			total_solver_sec: (($total_solver_us / 1000000) * 1000 | round / 1000),
			mean_solver_sec: ((($total_solver_us / $trials) / 1000000) * 1000 | round / 1000),
			symbolic_byte_ratio: (if $total_input_bytes > 0 then (($total_symbolic_bytes / $total_input_bytes) * 10000 | round / 10000) else 0 end)
		}' >>"$SUMMARY_NDJSON"
done

JSON_OUT="$OUT_DIR/libpcap_range_sweep.json"
TSV_OUT="$OUT_DIR/libpcap_range_sweep.tsv"
jq -n \
	--arg schema_version "libpcap-range-sweep/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg afl_bin "$AFL_BIN" \
	--arg symcc_bin "$SYMCC_BIN" \
	--argjson solver_timeout_ms "$SOLVER_TIMEOUT_MS" \
	--argjson max_total_solver_time_ms "$MAX_TOTAL_SOLVER_TIME_MS" \
	--argjson run_timeout_sec "$RUN_TIMEOUT_SEC" \
	--slurpfile policies "$SUMMARY_NDJSON" \
	--slurpfile trials "$TRIALS_NDJSON" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		afl_bin: $afl_bin,
		symcc_bin: $symcc_bin,
		solver_timeout_ms: $solver_timeout_ms,
		max_total_solver_time_ms: $max_total_solver_time_ms,
		run_timeout_sec: $run_timeout_sec,
		policies: $policies,
		trials: $trials
	}' >"$JSON_OUT"

{
	printf 'policy\ttrials\tstable_unique_edges\tedge_gain_over_seeds\ttotal_candidates\tcandidates_per_trial\ttimeouts\tmean_wall_ms\tmean_solver_sec\tsymbolic_byte_ratio\n'
	jq -r '.policies[] | [.policy, .trials, .stable_unique_edges, .edge_gain_over_seeds, .total_candidates, .candidates_per_trial, .timeouts, .mean_wall_ms, .mean_solver_sec, .symbolic_byte_ratio] | @tsv' "$JSON_OUT"
} >"$TSV_OUT"

log "Wrote $JSON_OUT and $TSV_OUT"
