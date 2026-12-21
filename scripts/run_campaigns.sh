#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SUITES_CSV="rq2,rq3"
DEFAULT_DURATION="6h"
RQ2_DURATION=""
RQ3_DURATION=""
DEFAULT_SAMPLE_INTERVAL=""
RQ2_SAMPLE_INTERVAL=""
RQ3_SAMPLE_INTERVAL=""
REPEATS=3
PARALLEL_SLOTS=3
SOLVER_TIMEOUT_MS=500
RQ2_TARGETS_CSV="bind9,unbound"
RQ3_TARGETS_CSV="c-ares,libpcap,libpng,zlib"
OUT_ROOT="$ROOT_DIR/experiments/results"
LOG_FILE=""
REUSE_COMPLETED=1
INCLUDE_THIRD_PARTY=0
INCLUDE_PRODUCER_ABLATION=0
INCLUDE_COMBINED_MUTATOR_ARM=0
TMUX_SESSION=""
DRY_RUN=0

usage() {
	cat <<'EOF'
Usage: scripts/run_campaigns.sh [options]

Unified campaign launcher with configurable per-run duration (RQ1 / RQ2 / RQ3).
Duration values accept integer seconds or suffixes: s, m, h, d (e.g., 10800, 30m, 3h, 6h, 1d).

Options:
  --suites <csv>                Suites to run in order: any subset of rq1,rq2,rq3 (default: rq2,rq3)
  --duration <dur>              Default per-run wall-clock duration for RQ2/RQ3 (default: 6h)
  --rq2-duration <dur>          Override per-run duration for RQ2 (default: --duration)
  --rq3-duration <dur>          Override per-run duration for RQ3 (default: --duration)
  --sample-interval <dur>       Default timeseries sampling interval (default: auto from duration)
  --rq2-sample-interval <dur>   Override sampling interval for RQ2
  --rq3-sample-interval <dur>   Override sampling interval for RQ3
  --repeats <N>                 Independent repeats per (target, arm) (default: 3)
  --parallel-slots <K>          Concurrent 2-core slots (default: 3; needs >= 2*K cores)
  --solver-timeout-ms <MS>      SymCC per-query solver timeout in ms (default: 500)
  --rq2-targets <csv>           Override RQ2 target list (default: bind9,unbound)
  --rq3-targets <csv>           Override RQ3 target list (default: c-ares,libpcap,libpng,zlib)
  --output-root <dir>           Results root directory (default: experiments/results)
  --log-file <path>             Master log path (default: <output-root>/campaign_master.log)
  --include-third-party          Pass --include-third-party to RQ2/RQ3 campaigns (SymQEMU/ResolverFuzz/ResolFuzz)
  --include-producer-ablation    Pass --include-producer-ablation to RQ2/RQ3 campaigns (2x2 producer ablation)
  --include-combined-mutator-arm Pass --include-combined-mutator-arm to RQ2 campaign (6th arm selective_symcc_afl_mutator)
  --no-reuse                    Do not pass --reuse-completed to underlying campaign scripts
  --tmux [session_name]         Launch detached inside a tmux session (default name: symcc_campaigns)
  --dry-run                     Print resolved schedule and commands without executing
  -h, --help                    Show this help message

Examples:
  # Run RQ2 (6h) then RQ3 (3h) in tmux with 3 parallel slots
  bash scripts/run_campaigns.sh --rq2-duration 6h --rq3-duration 3h --parallel-slots 3 --tmux

  # Run only RQ3 for 3 hours with 10-minute sampling
  bash scripts/run_campaigns.sh --suites rq3 --duration 3h --sample-interval 10m

  # Run full pipeline (RQ1 + RQ2 + RQ3) with 24h budget
  bash scripts/run_campaigns.sh --suites rq1,rq2,rq3 --duration 24h --parallel-slots 8
EOF
}

parse_duration_sec() {
	local raw="$1"
	local flag_name="$2"
	local num unit mult=1
	if [[ "$raw" =~ ^([0-9]+)([smhdSMHD]?)$ ]]; then
		num="${BASH_REMATCH[1]}"
		unit="${BASH_REMATCH[2]}"
	else
		printf 'ERROR: invalid duration for %s: %s (expected e.g. 30m, 3h, 6h, 10800s, 10800)\n' "$flag_name" "$raw" >&2
		exit 2
	fi
	case "$unit" in
		""|s|S) mult=1 ;;
		m|M) mult=60 ;;
		h|H) mult=3600 ;;
		d|D) mult=86400 ;;
	esac
	local sec=$((num * mult))
	if [ "$sec" -le 0 ]; then
		printf 'ERROR: duration for %s must be > 0 (got %s)\n' "$flag_name" "$raw" >&2
		exit 2
	fi
	printf '%s\n' "$sec"
}

auto_sample_interval_sec() {
	local wall_sec="$1"
	local interval=60
	if [ "$wall_sec" -ge 43200 ]; then
		interval=1800
	elif [ "$wall_sec" -ge 14400 ]; then
		interval=900
	elif [ "$wall_sec" -ge 3600 ]; then
		interval=600
	elif [ "$wall_sec" -ge 900 ]; then
		interval=120
	fi
	if [ "$interval" -gt "$wall_sec" ]; then
		interval="$wall_sec"
	fi
	printf '%s\n' "$interval"
}

format_duration() {
	local sec="$1"
	if [ $((sec % 3600)) -eq 0 ]; then
		printf '%sh' "$((sec / 3600))"
	elif [ $((sec % 60)) -eq 0 ]; then
		printf '%sm' "$((sec / 60))"
	else
		printf '%ss' "$sec"
	fi
}

require_pos_int() {
	local val="$1"
	local flag_name="$2"
	if ! [[ "$val" =~ ^[0-9]+$ ]] || [ "$val" -le 0 ]; then
		printf 'ERROR: %s must be a positive integer (got %s)\n' "$flag_name" "$val" >&2
		exit 2
	fi
}

require_value() {
	local flag_name="$1"
	local remaining="$2"
	if [ "$remaining" -lt 2 ]; then
		printf 'ERROR: %s requires a value\n' "$flag_name" >&2
		exit 2
	fi
}

ORIG_ARGS=()
while [ "$#" -gt 0 ]; do
	case "$1" in
		--suites) require_value "$1" "$#"; SUITES_CSV="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--duration) require_value "$1" "$#"; DEFAULT_DURATION="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq2-duration) require_value "$1" "$#"; RQ2_DURATION="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq3-duration) require_value "$1" "$#"; RQ3_DURATION="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--sample-interval) require_value "$1" "$#"; DEFAULT_SAMPLE_INTERVAL="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq2-sample-interval) require_value "$1" "$#"; RQ2_SAMPLE_INTERVAL="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq3-sample-interval) require_value "$1" "$#"; RQ3_SAMPLE_INTERVAL="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--repeats) require_value "$1" "$#"; REPEATS="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--parallel-slots) require_value "$1" "$#"; PARALLEL_SLOTS="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--solver-timeout-ms) require_value "$1" "$#"; SOLVER_TIMEOUT_MS="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq2-targets) require_value "$1" "$#"; RQ2_TARGETS_CSV="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--rq3-targets) require_value "$1" "$#"; RQ3_TARGETS_CSV="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--output-root) require_value "$1" "$#"; OUT_ROOT="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--log-file) require_value "$1" "$#"; LOG_FILE="$2"; ORIG_ARGS+=("$1" "$2"); shift 2 ;;
		--include-third-party) INCLUDE_THIRD_PARTY=1; ORIG_ARGS+=("$1"); shift ;;
		--include-producer-ablation) INCLUDE_PRODUCER_ABLATION=1; ORIG_ARGS+=("$1"); shift ;;
		--include-combined-mutator-arm) INCLUDE_COMBINED_MUTATOR_ARM=1; ORIG_ARGS+=("$1"); shift ;;
		--no-reuse) REUSE_COMPLETED=0; ORIG_ARGS+=("$1"); shift ;;
		--tmux)
			if [ "$#" -ge 2 ] && [[ "$2" != --* ]] && [[ "$2" != -* ]]; then
				TMUX_SESSION="$2"
				shift 2
			else
				TMUX_SESSION="symcc_campaigns"
				shift
			fi
			;;
		--dry-run) DRY_RUN=1; ORIG_ARGS+=("$1"); shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

require_pos_int "$REPEATS" "--repeats"
require_pos_int "$PARALLEL_SLOTS" "--parallel-slots"
require_pos_int "$SOLVER_TIMEOUT_MS" "--solver-timeout-ms"

DEFAULT_WALL_SEC="$(parse_duration_sec "$DEFAULT_DURATION" "--duration")"
RQ2_WALL_SEC="$DEFAULT_WALL_SEC"
RQ3_WALL_SEC="$DEFAULT_WALL_SEC"
[ -n "$RQ2_DURATION" ] && RQ2_WALL_SEC="$(parse_duration_sec "$RQ2_DURATION" "--rq2-duration")"
[ -n "$RQ3_DURATION" ] && RQ3_WALL_SEC="$(parse_duration_sec "$RQ3_DURATION" "--rq3-duration")"

if [ -n "$RQ2_SAMPLE_INTERVAL" ]; then
	RQ2_SAMPLE_SEC="$(parse_duration_sec "$RQ2_SAMPLE_INTERVAL" "--rq2-sample-interval")"
elif [ -n "$DEFAULT_SAMPLE_INTERVAL" ]; then
	RQ2_SAMPLE_SEC="$(parse_duration_sec "$DEFAULT_SAMPLE_INTERVAL" "--sample-interval")"
else
	RQ2_SAMPLE_SEC="$(auto_sample_interval_sec "$RQ2_WALL_SEC")"
fi

if [ -n "$RQ3_SAMPLE_INTERVAL" ]; then
	RQ3_SAMPLE_SEC="$(parse_duration_sec "$RQ3_SAMPLE_INTERVAL" "--rq3-sample-interval")"
elif [ -n "$DEFAULT_SAMPLE_INTERVAL" ]; then
	RQ3_SAMPLE_SEC="$(parse_duration_sec "$DEFAULT_SAMPLE_INTERVAL" "--sample-interval")"
else
	RQ3_SAMPLE_SEC="$(auto_sample_interval_sec "$RQ3_WALL_SEC")"
fi

IFS=',' read -r -a SUITES <<< "$SUITES_CSV"
if [ "${#SUITES[@]}" -eq 0 ]; then
	printf 'ERROR: --suites must not be empty\n' >&2
	exit 2
fi
for s in "${SUITES[@]}"; do
	case "$s" in
		rq1|rq2|rq3) ;;
		*) printf 'ERROR: invalid suite in --suites: %s (allowed: rq1,rq2,rq3)\n' "$s" >&2; exit 2 ;;
	esac
done

[ -n "$LOG_FILE" ] || LOG_FILE="$OUT_ROOT/campaign_master.log"

if [ -n "$TMUX_SESSION" ]; then
	if ! command -v tmux >/dev/null 2>&1; then
		printf 'ERROR: --tmux requested but tmux is not installed\n' >&2
		exit 2
	fi
	if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
		printf 'ERROR: tmux session already exists: %s\n' "$TMUX_SESSION" >&2
		exit 2
	fi
	cmd_quoted="$(printf '%q ' bash "$ROOT_DIR/scripts/run_campaigns.sh" ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"})"
	if [ "$DRY_RUN" -eq 1 ]; then
		printf '[dry-run] tmux new-session -d -s %q %q\n' "$TMUX_SESSION" "$cmd_quoted"
		exit 0
	fi
	tmux new-session -d -s "$TMUX_SESSION" "$cmd_quoted"
	printf '[campaigns] launched in tmux session %s (log: %s)\n' "$TMUX_SESSION" "$LOG_FILE"
	exit 0
fi

build_suite_cmd() {
	local suite="$1"
	local -n out_arr="$2"
	out_arr=()
	case "$suite" in
		rq1)
			out_arr=(
				env "OUT_DIR=$OUT_ROOT/rq1"
				stdbuf -oL -eL bash "$ROOT_DIR/scripts/run_rq1_solver_timeout_sensitivity.sh"
			)
			[ "$REUSE_COMPLETED" -eq 1 ] && out_arr+=(--reuse-completed)
			;;
		rq2)
			out_arr=(
				stdbuf -oL -eL bash "$ROOT_DIR/scripts/run_server_24h_campaigns.sh"
				--suite rq2
				--wall-sec "$RQ2_WALL_SEC"
				--repeats "$REPEATS"
				--sample-interval-sec "$RQ2_SAMPLE_SEC"
				--parallel-slots "$PARALLEL_SLOTS"
				--solver-timeout-ms "$SOLVER_TIMEOUT_MS"
				--rq2-targets "$RQ2_TARGETS_CSV"
				--output-dir "$OUT_ROOT/rq2"
			)
			[ "$INCLUDE_THIRD_PARTY" -eq 1 ] && out_arr+=(--include-third-party)
			[ "$INCLUDE_PRODUCER_ABLATION" -eq 1 ] && out_arr+=(--include-producer-ablation)
			[ "$INCLUDE_COMBINED_MUTATOR_ARM" -eq 1 ] && out_arr+=(--include-combined-mutator-arm)
			[ "$REUSE_COMPLETED" -eq 1 ] && out_arr+=(--reuse-completed)
			;;
		rq3)
			out_arr=(
				stdbuf -oL -eL bash "$ROOT_DIR/scripts/run_server_24h_campaigns.sh"
				--suite rq3
				--wall-sec "$RQ3_WALL_SEC"
				--repeats "$REPEATS"
				--sample-interval-sec "$RQ3_SAMPLE_SEC"
				--parallel-slots "$PARALLEL_SLOTS"
				--solver-timeout-ms "$SOLVER_TIMEOUT_MS"
				--rq3-targets "$RQ3_TARGETS_CSV"
				--output-dir "$OUT_ROOT/rq3"
			)
			[ "$INCLUDE_THIRD_PARTY" -eq 1 ] && out_arr+=(--include-third-party)
			[ "$INCLUDE_PRODUCER_ABLATION" -eq 1 ] && out_arr+=(--include-producer-ablation)
			[ "$REUSE_COMPLETED" -eq 1 ] && out_arr+=(--reuse-completed)
			;;
	esac
}

if [ "$DRY_RUN" -eq 1 ]; then
	printf '[dry-run] suites=%s repeats=%s parallel_slots=%s solver_timeout_ms=%s reuse=%s\n' \
		"$SUITES_CSV" "$REPEATS" "$PARALLEL_SLOTS" "$SOLVER_TIMEOUT_MS" "$REUSE_COMPLETED"
	printf '[dry-run] rq2: wall=%ss (%s) sample=%ss (%s) targets=%s\n' \
		"$RQ2_WALL_SEC" "$(format_duration "$RQ2_WALL_SEC")" "$RQ2_SAMPLE_SEC" "$(format_duration "$RQ2_SAMPLE_SEC")" "$RQ2_TARGETS_CSV"
	printf '[dry-run] rq3: wall=%ss (%s) sample=%ss (%s) targets=%s\n' \
		"$RQ3_WALL_SEC" "$(format_duration "$RQ3_WALL_SEC")" "$RQ3_SAMPLE_SEC" "$(format_duration "$RQ3_SAMPLE_SEC")" "$RQ3_TARGETS_CSV"
	printf '[dry-run] log_file=%s\n' "$LOG_FILE"
	for suite in "${SUITES[@]}"; do
		build_suite_cmd "$suite" cmd
		printf '[dry-run][%s] ' "$suite"
		printf '%q ' "${cmd[@]}"
		printf '\n'
	done
	exit 0
fi

mkdir -p "$OUT_ROOT" "$(dirname "$LOG_FILE")"
ulimit -c 0
cd "$ROOT_DIR"

{
	printf '================================================================\n'
	printf '[campaigns] start_utc=%s host=%s cpus=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$(nproc)"
	printf '[campaigns] suites=%s repeats=%s parallel_slots=%s solver_timeout_ms=%s reuse=%s\n' \
		"$SUITES_CSV" "$REPEATS" "$PARALLEL_SLOTS" "$SOLVER_TIMEOUT_MS" "$REUSE_COMPLETED"
	printf '[campaigns] rq2_wall=%ss(%s) rq2_sample=%ss(%s) | rq3_wall=%ss(%s) rq3_sample=%ss(%s)\n' \
		"$RQ2_WALL_SEC" "$(format_duration "$RQ2_WALL_SEC")" "$RQ2_SAMPLE_SEC" "$(format_duration "$RQ2_SAMPLE_SEC")" \
		"$RQ3_WALL_SEC" "$(format_duration "$RQ3_WALL_SEC")" "$RQ3_SAMPLE_SEC" "$(format_duration "$RQ3_SAMPLE_SEC")"
	printf '[campaigns] core_pattern=%s afl_fuzz=%s\n' \
		"$(cat /proc/sys/kernel/core_pattern 2>/dev/null || echo unknown)" \
		"$(afl-fuzz --version 2>&1 | head -n 1 || true)"
	printf '[campaigns] disk_free=%s\n' "$(df -h / | awk 'NR==2 {print $4 " / " $2 " (" $5 " used)"}')"
	printf '================================================================\n'

	idx=0
	total="${#SUITES[@]}"
	for suite in "${SUITES[@]}"; do
		idx=$((idx + 1))
		build_suite_cmd "$suite" cmd
		printf '[campaigns] >>> STAGE %d/%d: Launching %s at %s\n' \
			"$idx" "$total" "${suite^^}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
		"${cmd[@]}"
		printf '[campaigns] >>> STAGE %d/%d: %s COMPLETE at %s (disk_free=%s)\n' \
			"$idx" "$total" "${suite^^}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(df -h / | awk 'NR==2 {print $4}')"
	done

	printf '================================================================\n'
	printf '[campaigns] ALL REQUESTED SUITES (%s) COMPLETE at %s\n' \
		"$SUITES_CSV" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	printf '================================================================\n'
} 2>&1 | tee -a "$LOG_FILE"
