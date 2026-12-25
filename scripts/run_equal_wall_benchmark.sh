#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"
source "$ROOT_DIR/scripts/lib/experiment_cpu_accounting.sh"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"
log() { printf '[eq-bench][%s][%s][r%s] %s\n' "$TARGET" "$ARM" "$REPEAT_INDEX" "$*"; }
die() { printf '[eq-bench][ERROR] %s\n' "$*" >&2; exit 1; }
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
HELPER_BIN="${HELPER_BIN:-$RELEASE_DIR/symcc_fuzzing_helper}"
MUTATOR_LIB="${MUTATOR_LIB:-$RELEASE_DIR/libafl_dst1_mutator.so}"
AFL_FUZZ_BIN="${AFL_FUZZ_BIN:-$(command -v afl-fuzz || echo /usr/local/bin/afl-fuzz)}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"
TIME_BIN="${TIME_BIN:-/usr/bin/time}"

TARGET=""
ARM=""
WALL_SEC=60
OUTPUT_DIR=""
REPEAT_INDEX=1
SAMPLE_INTERVAL_SEC=0
PORT_BASE=55600
RANDOM_SEED=1337
AFL_TIMEOUT_MS=2000
SOLVER_TIMEOUT_MS=500
MAX_TOTAL_SOLVER_TIME_MS="${SYMCC_MAX_TOTAL_SOLVER_TIME_MS:-}"
SYMCC_RUN_TIMEOUT_SEC_VAL="${SYMCC_RUN_TIMEOUT_SEC:-}"
PRODUCER_PROFILE=""
TIMESERIES_MODE="offline"
OPPORTUNISTIC_WORKER2="${OPPORTUNISTIC_WORKER2:-0}"
OPPORTUNISTIC_IDLE_RESUME_MS="${OPPORTUNISTIC_IDLE_RESUME_MS:-2000}"
OPPORTUNISTIC_MIN_ACTIVE_MS="${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}"
MAX_SYMCC_INPUT_BYTES="${MAX_SYMCC_INPUT_BYTES:-0}"
MANIFEST_ONLY=0
CPU_SET=""

usage() {
	cat <<'EOF'
Usage: scripts/run_equal_wall_benchmark.sh --target <name> --arm <arm> --wall-sec <sec> --output-dir <dir> [options]
  --target <name>                 bind9 | unbound | dnsmasq | c-ares | libpcap | libpng | zlib
  --arm <arm>                     afl_pp | afl_cmplog | afl_dst1_mutator | full_symcc_afl | selective_symcc_afl | selective_symcc_afl_mutator | symqemu_afl
  --wall-sec <sec>                Equal wall-clock budget in seconds (e.g. 60, 180, 86400)
  --output-dir <dir>              Output directory for this run
  --repeat-index <N>              Repeat index (default: 1)
  --sample-interval-sec <S>       Periodic timeseries sampling interval in sec (0 = final point only)
  --port-base <P>                 Base UDP port for BIND9 worker isolation (default: 55600)
  --seed <S>                      AFL++ deterministic random seed (default: 1337)
  --solver-timeout-ms <MS>        SymCC per-query solver timeout ms (default: 500)
  --max-total-solver-time-ms <MS> Optional per-seed cumulative SymCC solver budget ms (SYMCC_MAX_TOTAL_SOLVER_TIME_MS)
  --symcc-run-timeout-sec <S>     Optional per-seed SymCC process timeout sec (SYMCC_RUN_TIMEOUT_SEC)
  --producer-profile <P>          legacy | optimized (default: optimized)
  --timeseries-mode <M>           offline | online (default: offline; zero in-run showmap interference)
  --opportunistic-worker2         Opt-in: share Worker 2 with a SIGSTOP/SIGCONT companion AFL secondary during SymCC idle
  --opportunistic-min-active-ms <MS>
                                  Optional minimum companion AFL active burst window in ms before pausing (default: 0)
  --max-symcc-input-bytes <N>     Optional hard input-size cap in bytes for SymCC helper (default: 0 = unlimited)
  --cpu-set <CPU,CPU>             Two CPU IDs inherited by workers and coverage scoring
  --manifest-only                 Write the expected run manifest and exit
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--target) TARGET="$2"; shift 2 ;;
		--arm) ARM="$2"; shift 2 ;;
		--wall-sec) WALL_SEC="$2"; shift 2 ;;
		--output-dir) OUTPUT_DIR="$2"; shift 2 ;;
		--repeat-index) REPEAT_INDEX="$2"; shift 2 ;;
		--sample-interval-sec) SAMPLE_INTERVAL_SEC="$2"; shift 2 ;;
		--port-base) PORT_BASE="$2"; shift 2 ;;
		--seed) RANDOM_SEED="$2"; shift 2 ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--max-total-solver-time-ms) MAX_TOTAL_SOLVER_TIME_MS="$2"; shift 2 ;;
		--symcc-run-timeout-sec) SYMCC_RUN_TIMEOUT_SEC_VAL="$2"; shift 2 ;;
		--producer-profile) PRODUCER_PROFILE="$2"; shift 2 ;;
		--timeseries-mode) TIMESERIES_MODE="$2"; shift 2 ;;
		--opportunistic-worker2) OPPORTUNISTIC_WORKER2=1; shift ;;
		--opportunistic-min-active-ms) OPPORTUNISTIC_MIN_ACTIVE_MS="$2"; shift 2 ;;
		--max-symcc-input-bytes) MAX_SYMCC_INPUT_BYTES="$2"; shift 2 ;;
		--cpu-set) CPU_SET="$2"; shift 2 ;;
		--manifest-only) MANIFEST_ONLY=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

[ -n "$TARGET" ] || { printf 'ERROR: --target required\n' >&2; exit 2; }
[ -n "$ARM" ] || { printf 'ERROR: --arm required\n' >&2; exit 2; }
[ -n "$OUTPUT_DIR" ] || { printf 'ERROR: --output-dir required\n' >&2; exit 2; }
experiment_load_allowed_cpus "$$" || die "cannot read process CPU affinity"
if [ -z "$CPU_SET" ]; then
	CPU_SET="$(experiment_cpu_pair 0)" || die "fewer than two CPUs are available"
fi
[[ "$CPU_SET" =~ ^[0-9]+,[0-9]+$ ]] || die "--cpu-set must contain exactly two comma-separated CPU IDs"
left_cpu="${CPU_SET%,*}"
right_cpu="${CPU_SET#*,}"
[ "$left_cpu" != "$right_cpu" ] || die "--cpu-set must contain two distinct CPUs"
taskset -c "$CPU_SET" true 2>/dev/null || die "requested CPU set is unavailable: $CPU_SET"

if [ -z "$PRODUCER_PROFILE" ]; then
	case "$ARM" in
		*_legacy) PRODUCER_PROFILE="legacy" ;;
		*) PRODUCER_PROFILE="optimized" ;;
	esac
fi
[ "$PRODUCER_PROFILE" = "legacy" ] || [ "$PRODUCER_PROFILE" = "optimized" ] ||
	die "unsupported producer profile: $PRODUCER_PROFILE"
[ "$TIMESERIES_MODE" = "offline" ] || [ "$TIMESERIES_MODE" = "online" ] ||
	die "unsupported timeseries mode: $TIMESERIES_MODE"

if [ "$ARM" = "symqemu_afl" ]; then
	if [ "$MANIFEST_ONLY" -eq 1 ]; then
		afl_binary="$ROOT_DIR/$(jq -er --arg t "$TARGET" '.targets[$t].build_recipes.afl.binary_relpath' "$LOCK_FILE")"
		seed_dir="$ROOT_DIR/$(jq -er --arg t "$TARGET" '.targets[$t].seed_dir' "$LOCK_FILE")"
		seed_hash="$(cd "$seed_dir" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')"
		afl_artifact_hash="$(experiment_locked_binary_digest "$afl_binary" "$TARGET")"
		manifest_dir="$OUTPUT_DIR"
		mkdir -p "$manifest_dir"
		manifest_payload="$manifest_dir/.run_manifest_payload.json"
		jq -n \
			--arg target "$TARGET" \
			--arg arm "$ARM" \
			--argjson repeat_index "$REPEAT_INDEX" \
			--argjson wall_sec "$WALL_SEC" \
			--argjson random_seed "$RANDOM_SEED" \
			--arg cpu_set "$CPU_SET" \
			--arg seed_sha256 "$seed_hash" \
			--arg afl_binary_sha256 "$(sha256sum "$afl_binary" | awk '{print $1}')" \
			--arg afl_artifact_sha256 "$afl_artifact_hash" \
			--arg benchmark_lock_sha256 "$(sha256sum "$LOCK_FILE" | awk '{print $1}')" \
			--arg source_revision "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
			--arg script_sha256 "$(sha256sum "$ROOT_DIR/scripts/run_third_party_baseline.sh" | awk '{print $1}')" \
			--arg runner_sha256 "$(sha256sum "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" | awk '{print $1}')" \
			'{
				schema_version: 1,
				target: $target,
				arm: $arm,
				repeat_index: $repeat_index,
				wall_sec: $wall_sec,
				random_seed: $random_seed,
				cpu_set: $cpu_set,
				seed_corpus_sha256: $seed_sha256,
				binaries: {
					afl_sha256:$afl_binary_sha256,
					afl_artifact_sha256:$afl_artifact_sha256
				},
				benchmark_lock_sha256: $benchmark_lock_sha256,
				source_revision: $source_revision,
				third_party_runner_sha256: $script_sha256,
				run_runner_sha256:$runner_sha256
			}' >"$manifest_payload"
		fingerprint="$(jq -cS . "$manifest_payload" | sha256sum | awk '{print $1}')"
		jq --arg fingerprint "$fingerprint" \
			'. + {fingerprint: $fingerprint}' "$manifest_payload" >"$manifest_dir/run_manifest.json"
		rm -f "$manifest_payload"
		exit 0
	fi
	exec bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
		--baseline symqemu \
		--mode run \
		--target "$TARGET" \
		--wall-sec "$WALL_SEC" \
		--repeat-index "$REPEAT_INDEX" \
		--seed "$RANDOM_SEED" \
		--cpu-set "$CPU_SET" \
		--port-base "$PORT_BASE" \
		--output-dir "$OUTPUT_DIR"
fi

lock_get() {
	jq -er --arg t "$TARGET" ".targets[\$t] | $1" "$LOCK_FILE"
}

lock_ld_paths() {
	local mode="$1"
	local out="" relp
	while IFS= read -r relp; do
		[ -n "$relp" ] || continue
		out="${out:+$out:}$ROOT_DIR/$relp"
	done < <(jq -r --arg t "$TARGET" --arg m "$mode" '.targets[$t].build_recipes[$m].ld_library_paths_rel[]' "$LOCK_FILE")
	printf '%s' "$out"
}

AFL_BIN="$ROOT_DIR/$(lock_get '.build_recipes.afl.binary_relpath')"
CMPLOG_BIN="$ROOT_DIR/$(lock_get '.build_recipes.cmplog.binary_relpath')"
SYMCC_BIN="$ROOT_DIR/$(lock_get '.build_recipes.symcc.binary_relpath')"
SEED_DIR="$ROOT_DIR/$(lock_get '.seed_dir')"
AFL_LD="$(lock_ld_paths afl)"
CMPLOG_LD="$(lock_ld_paths cmplog)"
SYMCC_LD="$(lock_ld_paths symcc)"
SEL_MODE="$(jq -r --arg t "$TARGET" '.targets[$t].selective_config.symcc_selective_mode // ""' "$LOCK_FILE")"
SEL_RANGES="$(jq -r --arg t "$TARGET" '.targets[$t].selective_config.symcc_symbolic_ranges // ""' "$LOCK_FILE")"

[ -x "$AFL_BIN" ] || die "missing AFL binary: $AFL_BIN"
[ -x "$CMPLOG_BIN" ] || die "missing CmpLog binary: $CMPLOG_BIN"
[ -x "$SYMCC_BIN" ] || die "missing SymCC binary: $SYMCC_BIN"
[ -d "$SEED_DIR" ] || die "missing seed dir: $SEED_DIR"

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

seed_corpus_sha256="$(
	cd "$SEED_DIR"
	find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
)"
source_revision="$(git -C "$ROOT_DIR" rev-parse HEAD)"
working_tree_diff_sha256="$(git -C "$ROOT_DIR" diff --binary HEAD | sha256sum | awk '{print $1}')"
afl_binary_sha256="$(sha256sum "$AFL_BIN" | awk '{print $1}')"
cmplog_binary_sha256="$(sha256sum "$CMPLOG_BIN" | awk '{print $1}')"
symcc_binary_sha256="$(sha256sum "$SYMCC_BIN" | awk '{print $1}')"
afl_artifact_sha256="$(experiment_locked_binary_digest "$AFL_BIN" "$TARGET")"
cmplog_artifact_sha256="$(experiment_locked_binary_digest "$CMPLOG_BIN" "$TARGET")"
symcc_artifact_sha256="$(experiment_locked_binary_digest "$SYMCC_BIN" "$TARGET")"
lock_sha256="$(sha256sum "$LOCK_FILE" | awk '{print $1}')"
strict_ir_check_status="not_run"
helper_fast_bitmap=0
helper_batch_filter=0
helper_edge_only_filter=0
helper_expand_queue=0
helper_binary_sha256="not_applicable"
mutator_binary_sha256="not_applicable"
case "$ARM" in
	selective_symcc_afl_mutator*)
	helper_binary_sha256="$(sha256sum "$HELPER_BIN" | awk '{print $1}')"
	mutator_binary_sha256="$(sha256sum "$MUTATOR_LIB" | awk '{print $1}')"
	if [ "$PRODUCER_PROFILE" = "optimized" ]; then
		helper_fast_bitmap=1
		helper_batch_filter=1
		helper_edge_only_filter=1
		helper_expand_queue=1
	fi
	;;
	full_symcc_afl*|selective_symcc_afl*)
	helper_binary_sha256="$(sha256sum "$HELPER_BIN" | awk '{print $1}')"
	if [ "$PRODUCER_PROFILE" = "optimized" ]; then
		helper_fast_bitmap=1
		helper_batch_filter=1
		helper_edge_only_filter=1
		helper_expand_queue=1
	fi
	;;
afl_dst1_mutator)
	mutator_binary_sha256="$(sha256sum "$MUTATOR_LIB" | awk '{print $1}')"
	;;
esac

optional_uint_json() {
	local raw="$1"
	if [ -n "$raw" ] && [[ "$raw" =~ ^[0-9]+$ ]]; then
		printf '%s' "$raw"
	else
		printf 'null'
	fi
}

max_total_solver_time_ms_json="$(optional_uint_json "$MAX_TOTAL_SOLVER_TIME_MS")"
symcc_run_timeout_sec_json="$(optional_uint_json "$SYMCC_RUN_TIMEOUT_SEC_VAL")"
max_expr_mix_score_json="$(optional_uint_json "${SYMCC_MAX_EXPR_MIX_SCORE:-}")"
max_expr_depth_json="$(optional_uint_json "${SYMCC_MAX_EXPR_DEPTH:-}")"
site_timeout_limit_json="$(optional_uint_json "${SYMCC_SITE_TIMEOUT_LIMIT:-}")"
max_constraint_deps_json="$(optional_uint_json "${SYMCC_MAX_CONSTRAINT_DEPS:-}")"

manifest_payload="$OUTPUT_DIR/.run_manifest_payload.json"
jq -n \
	--arg target "$TARGET" \
	--arg arm "$ARM" \
	--arg producer_profile "$PRODUCER_PROFILE" \
	--argjson repeat_index "$REPEAT_INDEX" \
	--argjson wall_sec "$WALL_SEC" \
	--argjson sample_interval_sec "$SAMPLE_INTERVAL_SEC" \
	--argjson random_seed "$RANDOM_SEED" \
	--arg cpu_set "$CPU_SET" \
	--argjson solver_timeout_ms "$SOLVER_TIMEOUT_MS" \
	--argjson max_total_solver_time_ms "$max_total_solver_time_ms_json" \
	--argjson symcc_run_timeout_sec "$symcc_run_timeout_sec_json" \
	--argjson max_expr_mix_score "$max_expr_mix_score_json" \
	--argjson max_expr_depth "$max_expr_depth_json" \
	--argjson site_timeout_limit "$site_timeout_limit_json" \
	--argjson max_constraint_deps "$max_constraint_deps_json" \
	--argjson afl_timeout_ms "$AFL_TIMEOUT_MS" \
	--arg seed_corpus_sha256 "$seed_corpus_sha256" \
	--arg benchmark_lock_sha256 "$lock_sha256" \
	--arg strict_ir_check_status "$strict_ir_check_status" \
	--arg source_revision "$source_revision" \
	--arg working_tree_diff_sha256 "$working_tree_diff_sha256" \
	--arg afl_binary_sha256 "$afl_binary_sha256" \
	--arg cmplog_binary_sha256 "$cmplog_binary_sha256" \
	--arg symcc_binary_sha256 "$symcc_binary_sha256" \
	--arg afl_artifact_sha256 "$afl_artifact_sha256" \
	--arg cmplog_artifact_sha256 "$cmplog_artifact_sha256" \
	--arg symcc_artifact_sha256 "$symcc_artifact_sha256" \
	--arg helper_binary_sha256 "$helper_binary_sha256" \
	--arg mutator_binary_sha256 "$mutator_binary_sha256" \
	--arg runner_sha256 "$(sha256sum "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" | awk '{print $1}')" \
	--arg affinity_library_sha256 "$(sha256sum "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh" | awk '{print $1}')" \
	--arg cpu_accounting_library_sha256 "$(sha256sum "$ROOT_DIR/scripts/lib/experiment_cpu_accounting.sh" | awk '{print $1}')" \
	--arg manifest_library_sha256 "$(sha256sum "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh" | awk '{print $1}')" \
	--arg campaign_controller_sha256 "$(sha256sum "$ROOT_DIR/scripts/run_server_24h_campaigns.sh" | awk '{print $1}')" \
	--arg timeseries_mode "$TIMESERIES_MODE" \
	--argjson opportunistic_worker2 "$OPPORTUNISTIC_WORKER2" \
	--argjson opportunistic_min_active_ms "$OPPORTUNISTIC_MIN_ACTIVE_MS" \
	--argjson max_symcc_input_bytes "$MAX_SYMCC_INPUT_BYTES" \
	--arg target_source_commit "$(lock_get '.commit_sha')" \
	--arg selective_mode "$SEL_MODE" \
	--arg selective_ranges "$SEL_RANGES" \
	--argjson helper_fast_bitmap "$helper_fast_bitmap" \
	--argjson helper_batch_filter "$helper_batch_filter" \
	--argjson helper_edge_only_filter "$helper_edge_only_filter" \
	--argjson helper_expand_queue "$helper_expand_queue" \
	'{
		schema_version: 1,
		target: $target,
		arm: $arm,
		producer_profile: $producer_profile,
		repeat_index: $repeat_index,
		wall_sec: $wall_sec,
		sample_interval_sec: $sample_interval_sec,
		timeseries_mode: $timeseries_mode,
		opportunistic_worker2: ($opportunistic_worker2 == 1),
		opportunistic_min_active_ms: $opportunistic_min_active_ms,
		max_symcc_input_bytes: $max_symcc_input_bytes,
		random_seed: $random_seed,
		cpu_set: $cpu_set,
		solver_timeout_ms: $solver_timeout_ms,
		max_total_solver_time_ms: $max_total_solver_time_ms,
		symcc_run_timeout_sec: $symcc_run_timeout_sec,
		nonlinear_defense: {
			max_expr_mix_score: $max_expr_mix_score,
			max_expr_depth: $max_expr_depth,
			site_timeout_limit: $site_timeout_limit,
			max_constraint_deps: $max_constraint_deps
		},
		afl_timeout_ms: $afl_timeout_ms,
		selective_mode: $selective_mode,
		selective_ranges: $selective_ranges,
		target_source_commit: $target_source_commit,
		seed_corpus_sha256: $seed_corpus_sha256,
		benchmark_lock_sha256: $benchmark_lock_sha256,
		strict_ir_check_status: $strict_ir_check_status,
		source_revision: $source_revision,
		working_tree_diff_sha256: $working_tree_diff_sha256,
		binaries: {
			afl_sha256: $afl_binary_sha256,
			cmplog_sha256: $cmplog_binary_sha256,
			symcc_sha256: $symcc_binary_sha256,
			afl_artifact_sha256: $afl_artifact_sha256,
			cmplog_artifact_sha256: $cmplog_artifact_sha256,
			symcc_artifact_sha256: $symcc_artifact_sha256,
			helper_sha256: $helper_binary_sha256,
			mutator_sha256: $mutator_binary_sha256
		},
		runner_sha256: $runner_sha256,
		affinity_library_sha256: $affinity_library_sha256,
		cpu_accounting_library_sha256: $cpu_accounting_library_sha256,
		manifest_library_sha256: $manifest_library_sha256,
		campaign_controller_sha256: $campaign_controller_sha256,
		producer_switches: {
			fast_afl_bitmap: $helper_fast_bitmap,
			batch_filter_outputs: $helper_batch_filter,
			edge_only_filter: $helper_edge_only_filter,
			expand_symcc_queue: $helper_expand_queue
		}
	}' >"$manifest_payload"
manifest_fingerprint="$(jq -cS . "$manifest_payload" | sha256sum | awk '{print $1}')"
jq --arg fingerprint "$manifest_fingerprint" \
	'. + {fingerprint: $fingerprint}' "$manifest_payload" >"$OUTPUT_DIR/run_manifest.json"
rm -f "$manifest_payload"
if [ "$MANIFEST_ONLY" -eq 1 ]; then
	log "wrote expected run manifest fingerprint=$manifest_fingerprint"
	exit 0
fi

render_bind9_conf() {
	local listen_port="$1"
	local forward_port="$2"
	local out_conf="$3"
	local state_dir="${out_conf%.conf}_state"
	mkdir -p "$state_dir"
	sed -e "s|__RUNTIME_STATE_DIR__|$state_dir|g" \
		-e "s/__LISTEN_PORT__/$listen_port/g" \
		-e "s/__FORWARD_PORT__/$forward_port/g" \
		"$ROOT_DIR/named_experiment/runtime/named.conf" >"$out_conf"
}

score_corpus_3run_denoised() {
	local corpus_dir="$1"
	local out_edges_file="$2"
	local score_port_base="$3"
	local sample_time_prefix="${4:-}"
	local tmpd
	tmpd="$(mktemp -d)"
	local nfiles
	nfiles="$(find "$corpus_dir" -maxdepth 1 -type f ! -name 'README.txt' | wc -l)"
	if [ "$nfiles" -eq 0 ]; then
		: >"$out_edges_file"
		rm -rf "$tmpd"
		printf '0\n'
		return 0
	fi

	local r
	for r in 1 2 3; do
		local raw_map="$tmpd/r${r}.map"
		local -a showmap_env=(env)
		local -a showmap_command=()
		if [ "$TARGET" = "bind9" ]; then
			local lport=$((score_port_base + 1))
			local fport=$((score_port_base))
			render_bind9_conf "$lport" "$fport" "$tmpd/named.conf"
			[ -z "$AFL_LD" ] || showmap_env+=(LD_LIBRARY_PATH="$AFL_LD")
			showmap_env+=(
				NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$lport"
				NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80
			)
			showmap_command=(
				"$AFL_SHOWMAP_BIN" -q -e -C -m none -t "$AFL_TIMEOUT_MS"
				-i "$corpus_dir" -o "$raw_map" --
				"$AFL_BIN" -n 1 -g -c "$tmpd/named.conf"
				-A "resolver-afl-symcc:127.0.0.1:$fport"
			)
		else
			[ -z "$AFL_LD" ] || showmap_env+=(LD_LIBRARY_PATH="$AFL_LD")
			showmap_command=(
				"$AFL_SHOWMAP_BIN" -q -e -C -m none -t "$AFL_TIMEOUT_MS"
				-i "$corpus_dir" -o "$raw_map" -- "$AFL_BIN"
			)
		fi
		if [ -n "$sample_time_prefix" ]; then
			"$TIME_BIN" -f '%U %S %e' -o "${sample_time_prefix}_r${r}.time" \
				taskset -c "$CPU_SET" "${showmap_env[@]}" "${showmap_command[@]}" \
				>/dev/null 2>&1 || true
		else
			taskset -c "$CPU_SET" "${showmap_env[@]}" "${showmap_command[@]}" \
				>/dev/null 2>&1 || true
		fi
		if [ -f "$raw_map" ]; then
			cut -d: -f1 "$raw_map" | sort -u >"$tmpd/r${r}.edges"
		else
			: >"$tmpd/r${r}.edges"
		fi
	done
	comm -12 "$tmpd/r1.edges" "$tmpd/r2.edges" | comm -12 - "$tmpd/r3.edges" >"$out_edges_file"
	local cnt
	cnt="$(wc -l <"$out_edges_file")"
	rm -rf "$tmpd"
	printf '%s\n' "$cnt"
}

parse_fuzzer_stat() {
	local stats_file="$1"
	local key="$2"
	if [ ! -f "$stats_file" ]; then
		printf '0\n'
		return 0
	fi
	awk -F':' -v k="$key" '$1 ~ ("^" k "[[:space:]]*$") { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; found=1; exit } END { if (!found) print 0 }' "$stats_file"
}

parse_time_cpu() {
	local tf="$1"
	if [ ! -f "$tf" ]; then
		printf '0\n'
		return 0
	fi
	awk 'NF==3 && $1 ~ /^[0-9.]+$/ && $2 ~ /^[0-9.]+$/ { u=$1; s=$2; ok=1 } END { if (ok) printf "%.3f\n", u+s; else print "0" }' "$tf"
}

sum_sample_cpu() {
	local prefix="$1"
	local total=0 file value
	for file in "${prefix}"_*.time; do
		[ -f "$file" ] || continue
		value="$(parse_time_cpu "$file")"
		total="$(awk -v a="$total" -v b="$value" 'BEGIN { printf "%.3f", a+b }')"
	done
	printf '%s\n' "$total"
}

snapshot_queues() {
	local afl_out="$1"
	local snap_dir="$2"
	local cpu_time_file="${3:-}"
	local copy_script='
		set -euo pipefail
		afl_out="$1"
		snap_dir="$2"
		rm -rf "$snap_dir"
		mkdir -p "$snap_dir"
		idx=0
		for qname in master secondary; do
			qd="$afl_out/$qname/queue"
			[ -d "$qd" ] || continue
			for f in "$qd"/*; do
				[ -f "$f" ] || continue
				base="$(basename "$f")"
				[ "$base" = "README.txt" ] && continue
				idx=$((idx + 1))
				dst="$snap_dir/${qname}_${base}"
				ln -f "$f" "$dst" 2>/dev/null || cp -f "$f" "$dst" 2>/dev/null || true
			done
		done
		printf "%s\n" "$idx"
	'
	if [ -n "$cpu_time_file" ]; then
		"$TIME_BIN" -f '%U %S %e' -o "$cpu_time_file" \
			taskset -c "$CPU_SET" bash -c "$copy_script" _ "$afl_out" "$snap_dir"
	else
		taskset -c "$CPU_SET" bash -c "$copy_script" _ "$afl_out" "$snap_dir"
	fi
}

replay_offline_snapshots() {
	local manifest_tsv="$1"
	local snaps_root="$2"
	local score_port_base="$3"
	[ -s "$manifest_tsv" ] || return 0

	local snap_count
	snap_count="$(wc -l <"$manifest_tsv")"
	if [ "$snap_count" -ge 2 ]; then
		# Fast path: 3-pass per-file afl-showmap over the union of all snapshot files,
		# then exact per-snapshot 3-run intersection over each snapshot's file list.
		local union_dir="$snaps_root/union_corpus"
		local perfile_root="$snaps_root/perfile"
		mkdir -p "$union_dir" "$perfile_root"
		local s_elapsed s_imp s_cnt s_dir f base
		while IFS=$'\t' read -r s_elapsed s_imp s_cnt s_dir; do
			[ -d "$s_dir" ] || continue
			for f in "$s_dir"/*; do
				[ -f "$f" ] || continue
				base="$(basename "$f")"
				[ -e "$union_dir/$base" ] || ln -f "$f" "$union_dir/$base" 2>/dev/null || cp -f "$f" "$union_dir/$base" 2>/dev/null || true
			done
		done <"$manifest_tsv"

		local union_files
		union_files="$(find "$union_dir" -maxdepth 1 -type f | wc -l)"
		if [ "$union_files" -gt 0 ]; then
			local perfile_ok=1 r
			for r in 1 2 3; do
				local out_r="$perfile_root/r${r}"
				mkdir -p "$out_r"
				local -a showmap_env=(env)
				local -a showmap_cmd=()
				if [ "$TARGET" = "bind9" ]; then
					local lport=$((score_port_base + 1))
					local fport=$((score_port_base))
					render_bind9_conf "$lport" "$fport" "$perfile_root/named_r${r}.conf"
					[ -z "$AFL_LD" ] || showmap_env+=(LD_LIBRARY_PATH="$AFL_LD")
					showmap_env+=(
						NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$lport"
						NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80
					)
					showmap_cmd=(
						"$AFL_SHOWMAP_BIN" -q -e -m none -t "$AFL_TIMEOUT_MS"
						-i "$union_dir" -o "$out_r" --
						"$AFL_BIN" -n 1 -g -c "$perfile_root/named_r${r}.conf"
						-A "resolver-afl-symcc:127.0.0.1:$fport"
					)
				else
					[ -z "$AFL_LD" ] || showmap_env+=(LD_LIBRARY_PATH="$AFL_LD")
					showmap_cmd=(
						"$AFL_SHOWMAP_BIN" -q -e -m none -t "$AFL_TIMEOUT_MS"
						-i "$union_dir" -o "$out_r" -- "$AFL_BIN"
					)
				fi
				"$TIME_BIN" -f '%U %S %e' -o "$OUTPUT_DIR/sample_offline_perfile_r${r}.time" \
					taskset -c "$CPU_SET" "${showmap_env[@]}" "${showmap_cmd[@]}" \
					>/dev/null 2>&1 || true
				# Verify real per-file traces were actually produced inside $out_r
				local produced
				produced="$(find "$out_r" -maxdepth 1 -type f 2>/dev/null | wc -l)"
				if [ "$produced" -eq 0 ]; then
					perfile_ok=0
					break
				fi
			done

			if [ "$perfile_ok" -eq 1 ]; then
				local offline_cpu
				offline_cpu="$(sum_sample_cpu "$OUTPUT_DIR/sample")"
				SAMPLE_CPU_SEC="$(awk -v a="$SAMPLE_CPU_SEC" -v b="$offline_cpu" 'BEGIN { printf "%.3f", a+b }')"
				while IFS=$'\t' read -r s_elapsed s_imp s_cnt s_dir; do
					local tmp_s="$perfile_root/eval_${s_elapsed}"
					mkdir -p "$tmp_s"
					for r in 1 2 3; do
						: >"$tmp_s/r${r}.raw"
						if [ -d "$s_dir" ]; then
							for f in "$s_dir"/*; do
								[ -f "$f" ] || continue
								base="$(basename "$f")"
								[ -f "$perfile_root/r${r}/$base" ] && cut -d: -f1 "$perfile_root/r${r}/$base" >>"$tmp_s/r${r}.raw"
							done
						fi
						sort -u "$tmp_s/r${r}.raw" >"$tmp_s/r${r}.edges"
					done
					local snap_edges
					snap_edges="$(comm -12 "$tmp_s/r1.edges" "$tmp_s/r2.edges" | comm -12 - "$tmp_s/r3.edges" | wc -l)"
					printf '%s\t%s\t%s\t%s\t%s\n' "$s_elapsed" "$snap_edges" "$s_imp" "$s_cnt" "$SAMPLE_CPU_SEC" >>"$TS_FILE"
					rm -rf "$tmp_s"
				done <"$manifest_tsv"
				return 0
			fi
			rm -f "$OUTPUT_DIR"/sample_offline_perfile_*.time
		fi
	fi

	# Fallback path: 3-pass afl-showmap -C per snapshot offline (works with any showmap binary/stub)
	local s_elapsed s_imp s_cnt s_dir sample_time_prefix snap_edges sample_cpu_increment
	while IFS=$'\t' read -r s_elapsed s_imp s_cnt s_dir; do
		sample_time_prefix="$OUTPUT_DIR/sample_${s_elapsed}"
		snap_edges="$(score_corpus_3run_denoised "$s_dir" "$OUTPUT_DIR/snap_edges.tmp" "$score_port_base" "$sample_time_prefix")"
		sample_cpu_increment="$(sum_sample_cpu "$sample_time_prefix")"
		SAMPLE_CPU_SEC="$(awk -v a="$SAMPLE_CPU_SEC" -v b="$sample_cpu_increment" 'BEGIN { printf "%.3f", a+b }')"
		printf '%s\t%s\t%s\t%s\t%s\n' "$s_elapsed" "$snap_edges" "$s_imp" "$s_cnt" "$SAMPLE_CPU_SEC" >>"$TS_FILE"
		rm -f "$OUTPUT_DIR/snap_edges.tmp"
	done <"$manifest_tsv"
}

stop_time_wrapped_pid() {
	local wrapper_pid="$1"
	[ -n "$wrapper_pid" ] || return 0
	kill -0 "$wrapper_pid" 2>/dev/null || return 0
	# Resume first in case this process group was SIGSTOP'd by opportunistic Worker-2 sharing.
	kill -CONT -"$wrapper_pid" 2>/dev/null || true
	kill -CONT "$wrapper_pid" 2>/dev/null || true
	local child_pids
	child_pids="$(pgrep -P "$wrapper_pid" 2>/dev/null || true)"
	if [ -n "$child_pids" ]; then
		kill -CONT $child_pids 2>/dev/null || true
		kill -TERM $child_pids 2>/dev/null || true
	else
		kill -TERM "$wrapper_pid" 2>/dev/null || true
	fi
	local i=0
	while kill -0 "$wrapper_pid" 2>/dev/null && [ "$i" -lt 48 ]; do
		sleep 0.25
		i=$((i + 1))
	done
	if kill -0 "$wrapper_pid" 2>/dev/null; then
		child_pids="$(pgrep -P "$wrapper_pid" 2>/dev/null || true)"
		[ -n "$child_pids" ] && kill -KILL $child_pids 2>/dev/null || true
		kill -KILL -"$wrapper_pid" 2>/dev/null || true
		kill -KILL "$wrapper_pid" 2>/dev/null || true
	fi
	wait "$wrapper_pid" 2>/dev/null || true
}

TS_FILE="$OUTPUT_DIR/timeseries.tsv"
printf 'elapsed_sec\tstable_unique_edges\tcorpus_imported\tvalid_corpus_size\tsampling_cpu_sec\n' >"$TS_FILE"
SAMPLE_CPU_SEC=0
EVALUATION_CPU_SEC=0

AFL_OUT_DIR="$OUTPUT_DIR/afl_out"
SYMCC_SYNC_DIR="$OUTPUT_DIR/symcc_sync"
SYMCC_SYNC_QUEUE="$SYMCC_SYNC_DIR/queue"
RUNTIME_DIR="$OUTPUT_DIR/runtime"
mkdir -p "$AFL_OUT_DIR" "$RUNTIME_DIR"

IS_HYBRID=0
MUT_ENV=()
CMPLOG_ARGS=()
FOREIGN_ARGS=()
SYNC_ENV=()
HELPER_SEL_ENV=(SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS")
MASTER_AFL_BIN="$AFL_BIN"
MASTER_AFL_LD="$AFL_LD"
SECONDARY_AFL_BIN="$AFL_BIN"
SECONDARY_AFL_LD="$AFL_LD"

case "$ARM" in
	afl_pp) ;;
	afl_cmplog)
		if [ "$TARGET" = "bind9" ]; then
			# BIND9 uses shared libs in build tree: -c 0 keeps CmpLog libdns.so consistent on master,
			# while secondary runs the plain AFL binary to avoid unnecessary CmpLog instrumentation overhead.
			MASTER_AFL_BIN="$CMPLOG_BIN"
			MASTER_AFL_LD="$CMPLOG_LD"
			CMPLOG_ARGS=(-c 0)
		else
			CMPLOG_ARGS=(-c "$CMPLOG_BIN")
		fi
		;;
	afl_dst1_mutator)
		[ -f "$MUTATOR_LIB" ] || die "missing $MUTATOR_LIB"
		MUT_ENV=(
			AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR_LIB"
			DST1_POST_PROCESS_MODE="${DST1_POST_PROCESS_MODE:-passthrough}"
		)
		;;
	full_symcc_afl|full_symcc_afl_legacy)
		IS_HYBRID=1
		mkdir -p "$SYMCC_SYNC_QUEUE"
		FOREIGN_ARGS=(-F "$SYMCC_SYNC_QUEUE")
		SYNC_ENV=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
		HELPER_SEL_ENV+=(SYMCC_SELECTIVE_MODE=all)
		;;
	selective_symcc_afl|selective_symcc_afl_legacy)
		IS_HYBRID=1
		mkdir -p "$SYMCC_SYNC_QUEUE"
		FOREIGN_ARGS=(-F "$SYMCC_SYNC_QUEUE")
		SYNC_ENV=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
		[ -n "$SEL_MODE" ] && HELPER_SEL_ENV+=(SYMCC_SELECTIVE_MODE="$SEL_MODE")
		[ -n "$SEL_RANGES" ] && HELPER_SEL_ENV+=(SYMCC_SYMBOLIC_RANGES="$SEL_RANGES")
		;;
	selective_symcc_afl_mutator|selective_symcc_afl_mutator_legacy)
		[ -f "$MUTATOR_LIB" ] || die "missing $MUTATOR_LIB"
		IS_HYBRID=1
		mkdir -p "$SYMCC_SYNC_QUEUE"
		MUT_ENV=(
			AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR_LIB"
			DST1_POST_PROCESS_MODE="${DST1_POST_PROCESS_MODE:-passthrough}"
		)
		FOREIGN_ARGS=(-F "$SYMCC_SYNC_QUEUE")
		SYNC_ENV=(AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1)
		[ -n "$SEL_MODE" ] && HELPER_SEL_ENV+=(SYMCC_SELECTIVE_MODE="$SEL_MODE")
		[ -n "$SEL_RANGES" ] && HELPER_SEL_ENV+=(SYMCC_SYMBOLIC_RANGES="$SEL_RANGES")
		;;
	*) die "unsupported arm: $ARM" ;;
esac

if [ "$IS_HYBRID" -eq 1 ]; then
	[ -n "$MAX_TOTAL_SOLVER_TIME_MS" ] && HELPER_SEL_ENV+=(SYMCC_MAX_TOTAL_SOLVER_TIME_MS="$MAX_TOTAL_SOLVER_TIME_MS")
	[ -n "$SYMCC_RUN_TIMEOUT_SEC_VAL" ] && HELPER_SEL_ENV+=(SYMCC_RUN_TIMEOUT_SEC="$SYMCC_RUN_TIMEOUT_SEC_VAL")
	[ -n "${SYMCC_MAX_EXPR_MIX_SCORE:-}" ] && HELPER_SEL_ENV+=(SYMCC_MAX_EXPR_MIX_SCORE="$SYMCC_MAX_EXPR_MIX_SCORE")
	[ -n "${SYMCC_MAX_EXPR_DEPTH:-}" ] && HELPER_SEL_ENV+=(SYMCC_MAX_EXPR_DEPTH="$SYMCC_MAX_EXPR_DEPTH")
	[ -n "${SYMCC_SITE_TIMEOUT_LIMIT:-}" ] && HELPER_SEL_ENV+=(SYMCC_SITE_TIMEOUT_LIMIT="$SYMCC_SITE_TIMEOUT_LIMIT")
	[ -n "${SYMCC_MAX_CONSTRAINT_DEPS:-}" ] && HELPER_SEL_ENV+=(SYMCC_MAX_CONSTRAINT_DEPS="$SYMCC_MAX_CONSTRAINT_DEPS")
fi

MASTER_TARGET_CMD=()
SECONDARY_TARGET_CMD=()
SYMCC_TARGET_CMD=()
HELPER_SHOWMAP_TARGET_CSV=""
MASTER_EXTRA_ENV=()
SECONDARY_EXTRA_ENV=()
HELPER_EXTRA_ENV=()

if [ "$TARGET" = "bind9" ]; then
	M_FWD=$((PORT_BASE))
	M_LST=$((PORT_BASE + 1))
	S_FWD=$((PORT_BASE + 2))
	S_LST=$((PORT_BASE + 3))
	H_FWD=$((PORT_BASE + 4))
	H_LST=$((PORT_BASE + 5))

	M_CONF="$RUNTIME_DIR/named_master.conf"
	S_CONF="$RUNTIME_DIR/named_secondary.conf"
	H_CONF="$RUNTIME_DIR/named_symcc.conf"
	render_bind9_conf "$M_LST" "$M_FWD" "$M_CONF"
	render_bind9_conf "$S_LST" "$S_FWD" "$S_CONF"
	render_bind9_conf "$H_LST" "$H_FWD" "$H_CONF"

	MASTER_EXTRA_ENV=(
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$M_LST"
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80
	)
	SECONDARY_EXTRA_ENV=(
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$S_LST"
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80
	)
	HELPER_EXTRA_ENV=(
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$H_LST"
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80
		SYMCC_TARGET_REPLY_TIMEOUT_MS=5000
		SYMCC_RANDOM_SEED="$RANDOM_SEED"
	)
	MASTER_TARGET_CMD=("$MASTER_AFL_BIN" -n 1 -g -c "$M_CONF" -A "resolver-afl-symcc:127.0.0.1:$M_FWD")
	SECONDARY_TARGET_CMD=("$SECONDARY_AFL_BIN" -n 1 -g -c "$S_CONF" -A "resolver-afl-symcc:127.0.0.1:$S_FWD")
	SYMCC_TARGET_CMD=("$SYMCC_BIN" -n 1 -g -c "$H_CONF" -A "resolver-afl-symcc:127.0.0.1:$H_FWD")
	HELPER_SHOWMAP_TARGET_CSV="${SECONDARY_AFL_BIN},-n,1,-g,-c,${H_CONF},-A,resolver-afl-symcc:127.0.0.1:${H_FWD}"
else
	MASTER_TARGET_CMD=("$MASTER_AFL_BIN")
	SECONDARY_TARGET_CMD=("$SECONDARY_AFL_BIN")
	SYMCC_TARGET_CMD=("$SYMCC_BIN")
	HELPER_EXTRA_ENV=(SYMCC_RANDOM_SEED="$RANDOM_SEED")
fi

MASTER_TIME="$OUTPUT_DIR/master.time"
WORKER2_TIME="$OUTPUT_DIR/worker2.time"
COMPANION_TIME="$OUTPUT_DIR/companion.time"
MASTER_PID=""
WORKER2_PID=""
COMPANION_PID=""
CPU_ACCOUNTING_METHOD="$(experiment_cpu_accounting_detect_backend)"
MASTER_CG=""
WORKER2_CG=""
MASTER_PROC_PEAK_CPU="0.000"
WORKER2_PROC_PEAK_CPU="0.000"
COMPANION_PROC_PEAK_CPU="0.000"

if [ "$CPU_ACCOUNTING_METHOD" = "cgroup_v2" ]; then
	MASTER_CG="$(experiment_cpu_cgroup_create "w1_${TARGET}_${ARM}_r${REPEAT_INDEX}" || true)"
	WORKER2_CG="$(experiment_cpu_cgroup_create "w2_${TARGET}_${ARM}_r${REPEAT_INDEX}" || true)"
	if [ -z "$MASTER_CG" ] || [ -z "$WORKER2_CG" ]; then
		experiment_cpu_cgroup_cleanup "$MASTER_CG"
		experiment_cpu_cgroup_cleanup "$WORKER2_CG"
		MASTER_CG=""
		WORKER2_CG=""
		CPU_ACCOUNTING_METHOD="proc_tree_rusage"
	fi
fi

sample_worker_proc_cpu() {
	local cur
	if [ -n "$MASTER_PID" ] && kill -0 "$MASTER_PID" 2>/dev/null; then
		cur="$(experiment_proc_tree_cpu_sec "$MASTER_PID")"
		MASTER_PROC_PEAK_CPU="$(experiment_float_max "$MASTER_PROC_PEAK_CPU" "$cur")"
	fi
	if [ -n "$WORKER2_PID" ] && kill -0 "$WORKER2_PID" 2>/dev/null; then
		cur="$(experiment_proc_tree_cpu_sec "$WORKER2_PID")"
		WORKER2_PROC_PEAK_CPU="$(experiment_float_max "$WORKER2_PROC_PEAK_CPU" "$cur")"
	fi
	if [ -n "$COMPANION_PID" ] && kill -0 "$COMPANION_PID" 2>/dev/null; then
		cur="$(experiment_proc_tree_cpu_sec "$COMPANION_PID")"
		COMPANION_PROC_PEAK_CPU="$(experiment_float_max "$COMPANION_PROC_PEAK_CPU" "$cur")"
	fi
}

cleanup_workers() {
	sample_worker_proc_cpu
	stop_time_wrapped_pid "$MASTER_PID"
	stop_time_wrapped_pid "$WORKER2_PID"
	stop_time_wrapped_pid "$COMPANION_PID"
	experiment_cpu_cgroup_cleanup "$MASTER_CG"
	experiment_cpu_cgroup_cleanup "$WORKER2_CG"
}
trap cleanup_workers EXIT

WALL_START_S="$(date +%s)"
log "starting $TARGET ($ARM) for ${WALL_SEC}s (2-core equal-wall, cpu_accounting=$CPU_ACCOUNTING_METHOD, timeseries=$TIMESERIES_MODE)"

(
	[ -z "$MASTER_CG" ] || experiment_cpu_cgroup_attach "$MASTER_CG" "$BASHPID" || true
	exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
		${MASTER_AFL_LD:+LD_LIBRARY_PATH="$MASTER_AFL_LD"} \
		AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
		"${MASTER_EXTRA_ENV[@]}" "${MUT_ENV[@]}" "${SYNC_ENV[@]}" \
		"$TIME_BIN" -f '%U %S %e' -o "$MASTER_TIME" \
		taskset -c "$CPU_SET" "$AFL_FUZZ_BIN" -M master "${CMPLOG_ARGS[@]}" "${FOREIGN_ARGS[@]}" \
		-V "$WALL_SEC" -s "$RANDOM_SEED" -i "$SEED_DIR" -o "$AFL_OUT_DIR" -m none -t "$AFL_TIMEOUT_MS" -- \
		"${MASTER_TARGET_CMD[@]}" >"$OUTPUT_DIR/master.log" 2>&1
) &
MASTER_PID=$!

wait_s=0
while [ ! -f "$AFL_OUT_DIR/master/fuzzer_stats" ] && [ "$wait_s" -lt 60 ]; do
	kill -0 "$MASTER_PID" 2>/dev/null || die "AFL master exited prematurely; see $OUTPUT_DIR/master.log"
	sleep 0.5
	wait_s=$((wait_s + 1))
done
[ -f "$AFL_OUT_DIR/master/fuzzer_stats" ] || die "AFL master did not create fuzzer_stats; see $OUTPUT_DIR/master.log"

if [ "$IS_HYBRID" -eq 1 ]; then
	helper_t_args=()
	if [ -n "$HELPER_SHOWMAP_TARGET_CSV" ]; then
		helper_t_args=(-t "$HELPER_SHOWMAP_TARGET_CSV")
	fi
	if [ "$TARGET" = "bind9" ] || [ "$TARGET" = "unbound" ]; then
		helper_t_args+=(--require-dst1-wire)
	fi
	if [ "$PRODUCER_PROFILE" = "optimized" ]; then
		helper_t_args+=(--fast-afl-bitmap --batch-filter-outputs --edge-only-filter --expand-symcc-queue)
	fi
	if [ "${MAX_SYMCC_INPUT_BYTES:-0}" -gt 0 ]; then
		helper_t_args+=(--max-symcc-input-bytes "$MAX_SYMCC_INPUT_BYTES")
	fi
	if [ "$OPPORTUNISTIC_WORKER2" -eq 1 ]; then
		(
			[ -z "$WORKER2_CG" ] || experiment_cpu_cgroup_attach "$WORKER2_CG" "$BASHPID" || true
			exec setsid env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
				${SECONDARY_AFL_LD:+LD_LIBRARY_PATH="$SECONDARY_AFL_LD"} \
				AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
				"${SECONDARY_EXTRA_ENV[@]}" "${MUT_ENV[@]}" \
				"$TIME_BIN" -f '%U %S %e' -o "$COMPANION_TIME" \
				taskset -c "$CPU_SET" "$AFL_FUZZ_BIN" -S secondary \
				-V "$WALL_SEC" -s $((RANDOM_SEED + 1)) -i "$SEED_DIR" -o "$AFL_OUT_DIR" -m none -t "$AFL_TIMEOUT_MS" -- \
				"${SECONDARY_TARGET_CMD[@]}" >"$OUTPUT_DIR/secondary.log" 2>&1
		) &
		COMPANION_PID=$!
		helper_t_args+=(--opportunistic-secondary-pid "$COMPANION_PID" --idle-resume-ms "$OPPORTUNISTIC_IDLE_RESUME_MS")
		if [ "${OPPORTUNISTIC_MIN_ACTIVE_MS:-0}" -gt 0 ]; then
			helper_t_args+=(--opportunistic-min-active-ms "$OPPORTUNISTIC_MIN_ACTIVE_MS")
		fi
	fi
	(
		[ -z "$WORKER2_CG" ] || experiment_cpu_cgroup_attach "$WORKER2_CG" "$BASHPID" || true
		exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE -u DST1_POST_PROCESS_MODE \
			-u SYMCC_SELECTIVE_MODE -u SYMCC_SYMBOLIC_RANGES -u SYMCC_SELECTIVE_RESPONSE_INDEX \
			-u SYMCC_MAX_TOTAL_SOLVER_TIME_MS -u SYMCC_RUN_TIMEOUT_SEC \
			-u SYMCC_MAX_EXPR_MIX_SCORE -u SYMCC_MAX_EXPR_DEPTH \
			-u SYMCC_SITE_TIMEOUT_LIMIT -u SYMCC_MAX_CONSTRAINT_DEPS \
			${SECONDARY_AFL_LD:+LD_LIBRARY_PATH="$SECONDARY_AFL_LD"} \
			${SYMCC_LD:+SYMCC_TARGET_LD_LIBRARY_PATH="$SYMCC_LD"} \
			"${HELPER_EXTRA_ENV[@]}" "${HELPER_SEL_ENV[@]}" \
			"$TIME_BIN" -f '%U %S %e' -o "$WORKER2_TIME" \
			taskset -c "$CPU_SET" "$HELPER_BIN" -o "$OUTPUT_DIR" -n "$(basename "$AFL_OUT_DIR")" -a master -v \
			--foreign-sync-only --symcc-dir "$SYMCC_SYNC_DIR" "${helper_t_args[@]}" -- \
			"${SYMCC_TARGET_CMD[@]}" >"$OUTPUT_DIR/helper.log" 2>&1
	) &
	WORKER2_PID=$!
else
	(
		[ -z "$WORKER2_CG" ] || experiment_cpu_cgroup_attach "$WORKER2_CG" "$BASHPID" || true
		exec env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
			${SECONDARY_AFL_LD:+LD_LIBRARY_PATH="$SECONDARY_AFL_LD"} \
			AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
			"${SECONDARY_EXTRA_ENV[@]}" "${MUT_ENV[@]}" \
			"$TIME_BIN" -f '%U %S %e' -o "$WORKER2_TIME" \
			taskset -c "$CPU_SET" "$AFL_FUZZ_BIN" -S secondary \
			-V "$WALL_SEC" -s $((RANDOM_SEED + 1)) -i "$SEED_DIR" -o "$AFL_OUT_DIR" -m none -t "$AFL_TIMEOUT_MS" -- \
			"${SECONDARY_TARGET_CMD[@]}" >"$OUTPUT_DIR/secondary.log" 2>&1
	) &
	WORKER2_PID=$!
fi

OFFLINE_SNAPS_ROOT="$OUTPUT_DIR/offline_snaps"
OFFLINE_SNAPS_MANIFEST="$OFFLINE_SNAPS_ROOT/manifest.tsv"
if [ "$SAMPLE_INTERVAL_SEC" -gt 0 ] && [ "$TIMESERIES_MODE" = "offline" ]; then
	rm -rf "$OFFLINE_SNAPS_ROOT"
	mkdir -p "$OFFLINE_SNAPS_ROOT"
	: >"$OFFLINE_SNAPS_MANIFEST"
fi

elapsed=0
next_sample="$SAMPLE_INTERVAL_SEC"
hard_limit=$((WALL_SEC + 90))
while kill -0 "$MASTER_PID" 2>/dev/null; do
	sleep 1
	sample_worker_proc_cpu
	elapsed=$(( $(date +%s) - WALL_START_S ))
	if [ "$elapsed" -ge "$hard_limit" ]; then
		break
	fi
	if [ "$SAMPLE_INTERVAL_SEC" -gt 0 ] && [ "$elapsed" -ge "$next_sample" ] && [ "$elapsed" -lt "$WALL_SEC" ]; then
		if [ "$TIMESERIES_MODE" = "offline" ]; then
			snap_dir="$OFFLINE_SNAPS_ROOT/snap_${elapsed}"
			snap_cnt="$(snapshot_queues "$AFL_OUT_DIR" "$snap_dir" "$OUTPUT_DIR/sample_${elapsed}_copy.time")"
			snap_imp="$(parse_fuzzer_stat "$AFL_OUT_DIR/master/fuzzer_stats" "corpus_imported")"
			printf '%s\t%s\t%s\t%s\n' "$elapsed" "$snap_imp" "$snap_cnt" "$snap_dir" >>"$OFFLINE_SNAPS_MANIFEST"
		else
			snap_dir="$OUTPUT_DIR/snap_tmp"
			sample_time_prefix="$OUTPUT_DIR/sample_${elapsed}"
			snap_cnt="$(snapshot_queues "$AFL_OUT_DIR" "$snap_dir" "${sample_time_prefix}_copy.time")"
			snap_edges="$(score_corpus_3run_denoised "$snap_dir" "$OUTPUT_DIR/snap_edges.tmp" $((PORT_BASE + 80)) "$sample_time_prefix")"
			sample_cpu_increment="$(sum_sample_cpu "$sample_time_prefix")"
			SAMPLE_CPU_SEC="$(awk -v a="$SAMPLE_CPU_SEC" -v b="$sample_cpu_increment" 'BEGIN { printf "%.3f", a+b }')"
			snap_imp="$(parse_fuzzer_stat "$AFL_OUT_DIR/master/fuzzer_stats" "corpus_imported")"
			printf '%s\t%s\t%s\t%s\t%s\n' "$elapsed" "$snap_edges" "$snap_imp" "$snap_cnt" "$SAMPLE_CPU_SEC" >>"$TS_FILE"
			rm -rf "$snap_dir" "$OUTPUT_DIR/snap_edges.tmp"
		fi
		next_sample=$((next_sample + SAMPLE_INTERVAL_SEC))
	fi
done

# Sample final live process-tree CPU right before stopping workers (captures persistent children).
sample_worker_proc_cpu

# Wait for AFL master (-V) to complete its clean AFL_FINAL_SYNC=1 exit, then stop worker 2.
if kill -0 "$MASTER_PID" 2>/dev/null; then
	stop_time_wrapped_pid "$MASTER_PID"
else
	wait "$MASTER_PID" 2>/dev/null || true
fi
MASTER_PID=""
sample_worker_proc_cpu
stop_time_wrapped_pid "$WORKER2_PID"
WORKER2_PID=""
stop_time_wrapped_pid "$COMPANION_PID"
COMPANION_PID=""

M_TIME_CPU="$(parse_time_cpu "$MASTER_TIME")"
W2_TIME_CPU="$(parse_time_cpu "$WORKER2_TIME")"
COMP_TIME_CPU="$(parse_time_cpu "$COMPANION_TIME")"
if [ "$CPU_ACCOUNTING_METHOD" = "cgroup_v2" ]; then
	M_CG_CPU="$(experiment_cpu_cgroup_read_sec "$MASTER_CG")"
	W2_CG_CPU="$(experiment_cpu_cgroup_read_sec "$WORKER2_CG")"
	W2_TIME_SUM="$(awk -v a="$W2_TIME_CPU" -v b="$COMP_TIME_CPU" 'BEGIN { printf "%.3f", a+b }')"
	M_CPU="$(experiment_float_max "$M_TIME_CPU" "$M_CG_CPU")"
	W2_CPU="$(experiment_float_max "$W2_TIME_SUM" "$W2_CG_CPU")"
	experiment_cpu_cgroup_cleanup "$MASTER_CG"
	experiment_cpu_cgroup_cleanup "$WORKER2_CG"
	MASTER_CG=""
	WORKER2_CG=""
else
	M_CPU="$(experiment_float_max "$M_TIME_CPU" "$MASTER_PROC_PEAK_CPU")"
	W2_SELF_CPU="$(experiment_float_max "$W2_TIME_CPU" "$WORKER2_PROC_PEAK_CPU")"
	COMP_CPU="$(experiment_float_max "$COMP_TIME_CPU" "$COMPANION_PROC_PEAK_CPU")"
	W2_CPU="$(awk -v a="$W2_SELF_CPU" -v b="$COMP_CPU" 'BEGIN { printf "%.3f", a+b }')"
fi
trap - EXIT

WALL_ACTUAL_S=$(( $(date +%s) - WALL_START_S ))
WORKER_CPU_SEC="$(awk -v a="$M_CPU" -v b="$W2_CPU" 'BEGIN { printf "%.3f", a+b }')"

if [ "$SAMPLE_INTERVAL_SEC" -gt 0 ] && [ "$TIMESERIES_MODE" = "offline" ] && [ -s "$OFFLINE_SNAPS_MANIFEST" ]; then
	replay_offline_snapshots "$OFFLINE_SNAPS_MANIFEST" "$OFFLINE_SNAPS_ROOT" $((PORT_BASE + 80))
	rm -rf "$OFFLINE_SNAPS_ROOT"
fi

FINAL_CORPUS="$OUTPUT_DIR/final_corpus"
DENOISED_EDGES_FILE="$OUTPUT_DIR/denoised_edges.txt"
evaluation_time_prefix="$OUTPUT_DIR/final_evaluation"
VALID_CORPUS_SIZE="$(snapshot_queues "$AFL_OUT_DIR" "$FINAL_CORPUS" "${evaluation_time_prefix}_copy.time")"
STABLE_UNIQUE_EDGES="$(score_corpus_3run_denoised "$FINAL_CORPUS" "$DENOISED_EDGES_FILE" $((PORT_BASE + 90)) "$evaluation_time_prefix")"
EVALUATION_CPU_SEC="$(sum_sample_cpu "$evaluation_time_prefix")"
TOTAL_MEASURED_CPU_SEC="$(awk -v a="$WORKER_CPU_SEC" -v b="$SAMPLE_CPU_SEC" -v c="$EVALUATION_CPU_SEC" 'BEGIN { printf "%.3f", a+b+c }')"

m_execs="$(parse_fuzzer_stat "$AFL_OUT_DIR/master/fuzzer_stats" "execs_done")"
s_execs="$(parse_fuzzer_stat "$AFL_OUT_DIR/secondary/fuzzer_stats" "execs_done")"
EXECS_DONE=$((m_execs + s_execs))
CORPUS_IMPORTED="$(parse_fuzzer_stat "$AFL_OUT_DIR/master/fuzzer_stats" "corpus_imported")"
FOREIGN_SYNC_FILES=0
HELPER_QUEUE_FILES=0
if [ -d "$AFL_OUT_DIR/master/queue" ]; then
	FOREIGN_SYNC_FILES="$(find "$AFL_OUT_DIR/master/queue" -maxdepth 1 -type f -name '*sync:foreign_0*' | wc -l)"
fi
if [ -d "$SYMCC_SYNC_DIR/queue" ]; then
	HELPER_QUEUE_FILES="$(find "$SYMCC_SYNC_DIR/queue" -maxdepth 1 -type f ! -name '.tmp_*' | wc -l)"
fi

SOLVER_TIME_SEC=0
SOLVER_METRICS_STATUS="not_applicable"
SOLVER_QUERY_COUNT="null"
SOLVER_QUERY_STATUS="not_applicable"
SOLVER_OUTCOME_STATUS="not_applicable"
INTERRUPTED_EXECUTIONS=0
INTERRUPTED_WALL_SEC=0
ZERO_SOLVER_QUERY_EXECUTIONS=0
SOLVER_TIME_MISSING_EXECUTIONS=0
HELPER_METRICS_FILE="$SYMCC_SYNC_DIR/metrics.json"
HELPER_METRICS_PAYLOAD="null"
if [ "$IS_HYBRID" -eq 1 ]; then
	SOLVER_TIME_SEC="null"
	SOLVER_METRICS_STATUS="incomplete"
	SOLVER_QUERY_STATUS="incomplete"
	SOLVER_OUTCOME_STATUS="not_emitted_by_qsym_backend"
	if [ -s "$HELPER_METRICS_FILE" ] &&
		[ "$(jq -r '.schema_version // 0' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)" = "1" ] &&
		[ "$(jq -r '.status // ""' "$HELPER_METRICS_FILE" 2>/dev/null || true)" = "stopped" ]; then
		HELPER_METRICS_PAYLOAD="$(jq -c . "$HELPER_METRICS_FILE")"
		INTERRUPTED_EXECUTIONS="$(jq -r '.interrupted_executions // 0' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)"
		INTERRUPTED_WALL_SEC="$(jq -r '(.interrupted_time_ms // 0) / 1000' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)"
		ZERO_SOLVER_QUERY_EXECUTIONS="$(jq -r '.zero_solver_query_executions // 0' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)"
		SOLVER_TIME_MISSING_EXECUTIONS="$(jq -r '.solver_time_missing_executions // 0' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)"
		if [ "$(jq -r '.solver_query_count | type' "$HELPER_METRICS_FILE" 2>/dev/null || true)" = "number" ]; then
			SOLVER_QUERY_COUNT="$(jq -r '.solver_query_count' "$HELPER_METRICS_FILE")"
			SOLVER_QUERY_STATUS="complete"
		fi
		SOLVER_OUTCOME_STATUS="$(jq -r '.solver_outcome_status // "not_emitted_by_qsym_backend"' "$HELPER_METRICS_FILE")"
		if [ "$(jq -r '.solver_time_observations // 0' "$HELPER_METRICS_FILE" 2>/dev/null || echo 0)" -gt 0 ] &&
			[ "$(jq -r '.solver_time_us | type' "$HELPER_METRICS_FILE" 2>/dev/null || true)" = "number" ]; then
			SOLVER_TIME_SEC="$(jq -r '.solver_time_us / 1000000' "$HELPER_METRICS_FILE")"
			if [ "$INTERRUPTED_EXECUTIONS" -eq 0 ]; then
				SOLVER_METRICS_STATUS="complete"
			else
				SOLVER_METRICS_STATUS="completed_only_tail_interrupted"
			fi
		fi
	fi
fi

printf '%s\t%s\t%s\t%s\t%s\n' "$WALL_ACTUAL_S" "$STABLE_UNIQUE_EDGES" "$CORPUS_IMPORTED" "$VALID_CORPUS_SIZE" "$SAMPLE_CPU_SEC" >>"$TS_FILE"

jq -n \
	--arg target "$TARGET" \
	--arg arm "$ARM" \
	--argjson repeat_index "$REPEAT_INDEX" \
	--argjson random_seed "$RANDOM_SEED" \
	--arg status "ok" \
	--argjson stable_unique_edges "$STABLE_UNIQUE_EDGES" \
	--argjson valid_corpus_size "$VALID_CORPUS_SIZE" \
	--argjson corpus_imported "$CORPUS_IMPORTED" \
	--argjson foreign_sync_files "$FOREIGN_SYNC_FILES" \
	--argjson helper_queue_files "$HELPER_QUEUE_FILES" \
	--argjson execs_done "$EXECS_DONE" \
	--argjson wall_sec "$WALL_ACTUAL_S" \
	--argjson total_cpu_sec "$TOTAL_MEASURED_CPU_SEC" \
	--argjson worker_cpu_sec "$WORKER_CPU_SEC" \
	--argjson sampling_cpu_sec "$SAMPLE_CPU_SEC" \
	--argjson evaluation_cpu_sec "$EVALUATION_CPU_SEC" \
	--argjson total_measured_cpu_sec "$TOTAL_MEASURED_CPU_SEC" \
	--argjson worker1_cpu_sec "$M_CPU" \
	--argjson worker2_cpu_sec "$W2_CPU" \
	--argjson solver_time_sec "$SOLVER_TIME_SEC" \
	--argjson solver_query_count "$SOLVER_QUERY_COUNT" \
	--argjson interrupted_executions "$INTERRUPTED_EXECUTIONS" \
	--argjson interrupted_wall_sec "$INTERRUPTED_WALL_SEC" \
	--argjson zero_solver_query_executions "$ZERO_SOLVER_QUERY_EXECUTIONS" \
	--argjson solver_time_missing_executions "$SOLVER_TIME_MISSING_EXECUTIONS" \
	--arg solver_metrics_status "$SOLVER_METRICS_STATUS" \
	--arg solver_query_status "$SOLVER_QUERY_STATUS" \
	--arg solver_outcome_status "$SOLVER_OUTCOME_STATUS" \
	--arg helper_metrics_file "$HELPER_METRICS_FILE" \
	--argjson helper_metrics "$HELPER_METRICS_PAYLOAD" \
	--arg cpu_set "$CPU_SET" \
	--arg cpu_accounting_method "$CPU_ACCOUNTING_METHOD" \
	--arg timeseries_mode "$TIMESERIES_MODE" \
	--argjson opportunistic_worker2 "$OPPORTUNISTIC_WORKER2" \
	--arg producer_profile "$PRODUCER_PROFILE" \
	--arg manifest_fingerprint "$manifest_fingerprint" \
	--argjson helper_fast_bitmap "$helper_fast_bitmap" \
	--argjson helper_batch_filter "$helper_batch_filter" \
	--argjson helper_edge_only_filter "$helper_edge_only_filter" \
	--argjson helper_expand_queue "$helper_expand_queue" \
	--arg denoised_edges_file "$DENOISED_EDGES_FILE" \
	--arg timeseries_file "$TS_FILE" \
	'{
		target: $target,
		arm: $arm,
		repeat_index: $repeat_index,
		status: $status,
		random_seed: $random_seed,
		producer_profile: $producer_profile,
		timeseries_mode: $timeseries_mode,
		opportunistic_worker2: ($opportunistic_worker2 == 1),
		run_fingerprint: $manifest_fingerprint,
		metrics: {
			stable_unique_edges: $stable_unique_edges,
			exclusive_edges: 0,
			valid_corpus_size: $valid_corpus_size,
			corpus_imported: $corpus_imported,
			execs_done: $execs_done,
			wall_sec: $wall_sec,
			total_cpu_sec: $total_cpu_sec,
			worker_cpu_sec: $worker_cpu_sec,
			sampling_cpu_sec: $sampling_cpu_sec,
			evaluation_cpu_sec: $evaluation_cpu_sec,
			total_measured_cpu_sec: $total_measured_cpu_sec,
			solver_time_sec: $solver_time_sec,
			solver_query_count: $solver_query_count,
			interrupted_executions: $interrupted_executions,
			interrupted_wall_sec: $interrupted_wall_sec,
			zero_solver_query_executions: $zero_solver_query_executions,
			solver_time_missing_executions: $solver_time_missing_executions
		},
		metric_status: {
			solver_time: $solver_metrics_status,
			solver_query_count: $solver_query_status,
			solver_outcomes: $solver_outcome_status
		},
		producer_switches: {
			fast_afl_bitmap: $helper_fast_bitmap,
			batch_filter_outputs: $helper_batch_filter,
			edge_only_filter: $helper_edge_only_filter,
			expand_symcc_queue: $helper_expand_queue
		},
		helper_metrics_file: (if $solver_metrics_status == "not_applicable" then null else $helper_metrics_file end),
		helper_metrics: $helper_metrics,
		cpu_breakdown: {
			worker1_cpu_sec: $worker1_cpu_sec,
			worker2_cpu_sec: $worker2_cpu_sec,
			worker_cpu_sec: $worker_cpu_sec,
			sampling_cpu_sec: $sampling_cpu_sec,
			evaluation_cpu_sec: $evaluation_cpu_sec,
			total_measured_cpu_sec: $total_measured_cpu_sec,
			cpu_set: $cpu_set,
			accounting_method: $cpu_accounting_method
		},
		foreign_sync_files: $foreign_sync_files,
		helper_queue_files: $helper_queue_files,
		denoised_edges_file: $denoised_edges_file,
		timeseries_file: $timeseries_file
	}' >"$OUTPUT_DIR/run_result.json"

log "done: stable_edges=$STABLE_UNIQUE_EDGES corpus=$VALID_CORPUS_SIZE imported=$CORPUS_IMPORTED foreign_files=$FOREIGN_SYNC_FILES helper_q=$HELPER_QUEUE_FILES execs=$EXECS_DONE wall=${WALL_ACTUAL_S}s worker_cpu=${WORKER_CPU_SEC}s sampling_cpu=${SAMPLE_CPU_SEC}s evaluation_cpu=${EVALUATION_CPU_SEC}s total_cpu=${TOTAL_MEASURED_CPU_SEC}s"
