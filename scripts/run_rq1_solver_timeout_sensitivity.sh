#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
source "$ROOT_DIR/scripts/lib/experiment_randomization.sh"
PHASE2_JSON="${PHASE2_JSON:-$ROOT_DIR/docs/phase2_go_no_go.json}"
SEED_DIR="${SEED_DIR:-$ROOT_DIR/experiments/benchmarks/seeds/bind9}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/experiments/results/rq1}"
WORK_DIR="${WORK_DIR:-$ROOT_DIR/experiments/runs/rq1_sensitivity}"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
AFL_TREE="${AFL_TREE:-$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl}"
SYMCC_TREE="${SYMCC_TREE:-$ROOT_DIR/experiments/subjects/bind9/v9.20.22-symcc}"
NAMED_AFL="${NAMED_AFL:-$AFL_TREE/bin/named/.libs/named}"
NAMED_SYM="${NAMED_SYM:-$SYMCC_TREE/bin/named/.libs/named}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"
CLANGXX_BIN="${CLANGXX_BIN:-$(command -v clang++ || echo /usr/lib/llvm-21/bin/clang++)}"

SEED_TIMEOUT_SEC="${SEED_TIMEOUT_SEC:-90}"
REPLY_TIMEOUT_MS="${REPLY_TIMEOUT_MS:-5000}"
RANDOM_SEED="${RANDOM_SEED:-11}"
RANDOM_SEEDS_CSV="${RANDOM_SEEDS_CSV:-}"
TIMEOUTS_CSV="${TIMEOUTS_CSV:-100,250,500,1000,10000}"
PORT_CURSOR="${PORT_BASE:-58000}"
SKIP_GRANULARITY="${SKIP_GRANULARITY:-0}"

log() { printf '[rq1-sweep] %s\n' "$*"; }
die() { printf '[rq1-sweep][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
[ -f "$PHASE2_JSON" ] || die "missing frozen Phase 2 report: $PHASE2_JSON"
[ -x "$NAMED_AFL" ] || die "missing BIND9 AFL binary: $NAMED_AFL"
[ -x "$NAMED_SYM" ] || die "missing BIND9 SymCC binary: $NAMED_SYM"
[ -d "$SEED_DIR" ] || die "missing BIND9 seed dir: $SEED_DIR"

AFL_LD="$AFL_TREE/lib/isc/.libs:$AFL_TREE/lib/dns/.libs:$AFL_TREE/lib/ns/.libs:$AFL_TREE/lib/isccc/.libs:$AFL_TREE/lib/isccfg/.libs:$AFL_TREE/lib/bind9/.libs:$RELEASE_DIR"
SYM_LD="$SYMCC_TREE/lib/isc/.libs:$SYMCC_TREE/lib/dns/.libs:$SYMCC_TREE/lib/ns/.libs:$SYMCC_TREE/lib/isccc/.libs:$SYMCC_TREE/lib/isccfg/.libs:$SYMCC_TREE/lib/bind9/.libs:$RELEASE_DIR"

REUSE_COMPLETED=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--reuse-completed) REUSE_COMPLETED=1; shift ;;
		--seeds) RANDOM_SEEDS_CSV="$2"; shift 2 ;;
		--timeouts) TIMEOUTS_CSV="$2"; shift 2 ;;
		--skip-granularity) SKIP_GRANULARITY=1; shift ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; exit 2 ;;
	esac
done
if [ -n "$RANDOM_SEEDS_CSV" ]; then
	IFS=',' read -r -a RANDOM_SEEDS <<<"$RANDOM_SEEDS_CSV"
else
	RANDOM_SEEDS=("$RANDOM_SEED")
	RANDOM_SEEDS_CSV="$RANDOM_SEED"
fi
[ "${#RANDOM_SEEDS[@]}" -gt 0 ] || die "--seeds must contain at least one integer"
RANDOM_SEED="${RANDOM_SEEDS[0]}"
if [ "$REUSE_COMPLETED" -eq 0 ]; then
	if [ -d "$WORK_DIR" ]; then
		stale_work="${WORK_DIR}.stale.$(date -u +%Y%m%dT%H%M%SZ)"
		mv "$WORK_DIR" "$stale_work"
		log "preserved previous work directory at $stale_work"
	fi
fi
mkdir -p "$WORK_DIR" "$OUT_DIR"

VALIDATOR_BIN="$WORK_DIR/curated_dst1"
"$CLANGXX_BIN" -std=c++17 -O2 -I"$ROOT_DIR/gen_input/include" \
	"$ROOT_DIR/test/curated_dst1_corpus_builder.cpp" \
	"$RELEASE_DIR/libgeninput.a" \
	-o "$VALIDATOR_BIN"

seed_corpus_sha256="$(
	cd "$SEED_DIR"
	find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
)"
rq1_source_revision="$(git -C "$ROOT_DIR" rev-parse HEAD)"
rq1_worktree_diff_sha256="$(git -C "$ROOT_DIR" diff --binary HEAD | sha256sum | awk '{print $1}')"
rq1_afl_binary_sha256="$(sha256sum "$NAMED_AFL" | awk '{print $1}')"
rq1_symcc_binary_sha256="$(sha256sum "$NAMED_SYM" | awk '{print $1}')"
if [ -f "$RELEASE_DIR/libsymcc-rt.so" ]; then
	rq1_runtime_library_sha256="$(sha256sum "$RELEASE_DIR/libsymcc-rt.so" | awk '{print $1}')"
else
	rq1_runtime_library_sha256="unavailable"
fi
rq1_validator_sha256="$(sha256sum "$VALIDATOR_BIN" | awk '{print $1}')"
rq1_script_sha256="$(sha256sum "$ROOT_DIR/scripts/run_rq1_solver_timeout_sensitivity.sh" | awk '{print $1}')"
rq1_randomization_library_sha256="$(sha256sum "$ROOT_DIR/scripts/lib/experiment_randomization.sh" | awk '{print $1}')"

rq1_run_fingerprint() {
	local mode="$1" timeout_ms="$2"
	local seed_order
	seed_order="$(experiment_seeded_shuffle "$(((RANDOM_SEED + timeout_ms) % 32768))" "${SEEDS[@]}" | paste -sd, -)"
	jq -cnS \
		--arg target "bind9" \
		--arg mode "$mode" \
		--argjson timeout_ms "$timeout_ms" \
		--argjson seed_timeout_sec "$SEED_TIMEOUT_SEC" \
		--argjson reply_timeout_ms "$REPLY_TIMEOUT_MS" \
		--argjson random_seed "$RANDOM_SEED" \
		--arg random_seeds_csv "$RANDOM_SEEDS_CSV" \
		--arg seed_order "$seed_order" \
		--arg timeout_order "$timeout_order" \
		--arg randomization_policy "deterministic_paired_block_timeout_shuffle" \
		--arg seed_corpus_sha256 "$seed_corpus_sha256" \
		--arg phase2_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
		--arg source_revision "$rq1_source_revision" \
		--arg worktree_diff_sha256 "$rq1_worktree_diff_sha256" \
		--arg afl_binary_sha256 "$rq1_afl_binary_sha256" \
		--arg symcc_binary_sha256 "$rq1_symcc_binary_sha256" \
		--arg runtime_library_sha256 "$rq1_runtime_library_sha256" \
		--arg validator_sha256 "$rq1_validator_sha256" \
		--arg script_sha256 "$rq1_script_sha256" \
		--arg randomization_library_sha256 "$rq1_randomization_library_sha256" \
		'{target:$target, mode:$mode, solver_timeout_ms:$timeout_ms,
		  seed_timeout_sec:$seed_timeout_sec, reply_timeout_ms:$reply_timeout_ms,
		  random_seed:$random_seed, random_seeds:($random_seeds_csv|split(",")|map(tonumber)),
		  seed_order:($seed_order|split(",")),
		  timeout_order:($timeout_order|split(",")),
		  randomization_policy:$randomization_policy,
		  seed_corpus_sha256:$seed_corpus_sha256,
		  phase2_report_sha256:$phase2_sha256, source_revision:$source_revision,
		  worktree_diff_sha256:$worktree_diff_sha256,
		  afl_binary_sha256:$afl_binary_sha256, symcc_binary_sha256:$symcc_binary_sha256,
		  runtime_library_sha256:$runtime_library_sha256,
		  validator_sha256:$validator_sha256, runner_sha256:$script_sha256,
		  randomization_library_sha256:$randomization_library_sha256}' |
		sha256sum | awk '{print $1}'
}

now_ms() {
	awk '{printf "%.0f\n", $1 * 1000}' /proc/uptime
}

alloc_port_pair() {
	if [ "$PORT_CURSOR" -ge 64500 ]; then
		PORT_CURSOR=58000
	fi
	local _alloc_pm="$PORT_CURSOR"
	local _alloc_pt=$((PORT_CURSOR + 1))
	PORT_CURSOR=$((PORT_CURSOR + 2))
	printf -v "$1" '%s' "$_alloc_pm"
	printf -v "$2" '%s' "$_alloc_pt"
}

render_named_conf() {
	local state_dir="$1" listen_port="$2" forward_port="$3" dest="$4"
	mkdir -p "$state_dir"
	sed -e "s|__RUNTIME_STATE_DIR__|$state_dir|g" \
		-e "s/__LISTEN_PORT__/$listen_port/g" \
		-e "s/__FORWARD_PORT__/$forward_port/g" \
		"$ROOT_DIR/named_experiment/runtime/named.conf" >"$dest"
}

run_showmap_corpus_once() {
	local corpus_dir="$1" work_dir="$2" out_edges="$3"
	mkdir -p "$work_dir"
	local pm pt
	alloc_port_pair pm pt
	render_named_conf "$work_dir/state" "$pt" "$pm" "$work_dir/named.conf"
	local rc=0
	env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$pt" \
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=2000 \
		timeout -k 3 45 "$AFL_SHOWMAP_BIN" -e -C -q -m none -t 5000 \
		-i "$corpus_dir" -o "$work_dir/showmap.txt" -- \
		"$NAMED_AFL" -n 1 -g -c "$work_dir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$pm" \
		>"$work_dir/out" 2>"$work_dir/err" || rc=$?
	if [ "$rc" -ne 0 ] || [ ! -s "$work_dir/showmap.txt" ]; then
		die "afl-showmap failed (rc=$rc, corpus=$corpus_dir); see $work_dir/err"
	fi
	cut -d: -f1 "$work_dir/showmap.txt" | sort -u >"$out_edges"
}

measure_b5_union() {
	local seed_file="$1" base_work="$2" out_union="$3"
	mkdir -p "$base_work/seed_corpus"
	cp "$seed_file" "$base_work/seed_corpus/copy_01.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_02.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_03.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_04.dst1"
	local r
	for r in 1 2 3 4 5; do
		run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep$r" "$base_work/e$r.sorted"
	done
	sort -u "$base_work"/e{1,2,3,4,5}.sorted >"$out_union"
}

measure_c3_intersection() {
	local cand_dir="$1" cand_work="$2" out_inter="$3"
	local r
	for r in 1 2 3; do
		run_showmap_corpus_once "$cand_dir" "$cand_work/rep$r" "$cand_work/e$r.sorted"
	done
	comm -12 "$cand_work/e1.sorted" "$cand_work/e2.sorted" | comm -12 - "$cand_work/e3.sorted" >"$out_inter"
}

SEEDS=(
	"a_aaaa_answer:01_a_aaaa_answer.dst1"
	"cname_dname_chain:02_cname_dname_chain.dst1"
	"ns_glue_bailiwick:03_ns_glue_bailiwick.dst1"
	"compression_pointer:04_compression_pointer.dst1"
	"negative_nxdomain_nodata_soa:05_negative_nxdomain_nodata_soa.dst1"
)

log "Step 1/3: Measuring B5 baselines & unchanged-seed negative controls across 5 curated DST1 seed classes"
NEG_CTRL_NDJSON="$WORK_DIR/neg_ctrl.ndjson"
: >"$NEG_CTRL_NDJSON"
MAX_NEG_NOISE=0

for entry in "${SEEDS[@]}"; do
	sclass="${entry%%:*}"
	sfile="${entry#*:}"
	spath="$SEED_DIR/$sfile"
	[ -f "$spath" ] || die "missing seed: $spath"
	ssha="$(sha256sum "$spath" | awk '{print $1}')"
	bwork="$WORK_DIR/b5/$sclass"
	measure_b5_union "$spath" "$bwork" "$bwork/b5.edges"
	b5_cnt="$(wc -l <"$bwork/b5.edges")"

	# Negative control: unchanged seed C3 \ B5 MUST equal 0 strictly!
	nwork="$WORK_DIR/neg/$sclass"
	measure_c3_intersection "$bwork/seed_corpus" "$nwork" "$nwork/c3.edges"
	noise_cnt="$(comm -23 "$nwork/c3.edges" "$bwork/b5.edges" | wc -l)"
	if [ "$noise_cnt" -gt "$MAX_NEG_NOISE" ]; then
		MAX_NEG_NOISE="$noise_cnt"
	fi
	jq -cn \
		--arg seed_class "$sclass" \
		--arg file "$sfile" \
		--arg sha256 "$ssha" \
		--argjson b5_union_edges "$b5_cnt" \
		--argjson negative_control_noise_edges "$noise_cnt" \
		'{seed_class:$seed_class, file:$file, sha256:$sha256, b5_union_edges:$b5_union_edges, negative_control_noise_edges:$negative_control_noise_edges}' >>"$NEG_CTRL_NDJSON"
	log "  [$sclass] B5=$b5_cnt unchanged_seed_noise=$noise_cnt"
done

if [ "$MAX_NEG_NOISE" -ne 0 ]; then
	die "Unchanged-seed negative control failed: max_noise=$MAX_NEG_NOISE (expected strictly 0)"
fi
log "Negative control verified strictly 0 noise across all 5 seed classes."

run_single_rq1_trial() {
	local sel_mode="$1"
	local timeout_ms="$2"
	local sclass="$3"
	local sfile="$4"
	local rseed="$5"
	local block_order_csv="$6"
	local out_runs_ndjson="$7"

	local spath="$SEED_DIR/$sfile"
	local ssha
	ssha="$(sha256sum "$spath" | awk '{print $1}')"
	local rdir="$WORK_DIR/sweep/${sel_mode}_${timeout_ms}ms/seed_${rseed}/${sclass}"
	local cand_out="$rdir/raw_cands"
	local valid_dir="$rdir/valid_cands"
	local stats_json="$rdir/stats.json"
	rm -rf "$rdir"
	mkdir -p "$cand_out" "$valid_dir"

	local pm pt
	alloc_port_pair pm pt
	render_named_conf "$rdir/state" "$pt" "$pm" "$rdir/named.conf"

	local runtime_sel_mode="$sel_mode"
	if [ "$sel_mode" = "full" ]; then
		runtime_sel_mode="all"
	fi

	local t0 t1 wall_ms rc=0 timed_out=0
	t0="$(now_ms)"
	timeout -k 3 "$SEED_TIMEOUT_SEC" \
		env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$SYM_LD" \
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$pt" \
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS="$REPLY_TIMEOUT_MS" \
		SYMCC_OUTPUT_DIR="$cand_out" \
		SYMCC_SELECTIVE_MODE="$runtime_sel_mode" \
		SYMCC_SOLVER_TIMEOUT_MS="$timeout_ms" \
		SYMCC_RANDOM_SEED="$rseed" \
		SYMCC_SELECTIVE_STATS_FILE="$stats_json" \
		"$NAMED_SYM" -n 1 -g -c "$rdir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$pm" \
		<"$spath" >"$rdir/out" 2>"$rdir/err" || rc=$?
	t1="$(now_ms)"
	wall_ms=$((t1 - t0))
	if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
		timed_out=1
	fi

	local sym_b=0 tot_b=0 cstr=0 solver_us=null solver_observed=0
	if [ -f "$stats_json" ]; then
		sym_b="$(jq -r '.symbolic_bytes // 0' "$stats_json")"
		tot_b="$(jq -r '.total_bytes // 0' "$stats_json")"
		cstr="$(jq -r '.constraints // 0' "$stats_json")"
		if [ "$(jq -r '.solver_time_us | type' "$stats_json")" = "number" ]; then
			solver_us="$(jq -r '.solver_time_us' "$stats_json")"
			solver_observed=1
		fi
	fi
	if [ "$tot_b" -eq 0 ]; then
		tot_b="$(stat -c %s "$spath")"
	fi

	# Batched C++ deduplication (distinct from parent & seen set) + validatePoisonEligible (zero per-file forks)
	local raw_cnt=0 distinct_cnt=0 valid_cnt=0
	IFS=$'\t' read -r raw_cnt distinct_cnt valid_cnt < <("$VALIDATOR_BIN" --validate-batch "$cand_out" "$valid_dir" "$spath")

	local new_edges=0
	if [ "$valid_cnt" -gt 0 ]; then
		measure_c3_intersection "$valid_dir" "$rdir/showmap" "$rdir/c3.edges"
		new_edges="$(comm -23 "$rdir/c3.edges" "$WORK_DIR/b5/$sclass/b5.edges" | wc -l)"
	fi

	local valid_rate="0"
	if [ "$raw_cnt" -gt 0 ]; then
		valid_rate="$(awk -v v="$valid_cnt" -v g="$raw_cnt" 'BEGIN { printf "%.6f", v/g }')"
	fi
	local solver_ms
	if [ "$solver_observed" -eq 1 ]; then
		solver_ms="$(awk -v u="$solver_us" 'BEGIN { printf "%.3f", u/1000.0 }')"
	else
		solver_ms="null"
	fi

	jq -cn \
		--arg mode "$sel_mode" \
		--argjson solver_timeout_ms "$timeout_ms" \
		--argjson random_seed "$rseed" \
		--arg block_timeout_order "$block_order_csv" \
		--arg seed_class "$sclass" \
		--arg seed_sha256 "$ssha" \
		--argjson total_bytes "$tot_b" \
		--argjson symbolic_bytes "$sym_b" \
		--argjson wall_ms "$wall_ms" \
		--argjson timed_out "$([ "$timed_out" -eq 1 ] && echo true || echo false)" \
		--argjson exit_code "$rc" \
		--argjson solver_ms "$solver_ms" \
		--argjson solver_metric_observed "$([ "$solver_observed" -eq 1 ] && echo true || echo false)" \
		--argjson constraints "$cstr" \
		--argjson total_generated "$raw_cnt" \
		--argjson distinct_generated "$distinct_cnt" \
		--argjson poison_eligible_count "$valid_cnt" \
		--argjson poison_eligible_rate "$valid_rate" \
		--argjson stable_new_concrete_edges "$new_edges" \
		'{
			mode: $mode,
			solver_timeout_ms: $solver_timeout_ms,
			random_seed: $random_seed,
			block_timeout_order: ($block_timeout_order | split(",")),
			seed_class: $seed_class,
			seed_sha256: $seed_sha256,
			total_bytes: $total_bytes,
			symbolic_bytes: $symbolic_bytes,
			wall_ms: $wall_ms,
			timed_out: $timed_out,
			exit_code: $exit_code,
			solver_ms: $solver_ms,
			solver_metric_observed: $solver_metric_observed,
			constraints: $constraints,
			total_generated: $total_generated,
			distinct_generated: $distinct_generated,
			poison_eligible_count: $poison_eligible_count,
			poison_eligible_rate: $poison_eligible_rate,
			stable_new_concrete_edges: $stable_new_concrete_edges
		}' >>"$out_runs_ndjson"

	log "  [${sel_mode}][${timeout_ms}ms][seed=${rseed}][${sclass}] wall=${wall_ms}ms timeout=${timed_out} solver=${solver_ms}ms raw=${raw_cnt} distinct=${distinct_cnt} valid=${valid_cnt} new_edges=${new_edges}"
}

summarize_mode_timeout_runs() {
	local sel_mode="$1"
	local timeout_ms="$2"
	local runs_ndjson="$3"
	local out_summary_json="$4"
	local fingerprint="$5"
	local seed_order="$6"

	jq -n \
		--arg mode "$sel_mode" \
		--arg fingerprint "$fingerprint" \
		--arg seed_order "$seed_order" \
		--arg random_seeds_csv "$RANDOM_SEEDS_CSV" \
		--arg afl_binary_sha256 "$rq1_afl_binary_sha256" \
		--arg symcc_binary_sha256 "$rq1_symcc_binary_sha256" \
		--arg runtime_library_sha256 "$rq1_runtime_library_sha256" \
		--arg seed_corpus_sha256 "$seed_corpus_sha256" \
		--arg source_revision "$rq1_source_revision" \
		--argjson solver_timeout_ms "$timeout_ms" \
		--slurpfile runs "$runs_ndjson" \
		'
		($runs | length) as $n |
		([$runs[] | select(.solver_metric_observed == true) | .solver_ms]) as $solvers |
		([$runs[] | select(.timed_out == true)] | length) as $to_cnt |
		([$runs[] | select(.timed_out == false and .exit_code != 0)] | length) as $crash_cnt |
		([$runs[] | .total_generated] | add // 0) as $tot_gen |
		([$runs[] | .distinct_generated] | add // 0) as $tot_dist |
		([$runs[] | .poison_eligible_count] | add // 0) as $tot_val |
		([$runs[] | .symbolic_bytes] | add // 0) as $sum_sym |
		([$runs[] | .total_bytes] | add // 0) as $sum_tot |
		([$runs[] | .wall_ms] | add // 0) as $sum_wall |
		([$runs[] | .wall_ms] | max // 0) as $max_wall |
		([$runs[] | .stable_new_concrete_edges] | add // 0) as $tot_edges |
		([$runs[] | select(.stable_new_concrete_edges > 0) | .seed_class] | unique | length) as $eff_classes |
		{
			run_fingerprint: $fingerprint,
			seed_order: ($seed_order | split(",")),
			mode: $mode,
			solver_timeout_ms: $solver_timeout_ms,
			seed_count: $n,
			provenance: {
				afl_binary_sha256: $afl_binary_sha256,
				symcc_binary_sha256: $symcc_binary_sha256,
				runtime_library_sha256: $runtime_library_sha256,
				seed_corpus_sha256: $seed_corpus_sha256,
				source_revision: $source_revision,
				random_seeds: ($random_seeds_csv | split(",") | map(tonumber))
			},
			mean_symbolic_bytes: (if $n > 0 then (($sum_sym / $n) * 1000 | round / 1000) else 0 end),
			mean_symbolic_ratio: (if $sum_tot > 0 then (($sum_sym / $sum_tot) * 1000000 | round / 1000000) else 0 end),
			mean_wall_ms: (if $n > 0 then (($sum_wall / $n) * 1000 | round / 1000) else 0 end),
			max_wall_ms: $max_wall,
			mean_solver_ms: (if ($solvers | length) > 0 then ((($solvers | add) / ($solvers | length)) * 1000 | round / 1000) else null end),
			solver_observed_count: ($solvers | length),
			timeout_count: $to_cnt,
			timeout_rate: (if $n > 0 then (($to_cnt / $n) * 10000 | round / 10000) else 0 end),
			non_timeout_crash_count: $crash_cnt,
			total_generated: $tot_gen,
			mean_generated_per_seed: (if $n > 0 then (($tot_gen / $n) * 1000 | round / 1000) else 0 end),
			total_distinct_generated: $tot_dist,
			mean_distinct_per_seed: (if $n > 0 then (($tot_dist / $n) * 1000 | round / 1000) else 0 end),
			total_poison_eligible: $tot_val,
			mean_valid_per_seed: (if $n > 0 then (($tot_val / $n) * 1000 | round / 1000) else 0 end),
			overall_poison_eligible_rate: (if $tot_gen > 0 then (($tot_val / $tot_gen) * 1000000 | round / 1000000) else 0 end),
			total_stable_new_concrete_edges: $tot_edges,
			mean_stable_new_edges_per_seed: (if $n > 0 then (($tot_edges / $n) * 1000 | round / 1000) else 0 end),
			classes_with_effective_candidates: $eff_classes,
			runs: $runs
		}' >"$out_summary_json"
}

run_one_mode_timeout() {
	local sel_mode="$1"
	local timeout_ms="$2"
	local out_runs_ndjson="$3"
	local out_summary_json="$4"
	local fingerprint="$5"
	local seed_order
	seed_order="$(experiment_seeded_shuffle "$(((RANDOM_SEED + timeout_ms) % 32768))" "${SEEDS[@]}" | paste -sd, -)"
	local -a ordered_seed_entries
	IFS=',' read -r -a ordered_seed_entries <<<"$seed_order"

	: >"$out_runs_ndjson"
	local rseed entry sclass sfile
	for rseed in "${RANDOM_SEEDS[@]}"; do
		for entry in "${ordered_seed_entries[@]}"; do
			sclass="${entry%%:*}"
			sfile="${entry#*:}"
			run_single_rq1_trial "$sel_mode" "$timeout_ms" "$sclass" "$sfile" "$rseed" "$timeout_ms" "$out_runs_ndjson"
		done
	done
	summarize_mode_timeout_runs "$sel_mode" "$timeout_ms" "$out_runs_ndjson" "$out_summary_json" "$fingerprint" "$seed_order"
}

log "Step 2/3: Sweeping SYMCC_SOLVER_TIMEOUT_MS in {$TIMEOUTS_CSV} ms across random seeds {$RANDOM_SEEDS_CSV} under dst1_response_sections (paired blocks)"
IFS=',' read -r -a TIMEOUTS <<< "$TIMEOUTS_CSV"
mapfile -t TIMEOUTS < <(experiment_seeded_shuffle "$RANDOM_SEED" "${TIMEOUTS[@]}")
timeout_order="$(IFS=,; printf '%s' "${TIMEOUTS[*]}")"
SWEEP_SUMMARY_FILES=()
MISSING_TIMEOUTS=()
for tms in "${TIMEOUTS[@]}"; do
	rfile="$WORK_DIR/sweep_runs_${tms}.ndjson"
	sfile="$WORK_DIR/sweep_summary_${tms}.json"
	fingerprint="$(rq1_run_fingerprint "dst1_response_sections" "$tms")"
	manifest_file="$WORK_DIR/sweep_manifest_${tms}.json"
	if [ "$REUSE_COMPLETED" -eq 1 ] &&
		[ -s "$sfile" ] &&
		[ "$(jq -r '.run_fingerprint // ""' "$sfile")" = "$fingerprint" ] &&
		[ -s "$manifest_file" ] &&
		[ "$(jq -r '.fingerprint // ""' "$manifest_file")" = "$fingerprint" ]; then
		log "Reusing matching completed sweep for ${tms}ms: $sfile"
	else
		if [ -e "$sfile" ] || [ -e "$rfile" ] || [ -e "$manifest_file" ] ||
			[ -d "$WORK_DIR/sweep/dst1_response_sections_${tms}ms" ]; then
			stale_dir="$WORK_DIR/stale_timeout_${tms}_$(date -u +%Y%m%dT%H%M%SZ)"
			mkdir -p "$stale_dir"
			[ ! -e "$sfile" ] || mv "$sfile" "$stale_dir/"
			[ ! -e "$rfile" ] || mv "$rfile" "$stale_dir/"
			[ ! -e "$manifest_file" ] || mv "$manifest_file" "$stale_dir/"
			[ ! -d "$WORK_DIR/sweep/dst1_response_sections_${tms}ms" ] ||
				mv "$WORK_DIR/sweep/dst1_response_sections_${tms}ms" "$stale_dir/"
		fi
		: >"$rfile"
		MISSING_TIMEOUTS+=("$tms")
	fi
	SWEEP_SUMMARY_FILES+=("$sfile")
done

if [ "${#MISSING_TIMEOUTS[@]}" -gt 0 ]; then
	# Execute paired (seed_class x random_seed) blocks with deterministic shuffled timeout order inside each block.
	BLOCKS=()
	block_idx=0
	for rseed in "${RANDOM_SEEDS[@]}"; do
		for entry in "${SEEDS[@]}"; do
			block_idx=$((block_idx + 1))
			BLOCKS+=("${block_idx}|${rseed}|${entry}")
		done
	done
	mapfile -t ORDERED_BLOCKS < <(experiment_seeded_shuffle "$RANDOM_SEED" "${BLOCKS[@]}")
	for blk in "${ORDERED_BLOCKS[@]}"; do
		IFS='|' read -r bidx rseed entry <<<"$blk"
		sclass="${entry%%:*}"
		sfile="${entry#*:}"
		block_shuffle_seed=$(((rseed * 131 + bidx * 17) % 32768))
		mapfile -t block_timeouts < <(experiment_seeded_shuffle "$block_shuffle_seed" "${MISSING_TIMEOUTS[@]}")
		block_order_csv="$(IFS=,; printf '%s' "${block_timeouts[*]}")"
		for tms in "${block_timeouts[@]}"; do
			rfile="$WORK_DIR/sweep_runs_${tms}.ndjson"
			run_single_rq1_trial "dst1_response_sections" "$tms" "$sclass" "$sfile" "$rseed" "$block_order_csv" "$rfile"
		done
	done
	for tms in "${MISSING_TIMEOUTS[@]}"; do
		rfile="$WORK_DIR/sweep_runs_${tms}.ndjson"
		sfile="$WORK_DIR/sweep_summary_${tms}.json"
		fingerprint="$(rq1_run_fingerprint "dst1_response_sections" "$tms")"
		manifest_file="$WORK_DIR/sweep_manifest_${tms}.json"
		seed_order="$(experiment_seeded_shuffle "$(((RANDOM_SEED + tms) % 32768))" "${SEEDS[@]}" | paste -sd, -)"
		summarize_mode_timeout_runs "dst1_response_sections" "$tms" "$rfile" "$sfile" "$fingerprint" "$seed_order"
		jq -n --arg fingerprint "$fingerprint" \
			--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
			'{schema_version:1, fingerprint:$fingerprint, generated_utc:$generated_utc}' \
			>"$manifest_file"
	done
fi

run_or_reuse_granularity_500ms() {
	local gran_mode="$1"
	local out_runs="$2"
	local out_summary="$3"
	local out_manifest="$4"
	local fingerprint
	fingerprint="$(rq1_run_fingerprint "$gran_mode" 500)"
	if [ "$REUSE_COMPLETED" -eq 1 ] &&
		[ -s "$out_summary" ] &&
		[ "$(jq -r '.run_fingerprint // ""' "$out_summary")" = "$fingerprint" ] &&
		[ -s "$out_manifest" ] &&
		[ "$(jq -r '.fingerprint // ""' "$out_manifest")" = "$fingerprint" ]; then
		log "Reusing matching completed granularity summary for ${gran_mode} at 500ms: $out_summary"
		return 0
	fi
	run_one_mode_timeout "$gran_mode" 500 "$out_runs" "$out_summary" "$fingerprint"
	jq -n --arg fingerprint "$fingerprint" \
		--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		'{schema_version:1, fingerprint:$fingerprint, generated_utc:$generated_utc}' \
		>"$out_manifest"
}

GRAN_SECTIONS_SUMMARY="$WORK_DIR/sweep_summary_500.json"
GRAN_SECTIONS_SOURCE="measured_rq1_post_fix_reused_500ms"
if [ "$SKIP_GRANULARITY" -eq 0 ]; then
	log "Step 3/3: Measuring all four granularities (full, dst1_response_full, dst1_response_sections, dst1_response_rdata) at 500ms across paired seeds {$RANDOM_SEEDS_CSV}"
	run_or_reuse_granularity_500ms "full" \
		"$WORK_DIR/gran_full_runs.ndjson" \
		"$WORK_DIR/gran_full_summary.json" \
		"$WORK_DIR/gran_full_manifest.json"
	run_or_reuse_granularity_500ms "dst1_response_full" \
		"$WORK_DIR/gran_dst1_response_full_runs.ndjson" \
		"$WORK_DIR/gran_dst1_response_full_summary.json" \
		"$WORK_DIR/gran_dst1_response_full_manifest.json"
	if [ ! -s "$GRAN_SECTIONS_SUMMARY" ]; then
		GRAN_SECTIONS_SUMMARY="$WORK_DIR/gran_dst1_response_sections_summary.json"
		GRAN_SECTIONS_SOURCE="measured_rq1_post_fix"
		run_or_reuse_granularity_500ms "dst1_response_sections" \
			"$WORK_DIR/gran_dst1_response_sections_runs.ndjson" \
			"$GRAN_SECTIONS_SUMMARY" \
			"$WORK_DIR/gran_dst1_response_sections_manifest.json"
	fi
	run_or_reuse_granularity_500ms "dst1_response_rdata" \
		"$WORK_DIR/gran_dst1_response_rdata_runs.ndjson" \
		"$WORK_DIR/gran_dst1_response_rdata_summary.json" \
		"$WORK_DIR/gran_dst1_response_rdata_manifest.json"
else
	log "Step 3/3: Skipping four-granularity comparison (--skip-granularity)"
fi

cat "${SWEEP_SUMMARY_FILES[@]}" >"$WORK_DIR/all_sweep_summaries.ndjson"

SENS_JSON="$OUT_DIR/rq1_solver_timeout_sensitivity.json"
SENS_TSV="$OUT_DIR/rq1_solver_timeout_sensitivity.tsv"
GRAN_JSON="$OUT_DIR/rq1_granularity_comparison.json"
GRAN_TSV="$OUT_DIR/rq1_granularity_comparison.tsv"

jq -n \
	--arg schema_version "rq1-solver-timeout-sensitivity/v2" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg target "bind9" \
	--arg tag "v9.20.22" \
	--arg mode "dst1_response_sections" \
	--arg phase2_report_ref "docs/phase2_go_no_go.json" \
	--arg phase2_report_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
	--argjson seed_timeout_sec "$SEED_TIMEOUT_SEC" \
	--argjson reply_timeout_ms "$REPLY_TIMEOUT_MS" \
	--argjson random_seed "$RANDOM_SEED" \
	--arg random_seeds_csv "$RANDOM_SEEDS_CSV" \
	--arg timeout_order "$timeout_order" \
	--argjson unchanged_seed_negative_control_max_noise "$MAX_NEG_NOISE" \
	--slurpfile negative_controls "$NEG_CTRL_NDJSON" \
	--slurpfile thresholds "$WORK_DIR/all_sweep_summaries.ndjson" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		target: $target,
		tag: $tag,
		mode: $mode,
		protocol: {
			seed_timeout_sec: $seed_timeout_sec,
			reply_timeout_ms: $reply_timeout_ms,
			random_seed: $random_seed,
			random_seeds: ($random_seeds_csv | split(",") | map(tonumber)),
			timeout_order: ($timeout_order | split(",")),
			randomization_policy: "deterministic_paired_block_timeout_shuffle",
			edge_comparison_protocol: "intersection(3x afl-showmap -e -C -i distinct_valid_candidates) \\ union(5x afl-showmap -e -C -i 4x_seed)"
		},
		phase2_frozen_reference: {
			path: $phase2_report_ref,
			sha256: $phase2_report_sha256
		},
		unchanged_seed_negative_control_max_noise: $unchanged_seed_negative_control_max_noise,
		negative_controls: $negative_controls,
		thresholds: $thresholds,
		paired_blocks: (
			[$thresholds[].runs[]]
			| group_by([.seed_class, .random_seed])
			| map({
				seed_class: .[0].seed_class,
				random_seed: .[0].random_seed,
				block_timeout_order: .[0].block_timeout_order,
				trials: (sort_by(.solver_timeout_ms) | map({
					solver_timeout_ms,
					wall_ms,
					solver_ms,
					timed_out,
					total_generated,
					distinct_generated,
					poison_eligible_count,
					stable_new_concrete_edges
				}))
			})
		)
	}' >"$SENS_JSON"

{
	printf 'mode\tsolver_timeout_ms\tseed_count\tmean_wall_ms\tmax_wall_ms\tmean_solver_ms\ttimeout_count\ttimeout_rate\ttotal_generated\ttotal_poison_eligible\toverall_poison_eligible_rate\ttotal_stable_new_concrete_edges\tclasses_with_effective_candidates\tnegative_control_max_noise\n'
	jq -r --argjson noise "$MAX_NEG_NOISE" '
		.thresholds[] |
		[
			.mode, .solver_timeout_ms, .seed_count, .mean_wall_ms, .max_wall_ms,
			.mean_solver_ms, .timeout_count, .timeout_rate, .total_generated,
			.total_poison_eligible, .overall_poison_eligible_rate,
			.total_stable_new_concrete_edges, .classes_with_effective_candidates, $noise
		] | @tsv
	' "$SENS_JSON"
} >"$SENS_TSV"

if [ "$SKIP_GRANULARITY" -eq 0 ] &&
	[ -s "$WORK_DIR/gran_full_summary.json" ] &&
	[ -s "$WORK_DIR/gran_dst1_response_full_summary.json" ] &&
	[ -s "$GRAN_SECTIONS_SUMMARY" ] &&
	[ -s "$WORK_DIR/gran_dst1_response_rdata_summary.json" ]; then
	# Emit unified same-environment 4-granularity comparison (zero frozen rows mixed into .granularities[])
	jq -n \
		--arg schema_version "rq1-granularity-comparison/v2" \
		--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		--arg target "bind9" \
		--arg tag "v9.20.22" \
		--arg random_seeds_csv "$RANDOM_SEEDS_CSV" \
		--arg sections_source "$GRAN_SECTIONS_SOURCE" \
		--arg afl_binary_sha256 "$rq1_afl_binary_sha256" \
		--arg symcc_binary_sha256 "$rq1_symcc_binary_sha256" \
		--arg runtime_library_sha256 "$rq1_runtime_library_sha256" \
		--arg seed_corpus_sha256 "$seed_corpus_sha256" \
		--arg source_revision "$rq1_source_revision" \
		--arg worktree_diff_sha256 "$rq1_worktree_diff_sha256" \
		--arg phase2_report_ref "docs/phase2_go_no_go.json" \
		--arg phase2_report_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
		--argjson negative_control_max_noise "$MAX_NEG_NOISE" \
		--slurpfile p2 "$PHASE2_JSON" \
		--slurpfile gfull "$WORK_DIR/gran_full_summary.json" \
		--slurpfile grf "$WORK_DIR/gran_dst1_response_full_summary.json" \
		--slurpfile grs "$GRAN_SECTIONS_SUMMARY" \
		--slurpfile grd "$WORK_DIR/gran_dst1_response_rdata_summary.json" \
		'
		[
			($gfull[0] | del(.runs) + {source: "measured_rq1_post_fix"}),
			($grf[0] | del(.runs) + {source: "measured_rq1_post_fix"}),
			($grs[0] | del(.runs) + {source: $sections_source}),
			($grd[0] | del(.runs) + {source: "measured_rq1_post_fix"})
		] as $grans |
		{
			schema_version: $schema_version,
			generated_utc: $generated_utc,
			target: $target,
			tag: $tag,
			solver_timeout_ms: 500,
			seed_count: ($grans[0].seed_count // 0),
			random_seeds: ($random_seeds_csv | split(",") | map(tonumber)),
			negative_control_max_noise: $negative_control_max_noise,
			non_timeout_crash_count: ([$grans[].non_timeout_crash_count] | add // 0),
			provenance: {
				afl_binary_sha256: $afl_binary_sha256,
				symcc_binary_sha256: $symcc_binary_sha256,
				runtime_library_sha256: $runtime_library_sha256,
				seed_corpus_sha256: $seed_corpus_sha256,
				source_revision: $source_revision,
				worktree_diff_sha256: $worktree_diff_sha256
			},
			phase2_frozen_reference_sha256: $phase2_report_sha256,
			phase2_frozen_reference: {
				path: $phase2_report_ref,
				sha256: $phase2_report_sha256,
				note: "Historical pre-fix Phase 2 snapshot (n=5); retained strictly as audit metadata and excluded from .granularities[]",
				summary_by_mode: ($p2[0].task51_full_vs_selective.summary_by_mode // {})
			},
			granularities: $grans
		}' >"$GRAN_JSON"

	{
		printf 'mode\tsource\tseed_count\tmean_symbolic_bytes\tmean_symbolic_ratio\tmean_wall_ms\tmax_wall_ms\tmean_solver_ms\ttimeout_rate\tnon_timeout_crash_count\ttotal_generated\tmean_generated_per_seed\ttotal_poison_eligible\tmean_valid_per_seed\toverall_poison_eligible_rate\ttotal_stable_new_concrete_edges\tmean_stable_new_edges_per_seed\tclasses_with_effective_candidates\n'
		jq -r '
			.granularities[] |
			[
				.mode, .source, .seed_count, .mean_symbolic_bytes, .mean_symbolic_ratio,
				.mean_wall_ms, .max_wall_ms, .mean_solver_ms, .timeout_rate,
				.non_timeout_crash_count, .total_generated, .mean_generated_per_seed,
				.total_poison_eligible, .mean_valid_per_seed, .overall_poison_eligible_rate,
				.total_stable_new_concrete_edges, .mean_stable_new_edges_per_seed,
				.classes_with_effective_candidates
			] | @tsv
		' "$GRAN_JSON"
	} >"$GRAN_TSV"
fi

log "Wrote RQ1 artifacts:"
log "  $SENS_JSON"
log "  $SENS_TSV"
log "  $GRAN_JSON"
log "  $GRAN_TSV"
log "PASS: RQ1 solver timeout sensitivity & granularity comparison complete (negative_control_max_noise=$MAX_NEG_NOISE)"
