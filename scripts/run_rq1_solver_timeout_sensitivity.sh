#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_randomization.sh"
PHASE2_JSON="${PHASE2_JSON:-$ROOT_DIR/docs/phase2_go_no_go.json}"
SEED_DIR="${SEED_DIR:-$ROOT_DIR/experiments/benchmarks/seeds/bind9}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/experiments/results/rq1}"
WORK_DIR="${WORK_DIR:-$ROOT_DIR/experiments/runs/rq1_sensitivity}"
RELEASE_DIR="$ROOT_DIR/build/linux/x86_64/release"
AFL_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl"
SYMCC_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-symcc"
NAMED_AFL="$AFL_TREE/bin/named/.libs/named"
NAMED_SYM="$SYMCC_TREE/bin/named/.libs/named"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"
CLANGXX_BIN="${CLANGXX_BIN:-$(command -v clang++ || echo /usr/lib/llvm-21/bin/clang++)}"

SEED_TIMEOUT_SEC="${SEED_TIMEOUT_SEC:-90}"
REPLY_TIMEOUT_MS="${REPLY_TIMEOUT_MS:-5000}"
RANDOM_SEED="${RANDOM_SEED:-11}"
TIMEOUTS_CSV="${TIMEOUTS_CSV:-100,250,500,1000,10000}"
PORT_CURSOR="${PORT_BASE:-58000}"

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
for arg in "$@"; do
	case "$arg" in
		--reuse-completed) REUSE_COMPLETED=1 ;;
		*) printf 'ERROR: unknown option: %s\n' "$arg" >&2; exit 2 ;;
	esac
done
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
		--arg seed_order "$seed_order" \
		--arg timeout_order "$timeout_order" \
		--arg randomization_policy "deterministic_seeded_timeout_and_seed_class_order" \
		--arg seed_corpus_sha256 "$seed_corpus_sha256" \
		--arg phase2_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
		--arg source_revision "$rq1_source_revision" \
		--arg worktree_diff_sha256 "$rq1_worktree_diff_sha256" \
		--arg afl_binary_sha256 "$rq1_afl_binary_sha256" \
		--arg symcc_binary_sha256 "$rq1_symcc_binary_sha256" \
		--arg validator_sha256 "$rq1_validator_sha256" \
		--arg script_sha256 "$rq1_script_sha256" \
		--arg randomization_library_sha256 "$rq1_randomization_library_sha256" \
		'{target:$target, mode:$mode, solver_timeout_ms:$timeout_ms,
		  seed_timeout_sec:$seed_timeout_sec, reply_timeout_ms:$reply_timeout_ms,
		  random_seed:$random_seed, seed_order:($seed_order|split(",")),
		  timeout_order:($timeout_order|split(",")),
		  randomization_policy:$randomization_policy,
		  seed_corpus_sha256:$seed_corpus_sha256,
		  phase2_report_sha256:$phase2_sha256, source_revision:$source_revision,
		  worktree_diff_sha256:$worktree_diff_sha256,
		  afl_binary_sha256:$afl_binary_sha256, symcc_binary_sha256:$symcc_binary_sha256,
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
	local sum_wall_ms=0 max_wall_ms=0 sum_solver_us=0 solver_observed_count=0 sum_sym_bytes=0 sum_total_bytes=0
	local timeout_cnt=0 total_gen=0 total_distinct=0 total_valid=0 total_new_edges=0 eff_classes=0

	for entry in "${ordered_seed_entries[@]}"; do
		local sclass="${entry%%:*}"
		local sfile="${entry#*:}"
		local spath="$SEED_DIR/$sfile"
		local ssha
		ssha="$(sha256sum "$spath" | awk '{print $1}')"
		local rdir="$WORK_DIR/sweep/${sel_mode}_${timeout_ms}ms/${sclass}"
		local cand_out="$rdir/raw_cands"
		local valid_dir="$rdir/valid_cands"
		local stats_json="$rdir/stats.json"
		mkdir -p "$cand_out" "$valid_dir"

		local pm pt
		alloc_port_pair pm pt
		render_named_conf "$rdir/state" "$pt" "$pm" "$rdir/named.conf"

		local t0 t1 wall_ms rc=0 timed_out=0
		t0="$(now_ms)"
		timeout -k 3 "$SEED_TIMEOUT_SEC" \
			env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$SYM_LD" \
			NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$pt" \
			NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS="$REPLY_TIMEOUT_MS" \
			SYMCC_OUTPUT_DIR="$cand_out" \
			SYMCC_SELECTIVE_MODE="$sel_mode" \
			SYMCC_SOLVER_TIMEOUT_MS="$timeout_ms" \
			SYMCC_RANDOM_SEED="$RANDOM_SEED" \
			SYMCC_SELECTIVE_STATS_FILE="$stats_json" \
			"$NAMED_SYM" -n 1 -g -c "$rdir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$pm" \
			<"$spath" >"$rdir/out" 2>"$rdir/err" || rc=$?
		t1="$(now_ms)"
		wall_ms=$((t1 - t0))
		if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
			timed_out=1
			timeout_cnt=$((timeout_cnt + 1))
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

		# Deduplicate distinct-from-parent candidates and validate with validatePoisonEligible
		local raw_cnt=0 distinct_cnt=0 valid_cnt=0
		local seen_file="$rdir/seen.sha"
		: >"$seen_file"
		for cf in "$cand_out"/*; do
			[ -f "$cf" ] || continue
			raw_cnt=$((raw_cnt + 1))
			local csha
			csha="$(sha256sum "$cf" | awk '{print $1}')"
			[ "$csha" = "$ssha" ] && continue
			if grep -Fq "$csha" "$seen_file"; then
				continue
			fi
			printf '%s\n' "$csha" >>"$seen_file"
			distinct_cnt=$((distinct_cnt + 1))
			if "$VALIDATOR_BIN" --validate "$cf" >/dev/null 2>&1; then
				valid_cnt=$((valid_cnt + 1))
				cp "$cf" "$valid_dir/$(printf '%05d' "$valid_cnt")_${csha:0:12}.dst1"
			fi
		done

		local new_edges=0
		if [ "$valid_cnt" -gt 0 ]; then
			measure_c3_intersection "$valid_dir" "$rdir/showmap" "$rdir/c3.edges"
			new_edges="$(comm -23 "$rdir/c3.edges" "$WORK_DIR/b5/$sclass/b5.edges" | wc -l)"
		fi
		if [ "$new_edges" -gt 0 ]; then
			eff_classes=$((eff_classes + 1))
		fi

		sum_wall_ms=$((sum_wall_ms + wall_ms))
		[ "$wall_ms" -gt "$max_wall_ms" ] && max_wall_ms="$wall_ms"
		if [ "$solver_observed" -eq 1 ]; then
			sum_solver_us="$(awk -v a="$sum_solver_us" -v b="$solver_us" 'BEGIN { printf "%.0f", a+b }')"
			solver_observed_count=$((solver_observed_count + 1))
		fi
		sum_sym_bytes=$((sum_sym_bytes + sym_b))
		sum_total_bytes=$((sum_total_bytes + tot_b))
		total_gen=$((total_gen + raw_cnt))
		total_distinct=$((total_distinct + distinct_cnt))
		total_valid=$((total_valid + valid_cnt))
		total_new_edges=$((total_new_edges + new_edges))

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

		log "  [${sel_mode}][${timeout_ms}ms][${sclass}] wall=${wall_ms}ms timeout=${timed_out} solver=${solver_ms}ms raw=${raw_cnt} valid=${valid_cnt} new_edges=${new_edges}"
	done

	local n=5
	local mean_wall_ms mean_solver_ms mean_sym_b sym_ratio timeout_rate valid_rate_all
	mean_wall_ms="$(awk -v s="$sum_wall_ms" -v n="$n" 'BEGIN { printf "%.3f", s/n }')"
	if [ "$solver_observed_count" -gt 0 ]; then
		mean_solver_ms="$(awk -v u="$sum_solver_us" -v n="$solver_observed_count" 'BEGIN { printf "%.3f", (u/1000.0)/n }')"
	else
		mean_solver_ms="null"
	fi
	mean_sym_b="$(awk -v s="$sum_sym_bytes" -v n="$n" 'BEGIN { printf "%.3f", s/n }')"
	sym_ratio="$(awk -v s="$sum_sym_bytes" -v t="$sum_total_bytes" 'BEGIN { printf "%.6f", (t>0)?(s/t):0 }')"
	timeout_rate="$(awk -v c="$timeout_cnt" -v n="$n" 'BEGIN { printf "%.4f", c/n }')"
	valid_rate_all="$(awk -v v="$total_valid" -v g="$total_gen" 'BEGIN { printf "%.6f", (g>0)?(v/g):0 }')"

	jq -n \
		--arg mode "$sel_mode" \
		--arg fingerprint "$fingerprint" \
		--arg seed_order "$seed_order" \
		--argjson solver_timeout_ms "$timeout_ms" \
		--argjson seed_count "$n" \
		--argjson mean_symbolic_bytes "$mean_sym_b" \
		--argjson mean_symbolic_ratio "$sym_ratio" \
		--argjson mean_wall_ms "$mean_wall_ms" \
		--argjson max_wall_ms "$max_wall_ms" \
		--argjson mean_solver_ms "$mean_solver_ms" \
		--argjson solver_observed_count "$solver_observed_count" \
		--argjson timeout_count "$timeout_cnt" \
		--argjson timeout_rate "$timeout_rate" \
		--argjson total_generated "$total_gen" \
		--argjson total_distinct_generated "$total_distinct" \
		--argjson total_poison_eligible "$total_valid" \
		--argjson overall_poison_eligible_rate "$valid_rate_all" \
		--argjson total_stable_new_concrete_edges "$total_new_edges" \
		--argjson classes_with_effective_candidates "$eff_classes" \
		--slurpfile runs "$out_runs_ndjson" \
		'{
			run_fingerprint: $fingerprint,
			seed_order: ($seed_order | split(",")),
			mode: $mode,
			solver_timeout_ms: $solver_timeout_ms,
			seed_count: $seed_count,
			mean_symbolic_bytes: $mean_symbolic_bytes,
			mean_symbolic_ratio: $mean_symbolic_ratio,
			mean_wall_ms: $mean_wall_ms,
			max_wall_ms: $max_wall_ms,
			mean_solver_ms: $mean_solver_ms,
			solver_observed_count: $solver_observed_count,
			timeout_count: $timeout_count,
			timeout_rate: $timeout_rate,
			total_generated: $total_generated,
			total_distinct_generated: $total_distinct_generated,
			total_poison_eligible: $total_poison_eligible,
			overall_poison_eligible_rate: $overall_poison_eligible_rate,
			total_stable_new_concrete_edges: $total_stable_new_concrete_edges,
			classes_with_effective_candidates: $classes_with_effective_candidates,
			runs: $runs
		}' >"$out_summary_json"
}

log "Step 2/3: Sweeping SYMCC_SOLVER_TIMEOUT_MS in {$TIMEOUTS_CSV} ms under dst1_response_sections"
IFS=',' read -r -a TIMEOUTS <<< "$TIMEOUTS_CSV"
mapfile -t TIMEOUTS < <(experiment_seeded_shuffle "$RANDOM_SEED" "${TIMEOUTS[@]}")
timeout_order="$(IFS=,; printf '%s' "${TIMEOUTS[*]}")"
SWEEP_SUMMARY_FILES=()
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
		run_one_mode_timeout "dst1_response_sections" "$tms" "$rfile" "$sfile" "$fingerprint"
		jq -n --arg fingerprint "$fingerprint" \
			--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
			'{schema_version:1, fingerprint:$fingerprint, generated_utc:$generated_utc}' \
			>"$manifest_file"
	fi
	SWEEP_SUMMARY_FILES+=("$sfile")
done

log "Step 3/3: Measuring dst1_response_full at 500ms to complete 4-granularity Table 2 comparison with frozen Phase 2 report"
gran_full_fingerprint="$(rq1_run_fingerprint "dst1_response_full" 500)"
run_one_mode_timeout "dst1_response_full" 500 "$WORK_DIR/gran_response_full_runs.ndjson" "$WORK_DIR/gran_response_full_summary.json" "$gran_full_fingerprint"

cat "${SWEEP_SUMMARY_FILES[@]}" >"$WORK_DIR/all_sweep_summaries.ndjson"

SENS_JSON="$OUT_DIR/rq1_solver_timeout_sensitivity.json"
SENS_TSV="$OUT_DIR/rq1_solver_timeout_sensitivity.tsv"
GRAN_JSON="$OUT_DIR/rq1_granularity_comparison.json"
GRAN_TSV="$OUT_DIR/rq1_granularity_comparison.tsv"

jq -n \
	--arg schema_version "rq1-solver-timeout-sensitivity/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg target "bind9" \
	--arg tag "v9.20.22" \
	--arg mode "dst1_response_sections" \
	--arg phase2_report_ref "docs/phase2_go_no_go.json" \
	--arg phase2_report_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
	--argjson seed_timeout_sec "$SEED_TIMEOUT_SEC" \
	--argjson reply_timeout_ms "$REPLY_TIMEOUT_MS" \
	--argjson random_seed "$RANDOM_SEED" \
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
			timeout_order: ($timeout_order | split(",")),
			randomization_policy: "deterministic_seeded_timeout_and_seed_class_order",
			edge_comparison_protocol: "intersection(3x afl-showmap -e -C -i distinct_valid_candidates) \\ union(5x afl-showmap -e -C -i 4x_seed)"
		},
		phase2_frozen_reference: {
			path: $phase2_report_ref,
			sha256: $phase2_report_sha256
		},
		unchanged_seed_negative_control_max_noise: $unchanged_seed_negative_control_max_noise,
		negative_controls: $negative_controls,
		thresholds: $thresholds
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

# Combine frozen Phase 2 (full, dst1_response_sections, dst1_response_rdata) + newly measured dst1_response_full (all at 500ms)
jq -n \
	--arg schema_version "rq1-granularity-comparison/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg phase2_report_sha256 "$(sha256sum "$PHASE2_JSON" | awk '{print $1}')" \
	--argjson negative_control_max_noise "$MAX_NEG_NOISE" \
	--slurpfile p2 "$PHASE2_JSON" \
	--slurpfile rf "$WORK_DIR/gran_response_full_summary.json" \
	--slurpfile rs500 "$WORK_DIR/sweep_summary_500.json" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		solver_timeout_ms: 500,
		negative_control_max_noise: $negative_control_max_noise,
		phase2_frozen_reference_sha256: $phase2_report_sha256,
		granularities: [
			($p2[0].task51_full_vs_selective.summary_by_mode.full + {source: "frozen_phase2_go_no_go.json"}),
			($rf[0] | del(.runs) + {source: "measured_rq1_task51"}),
			($p2[0].task51_full_vs_selective.summary_by_mode.dst1_response_sections + {source: "frozen_phase2_go_no_go.json"}),
			($rs500[0] | del(.runs) + {source: "measured_rq1_task51_recheck"}),
			($p2[0].task51_full_vs_selective.summary_by_mode.dst1_response_rdata + {source: "frozen_phase2_go_no_go.json"})
		]
	}' >"$GRAN_JSON"

{
	printf 'mode\tsource\tmean_symbolic_bytes\tmean_symbolic_ratio\tmean_wall_ms\tmax_wall_ms\tmean_solver_ms\ttimeout_rate\ttotal_generated\ttotal_poison_eligible\toverall_poison_eligible_rate\ttotal_stable_new_concrete_edges\tclasses_with_effective_candidates\n'
	jq -r '
		.granularities[] |
		[
			.mode, .source, .mean_symbolic_bytes, .mean_symbolic_ratio,
			.mean_wall_ms, .max_wall_ms, .mean_solver_ms, .timeout_rate,
			.total_generated, .total_poison_eligible, .overall_poison_eligible_rate,
			.total_stable_new_concrete_edges, .classes_with_effective_candidates
		] | @tsv
	' "$GRAN_JSON"
} >"$GRAN_TSV"

log "Wrote RQ1 artifacts:"
log "  $SENS_JSON"
log "  $SENS_TSV"
log "  $GRAN_JSON"
log "  $GRAN_TSV"
log "PASS: RQ1 solver timeout sensitivity & granularity comparison complete (negative_control_max_noise=$MAX_NEG_NOISE)"
