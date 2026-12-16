#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
BASELINES_LOCK_FILE="${BASELINES_LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/baselines.lock.json}"
REPORT_JSON="${REPORT_JSON:-$ROOT_DIR/experiments/benchmarks/smoke_pregate_report.json}"
WORK_ROOT="${WORK_ROOT:-$ROOT_DIR/experiments/runs/smoke_pregate}"
TARGETS_CSV="${TARGETS_CSV:-bind9,unbound,dnsmasq,c-ares,libpcap,libpng,zlib}"
SOLVER_TIMEOUT_MS="${SOLVER_TIMEOUT_MS:-500}"
# Per-target live AFL++ -F + SymCC smoke wall seconds (total 383s > 5 min across all 7 targets on 2 cores)
WALL_BIND9="${WALL_BIND9:-65}"
WALL_UNBOUND="${WALL_UNBOUND:-75}"
WALL_DNSMASQ="${WALL_DNSMASQ:-65}"
WALL_FAST="${WALL_FAST:-42}"
export SYMCC_RUN_TIMEOUT_SEC="${SYMCC_RUN_TIMEOUT_SEC:-25}"
REUSE_PASSED=0
for arg in "$@"; do
	case "$arg" in
		--reuse-passed) REUSE_PASSED=1 ;;
		*) printf 'ERROR: unknown option: %s\n' "$arg" >&2; exit 2 ;;
	esac
done

log() { printf '[smoke-pregate] %s\n' "$*"; }
die() { printf '[smoke-pregate][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
[ -f "$LOCK_FILE" ] || die "missing $LOCK_FILE"
[ -f "$BASELINES_LOCK_FILE" ] || die "missing $BASELINES_LOCK_FILE"

if [ "$REUSE_PASSED" -eq 0 ]; then
	rm -rf "$WORK_ROOT"
fi
mkdir -p "$WORK_ROOT/baselines" "$WORK_ROOT/taint" "$WORK_ROOT/live" "$WORK_ROOT/agg_dryrun"

SUITE_START_S="$(date +%s)"

log "Step 1/4: Probing locked third-party baselines (ResolverFuzz, ResolFuzz, SymQEMU)"
bash "$ROOT_DIR/scripts/run_third_party_baseline.sh" \
	--baseline all \
	--output-dir "$WORK_ROOT/baselines" \
	--probe-only

lock_ld_paths() {
	local target="$1" mode="$2" out="" relp
	while IFS= read -r relp; do
		[ -n "$relp" ] || continue
		out="${out:+$out:}$ROOT_DIR/$relp"
	done < <(jq -r --arg t "$target" --arg m "$mode" '.targets[$t].build_recipes[$m].ld_library_paths_rel[]' "$LOCK_FILE")
	printf '%s' "$out"
}

target_live_wall_sec() {
	case "$1" in
		bind9) printf '%s' "$WALL_BIND9" ;;
		unbound) printf '%s' "$WALL_UNBOUND" ;;
		dnsmasq) printf '%s' "$WALL_DNSMASQ" ;;
		*) printf '%s' "$WALL_FAST" ;;
	esac
}

verify_candidate_unselected_bytes() {
	local seed="$1"
	local cand="$2"
	local prefix_len="$3"
	local intervals_json="$4"
	local slen clen
	slen="$(stat -c %s "$seed")"
	clen="$(stat -c %s "$cand")"
	if [ "$slen" -ne "$clen" ]; then
		return 1
	fi
	if [ "$prefix_len" -gt 0 ]; then
		cmp -n "$prefix_len" -s "$seed" "$cand" || return 1
	fi
	# Verify every unselected gap and trailing region outside resolved_intervals.
	local prev_end=0 iv_start iv_end gap_len
	while IFS=$'\t' read -r iv_start iv_end; do
		[ -n "$iv_start" ] || continue
		if [ "$iv_start" -gt "$prev_end" ]; then
			gap_len=$((iv_start - prev_end))
			cmp -n "$gap_len" -i "${prev_end}:${prev_end}" -s "$seed" "$cand" || return 1
		fi
		prev_end="$iv_end"
	done < <(jq -r '.[] | "\(.[0])\t\(.[1])"' <<<"$intervals_json")
	if [ "$prev_end" -gt 0 ] && [ "$prev_end" -lt "$slen" ]; then
		cmp -s -i "${prev_end}:${prev_end}" "$seed" "$cand" || return 1
	fi
	return 0
}

TARGET_REPORT_FILES=()
ALL_PASSED=1
PORT_CURSOR=56400

IFS=',' read -r -a TARGETS <<< "$TARGETS_CSV"

log "Step 2/4 & 3/4: Selective taint + 100% unselected-header preservation + live AFL++ -F smoke across ${#TARGETS[@]} targets"

for target in "${TARGETS[@]}"; do
	t_report="$WORK_ROOT/${target}_report.json"
	sym_bin="$ROOT_DIR/$(jq -er --arg t "$target" '.targets[$t].build_recipes.symcc.binary_relpath' "$LOCK_FILE")"
	sym_sha="$(sha256sum "$sym_bin" | awk '{print $1}')"
	sym_artifact_sha="$(experiment_locked_binary_digest "$sym_bin" "$target")"
	if [ "$REUSE_PASSED" -eq 1 ] && [ -f "$t_report" ] && jq -e \
		--arg binary_sha "$sym_sha" \
		--arg artifact_sha "$sym_artifact_sha" \
		'.passed == true and
		 .symcc_binary_sha256 == $binary_sha and
		 .symcc_artifact_sha256 == $artifact_sha' \
		"$t_report" >/dev/null; then
		log "[$target] reusing freshly verified passing pre-gate artifact: $t_report"
		TARGET_REPORT_FILES+=("$t_report")
		continue
	fi
	rm -rf "$WORK_ROOT/taint/$target" "$WORK_ROOT/live/$target"
	sym_ld="$(lock_ld_paths "$target" symcc)"
	seed_dir="$ROOT_DIR/$(jq -er --arg t "$target" '.targets[$t].seed_dir' "$LOCK_FILE")"
	sel_mode="$(jq -r --arg t "$target" '.targets[$t].selective_config.symcc_selective_mode // ""' "$LOCK_FILE")"
	sel_ranges="$(jq -r --arg t "$target" '.targets[$t].selective_config.symcc_symbolic_ranges // ""' "$LOCK_FILE")"
	prefix_cfg="$(jq -r --arg t "$target" '.targets[$t].selective_config.unselected_prefix_bytes // 0' "$LOCK_FILE")"

	taint_dir="$WORK_ROOT/taint/$target"
	mkdir -p "$taint_dir"

	seed_records_ndjson="$taint_dir/seeds.ndjson"
	: >"$seed_records_ndjson"

	total_sym_bytes=0
	total_candidates=0
	total_unselected_mismatches=0
	seeds_with_nonzero_sym=0
	seeds_with_multi_intervals=0
	seed_count=0
	expect_multi_intervals=0
	if [[ "$sel_ranges" == *,* ]]; then
		expect_multi_intervals=1
	fi

	for seed in "$seed_dir"/*; do
		[ -f "$seed" ] || continue
		seed_count=$((seed_count + 1))
		sname="$(basename "$seed")"
		sout="$taint_dir/$sname.out"
		sstats="$taint_dir/$sname.stats.json"
		mkdir -p "$sout"

		sel_env=(SYMCC_OUTPUT_DIR="$sout" SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS" SYMCC_SELECTIVE_STATS_FILE="$sstats")
		[ -n "$sel_mode" ] && sel_env+=(SYMCC_SELECTIVE_MODE="$sel_mode")
		[ -n "$sel_ranges" ] && sel_env+=(SYMCC_SYMBOLIC_RANGES="$sel_ranges")

		if [ "$target" = "bind9" ]; then
			p_fwd="$PORT_CURSOR"
			p_lst=$((PORT_CURSOR + 1))
			PORT_CURSOR=$((PORT_CURSOR + 2))
			bconf="$taint_dir/$sname.named.conf"
			bstate="$taint_dir/$sname.state"
			mkdir -p "$bstate"
			sed -e "s|__RUNTIME_STATE_DIR__|$bstate|g" \
				-e "s/__LISTEN_PORT__/$p_lst/g" \
				-e "s/__FORWARD_PORT__/$p_fwd/g" \
				"$ROOT_DIR/named_experiment/runtime/named.conf" >"$bconf"
			timeout 25 env ${sym_ld:+LD_LIBRARY_PATH="$sym_ld"} \
				NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$p_lst" \
				NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=5000 \
				"${sel_env[@]}" \
				"$sym_bin" -n 1 -g -c "$bconf" -A "resolver-afl-symcc:127.0.0.1:$p_fwd" \
				<"$seed" >/dev/null 2>&1 || true
		else
			timeout 25 env ${sym_ld:+LD_LIBRARY_PATH="$sym_ld"} \
				"${sel_env[@]}" \
				"$sym_bin" <"$seed" >/dev/null 2>&1 || true
		fi

		t_bytes=0
		s_bytes=0
		s_cstr=0
		s_time_us=0
		intervals_json="[]"
		eff_prefix="$prefix_cfg"
		eff_suffix=""
		if [ -f "$sstats" ]; then
			t_bytes="$(jq -r '.total_bytes // 0' "$sstats")"
			s_bytes="$(jq -r '.symbolic_bytes // 0' "$sstats")"
			s_cstr="$(jq -r '.constraints // 0' "$sstats")"
			s_time_us="$(jq -r '.solver_time_us // 0' "$sstats")"
			intervals_json="$(jq -c '.resolved_intervals // []' "$sstats")"
			if [ "$eff_prefix" -eq 0 ]; then
				eff_prefix="$(jq -r 'if (.resolved_intervals | length) > 0 then .resolved_intervals[0][0] else 0 end' "$sstats")"
			fi
			if [ "$target" = "bind9" ] || [ "$target" = "unbound" ]; then
				eff_suffix="$(jq -r 'if (.resolved_intervals | length) > 0 then .resolved_intervals[-1][1] else 0 end' "$sstats")"
			fi
		fi

		if [ "$s_bytes" -gt 0 ]; then
			seeds_with_nonzero_sym=$((seeds_with_nonzero_sym + 1))
		fi
		if [ "$(jq -r 'length' <<<"$intervals_json")" -ge 2 ]; then
			seeds_with_multi_intervals=$((seeds_with_multi_intervals + 1))
		fi
		total_sym_bytes=$((total_sym_bytes + s_bytes))

		cand_cnt=0
		seed_mismatch=0
		for cf in "$sout"/*; do
			[ -f "$cf" ] || continue
			cand_cnt=$((cand_cnt + 1))
			if ! verify_candidate_unselected_bytes "$seed" "$cf" "$eff_prefix" "$intervals_json"; then
				seed_mismatch=$((seed_mismatch + 1))
			fi
		done
		total_candidates=$((total_candidates + cand_cnt))
		total_unselected_mismatches=$((total_unselected_mismatches + seed_mismatch))

		jq -cn \
			--arg seed "$sname" \
			--argjson total_bytes "$t_bytes" \
			--argjson symbolic_bytes "$s_bytes" \
			--argjson concrete_bytes $((t_bytes - s_bytes)) \
			--argjson resolved_intervals "$intervals_json" \
			--argjson constraints "$s_cstr" \
			--argjson emitted_candidates "$cand_cnt" \
			--argjson unselected_header_prefix_bytes "$eff_prefix" \
			--argjson unselected_byte_mismatches "$seed_mismatch" \
			--argjson solver_time_us "$s_time_us" \
			'{
				seed: $seed,
				total_bytes: $total_bytes,
				symbolic_bytes: $symbolic_bytes,
				concrete_bytes: $concrete_bytes,
				resolved_intervals: $resolved_intervals,
				constraints: $constraints,
				emitted_candidates: $emitted_candidates,
				unselected_header_prefix_bytes: $unselected_header_prefix_bytes,
				unselected_byte_mismatches: $unselected_byte_mismatches,
				solver_time_us: $solver_time_us
			}' >>"$seed_records_ndjson"
	done

	log "[$target] taint audit: seeds=$seed_count nonzero_sym=$seeds_with_nonzero_sym/$seed_count total_sym_bytes=$total_sym_bytes emitted_cands=$total_candidates unselected_mismatches=$total_unselected_mismatches"

	# Live 2-core selective_symcc_afl smoke run
	live_wall="$(target_live_wall_sec "$target")"
	live_dir="$WORK_ROOT/live/$target"
	live_port_base="$PORT_CURSOR"
	PORT_CURSOR=$((PORT_CURSOR + 120))
	bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
		--target "$target" \
		--arm selective_symcc_afl \
		--wall-sec "$live_wall" \
		--sample-interval-sec 0 \
		--port-base "$live_port_base" \
		--solver-timeout-ms "$SOLVER_TIMEOUT_MS" \
		--output-dir "$live_dir"

	live_edges="$(jq -r '.metrics.stable_unique_edges // 0' "$live_dir/run_result.json")"
	live_imp="$(jq -r '.metrics.corpus_imported // 0' "$live_dir/run_result.json")"
	live_fsync="$(jq -r '.foreign_sync_files // 0' "$live_dir/run_result.json")"
	live_hq="$(jq -r '.helper_queue_files // 0' "$live_dir/run_result.json")"

	t_pass="true"
	if [ "$seeds_with_nonzero_sym" -ne "$seed_count" ] || \
	   [ "$total_sym_bytes" -le 0 ] || \
	   [ "$total_candidates" -le 0 ] || \
	   [ "$total_unselected_mismatches" -ne 0 ] || \
	   ( [ "$expect_multi_intervals" -eq 1 ] && [ "$seeds_with_multi_intervals" -ne "$seed_count" ] ) || \
	   [ "$live_edges" -le 0 ] || \
	   [ "$live_imp" -le 0 ] || \
	   [ "$live_fsync" -le 0 ]; then
		t_pass="false"
		ALL_PASSED=0
	fi

	t_report="$WORK_ROOT/${target}_report.json"
	jq -n \
		--arg target "$target" \
		--arg symcc_binary_sha256 "$sym_sha" \
		--arg symcc_artifact_sha256 "$sym_artifact_sha" \
		--arg tag "$(jq -er --arg t "$target" '.targets[$t].tag' "$LOCK_FILE")" \
		--arg commit_sha "$(jq -er --arg t "$target" '.targets[$t].commit_sha' "$LOCK_FILE")" \
		--arg seed_corpus_sha256 "$(jq -er --arg t "$target" '.targets[$t].seed_corpus_sha256' "$LOCK_FILE")" \
		--argjson selective_config "$(jq -c --arg t "$target" '.targets[$t].selective_config' "$LOCK_FILE")" \
		--argjson seed_count "$seed_count" \
		--argjson seeds_with_nonzero_sym "$seeds_with_nonzero_sym" \
		--argjson total_symbolic_bytes "$total_sym_bytes" \
		--argjson total_emitted_candidates "$total_candidates" \
		--argjson total_unselected_mismatches "$total_unselected_mismatches" \
		--argjson expect_multi_intervals "$expect_multi_intervals" \
		--argjson seeds_with_multi_intervals "$seeds_with_multi_intervals" \
		--argjson pass "$t_pass" \
		--slurpfile seed_audits "$seed_records_ndjson" \
		--slurpfile live_run "$live_dir/run_result.json" \
		'{
			target: $target,
			tag: $tag,
			commit_sha: $commit_sha,
			seed_corpus_sha256: $seed_corpus_sha256,
			symcc_binary_sha256: $symcc_binary_sha256,
			symcc_artifact_sha256: $symcc_artifact_sha256,
			selective_config: $selective_config,
			taint_and_header_audit: {
				seed_count: $seed_count,
				seeds_with_nonzero_symbolic_bytes: $seeds_with_nonzero_sym,
				total_symbolic_bytes: $total_symbolic_bytes,
				total_emitted_candidates: $total_emitted_candidates,
				total_unselected_byte_mismatches: $total_unselected_mismatches,
				unselected_header_100pct_preserved: ($total_unselected_mismatches == 0),
				per_seed: $seed_audits
			},
			live_afl_foreign_sync_smoke: $live_run[0],
			ir_diagnostic: {
				strict_ir_check: "not_run",
				unsupported_ir_count: null
			},
			checks: {
				nonzero_symbolic_bytes_in_configured_range: ($seeds_with_nonzero_sym == $seed_count and $total_symbolic_bytes > 0),
				multi_interval_ranges_verified: ($expect_multi_intervals == 0 or $seeds_with_multi_intervals == $seed_count),
				unselected_header_bytes_preserved_100pct: ($total_unselected_mismatches == 0 and $total_emitted_candidates > 0),
				afl_foreign_sync_imported: ($live_run[0].metrics.corpus_imported > 0 and $live_run[0].foreign_sync_files > 0),
				denoised_coverage_positive: ($live_run[0].metrics.stable_unique_edges > 0)
			},
			passed: $pass
		}' >"$t_report"
	TARGET_REPORT_FILES+=("$t_report")
	log "[$target] smoke pre-gate passed=$t_pass (edges=$live_edges imported=$live_imp foreign_sync=$live_fsync helper_q=$live_hq)"
done

if [ "$REUSE_PASSED" -eq 1 ] && [ -s "$WORK_ROOT/agg_dryrun/aggregated/summary.json" ]; then
	log "Step 4/4: Reusing verified multi-arm equal-wall aggregation outputs"
else
	log "Step 4/4: Verifying multi-arm equal-wall aggregation (afl_pp, afl_cmplog, full_symcc_afl, selective_symcc_afl) via dnslabctl equal-wall-aggregate"
	DRY_TARGET="c-ares"
	DRY_WALL="${DRY_WALL:-20}"
	rm -rf "$WORK_ROOT/agg_dryrun"
	mkdir -p "$WORK_ROOT/agg_dryrun"
	bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" --target "$DRY_TARGET" --arm afl_pp --wall-sec "$DRY_WALL" --sample-interval-sec 10 --output-dir "$WORK_ROOT/agg_dryrun/afl_pp"
	bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" --target "$DRY_TARGET" --arm afl_cmplog --wall-sec "$DRY_WALL" --sample-interval-sec 10 --output-dir "$WORK_ROOT/agg_dryrun/afl_cmplog"
	bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" --target "$DRY_TARGET" --arm full_symcc_afl --wall-sec "$DRY_WALL" --sample-interval-sec 10 --output-dir "$WORK_ROOT/agg_dryrun/full_symcc_afl"
	DRY_SEL_JSON="$WORK_ROOT/live/$DRY_TARGET/run_result.json"
	if [ ! -f "$DRY_SEL_JSON" ]; then
		bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" --target "$DRY_TARGET" --arm selective_symcc_afl --wall-sec "$DRY_WALL" --sample-interval-sec 10 --output-dir "$WORK_ROOT/agg_dryrun/selective_symcc_afl"
		DRY_SEL_JSON="$WORK_ROOT/agg_dryrun/selective_symcc_afl/run_result.json"
	fi

	jq -n \
		--slurpfile r_afl "$WORK_ROOT/agg_dryrun/afl_pp/run_result.json" \
		--slurpfile r_cmp "$WORK_ROOT/agg_dryrun/afl_cmplog/run_result.json" \
		--slurpfile r_full "$WORK_ROOT/agg_dryrun/full_symcc_afl/run_result.json" \
		--slurpfile r_sel "$DRY_SEL_JSON" \
		--slurpfile b_rf "$WORK_ROOT/baselines/resolverfuzz_status.json" \
		--slurpfile b_rs "$WORK_ROOT/baselines/resolfuzz_status.json" \
		--slurpfile b_sq "$WORK_ROOT/baselines/symqemu_status.json" \
		'{
			campaign_name: "smoke_pregate_equal_wall_dryrun",
			wall_budget_sec: 20,
			cores_per_arm: 2,
			baseline_arm: "afl_pp",
			runs: [
				$r_afl[0],
				$r_cmp[0],
				$r_full[0],
				$r_sel[0],
				{target:"bind9", arm:"resolverfuzz", repeat_index:1, status:$b_rf[0].status, diagnostic:$b_rf[0].reason},
				{target:"bind9", arm:"resolfuzz", repeat_index:1, status:$b_rs[0].status, diagnostic:$b_rs[0].reason},
				{target:"c-ares", arm:"symqemu", repeat_index:1, status:$b_sq[0].status, diagnostic:$b_sq[0].reason}
			]
		}' >"$WORK_ROOT/agg_dryrun/runs_manifest.json"

	"$RELEASE_DIR/dnslabctl" equal-wall-aggregate \
		--input "$WORK_ROOT/agg_dryrun/runs_manifest.json" \
		--output-dir "$WORK_ROOT/agg_dryrun/aggregated"
fi

AGG_OK=1
for f in summary.json summary.tsv statistical_tests.json delta_vs_baseline.tsv timeseries.tsv; do
	[ -s "$WORK_ROOT/agg_dryrun/aggregated/$f" ] || AGG_OK=0
done
if [ "$AGG_OK" -ne 1 ]; then
	ALL_PASSED=0
fi

SUITE_WALL_S=$(( $(date +%s) - SUITE_START_S ))

cat "${TARGET_REPORT_FILES[@]}" >"$WORK_ROOT/all_targets.ndjson"

jq -n \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg host_kernel "$(uname -r)" \
	--argjson host_cpus "$(nproc)" \
	--argjson total_wall_sec "$SUITE_WALL_S" \
	--argjson solver_timeout_ms "$SOLVER_TIMEOUT_MS" \
	--argjson all_targets_passed "$([ "$ALL_PASSED" -eq 1 ] && echo true || echo false)" \
	--argjson aggregation_pipeline_verified "$([ "$AGG_OK" -eq 1 ] && echo true || echo false)" \
	--arg work_root "$WORK_ROOT" \
	--slurpfile b_rf "$WORK_ROOT/baselines/resolverfuzz_status.json" \
	--slurpfile b_rs "$WORK_ROOT/baselines/resolfuzz_status.json" \
	--slurpfile b_sq "$WORK_ROOT/baselines/symqemu_status.json" \
	--slurpfile targets "$WORK_ROOT/all_targets.ndjson" \
	'{
		schema_version: "1.0",
		generated_utc: $generated_utc,
		ir_diagnostic: {
			strict_ir_check: "not_run",
			unsupported_ir_count: null
		},
		host: {
			kernel: $host_kernel,
			cpus: $host_cpus
		},
		total_wall_sec: $total_wall_sec,
		solver_timeout_ms: $solver_timeout_ms,
		all_targets_passed: $all_targets_passed,
		aggregation_pipeline_verified: $aggregation_pipeline_verified,
		work_root: $work_root,
		third_party_baselines: {
			resolverfuzz: $b_rf[0],
			resolfuzz: $b_rs[0],
			symqemu: $b_sq[0]
		},
		targets: $targets
	}' >"$REPORT_JSON"

log "Wrote smoke pre-gate report: $REPORT_JSON (total_wall=${SUITE_WALL_S}s, all_targets_passed=$([ "$ALL_PASSED" -eq 1 ] && echo true || echo false))"
if [ "$ALL_PASSED" -ne 1 ]; then
	die "One or more smoke pre-gate checks failed! Inspect $REPORT_JSON"
fi
log "PASS: all ${#TARGETS[@]} selected target(s) passed PRE-GATE B smoke verification"
