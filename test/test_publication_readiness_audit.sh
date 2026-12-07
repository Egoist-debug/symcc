#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-publication-audit.XXXXXX")"
MATRIX_ROOT="$WORKDIR/matrix"
READY_OUT="$WORKDIR/ready"
TAMPERED_OUT="$WORKDIR/tampered"
BUNDLE_TAMPERED_OUT="$WORKDIR/bundle-tampered"
STATISTICS_TAMPERED_OUT="$WORKDIR/statistics-tampered"
DUPLICATE_CASE_OUT="$WORKDIR/duplicate-case"
INCOMPLETE_KEY_OUT="$WORKDIR/incomplete-key"
INVALID_KEY_VALUE_OUT="$WORKDIR/invalid-key-value"
INCONSISTENT_KEY_OUT="$WORKDIR/inconsistent-key"
EMPTY_CASE_OUT="$WORKDIR/empty-case"
SAME_CONTENT_OUT="$WORKDIR/same-content"
REPLAY_OUT="$WORKDIR/replay"
MISSING_PRODUCER_OUT="$WORKDIR/missing-producer"
PLACEHOLDER_REVIEWER_OUT="$WORKDIR/placeholder-reviewer"
HIGHER_THRESHOLD_OUT="$WORKDIR/higher-threshold"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

assert_audit_issue() {
	local json_path="$1"
	local expected_code="$2"
	jq -e --arg code "$expected_code" '
		[.matrices[].issues[].code] | index($code) != null
	' "$json_path" >/dev/null || {
		printf 'ASSERT FAIL: 缺少 issue code %s:\n' "$expected_code" >&2
		jq -r '[.matrices[].issues[].code]' "$json_path" >&2
		exit 1
	}
}

artifact_ref_json() {
	local path="$1"
	local optional="${2:-false}"
	if [ ! -f "$path" ]; then
		jq -n --arg p "$path" --argjson opt "$optional" \
			'{path:$p,exists:false,optional:$opt,regeneration_command:"regen",size_bytes:null,sha256:null}'
	else
		local sz sha
		sz="$(stat -c%s "$path")"
		sha="$(sha256sum "$path" | awk '{print $1}')"
		jq -n --arg p "$path" --argjson opt "$optional" --argjson sz "$sz" --arg sha "$sha" \
			'{path:$p,exists:true,optional:$opt,regeneration_command:"regen",size_bytes:$sz,sha256:$sha}'
	fi
}

create_case_study() {
	local report_dir="$1" raw_root="$2" sid="$3" outcome="$4" reason="$5"
	local sample_dir="$raw_root/$sid"
	mkdir -p "$sample_dir" "$report_dir/case_studies"
	printf '{"sample_id":"%s"}\n' "$sid" >"$sample_dir/sample.meta.json"
	printf 'DST1-%s\n' "$sid" >"$sample_dir/sample.bin"
	printf '{"bind9.parse_ok":true,"unbound.parse_ok":true}\n' >"$sample_dir/oracle.json"
	printf 'bind9 log\n' >"$sample_dir/bind9.stderr"
	printf 'unbound log\n' >"$sample_dir/unbound.stderr"
	for r in bind9 unbound; do
		printf 'before\n' >"$sample_dir/$r.before.cache.txt"
		printf 'after\n' >"$sample_dir/$r.after.cache.txt"
	done
	jq -n \
		--arg sid "$sid" \
		--arg outcome "$outcome" \
		--arg reason "$reason" \
		--arg sd "$sample_dir" '{
		  sample_id: $sid,
		  selection_reason: $reason,
		  replay_command: ("dnslabctl sync-replay --sample " + $sd + "/sample.bin"),
		  raw_evidence: {
		    resolver_context: {primary:"bind9", secondary:"unbound"},
		    paths: {
		      sample_bin_path: ($sd + "/sample.bin"),
		      oracle_path: ($sd + "/oracle.json"),
		      bind9_stderr_path: ($sd + "/bind9.stderr"),
		      unbound_stderr_path: ($sd + "/unbound.stderr"),
		      bind9_before_cache_path: ($sd + "/bind9.before.cache.txt"),
		      bind9_after_cache_path: ($sd + "/bind9.after.cache.txt"),
		      unbound_before_cache_path: ($sd + "/unbound.before.cache.txt"),
		      unbound_after_cache_path: ($sd + "/unbound.after.cache.txt")
		    },
		    oracle: {"bind9.parse_ok":true,"unbound.parse_ok":true},
		    stderr: {
		      bind9: {path:($sd + "/bind9.stderr"), exists:true},
		      unbound: {path:($sd + "/unbound.stderr"), exists:true}
		    }
		  },
		  automated_summary: {semantic_outcome: $outcome},
		  manual_truth: {
		    status: "confirmed_relevant",
		    reviewer_primary: "reviewer-a",
		    judgment: "confirmed",
		    notes: "fixture",
		    decided_at: "2026-08-10T00:00:00Z"
		  }
		}' >"$report_dir/case_studies/$sid.json"
}

compute_5run_stats_tsv_cells() {
	local v="$1"
	awk -v v="$v" '
	BEGIN {
	  metrics[1]="total_samples"; scale[1]=10
	  metrics[2]="included_samples"; scale[2]=8
	  metrics[3]="excluded_samples"; scale[3]=1
	  metrics[4]="unknown_samples"; scale[4]=1
	  metrics[5]="needs_review_count"; scale[5]=1
	  metrics[6]="cluster_count"; scale[6]=1
	  metrics[7]="repro_rate"; scale[7]=0.1
	  metrics[8]="oracle_audit_candidate_count"; scale[8]=1
	  metrics[9]="semantic_diff_count"; scale[9]=1
	  t_crit = 2.776
	  out = ""
	  for (m=1; m<=9; m++) {
	    sum = 0
	    for (r=1; r<=5; r++) {
	      x[r] = (v + r) * scale[m]
	      sum += x[r]
	    }
	    mean = sum / 5.0
	    ss = 0
	    for (r=1; r<=5; r++) ss += (x[r] - mean) * (x[r] - mean)
	    pop_sd = sqrt(ss / 5.0)
	    samp_sd = sqrt(ss / 4.0)
	    se = samp_sd / sqrt(5.0)
	    lo = mean - t_crit * se
	    hi = mean + t_crit * se
	    out = out sprintf("\t%.6f\t%.6f\t%.6f\t%.6f\t%.6f\t%.6f", mean, pop_sd, samp_sd, se, lo, hi)
	  }
	  printf "%s", out
	}'
}

build_fixture() {
	mkdir -p "$MATRIX_ROOT/_summary" "$MATRIX_ROOT/source_queue"
	local root sqd seeds_dir stable_dir
	root="$(cd "$MATRIX_ROOT" && pwd -P)"
	sqd="$root/source_queue"
	seeds_dir="$root/seeds"
	stable_dir="$root/stable"
	printf 'matrix source\n' >"$sqd/seed"

	local seed_prov
	seed_prov="$(jq -n --arg s "$seeds_dir" --arg st "$stable_dir" '{
	  cold_start: true,
	  seed_source_dir: $s,
	  seed_materialization_method: "filtered_from_source_corpus",
	  seed_snapshot_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	  regen_seeds: true,
	  refilter_queries: true,
	  stable_input_dir: $st,
	  recorded_at: "2026-08-10T00:00:00Z"
	}')"

	local base_key
	base_key="$(jq -nc --arg sqd "$sqd" '{
	  resolver_pair: "bind9_vs_unbound",
	  producer_profile: "poison-stateful",
	  input_model: "DST1 transcript",
	  source_queue_dir: $sqd,
	  budget_sec: 60,
	  seed_timeout_sec: 5,
	  repeat_count: 5,
	  contract_version: 1
	}')"

	local tsv_header
	tsv_header="variant_name\trun_count\tvariance_status\taggregation_key\tbaseline_compare_key"
	for m in total_samples included_samples excluded_samples unknown_samples needs_review_count cluster_count repro_rate oracle_audit_candidate_count semantic_diff_count; do
		for s in mean stddev sample_stddev standard_error ci95_lower ci95_upper; do
			tsv_header="${tsv_header}\t${m}_${s}"
		done
	done
	printf '%b\n' "$tsv_header" >"$root/_summary/variant_summary.tsv"

	local variants_json="[]"
	local vnames=("full_stack" "afl_only" "no_mutator")
	for vidx in 0 1 2; do
		local vname="${vnames[$vidx]}"
		local mut="1" sym="1" mon="on" son="on"
		if [ "$vname" = "afl_only" ]; then sym="0"; son="off"; fi
		if [ "$vname" = "no_mutator" ]; then mut="0"; mon="off"; fi
		local env_json ab_json agg_key
		env_json="$(jq -nc --arg mut "$mut" --arg sym "$sym" '{ENABLE_DST1_MUTATOR:$mut,ENABLE_CACHE_DELTA:"1",ENABLE_TRIAGE:"1",ENABLE_SYMCC:$sym}')"
		ab_json="$(jq -nc --arg mon "$mon" --arg son "$son" '{mutator:$mon,"cache-delta":"on",triage:"on",symcc:$son}')"
		agg_key="$(jq -nc --arg sqd "$sqd" --arg vn "$vname" --argjson ab "$ab_json" '{resolver_pair:"bind9_vs_unbound",producer_profile:"poison-stateful",input_model:"DST1 transcript",source_queue_dir:$sqd,budget_sec:60,seed_timeout_sec:5,variant_name:$vn,ablation_status:$ab,contract_version:1}')"

		local runs_json="[]"
		for ridx in 1 2 3 4 5; do
			local run_dir="$root/matrix_runs/$vname/run-$(printf '%02d' "$ridx")"
			local rep_dir="$run_dir/campaign_reports/20260810_000000"
			local raw_root="$run_dir/follow_diff"
			local sdir="$raw_root/sample-$(printf '%02d' "$ridx")"
			local snap_dir="$run_dir/producer_queue_snapshot"
			mkdir -p "$sdir" "$snap_dir" "$rep_dir/case_studies"
			printf '{"sample_id":"%s"}\n' "sample-$(printf '%02d' "$ridx")" >"$sdir/sample.meta.json"
			printf 'sample\n' >"$sdir/sample.bin"
			printf '%s-%d\n' "$vname" "$ridx" >"$snap_dir/id:${vname},$(printf '%06d' "$ridx")"
			printf '{"producer_run_id":"%s-producer-%d"}\n' "$vname" "$ridx" >"$snap_dir/queue_snapshot.meta.json"

			local snap_info qsha qcnt qsz
			snap_info="$("$DNSLABCTL_BIN" queue-snapshot-digest --queue-dir "$snap_dir")"
			qsha="$(printf '%s' "$snap_info" | jq -r '.sha256')"
			qcnt="$(printf '%s' "$snap_info" | jq -r '.file_count')"
			qsz="$(printf '%s' "$snap_info" | jq -r '.size_bytes')"

			local seed_str
			seed_str="$((vidx + 1))$(printf '%02d' "$ridx")"
			jq -n \
				--arg vn "$vname" \
				--argjson ri "$ridx" \
				--arg prid "$vname-producer-$ridx" \
				--arg seed "$seed_str" \
				--arg rd "$run_dir" \
				--argjson toggles "$env_json" \
				--argjson sym_on "$([ "$sym" = "1" ] && echo true || echo false)" \
				--arg qpath "$snap_dir" \
				--arg qid "$vname-queue-$ridx" \
				--arg qsha "$qsha" \
				--argjson qcnt "$qcnt" \
				--argjson qsz "$qsz" '{
				  contract_name: "rq3_producer_execution_manifest",
				  contract_version: 1,
				  status: "success",
				  exit_code: 0,
				  execution_mode: "independent_producer_generation",
				  variant_name: $vn,
				  repeat_index: $ri,
				  producer_run_id: $prid,
				  random_seed: $seed,
				  started_at: "2026-08-10T00:00:00Z",
				  finished_at: "2026-08-10T00:01:00Z",
				  run_dir: $rd,
				  toggles: $toggles,
				  components: {
				    afl_master: {enabled:true,started:true,pid:100,command_summary:("afl-fuzz -M master -s " + $seed)},
				    afl_secondary: {enabled:false,started:false,pid:null,command_summary:null},
				    symcc: {enabled:$sym_on,started:$sym_on,pid:(if $sym_on then 101 else null end),command_summary:(if $sym_on then "symcc_fuzzing_helper -a master" else null end)}
				  },
				  queue_snapshot: {
				    path:$qpath, snapshot_id:$qid, algorithm:"sha256-relative-path-size-content-v2",
				    file_count:$qcnt, size_bytes:$qsz, sha256:$qsha
				  }
				}' >"$run_dir/producer_execution_manifest.json"

			local mv=$((vidx + ridx))
			local repro
			repro="$(awk -v mv="$mv" 'BEGIN{printf "%.6g", mv / 10.0}')"
			jq -n \
				--argjson mv "$mv" \
				--argjson repro "$repro" \
				--argjson ak "$agg_key" \
				--argjson bk "$base_key" \
				--argjson sp "$seed_prov" '{
				  contract_version: 1,
				  total_samples: ($mv * 10),
				  needs_review_count: $mv,
				  cluster_count: $mv,
				  repro_rate: $repro,
				  oracle_audit_candidate_count: $mv,
				  semantic_diff_count: $mv,
				  metric_denominators: {analysis_state:{included:($mv * 8),excluded:$mv,unknown:$mv}},
				  comparability: {status:"comparable",aggregation_key:$ak,baseline_compare_key:$bk},
				  seed_provenance: $sp
				}' >"$rep_dir/summary.json"

			printf 'sample_id\toracle_diff\nsample\t1\n' >"$rep_dir/oracle_audit.tsv"
			printf '{"signals":{"oracle_diff_any":true}}\n' >"$rep_dir/oracle_reliability.json"
			printf 'failure_bucket_primary\tfailure_bucket_detail\tcount\nsemantic_diff\toracle_diff\t1\n' >"$rep_dir/failure_taxonomy.tsv"
			printf 'failure_bucket_primary\tanalysis_state\tcount\nsemantic_diff\tincluded\t1\n' >"$rep_dir/exclusion_summary.tsv"
			printf 'cluster_key\tsample_count\tsample_ids\ncluster-%s\t1\tsample-%02d\n' "$vname" "$ridx" >"$rep_dir/cluster.tsv"

			if [ "$vidx" -eq 0 ] && [ "$ridx" -eq 1 ]; then
				create_case_study "$rep_dir" "$raw_root" "sample-a" "oracle_diff" "representative-a"
				create_case_study "$rep_dir" "$raw_root" "sample-b" "cache_diff_interesting" "representative-b"
				printf 'sample_id\tsemantic_outcome\tselection_reason\tcase_study_path\nsample-a\toracle_diff\trepresentative-a\t%s\nsample-b\tcache_diff_interesting\trepresentative-b\t%s\n' \
					"$rep_dir/case_studies/sample-a.json" "$rep_dir/case_studies/sample-b.json" >"$rep_dir/case_studies/index.tsv"
			fi

			local claims_json
			claims_json="$(jq -n --argjson mv "$mv" --argjson repro "$repro" --arg src "$rep_dir/summary.json" '[
			  {claim:"semantic_diff_count",artifact:"campaign_summary",value:$mv,source_file_path:$src,field_path:"semantic_diff_count",regeneration_command:"regen",guardrail:"仅用于回归样本。"},
			  {claim:"included_samples",artifact:"campaign_summary",value:($mv*8),source_file_path:$src,field_path:"metric_denominators.analysis_state.included",regeneration_command:"regen",guardrail:"仅用于回归样本。"},
			  {claim:"excluded_samples",artifact:"campaign_summary",value:$mv,source_file_path:$src,field_path:"metric_denominators.analysis_state.excluded",regeneration_command:"regen",guardrail:"仅用于回归样本。"},
			  {claim:"unknown_samples",artifact:"campaign_summary",value:$mv,source_file_path:$src,field_path:"metric_denominators.analysis_state.unknown",regeneration_command:"regen",guardrail:"仅用于回归样本。"},
			  {claim:"repro_rate",artifact:"campaign_summary",value:$repro,source_file_path:$src,field_path:"repro_rate",regeneration_command:"regen",guardrail:"仅用于回归样本。"},
			  {claim:"cluster_count",artifact:"campaign_summary",value:$mv,source_file_path:$src,field_path:"cluster_count",regeneration_command:"regen",guardrail:"仅用于回归样本。"}
			]')"

			jq -n \
				--argjson cs "$(artifact_ref_json "$rep_dir/summary.json")" \
				--argjson oa "$(artifact_ref_json "$rep_dir/oracle_audit.tsv")" \
				--argjson or "$(artifact_ref_json "$rep_dir/oracle_reliability.json")" \
				--argjson ft "$(artifact_ref_json "$rep_dir/failure_taxonomy.tsv")" \
				--argjson es "$(artifact_ref_json "$rep_dir/exclusion_summary.tsv")" \
				--argjson cl "$(artifact_ref_json "$rep_dir/cluster.tsv")" \
				--argjson csi "$(artifact_ref_json "$rep_dir/case_studies/index.tsv" true)" \
				--arg rr "$raw_root" \
				--argjson sp "$seed_prov" \
				--argjson claims "$claims_json" '{
				  contract_name: "publication_evidence_bundle",
				  contract_version: 1,
				  campaign_summary: $cs,
				  oracle_audit: $oa,
				  oracle_reliability: $or,
				  failure_taxonomy: $ft,
				  exclusion_summary: $es,
				  cluster: $cl,
				  case_study_index: $csi,
				  raw_sample_root: {path:$rr,exists:true,sample_dir_pattern:"<raw_sample_root>/<sample_id>/",claim_review_artifacts:["sample.meta.json","sample.bin"]},
				  seed_provenance: $sp,
				  regeneration_commands: {triage_rewrite:"regen",triage_report:"regen",campaign_report:"regen",case_study_export:"regen"},
				  claims: $claims
				}' >"$rep_dir/evidence_bundle.json"

			printf '{"status":"success","exit_code":0}\n' >"$run_dir/campaign_close.summary.json"
			local eb_sz eb_sha
			eb_sz="$(stat -c%s "$rep_dir/evidence_bundle.json")"
			eb_sha="$(sha256sum "$rep_dir/evidence_bundle.json" | awk '{print $1}')"
			runs_json="$(jq -n \
				--argjson arr "$runs_json" \
				--argjson ri "$ridx" \
				--arg rd "$run_dir" \
				--arg rep "$rep_dir" \
				--arg sum "$rep_dir/summary.json" \
				--arg cl "$run_dir/campaign_close.summary.json" \
				--arg eb "$rep_dir/evidence_bundle.json" \
				--argjson ebsz "$eb_sz" \
				--arg ebsha "$eb_sha" \
				--arg pm "$run_dir/producer_execution_manifest.json" \
				'$arr + [{repeat_index:$ri,run_dir:$rd,report_dir:$rep,summary_path:$sum,close_summary_path:$cl,evidence_bundle_path:$eb,evidence_bundle_integrity:{size_bytes:$ebsz,sha256:$ebsha},producer_execution_manifest_path:$pm}]')"
		done

		variants_json="$(jq -n --argjson arr "$variants_json" --arg vn "$vname" --argjson env "$env_json" --argjson runs "$runs_json" \
			'$arr + [{variant_name:$vn,repeat_count:5,env:$env,runs:$runs}]')"
		local stat_cells
		stat_cells="$(compute_5run_stats_tsv_cells "$vidx")"
		printf '%s\t5\tok\t%s\t%s%s\n' "$vname" "$agg_key" "$base_key" "$stat_cells" >>"$root/_summary/variant_summary.tsv"
	done

	jq -n --arg sqd "$sqd" --argjson variants "$variants_json" '{
	  matrix_name: "publication-audit-fixture",
	  contract_version: 1,
	  resolver_pair: "bind9_vs_unbound",
	  producer_profile: "poison-stateful",
	  input_model: "DST1 transcript",
	  source_queue_dir: $sqd,
	  budget_sec: 60,
	  seed_timeout_sec: 5,
	  repeat_count: 5,
	  statistics: {confidence_level:0.95,confidence_interval_method:"student_t_df_le_30_normal_asymptotic",sample_stddev_denominator:"n-1",legacy_stddev_semantics:"population"},
	  variants: $variants
	}' >"$root/_summary/matrix_manifest.json"
}

build_fixture

"$DNSLABCTL_BIN" publication-audit \
	--matrix-root "$MATRIX_ROOT" \
	--output-dir "$READY_OUT" >/dev/null

jq -e '
  .status == "ready" and
  .issue_count == 0 and
  .matrices[0].variant_count == 3 and
  .matrices[0].run_count == 15 and
  .matrices[0].case_study_count == 2
' "$READY_OUT/publication_readiness.json" >/dev/null

if "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --minimum-runs 4 >/dev/null 2>"$WORKDIR/minimum-runs.stderr"; then
	printf 'ASSERT FAIL: --minimum-runs=4 应被拒绝\n' >&2
	exit 1
fi
grep -Fq -- '--minimum-runs 不得低于论文硬门槛 5' "$WORKDIR/minimum-runs.stderr"

if "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --minimum-case-studies 1 >/dev/null 2>"$WORKDIR/minimum-case-studies.stderr"; then
	printf 'ASSERT FAIL: --minimum-case-studies=1 应被拒绝\n' >&2
	exit 1
fi
grep -Fq -- '--minimum-case-studies 不得低于论文硬门槛 2' "$WORKDIR/minimum-case-studies.stderr"

if "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --minimum-runs 6 --minimum-case-studies 3 --output-dir "$HIGHER_THRESHOLD_OUT" >/dev/null 2>"$WORKDIR/higher-threshold.stderr"; then
	printf 'ASSERT FAIL: 更高门槛在当前 5-run fixture 上应审计不通过\n' >&2
	exit 1
fi
jq -e '.minimum_runs == 6 and .minimum_case_studies == 3' "$HIGHER_THRESHOLD_OUT/publication_readiness.json" >/dev/null

REPORT_PATH="$MATRIX_ROOT/matrix_runs/full_stack/run-01/campaign_reports/20260810_000000"
ORACLE_AUDIT_PATH="$REPORT_PATH/oracle_audit.tsv"
EVIDENCE_BUNDLE_PATH="$REPORT_PATH/evidence_bundle.json"
VARIANT_SUMMARY_PATH="$MATRIX_ROOT/_summary/variant_summary.tsv"
RUN_SUMMARY_PATH="$REPORT_PATH/summary.json"
CASE_STUDY_A_PATH="$REPORT_PATH/case_studies/sample-a.json"
PRODUCER_MANIFEST_PATH="$MATRIX_ROOT/matrix_runs/full_stack/run-01/producer_execution_manifest.json"
SECOND_PRODUCER_MANIFEST_PATH="$MATRIX_ROOT/matrix_runs/full_stack/run-02/producer_execution_manifest.json"
FIRST_QUEUE_SNAPSHOT="$MATRIX_ROOT/matrix_runs/full_stack/run-01/producer_queue_snapshot"
SECOND_QUEUE_SNAPSHOT="$MATRIX_ROOT/matrix_runs/full_stack/run-02/producer_queue_snapshot"

cp "$RUN_SUMMARY_PATH" "$WORKDIR/run-summary.original.json"
jq 'del(.comparability.aggregation_key.producer_profile)' "$WORKDIR/run-summary.original.json" >"$RUN_SUMMARY_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$INCOMPLETE_KEY_OUT" >/dev/null 2>&1
assert_audit_issue "$INCOMPLETE_KEY_OUT/publication_readiness.json" "invalid_comparability_key_fields"

jq '.comparability.aggregation_key.producer_profile = "replay-only"' "$WORKDIR/run-summary.original.json" >"$RUN_SUMMARY_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$INVALID_KEY_VALUE_OUT" >/dev/null 2>&1
assert_audit_issue "$INVALID_KEY_VALUE_OUT/publication_readiness.json" "comparability_key_value_mismatch"

jq '.comparability.aggregation_key.budget_sec = 61 | .comparability.baseline_compare_key.budget_sec = 61' "$WORKDIR/run-summary.original.json" >"$RUN_SUMMARY_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$INCONSISTENT_KEY_OUT" >/dev/null 2>&1
assert_audit_issue "$INCONSISTENT_KEY_OUT/publication_readiness.json" "aggregation_key_summary_mismatch"
assert_audit_issue "$INCONSISTENT_KEY_OUT/publication_readiness.json" "baseline_key_summary_mismatch"
cp "$WORKDIR/run-summary.original.json" "$RUN_SUMMARY_PATH"

cp "$CASE_STUDY_A_PATH" "$WORKDIR/case-study-a.original.json"
printf '{"sample_id":"sample-a"}\n' >"$CASE_STUDY_A_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$EMPTY_CASE_OUT" >/dev/null 2>&1
assert_audit_issue "$EMPTY_CASE_OUT/publication_readiness.json" "unadjudicated_case_study"
assert_audit_issue "$EMPTY_CASE_OUT/publication_readiness.json" "insufficient_case_studies"
jq -e '.matrices[0].case_study_count == 1' "$EMPTY_CASE_OUT/publication_readiness.json" >/dev/null

jq '.manual_truth.reviewer_primary = "review1" | .manual_truth.reviewer_secondary = "review2" | .manual_truth.adjudicator = "adjudicator1"' "$WORKDIR/case-study-a.original.json" >"$CASE_STUDY_A_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$PLACEHOLDER_REVIEWER_OUT" >/dev/null 2>&1
assert_audit_issue "$PLACEHOLDER_REVIEWER_OUT/publication_readiness.json" "placeholder_case_study_reviewer"
cp "$WORKDIR/case-study-a.original.json" "$CASE_STUDY_A_PATH"

mv "$PRODUCER_MANIFEST_PATH" "$WORKDIR/producer-manifest.original.json"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$MISSING_PRODUCER_OUT" >/dev/null 2>&1
assert_audit_issue "$MISSING_PRODUCER_OUT/publication_readiness.json" "missing_producer_execution_manifest"
mv "$WORKDIR/producer-manifest.original.json" "$PRODUCER_MANIFEST_PATH"

cp "$SECOND_PRODUCER_MANIFEST_PATH" "$WORKDIR/second-producer-manifest.original.json"
cp -a "$SECOND_QUEUE_SNAPSHOT" "$WORKDIR/second-queue-snapshot.original"
rm -rf "$SECOND_QUEUE_SNAPSHOT"
mkdir -p "$SECOND_QUEUE_SNAPSHOT"
cp -a "$FIRST_QUEUE_SNAPSHOT/." "$SECOND_QUEUE_SNAPSHOT/"
SNAP_DIGEST_JSON="$("$DNSLABCTL_BIN" queue-snapshot-digest --queue-dir "$SECOND_QUEUE_SNAPSHOT")"
FIRST_SNAP_ID="$(jq -r '.queue_snapshot.snapshot_id' "$PRODUCER_MANIFEST_PATH")"
jq --argjson d "$SNAP_DIGEST_JSON" --arg sid "$FIRST_SNAP_ID" \
	'.queue_snapshot.sha256 = $d.sha256 | .queue_snapshot.file_count = $d.file_count | .queue_snapshot.size_bytes = $d.size_bytes | .queue_snapshot.snapshot_id = $sid' \
	"$WORKDIR/second-producer-manifest.original.json" >"$SECOND_PRODUCER_MANIFEST_PATH"

"$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$SAME_CONTENT_OUT" >/dev/null

jq '.execution_mode = "shared_queue_replay" | .components.symcc.started = false' "$SECOND_PRODUCER_MANIFEST_PATH" >"$SECOND_PRODUCER_MANIFEST_PATH.tmp"
mv "$SECOND_PRODUCER_MANIFEST_PATH.tmp" "$SECOND_PRODUCER_MANIFEST_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$REPLAY_OUT" >/dev/null 2>&1
assert_audit_issue "$REPLAY_OUT/publication_readiness.json" "invalid_producer_execution_mode"

cp "$WORKDIR/second-producer-manifest.original.json" "$SECOND_PRODUCER_MANIFEST_PATH"
rm -rf "$SECOND_QUEUE_SNAPSHOT"
mv "$WORKDIR/second-queue-snapshot.original" "$SECOND_QUEUE_SNAPSHOT"

printf '\n篡改\n' >>"$ORACLE_AUDIT_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$TAMPERED_OUT" >/dev/null 2>&1
assert_audit_issue "$TAMPERED_OUT/publication_readiness.json" "artifact_sha256_mismatch"

printf 'sample_id\toracle_diff\nsample\t1\n' >"$ORACLE_AUDIT_PATH"
cp "$EVIDENCE_BUNDLE_PATH" "$WORKDIR/evidence_bundle.original.json"
jq '.audit_test_marker = "tampered"' "$WORKDIR/evidence_bundle.original.json" >"$EVIDENCE_BUNDLE_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$BUNDLE_TAMPERED_OUT" >/dev/null 2>&1
assert_audit_issue "$BUNDLE_TAMPERED_OUT/publication_readiness.json" "evidence_bundle_sha256_mismatch"
cp "$WORKDIR/evidence_bundle.original.json" "$EVIDENCE_BUNDLE_PATH"

cp "$VARIANT_SUMMARY_PATH" "$WORKDIR/variant_summary.original.tsv"
awk -F'\t' 'BEGIN{OFS="\t"} NR==1{for(i=1;i<=NF;i++) if($i=="total_samples_mean") col=i; print; next} NR==2{$col = sprintf("%.6f", $col + 1.0)} {print}' \
	"$WORKDIR/variant_summary.original.tsv" >"$VARIANT_SUMMARY_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$STATISTICS_TAMPERED_OUT" >/dev/null 2>&1
assert_audit_issue "$STATISTICS_TAMPERED_OUT/publication_readiness.json" "statistic_value_mismatch"
cp "$WORKDIR/variant_summary.original.tsv" "$VARIANT_SUMMARY_PATH"

CASE_STUDY_INDEX_PATH="$REPORT_PATH/case_studies/index.tsv"
awk -F'\t' 'BEGIN{OFS="\t"} NR==2{s1=$1} NR==3{$1=s1} {print}' "$CASE_STUDY_INDEX_PATH" >"$CASE_STUDY_INDEX_PATH.tmp"
mv "$CASE_STUDY_INDEX_PATH.tmp" "$CASE_STUDY_INDEX_PATH"
! "$DNSLABCTL_BIN" publication-audit --matrix-root "$MATRIX_ROOT" --output-dir "$DUPLICATE_CASE_OUT" >/dev/null 2>&1
assert_audit_issue "$DUPLICATE_CASE_OUT/publication_readiness.json" "duplicate_case_study"

printf 'PASS: publication readiness audit regression test passed\n'
