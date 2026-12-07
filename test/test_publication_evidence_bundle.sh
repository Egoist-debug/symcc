#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-evidence-bundle.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow_diff"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

assert_file_exists() {
	local path="$1"
	if [ ! -f "$path" ]; then
		printf 'ASSERT FAIL: 缺少文件 %s\n' "$path" >&2
		exit 1
	fi
}

run_cli() {
	env \
		ROOT_DIR="$ROOT_DIR" \
		ENABLE_DST1_MUTATOR=0 \
		ENABLE_CACHE_DELTA=1 \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC=1 \
		"$DNSLABCTL_BIN" "$@"
}

get_latest_report_dir() {
	local base="$1"
	find "$base" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1
}

write_sample_meta() {
	local path="$1"
	local sid="$2"
	jq -n --arg id "$sid" '{
	  schema_version: 1, generated_at: "2026-03-24T00:00:00Z", sample_id: $id, contract_version: 1,
	  aggregation_key: {resolver_pair:"bind9_vs_unbound",producer_profile:"poison-stateful",input_model:"DST1 transcript",source_queue_dir:"/tmp/follow/queue",budget_sec:5,seed_timeout_sec:1,variant_name:"control",ablation_status:{mutator:"off","cache-delta":"on",triage:"on",symcc:"on"},contract_version:1},
	  baseline_compare_key: {resolver_pair:"bind9_vs_unbound",producer_profile:"poison-stateful",input_model:"DST1 transcript",source_queue_dir:"/tmp/follow/queue",budget_sec:5,seed_timeout_sec:1,repeat_count:3,contract_version:1},
	  seed_provenance: {cold_start:false,seed_source_dir:"/tmp/follow/stable_transcript_corpus",seed_materialization_method:"reused_filtered_corpus",seed_snapshot_id:"1111111111111111111111111111111111111111",regen_seeds:false,refilter_queries:false,stable_input_dir:"/tmp/follow/stable_transcript_corpus",recorded_at:"2026-03-26T00:00:00Z"}
	}' >"$path"
}

write_fixtures() {
	mkdir -p "$FOLLOW_ROOT/sample-001" "$FOLLOW_ROOT/sample-002" "$FOLLOW_ROOT/sample-003"
	write_sample_meta "$FOLLOW_ROOT/sample-001/sample.meta.json" "sample-001"
	write_sample_meta "$FOLLOW_ROOT/sample-002/sample.meta.json" "sample-002"
	write_sample_meta "$FOLLOW_ROOT/sample-003/sample.meta.json" "sample-003"

	cat >"$FOLLOW_ROOT/sample-001/triage.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"sample-001","status":"completed_oracle_diff","diff_class":"oracle_diff","analysis_state":"included","exclude_reason":null,"semantic_outcome":"oracle_diff","failure_taxonomy_version":1,"failure_bucket_primary":"semantic_diff","failure_bucket_detail":"oracle_diff","oracle_audit_candidate":true,"case_study_candidate":true,"manual_truth_status":"not_started","filter_labels":["oracle_diff"],"cluster_key":"cluster-a","cache_delta_triggered":false,"interesting_delta_count":0,"needs_manual_review":true,"notes":["oracle 字段存在差异"]}
EOF
	cat >"$FOLLOW_ROOT/sample-001/oracle.json" <<'EOF'
{"bind9.parse_ok":true,"unbound.parse_ok":false,"bind9.response_accepted":true,"unbound.response_accepted":false,"bind9.second_query_hit":false,"unbound.second_query_hit":false,"bind9.cache_entry_created":false,"unbound.cache_entry_created":false}
EOF
	cat >"$FOLLOW_ROOT/sample-001/cache_diff.json" <<'EOF'
{"cache_delta_triggered":false,"bind9":{"has_cache_diff":false,"interesting_delta_count":0},"unbound":{"has_cache_diff":false,"interesting_delta_count":0}}
EOF

	cat >"$FOLLOW_ROOT/sample-002/triage.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"sample-002","status":"failed_replay","diff_class":"replay_incomplete","analysis_state":"excluded","exclude_reason":"infra_artifact_failure","semantic_outcome":"replay_missing_artifact","failure_taxonomy_version":1,"failure_bucket_primary":"infra_artifact_failure","failure_bucket_detail":"replay_missing_artifact","oracle_audit_candidate":false,"case_study_candidate":false,"manual_truth_status":"not_applicable","filter_labels":["replay_missing_artifact"],"cluster_key":"cluster-b","cache_delta_triggered":false,"interesting_delta_count":0,"needs_manual_review":true,"notes":["缺少 replay 工件"]}
EOF
	cat >"$FOLLOW_ROOT/sample-002/oracle.json" <<'EOF'
{"bind9.parse_ok":null,"unbound.parse_ok":null,"bind9.response_accepted":null,"unbound.response_accepted":null,"bind9.second_query_hit":null,"unbound.second_query_hit":null,"bind9.cache_entry_created":null,"unbound.cache_entry_created":null}
EOF
	cat >"$FOLLOW_ROOT/sample-002/cache_diff.json" <<'EOF'
{"cache_delta_triggered":false,"bind9":{"has_cache_diff":false,"interesting_delta_count":0},"unbound":{"has_cache_diff":false,"interesting_delta_count":0}}
EOF

	cat >"$FOLLOW_ROOT/sample-003/triage.json" <<'EOF'
{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"sample-003","status":"failed_parse","diff_class":"oracle_parse_incomplete","analysis_state":"unknown","exclude_reason":null,"semantic_outcome":"oracle_parse_incomplete","failure_taxonomy_version":1,"failure_bucket_primary":"input_parse_failure","failure_bucket_detail":"oracle_parse_incomplete","oracle_audit_candidate":false,"case_study_candidate":false,"manual_truth_status":"not_applicable","filter_labels":["oracle_parse_incomplete"],"cluster_key":"cluster-c","cache_delta_triggered":false,"interesting_delta_count":0,"needs_manual_review":true,"notes":["oracle 解析不完整"]}
EOF
	cat >"$FOLLOW_ROOT/sample-003/oracle.json" <<'EOF'
{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"missing_summary"}
EOF
	cat >"$FOLLOW_ROOT/sample-003/cache_diff.json" <<'EOF'
{"cache_delta_triggered":false,"bind9":{"has_cache_diff":false,"interesting_delta_count":0},"unbound":{"has_cache_diff":false,"interesting_delta_count":0}}
EOF

	printf '\x00\x01\x02\x03' >"$FOLLOW_ROOT/sample-001/sample.bin"
	printf '\x05\x06\x07\x08' >"$FOLLOW_ROOT/sample-002/transcript"
	printf '\x00\x01\x02\x03' >"$FOLLOW_ROOT/sample-003/sample.bin"
	for sid in sample-001 sample-002 sample-003; do
		printf 'bind9 stderr\n' >"$FOLLOW_ROOT/$sid/bind9.stderr"
		printf 'unbound stderr\n' >"$FOLLOW_ROOT/$sid/unbound.stderr"
	done
	printf '%s\n' "$(cd "$FOLLOW_ROOT/sample-001" && pwd -P)/sample.bin" >"$FOLLOW_ROOT/high_value_samples.txt"
}

check_ref() {
	local bundle="$1"
	local key="$2"
	local file="$3"
	local sz sha
	sz="$(stat -c%s "$file")"
	sha="$(sha256sum "$file" | awk '{print $1}')"
	jq -e --arg k "$key" --arg p "$(cd "$(dirname "$file")" && pwd -P)/$(basename "$file")" --argjson sz "$sz" --arg sha "$sha" '
		.[$k].path == $p and .[$k].size_bytes == $sz and .[$k].sha256 == $sha
	' "$bundle" >/dev/null
}

assert_evidence_bundle_contract() {
	local report_dir resolved_follow bundle
	report_dir="$(cd "$1" && pwd -P)"
	resolved_follow="$(cd "$FOLLOW_ROOT" && pwd -P)"
	bundle="$report_dir/evidence_bundle.json"

	jq -e --arg fr "$resolved_follow" '
	  (has("contract_name") and has("contract_version") and has("campaign_summary") and has("oracle_audit") and
	   has("oracle_reliability") and has("failure_taxonomy") and has("exclusion_summary") and has("cluster") and
	   has("case_study_index") and has("raw_sample_root") and has("seed_provenance") and
	   has("regeneration_commands") and has("claims")) and
	  .contract_name == "publication_evidence_bundle" and
	  .contract_version == 1 and
	  .case_study_index.exists == true and
	  .case_study_index.optional == true and
	  .raw_sample_root.path == $fr and
	  .raw_sample_root.exists == true and
	  (.raw_sample_root.claim_review_artifacts | index("transcript") != null and index("bind9.stderr") != null and index("unbound.stderr") != null) and
	  (.regeneration_commands.triage_rewrite | contains($fr)) and
	  (.regeneration_commands.triage_report | contains($fr)) and
	  (.regeneration_commands.campaign_report | contains($fr)) and
	  (.regeneration_commands.case_study_export | contains($fr))
	' "$bundle" >/dev/null

	check_ref "$bundle" campaign_summary "$report_dir/summary.json"
	check_ref "$bundle" oracle_audit "$report_dir/oracle_audit.tsv"
	check_ref "$bundle" oracle_reliability "$report_dir/oracle_reliability.json"
	check_ref "$bundle" failure_taxonomy "$report_dir/failure_taxonomy.tsv"
	check_ref "$bundle" exclusion_summary "$report_dir/exclusion_summary.tsv"
	check_ref "$bundle" cluster "$report_dir/cluster.tsv"
	check_ref "$bundle" case_study_index "$report_dir/case_studies/index.tsv"

	local hdr
	hdr="$(head -n 1 "$report_dir/case_studies/index.tsv")"
	[ "$hdr" = $'sample_id\tsemantic_outcome\tselection_reason\tcase_study_path' ]

	jq -e --slurpfile sm "$report_dir/summary.json" --arg sp "$report_dir/summary.json" --arg ftp "$report_dir/failure_taxonomy.tsv" '
	  (.regeneration_commands.campaign_report) as $rcmd |
	  ([.claims[] | {(.claim): .}] | add) as $cm |
	  $sm[0].semantic_diff_count == 1 and
	  $sm[0].seed_provenance == .seed_provenance and
	  $cm.semantic_diff_count.value == 1 and $cm.semantic_diff_count.field_path == "semantic_diff_count" and
	  $cm.included_samples.value == 1 and $cm.included_samples.field_path == "metric_denominators.analysis_state.included" and
	  $cm.excluded_samples.value == 1 and $cm.excluded_samples.field_path == "metric_denominators.analysis_state.excluded" and
	  $cm.unknown_samples.value == 1 and $cm.unknown_samples.field_path == "metric_denominators.analysis_state.unknown" and
	  (($cm.repro_rate.value - 1.0) | fabs < 1e-9) and $cm.repro_rate.field_path == "repro_rate" and
	  $cm.cluster_count.value == 3 and $cm.cluster_count.field_path == "cluster_count" and
	  ([ $cm[] | (.source_file_path == $sp and .artifact == "campaign_summary" and .regeneration_command == $rcmd and (.guardrail | type == "string" and length > 0)) ] | all) and
	  ($cm.semantic_diff_count.supporting_sources | length == 1 and .[0].source_file_path == $ftp and .[0].field_path == "rows[failure_bucket_primary=semantic_diff].count(sum)")
	' "$bundle" >/dev/null
}

assert_manual_evidence_bundle_command() {
	local report_dir output_path
	report_dir="$(cd "$1" && pwd -P)"
	output_path="$2"
	jq -e --arg rd "$report_dir" '
	  ([.artifacts[] | {(.kind): .}] | add) as $am |
	  .run_id == "manual-bundle-001" and
	  (.artifacts | length == 5) and
	  $am.summary.path == ($rd + "/summary.json") and $am.summary.regenerate_command == "regen-summary" and
	  $am.oracle_audit.path == ($rd + "/oracle_audit.tsv") and $am.oracle_audit.regenerate_command == "regen-audit" and
	  $am.failure_taxonomy.path == ($rd + "/failure_taxonomy.tsv") and
	  $am.cluster.path == ($rd + "/cluster_counts.tsv") and
	  $am.case_studies_index.path == ($rd + "/case_studies/index.tsv") and $am.case_studies_index.regenerate_command == null
	' "$output_path" >/dev/null
}

write_fixtures
run_cli campaign-report --root "$FOLLOW_ROOT" >/dev/null
REPORT_DIR="$(get_latest_report_dir "$FOLLOW_ROOT/campaign_reports")"
assert_file_exists "$REPORT_DIR/evidence_bundle.json"
assert_evidence_bundle_contract "$REPORT_DIR"

MANUAL_BUNDLE_PATH="$WORKDIR/manual-evidence-bundle.json"
(
	cd "$REPORT_DIR"
	"$DNSLABCTL_BIN" evidence-bundle \
		--output "$MANUAL_BUNDLE_PATH" \
		--summary "summary.json" \
		--summary-cmd "regen-summary" \
		--oracle-audit "oracle_audit.tsv" \
		--oracle-audit-cmd "regen-audit" \
		--failure-taxonomy "failure_taxonomy.tsv" \
		--cluster "cluster_counts.tsv" \
		--case-index "case_studies/index.tsv" \
		--run-id "manual-bundle-001" >/dev/null
)

assert_file_exists "$MANUAL_BUNDLE_PATH"
assert_manual_evidence_bundle_command "$REPORT_DIR" "$MANUAL_BUNDLE_PATH"

printf 'PASS: publication evidence bundle regression test passed\n'
