#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-oracle-audit-report.XXXXXX")"
FOLLOW_ROOT="$WORKDIR/follow"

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

run_dnslabctl_campaign_report_from_tmp() {
	(
		cd /tmp
		env \
			ENABLE_DST1_MUTATOR=0 \
			ENABLE_CACHE_DELTA=1 \
			ENABLE_TRIAGE=1 \
			ENABLE_SYMCC=1 \
			"$DNSLABCTL_BIN" campaign-report --root "$FOLLOW_ROOT" >/dev/null
	)
}

get_latest_report_dir() {
	local latest
	latest="$(find "$1" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
	[ -n "$latest" ] || { printf 'ASSERT FAIL: 期望 %s 下至少有 1 个报告目录，实际为空\n' "$1" >&2; exit 1; }
	printf '%s\n' "$latest"
}

write_audit_sample() {
	local sid="$1" st="$2" ast="$3" sem="$4" cand="$5" mtruth="$6"
	local b_pok="$7" u_pok="$8" b_ra="$9" u_ra="${10}" b_sh="${11}" u_sh="${12}" b_ce="${13}" u_ce="${14}"
	local b_cdiff="${15}" u_cdiff="${16}"
	local d="$FOLLOW_ROOT/$sid"
	mkdir -p "$d"
	jq -n --arg id "$sid" '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,contract_version:1}' >"$d/sample.meta.json"
	jq -n --arg id "$sid" --arg st "$st" --arg ast "$ast" --arg sem "$sem" --argjson cand "$cand" --arg mt "$mtruth" '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:$id,status:$st,
	  analysis_state:$ast,semantic_outcome:$sem,oracle_audit_candidate:$cand,manual_truth_status:$mt
	}' >"$d/triage.json"
	jq -n \
	  --argjson b_pok "$b_pok" --argjson u_pok "$u_pok" \
	  --argjson b_ra "$b_ra" --argjson u_ra "$u_ra" \
	  --argjson b_sh "$b_sh" --argjson u_sh "$u_sh" \
	  --argjson b_ce "$b_ce" --argjson u_ce "$u_ce" '{
	  "bind9.parse_ok":$b_pok,"unbound.parse_ok":$u_pok,
	  "bind9.response_accepted":$b_ra,"unbound.response_accepted":$u_ra,
	  "bind9.second_query_hit":$b_sh,"unbound.second_query_hit":$u_sh,
	  "bind9.cache_entry_created":$b_ce,"unbound.cache_entry_created":$u_ce,
	  "bind9.resolver_fetch_started":true,"unbound.resolver_fetch_started":true,
	  "bind9.timeout":false,"unbound.timeout":false,
	  "bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok"
	}' >"$d/oracle.json"
	jq -n --argjson bc "$b_cdiff" --argjson uc "$u_cdiff" '{
	  schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"audit",cache_comparison_version:1,
	  cache_comparison_status:"comparable",
	  diff_detected:($bc != $uc),
	  resolver_diffs:(if $bc != $uc then ["bind9","unbound"] else [] end),
	  cache_delta_triggered:true,
	  interesting_delta_count:(if $bc or $uc then 1 else 0 end),
	  bind9:{cache_comparison_status:"comparable",entries_before:0,entries_after:(if $bc then 1 else 0 end),has_cache_diff:$bc,interesting_delta_count:(if $bc then 1 else 0 end),delta_items:(if $bc then [{kind:"added",fields:{resolver:"bind9",qname:"example.com.",qtype:"A"}}] else [] end)},
	  unbound:{cache_comparison_status:"comparable",entries_before:0,entries_after:(if $uc then 1 else 0 end),has_cache_diff:$uc,interesting_delta_count:(if $uc then 1 else 0 end),delta_items:(if $uc then [{kind:"added",fields:{resolver:"unbound",qname:"example.com.",qtype:"A"}}] else [] end)}
	}' >"$d/cache_diff.json"
}

write_audit_sample "sample-a" "completed_oracle_diff" "included" "oracle_and_cache_diff" true "not_started" true false true true false false false false true false
write_audit_sample "sample-b" "completed_cache_changed_needs_review" "included" "cache_diff_interesting" true "not_started" true true false false true false false false true false
write_audit_sample "sample-c" "completed_no_diff" "included" "no_diff" false "not_applicable" true true false false false false false true false false
write_audit_sample "sample-d" "failed_parse" "unknown" "runtime_or_parse_failure" false "not_applicable" true true true false false false false false false false

run_dnslabctl_campaign_report_from_tmp
REPORT_DIR="$(get_latest_report_dir "$FOLLOW_ROOT/campaign_reports")"

assert_file_exists "$REPORT_DIR/oracle_audit.tsv"
assert_file_exists "$REPORT_DIR/oracle_reliability.json"
assert_file_exists "$REPORT_DIR/evidence_bundle.json"

FOLLOW_ROOT_REAL="$(cd "$FOLLOW_ROOT" && pwd -P)"
DNSLABCTL_REAL="$(cd "$(dirname "$DNSLABCTL_BIN")" && pwd -P)/$(basename "$DNSLABCTL_BIN")"

expected_hdr=$'sample_id\ttriage_status\tanalysis_state\tsemantic_outcome\toracle_audit_candidate\tmanual_truth_status\texecuted_resolvers\tskipped_resolvers_json\tdiff_detected\toracle_diff_fields\tresponse_accepted_any\tsecond_query_hit_any\tcache_entry_created_any\tresolver_diffs_json\tparse_ok_by_resolver_json\tresponse_accepted_by_resolver_json\tsecond_query_hit_by_resolver_json\tcache_entry_created_by_resolver_json\tsample_meta_path\toracle_path\tcache_diff_path\ttriage_path'
actual_hdr="$(head -n 1 "$REPORT_DIR/oracle_audit.tsv")"
[ "$actual_hdr" = "$expected_hdr" ] || {
	printf 'ASSERT FAIL: oracle_audit.tsv 表头不匹配\n' >&2
	exit 1
}

awk -F'\t' -v fr="$FOLLOW_ROOT_REAL" '
  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
  {
    sid=$c["sample_id"]; seen[sid]=1; rows++
    if ($c["sample_meta_path"] != fr "/" sid "/sample.meta.json") exit 10
    if ($c["oracle_path"] != fr "/" sid "/oracle.json") exit 11
    if ($c["cache_diff_path"] != fr "/" sid "/cache_diff.json") exit 12
    if ($c["triage_path"] != fr "/" sid "/triage.json") exit 13
    if (sid == "sample-a") {
      if ($c["oracle_diff_fields"] != "parse_ok") exit 20
      if ($c["oracle_audit_candidate"] != "true") exit 21
      if ($c["manual_truth_status"] != "not_started") exit 22
    }
    if (sid == "sample-c") {
      if ($c["oracle_diff_fields"] != "cache_entry_created") exit 30
    }
  }
  END {
    if (rows != 4) exit 40
    if (!seen["sample-a"] || !seen["sample-b"] || !seen["sample-c"] || !seen["sample-d"]) exit 41
  }
' "$REPORT_DIR/oracle_audit.tsv" || {
	printf 'ASSERT FAIL: oracle_audit.tsv 行校验失败\n' >&2
	cat "$REPORT_DIR/oracle_audit.tsv" >&2
	exit 1
}

jq -e --arg fr "$FOLLOW_ROOT_REAL" --arg bin "$DNSLABCTL_REAL " '
  (.regeneration_commands | type == "object") and
  ([.regeneration_commands | to_entries[] | select(.key == "triage_report" or .key == "campaign_report" or .key == "case_study_export") |
    (.value | type == "string" and length > 0 and startswith($bin) and contains($fr))
  ] | length == 3) and
  .campaign_summary.regeneration_command == .regeneration_commands.campaign_report and
  .oracle_audit.regeneration_command == .regeneration_commands.campaign_report
' "$REPORT_DIR/evidence_bundle.json" >/dev/null || {
	printf 'ASSERT FAIL: evidence_bundle.json 校验失败\n' >&2
	cat "$REPORT_DIR/evidence_bundle.json" >&2
	exit 1
}

jq -e '
  . == {
    signals: {
      response_accepted_any: {eligible_count:1,pending_manual_count:1,judged_count:0,confirmed_relevant_count:0,false_positive_count:0,inconclusive_count:0},
      second_query_hit_any: {eligible_count:1,pending_manual_count:1,judged_count:0,confirmed_relevant_count:0,false_positive_count:0,inconclusive_count:0},
      cache_entry_created_any: {eligible_count:0,pending_manual_count:0,judged_count:0,confirmed_relevant_count:0,false_positive_count:0,inconclusive_count:0},
      oracle_diff_any: {eligible_count:2,pending_manual_count:2,judged_count:0,confirmed_relevant_count:0,false_positive_count:0,inconclusive_count:0}
    },
    signal_combos: {
      oracle_diff_plus_cache_diff: {eligible_count:2,pending_manual_count:2,judged_count:0,confirmed_relevant_count:0,false_positive_count:0,inconclusive_count:0}
    }
  }
' "$REPORT_DIR/oracle_reliability.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle_reliability.json 与预期不一致\n' >&2
	cat "$REPORT_DIR/oracle_reliability.json" >&2
	exit 1
}

BASE_POSITIVE_CACHE='{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"audit","cache_comparison_version":1,"cache_comparison_status":"comparable","diff_detected":true,"resolver_diffs":["bind9","unbound"],"cache_delta_triggered":false,"interesting_delta_count":1,"bind9":{"cache_comparison_status":"comparable","entries_before":0,"entries_after":1,"has_cache_diff":true,"interesting_delta_count":1,"delta_items":[{"kind":"added","fields":{"resolver":"bind9","qname":"example.com.","qtype":"A"}}]},"unbound":{"cache_comparison_status":"comparable","entries_before":0,"entries_after":1,"has_cache_diff":true,"interesting_delta_count":0,"delta_items":[]}}'
SAME_DELTA_CACHE='{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"audit","cache_comparison_version":1,"cache_comparison_status":"comparable","diff_detected":false,"resolver_diffs":[],"cache_delta_triggered":true,"interesting_delta_count":2,"bind9":{"cache_comparison_status":"comparable","entries_before":0,"entries_after":1,"has_cache_diff":true,"interesting_delta_count":1,"delta_items":[]},"unbound":{"cache_comparison_status":"comparable","entries_before":0,"entries_after":1,"has_cache_diff":true,"interesting_delta_count":1,"delta_items":[]}}'
INCOMP_CACHE='{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"audit","cache_comparison_version":1,"cache_comparison_status":"incomparable","diff_detected":false,"resolver_diffs":[],"cache_delta_triggered":true,"interesting_delta_count":0,"bind9":{"has_cache_diff":false},"unbound":{"has_cache_diff":false}}'
UNKNOWN_CACHE='{"schema_version":1,"generated_at":"2026-03-24T00:00:00Z","sample_id":"audit","cache_comparison_version":1,"cache_comparison_status":"unknown","diff_detected":false,"resolver_diffs":[],"cache_delta_triggered":true,"interesting_delta_count":0,"bind9":{"has_cache_diff":false},"unbound":{"has_cache_diff":false}}'
LEGACY_SINGLE='{"bind9":{"has_cache_diff":true}}'

run_comparison_case() {
	local name="$1" expected="$2" cache_json="$3"
	local root="$WORKDIR/comparison-contract/$name"
	local sample="$root/sample"
	mkdir -p "$sample"
	jq -n --arg id "$name" '{sample_id:$id}' >"$sample/sample.meta.json"
	jq -n '{"bind9.stderr_parse_status":"ok","unbound.stderr_parse_status":"ok","bind9.response_accepted":true,"unbound.response_accepted":false}' >"$sample/oracle.json"
	jq -n '{schema_version:1,generated_at:"2026-03-24T00:00:00Z",sample_id:"audit","bind9.forwarding_path":"iterative","unbound.forwarding_path":"iterative"}' >"$sample/state_fingerprint.json"
	printf '%s\n' "$cache_json" >"$sample/cache_diff.json"

	"$DNSLABCTL_BIN" triage --root "$root" --rewrite >/dev/null
	local expected_dc="oracle_diff"
	[ "$expected" -eq 1 ] && expected_dc="oracle_and_cache_diff"
	jq -e --arg dc "$expected_dc" '.diff_class == $dc' "$sample/triage.json" >/dev/null || {
		printf 'ASSERT FAIL: %s triage.diff_class != %s\n' "$name" "$expected_dc" >&2
		cat "$sample/triage.json" >&2
		exit 1
	}

	"$DNSLABCTL_BIN" campaign-report --root "$root" >/dev/null
	local rpt
	rpt="$(get_latest_report_dir "$root/campaign_reports")"
	jq -e --argjson exp "$expected" '.signal_combos.oracle_diff_plus_cache_diff.eligible_count == $exp' "$rpt/oracle_reliability.json" >/dev/null || {
		printf 'ASSERT FAIL: %s eligible_count != %s\n' "$name" "$expected" >&2
		cat "$rpt/oracle_reliability.json" >&2
		exit 1
	}
}

run_comparison_case "same-delta" 0 "$SAME_DELTA_CACHE"
run_comparison_case "real-difference" 1 "$BASE_POSITIVE_CACHE"
run_comparison_case "different-before" 0 "$INCOMP_CACHE"
run_comparison_case "unchanged-before" 0 "$INCOMP_CACHE"
run_comparison_case "missing-snapshot" 0 "$UNKNOWN_CACHE"
run_comparison_case "legacy-single" 0 "$LEGACY_SINGLE"
for field in cache_comparison_version cache_comparison_status diff_detected resolver_diffs; do
	run_comparison_case "missing-$field" 0 "$(printf '%s\n' "$BASE_POSITIVE_CACHE" | jq -c --arg f "$field" 'del(.[$f])')"
done
for ver in '0' '2' 'true' '"1"' '1.5'; do
	run_comparison_case "version-$ver" 0 "$(printf '%s\n' "$BASE_POSITIVE_CACHE" | jq -c --argjson v "$ver" '.cache_comparison_version = $v')"
done
for st in unknown incomparable; do
	run_comparison_case "$st" 0 "$(printf '%s\n' "$BASE_POSITIVE_CACHE" | jq -c --arg st "$st" '.cache_comparison_status = $st')"
done
printf 'PASS: C++ 审计比较合同全量回归通过\n'

printf 'PASS: oracle audit campaign report regression test passed\n'
