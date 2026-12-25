#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/paper-align-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

CAMP="$TMP_ROOT/campaign"
PAPER="$TMP_ROOT/paper"
mkdir -p "$CAMP/rq1" "$CAMP/rq2" "$PAPER/sections" "$PAPER/tables" "$PAPER/data"

# Build an aligned 6h x 3 six-arm campaign fixture
jq -n '{
	schema_version: "rq1-granularity-comparison/v2",
	negative_control_max_noise: 0,
	granularities: [
		{mode:"full", source:"measured_rq1_post_fix", seed_count:15},
		{mode:"dst1_response_full", source:"measured_rq1_post_fix", seed_count:15},
		{mode:"dst1_response_sections", source:"measured_rq1_post_fix_reused_500ms", seed_count:15},
		{mode:"dst1_response_rdata", source:"measured_rq1_post_fix", seed_count:15}
	]
}' >"$CAMP/rq1/rq1_granularity_comparison.json"
printf 'mode\tseed_count\nfull\t15\n' >"$CAMP/rq1/rq1_granularity_comparison.tsv"
cp "$CAMP/rq1/rq1_granularity_comparison.tsv" "$PAPER/data/rq1_granularity_comparison.tsv"

jq -n '{
	campaign_name: "paper_rq2_equal_wall",
	wall_budget_sec: 21600,
	cores_per_arm: 2,
	runs: [
		{target:"bind9", arm:"afl_pp", repeat_index:1, status:"ok"},
		{target:"bind9", arm:"afl_pp", repeat_index:2, status:"ok"},
		{target:"bind9", arm:"afl_pp", repeat_index:3, status:"ok"},
		{target:"bind9", arm:"selective_symcc_afl_mutator", repeat_index:1, status:"ok"},
		{target:"bind9", arm:"selective_symcc_afl_mutator", repeat_index:2, status:"ok"},
		{target:"bind9", arm:"selective_symcc_afl_mutator", repeat_index:3, status:"ok"}
	]
}' >"$CAMP/rq2/runs_manifest.json"
jq -n '{
	groups: [
		{target:"bind9", arm:"afl_pp", status:"ok"},
		{target:"bind9", arm:"afl_cmplog", status:"ok"},
		{target:"bind9", arm:"afl_dst1_mutator", status:"ok"},
		{target:"bind9", arm:"full_symcc_afl", status:"ok"},
		{target:"bind9", arm:"selective_symcc_afl", status:"ok"},
		{target:"bind9", arm:"selective_symcc_afl_mutator", status:"ok"}
	]
}' >"$CAMP/rq2/summary.json"
printf 'target\tarm\tmean\nbind9\tafl_pp\t5669\n' >"$CAMP/rq2/summary.tsv"
cp "$CAMP/rq2/summary.tsv" "$PAPER/data/rq2_summary.tsv"

cat >"$PAPER/sections/04_evaluation.tex" <<'EOF'
\section{Evaluation}
RQ2 runs for 6\,h across 3 repeats on BIND9 and Unbound.
EOF
cat >"$PAPER/tables/tab5_rq2.tex" <<'EOF'
\begin{table*}
\caption{RQ2 6-Hour Comparison (2 Cores $\times$ 6\,h $\times$ 3 Repeats)}
AFL++ & AFL++ CmpLog & AFL++ Structured & Full SymCC & Selective SymCC & Selective SymCC + Structured Mutator (selective_symcc_afl_mutator)
\end{table*}
EOF

# 1. Aligned fixture MUST pass
bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/pass_report.json" >/dev/null
jq -e '.passed == true and .violation_count == 0 and (.verified_artifacts | length >= 4)' "$TMP_ROOT/pass_report.json" >/dev/null

# 2. Stale placeholder MUST fail closed
printf '\n\\pendingtag{TODO}\n' >>"$PAPER/sections/04_evaluation.tex"
if bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/fail_placeholder.json" >/dev/null 2>&1; then
	printf 'FAIL: accepted stale \\pendingtag placeholder\n' >&2; exit 1
fi
jq -e '.passed == false and ([.violations[].code] | index("stale_placeholder") != null)' "$TMP_ROOT/fail_placeholder.json" >/dev/null

# 3. Mismatched wall duration (24h vs 6h) MUST fail closed
cat >"$PAPER/sections/04_evaluation.tex" <<'EOF'
\section{Evaluation}
RQ2 runs for 24-hour multi-core evaluation.
EOF
if bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/fail_duration.json" >/dev/null 2>&1; then
	printf 'FAIL: accepted mismatched 24h vs 6h duration\n' >&2; exit 1
fi
jq -e '.passed == false and ([.violations[].code] | index("wall_duration_mismatch") != null)' "$TMP_ROOT/fail_duration.json" >/dev/null

# 4. Restore section, break RQ2 6th arm in table -> MUST fail closed
cat >"$PAPER/sections/04_evaluation.tex" <<'EOF'
\section{Evaluation}
RQ2 runs for 6\,h across 3 repeats.
EOF
cat >"$PAPER/tables/tab5_rq2.tex" <<'EOF'
\begin{table*}
\caption{RQ2 6-Hour Comparison (2 Cores $\times$ 6\,h $\times$ 3 Repeats)}
AFL++ & AFL++ CmpLog & AFL++ Structured & Full SymCC & Selective SymCC
\end{table*}
EOF
if bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/fail_arm.json" >/dev/null 2>&1; then
	printf 'FAIL: accepted RQ2 table missing 6th arm\n' >&2; exit 1
fi
jq -e '.passed == false and ([.violations[].code] | index("missing_rq2_combined_arm_table") != null)' "$TMP_ROOT/fail_arm.json" >/dev/null

# 5. Restore table, inject mixed RQ1 seed_count / frozen row -> MUST fail closed
cat >"$PAPER/tables/tab5_rq2.tex" <<'EOF'
\begin{table*}
\caption{RQ2 6-Hour Comparison (2 Cores $\times$ 6\,h $\times$ 3 Repeats)}
AFL++ & selective_symcc_afl_mutator
\end{table*}
EOF
jq '.granularities[0].seed_count = 5 | .granularities[0].source = "frozen_phase2_go_no_go.json"' \
	"$CAMP/rq1/rq1_granularity_comparison.json" >"$TMP_ROOT/bad_rq1.json"
mv "$TMP_ROOT/bad_rq1.json" "$CAMP/rq1/rq1_granularity_comparison.json"
if bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/fail_rq1.json" >/dev/null 2>&1; then
	printf 'FAIL: accepted mixed RQ1 seed_count / frozen snapshot\n' >&2; exit 1
fi
jq -e '.passed == false and ([.violations[].code] | index("rq1_provenance_mismatch") != null)' "$TMP_ROOT/fail_rq1.json" >/dev/null

# 6. Restore RQ1, add differential RQ4 + P1a + CVE lineage -> aligned pass, broken cov/lineage fail closed
jq -n '{
	schema_version: "rq1-granularity-comparison/v2",
	negative_control_max_noise: 0,
	granularities: [
		{mode:"full", source:"measured_rq1_post_fix", seed_count:15},
		{mode:"dst1_response_full", source:"measured_rq1_post_fix", seed_count:15},
		{mode:"dst1_response_sections", source:"measured_rq1_post_fix_reused_500ms", seed_count:15},
		{mode:"dst1_response_rdata", source:"measured_rq1_post_fix", seed_count:15}
	]
}' >"$CAMP/rq1/rq1_granularity_comparison.json"
mkdir -p "$CAMP/rq4_dossier_diff" "$CAMP/p1a_layer_ablation" "$CAMP/cve_ttt"
cat >"$CAMP/rq4_dossier_diff/rq4_dossier.json" <<'JSON'
{"entries":[{"suite":"rq2","target":"bind9","arm":"selective_symcc_afl","classification":"positive_exclusive","cov_status":"llvm_cov_ok","greybox_baseline_status":"applied"}]}
JSON
cat >"$CAMP/p1a_layer_ablation/p1a_layer_ablation.json" <<'JSON'
{"schema_version":"p1a-layer-ablation/v1","summary":[{"config":"Baseline"},{"config":"+L1"},{"config":"+L1+L2"},{"config":"+L1+L2+L3"}]}
JSON
cat >"$CAMP/cve_ttt/cve_ttt_summary.json" <<'JSON'
{"schema_version":"cve-ttt-summary/v1","groups":[{"defect_id":"CVE-2025-66293-libpng","arm":"selective_symcc_afl","direct_symcc_count":0,"symcc_derived_count":1,"afl_native_only_count":0}]}
JSON
bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/pass_ext.json" >/dev/null
jq -e '.passed == true and .violation_count == 0' "$TMP_ROOT/pass_ext.json" >/dev/null

jq '.entries[0].cov_status = "no_profraw_generated"' "$CAMP/rq4_dossier_diff/rq4_dossier.json" >"$TMP_ROOT/bad_rq4.json"
mv "$TMP_ROOT/bad_rq4.json" "$CAMP/rq4_dossier_diff/rq4_dossier.json"
if bash "$ROOT_DIR/scripts/check_paper_claim_alignment.sh" \
	--campaign-root "$CAMP" --paper-dir "$PAPER" --output "$TMP_ROOT/fail_rq4.json" >/dev/null 2>&1; then
	printf 'FAIL: accepted no_profraw_generated in positive RQ4 entry\n' >&2; exit 1
fi
jq -e '.passed == false and ([.violations[].code] | index("rq4_cov_incomplete") != null)' "$TMP_ROOT/fail_rq4.json" >/dev/null

printf 'PASS: paper claim alignment gate verified (aligned pass + placeholder, duration, 6-arm, RQ1 provenance, differential RQ4, P1a ablation, and CVE lineage fail-closed)\n'
