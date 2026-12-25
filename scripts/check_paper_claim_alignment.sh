#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAMPAIGN_ROOT=""
PAPER_DIR="$ROOT_DIR/selective-dse-paper"
REPORT_OUT=""

usage() {
	cat <<'EOF'
Usage: scripts/check_paper_claim_alignment.sh --campaign-root <dir> [options]
  --campaign-root <dir>  Frozen campaign root containing rq1/, rq2/, and/or rq3/
  --paper-dir <dir>      Paper directory (default: selective-dse-paper)
  --output <path>        Alignment report JSON path (default: <campaign-root>/paper_alignment_report.json)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--campaign-root) CAMPAIGN_ROOT="$2"; shift 2 ;;
		--paper-dir) PAPER_DIR="$2"; shift 2 ;;
		--output) REPORT_OUT="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

command -v jq >/dev/null 2>&1 || { printf 'ERROR: jq is required\n' >&2; exit 1; }
[ -n "$CAMPAIGN_ROOT" ] || { printf 'ERROR: --campaign-root required\n' >&2; exit 2; }
[ -d "$CAMPAIGN_ROOT" ] || { printf 'ERROR: campaign root not found: %s\n' "$CAMPAIGN_ROOT" >&2; exit 1; }
[ -d "$PAPER_DIR" ] || { printf 'ERROR: paper dir not found: %s\n' "$PAPER_DIR" >&2; exit 1; }
[ -n "$REPORT_OUT" ] || REPORT_OUT="$CAMPAIGN_ROOT/paper_alignment_report.json"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/paper-align.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

VIOLATIONS="$TMP_DIR/violations.ndjson"
CHECKSUMS="$TMP_DIR/checksums.ndjson"
: >"$VIOLATIONS"
: >"$CHECKSUMS"
FAIL_COUNT=0

add_violation() {
	local code="$1" file="$2" line="$3" msg="$4"
	FAIL_COUNT=$((FAIL_COUNT + 1))
	jq -cn --arg code "$code" --arg file "$file" --argjson line "$line" --arg message "$msg" \
		'{code:$code, file:$file, line:$line, message:$message}' >>"$VIOLATIONS"
	printf '[ALIGN FAIL][%s] %s:%s: %s\n' "$code" "$file" "$line" "$msg" >&2
}

record_checksum() {
	local path="$1" role="$2"
	local sha
	sha="$(sha256sum "$path" | awk '{print $1}')"
	jq -cn --arg path "$path" --arg role "$role" --arg sha256 "$sha" \
		'{path:$path, role:$role, sha256:$sha256}' >>"$CHECKSUMS"
}

# 1. Fail closed on any pending placeholder tags in paper sources
while IFS= read -r texf; do
	[ -f "$texf" ] || continue
	while IFS=: read -r lineno content; do
		[ -n "$lineno" ] || continue
		add_violation "stale_placeholder" "$texf" "$lineno" "Found pending placeholder: $content"
	done < <(grep -nE '\\pendingtag|\\pendingcell|\\begin\{pendingbox\}|PENDING_SERVER_24H_DATA|Pending 24' "$texf" || true)
done < <(find "$PAPER_DIR" -maxdepth 2 -type f -name '*.tex' | LC_ALL=C sort)

# 2. Validate RQ1 granularity comparison provenance (uniform post-fix seed_count, zero frozen rows)
RQ1_GRAN="$CAMPAIGN_ROOT/rq1/rq1_granularity_comparison.json"
if [ ! -s "$RQ1_GRAN" ]; then
	add_violation "missing_rq1_granularity" "$RQ1_GRAN" 0 "Missing rq1_granularity_comparison.json in campaign root"
else
	record_checksum "$RQ1_GRAN" "rq1_granularity_comparison"
	if ! jq -e '
		(.granularities | length == 4) and
		((.granularities | map(.mode)) == ["full", "dst1_response_full", "dst1_response_sections", "dst1_response_rdata"]) and
		((.granularities | map(.seed_count) | unique) | length == 1) and
		(.granularities[0].seed_count > 0) and
		([.granularities[] | ((.source // "") | test("frozen"; "i"))] | any | not) and
		(.negative_control_max_noise == 0)
	' "$RQ1_GRAN" >/dev/null 2>&1; then
		add_violation "rq1_provenance_mismatch" "$RQ1_GRAN" 0 "RQ1 granularity table mixes seed_count or frozen Phase 2 rows, lacks all 4 modes, or has non-zero negative control noise"
	fi
fi

# 3. Validate RQ2 & RQ3 wall-budget and repeat-count agreement with runs_manifest.json + six-arm RQ2 coverage
for suite in rq2 rq3; do
	manifest="$CAMPAIGN_ROOT/$suite/runs_manifest.json"
	summary="$CAMPAIGN_ROOT/$suite/summary.json"
	[ -s "$manifest" ] || continue
	record_checksum "$manifest" "${suite}_runs_manifest"
	[ -s "$summary" ] && record_checksum "$summary" "${suite}_summary"

	wall_sec="$(jq -r '.wall_budget_sec // 0' "$manifest")"
	expected_hours=$((wall_sec / 3600))
	actual_repeats="$(jq -r '[.runs[] | select(.status=="ok")] | group_by([.target,.arm]) | map(length) | min // 0' "$manifest")"

	# Check paper text & suite table for mismatched 24h duration claims when actual wall_sec != 86400
	if [ "$wall_sec" -ne 86400 ] && [ "$wall_sec" -gt 0 ]; then
		while IFS= read -r texf; do
			[ -f "$texf" ] || continue
			while IFS=: read -r lineno content; do
				[ -n "$lineno" ] || continue
				add_violation "wall_duration_mismatch" "$texf" "$lineno" \
					"Claims 24h for ${suite^^} but ${manifest} wall_budget_sec=${wall_sec} (${expected_hours}h): $content"
			done < <(grep -nE "(${suite^^}|RQ${suite#rq}).*(24-hour|24-Hour|24\\\\,h|24h)|(24-hour|24-Hour|24\\\\,h|24h).*(${suite^^}|RQ${suite#rq})" "$texf" || true)
		done < <(find "$PAPER_DIR/sections" "$PAPER_DIR/tables" -type f -name '*.tex' 2>/dev/null | LC_ALL=C sort)
	fi

	# Check table captions for mismatched repeat count (e.g. \times 5 vs actual 3)
	while IFS= read -r tabf; do
		[ -f "$tabf" ] || continue
		while IFS=: read -r lineno content; do
			[ -n "$lineno" ] || continue
			claimed_reps="$(sed -nE 's/.*\\times[[:space:]]*([0-9]+)[[:space:]]*Repeats.*/\1/p' <<<"$content")"
			if [ -n "$claimed_reps" ] && [ "$actual_repeats" -gt 0 ] && [ "$claimed_reps" != "$actual_repeats" ]; then
				add_violation "repeat_count_mismatch" "$tabf" "$lineno" \
					"Table claims ${claimed_reps} repeats for ${suite^^} but manifest has ${actual_repeats}"
			fi
		done < <(grep -nE '\\times[[:space:]]*[0-9]+[[:space:]]*Repeats' "$tabf" || true)
	done < <(find "$PAPER_DIR/tables" -type f -name "*${suite}*.tex" 2>/dev/null | LC_ALL=C sort)

	# For RQ2, require all 6 arms (including selective_symcc_afl_mutator) in summary.json and RQ2 table
	if [ "$suite" = "rq2" ]; then
		if [ ! -s "$summary" ]; then
			add_violation "missing_rq2_summary" "$summary" 0 "Missing rq2/summary.json"
		else
			for req_arm in afl_pp afl_cmplog afl_dst1_mutator full_symcc_afl selective_symcc_afl selective_symcc_afl_mutator; do
				if ! jq -e --arg a "$req_arm" '[.groups[] | select(.arm == $a and .status == "ok")] | length > 0' "$summary" >/dev/null 2>&1; then
					add_violation "missing_rq2_arm_artifact" "$summary" 0 "RQ2 summary.json missing completed arm: $req_arm"
				fi
			done
		fi
		rq2_tables=("$PAPER_DIR"/tables/*rq2*.tex)
		if [ ! -f "${rq2_tables[0]:-}" ]; then
			add_violation "missing_rq2_table" "$PAPER_DIR/tables" 0 "No RQ2 table (*rq2*.tex) found in paper tables/"
		else
			for tabf in "${rq2_tables[@]}"; do
				if ! grep -qE 'selective_symcc_afl_mutator|Selective[[:space:]]+SymCC[[:space:]]*\+[[:space:]]*(Structured|Mutator|DST1)|Structured[[:space:]]*\+[[:space:]]*Selective|Mutator[[:space:]]*\+[[:space:]]*Selective|Full[[:space:]]+Integrated' "$tabf"; then
					add_violation "missing_rq2_combined_arm_table" "$tabf" 0 "RQ2 table lacks 6th combined arm (selective_symcc_afl_mutator)"
				fi
			done
		fi
	fi
done

# 4. Verify SHA-256 parity for copied .tsv files under selective-dse-paper/data/
check_tsv_parity() {
	local paper_tsv="$1" src_tsv="$2" role="$3"
	if [ -f "$paper_tsv" ] && [ -f "$src_tsv" ]; then
		local psha ssha
		psha="$(sha256sum "$paper_tsv" | awk '{print $1}')"
		ssha="$(sha256sum "$src_tsv" | awk '{print $1}')"
		record_checksum "$paper_tsv" "paper_${role}"
		record_checksum "$src_tsv" "campaign_${role}"
		if [ "$psha" != "$ssha" ]; then
			add_violation "tsv_sha256_mismatch" "$paper_tsv" 0 "SHA-256 mismatch vs $src_tsv ($psha != $ssha)"
		fi
	fi
}

check_tsv_parity "$PAPER_DIR/data/rq1_granularity_comparison.tsv" "$CAMPAIGN_ROOT/rq1/rq1_granularity_comparison.tsv" "rq1_granularity"
check_tsv_parity "$PAPER_DIR/data/rq1_solver_timeout_sensitivity.tsv" "$CAMPAIGN_ROOT/rq1/rq1_solver_timeout_sensitivity.tsv" "rq1_timeout"
check_tsv_parity "$PAPER_DIR/data/rq2_summary.tsv" "$CAMPAIGN_ROOT/rq2/summary.tsv" "rq2_summary"
check_tsv_parity "$PAPER_DIR/data/rq2_delta_vs_baseline.tsv" "$CAMPAIGN_ROOT/rq2/delta_vs_baseline.tsv" "rq2_delta"
check_tsv_parity "$PAPER_DIR/data/rq3_summary.tsv" "$CAMPAIGN_ROOT/rq3/summary.tsv" "rq3_summary"
check_tsv_parity "$PAPER_DIR/data/rq3_delta_vs_baseline.tsv" "$CAMPAIGN_ROOT/rq3/delta_vs_baseline.tsv" "rq3_delta"

# 5. Validate differential RQ4 dossier (prefer rq4_dossier_diff/ over rq4_dossier/)
RQ4_DIR=""
if [ -s "$CAMPAIGN_ROOT/rq4_dossier_diff/rq4_dossier.json" ]; then
	RQ4_DIR="$CAMPAIGN_ROOT/rq4_dossier_diff"
elif [ -s "$CAMPAIGN_ROOT/rq4_dossier/rq4_dossier.json" ]; then
	RQ4_DIR="$CAMPAIGN_ROOT/rq4_dossier"
fi
if [ -n "$RQ4_DIR" ]; then
	RQ4_JSON="$RQ4_DIR/rq4_dossier.json"
	record_checksum "$RQ4_JSON" "rq4_dossier_json"
	check_tsv_parity "$PAPER_DIR/data/rq4_dossier.tsv" "$RQ4_DIR/rq4_dossier.tsv" "rq4_dossier"
	while IFS= read -r bad_entry; do
		[ -n "$bad_entry" ] || continue
		add_violation "rq4_cov_incomplete" "$RQ4_JSON" 0 "Positive RQ4 entry lacks llvm_cov_ok / differential baseline: $bad_entry"
	done < <(jq -r '.entries[] | select(.classification == "positive_exclusive") | select(.cov_status != "llvm_cov_ok" or (.greybox_baseline_status // "") != "applied") | "\(.suite)/\(.target)/\(.arm) (cov_status=\(.cov_status), baseline=\(.greybox_baseline_status // "missing"))"' "$RQ4_JSON")
fi

# 6. Validate P1a layer ablation artifact when present
P1A_JSON="$CAMPAIGN_ROOT/p1a_layer_ablation/p1a_layer_ablation.json"
if [ -s "$P1A_JSON" ]; then
	record_checksum "$P1A_JSON" "p1a_layer_ablation"
	check_tsv_parity "$PAPER_DIR/data/p1a_layer_ablation.tsv" "$CAMPAIGN_ROOT/p1a_layer_ablation/p1a_layer_ablation.tsv" "p1a_layer_ablation"
	if ! jq -e '
		.schema_version == "p1a-layer-ablation/v1" and
		((.summary | map(.config)) == ["Baseline", "+L1", "+L1+L2", "+L1+L2+L3"])
	' "$P1A_JSON" >/dev/null 2>&1; then
		add_violation "p1a_ablation_schema_mismatch" "$P1A_JSON" 0 "P1a layer ablation JSON missing required 4-layer sequence (Baseline, +L1, +L1+L2, +L1+L2+L3)"
	fi
fi

# 7. Validate CVE TTT lineage summary when present
CVE_JSON="$CAMPAIGN_ROOT/cve_ttt/cve_ttt_summary.json"
if [ -s "$CVE_JSON" ]; then
	record_checksum "$CVE_JSON" "cve_ttt_summary"
	check_tsv_parity "$PAPER_DIR/data/cve_ttt_summary.tsv" "$CAMPAIGN_ROOT/cve_ttt/cve_ttt_summary.tsv" "cve_ttt_summary"
	if ! jq -e '
		.schema_version == "cve-ttt-summary/v1" and
		([.groups[] | has("direct_symcc_count") and has("symcc_derived_count") and has("afl_native_only_count")] | all)
	' "$CVE_JSON" >/dev/null 2>&1; then
		add_violation "cve_ttt_lineage_missing" "$CVE_JSON" 0 "CVE TTT summary JSON missing lineage count fields (direct_symcc_count / symcc_derived_count / afl_native_only_count)"
	fi
fi

mkdir -p "$(dirname "$REPORT_OUT")"
jq -n \
	--arg schema_version "paper-claim-alignment-report/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg campaign_root "$CAMPAIGN_ROOT" \
	--arg paper_dir "$PAPER_DIR" \
	--argjson passed "$([ "$FAIL_COUNT" -eq 0 ] && echo true || echo false)" \
	--argjson violation_count "$FAIL_COUNT" \
	--slurpfile violations "$VIOLATIONS" \
	--slurpfile verified_artifacts "$CHECKSUMS" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		campaign_root: $campaign_root,
		paper_dir: $paper_dir,
		passed: $passed,
		violation_count: $violation_count,
		violations: $violations,
		verified_artifacts: $verified_artifacts
	}' >"$REPORT_OUT"

if [ "$FAIL_COUNT" -ne 0 ]; then
	printf 'FAIL: paper claim alignment failed with %d violation(s); report: %s\n' "$FAIL_COUNT" "$REPORT_OUT" >&2
	exit 1
fi

printf 'PASS: paper claim alignment verified with 0 violations; report: %s\n' "$REPORT_OUT"
