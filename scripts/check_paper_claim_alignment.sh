#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAMPAIGN_ROOT=""
V2_ROOT=""
NO_V2_ROOT=0
PAPER_DIR="$ROOT_DIR/selective-dse-paper"
REPORT_OUT=""

usage() {
	cat <<'EOF'
Usage: scripts/check_paper_claim_alignment.sh --campaign-root <dir> [options]
  --campaign-root <dir>  Primary frozen campaign root containing rq1/, rq2/, rq3/, p1a_layer_ablation/, rq4_dossier_diff/
  --v2-root <dir>        Optional post-RQ3 v2 frozen root (auto-detected if sibling arm64_post_rq3_v2 exists)
  --no-v2-root           Disable automatic sibling arm64_post_rq3_v2 discovery
  --paper-dir <dir>      Paper directory (default: selective-dse-paper)
  --output <path>        Alignment report JSON path (default: <campaign-root>/paper_alignment_report.json)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--campaign-root) CAMPAIGN_ROOT="$2"; shift 2 ;;
		--v2-root) V2_ROOT="$2"; shift 2 ;;
		--no-v2-root) NO_V2_ROOT=1; shift ;;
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

if [ -n "$V2_ROOT" ]; then
	[ -d "$V2_ROOT" ] || { printf 'ERROR: v2 root not found: %s\n' "$V2_ROOT" >&2; exit 1; }
elif [ "$NO_V2_ROOT" -eq 0 ]; then
	CAMP_ABS="$(cd "$CAMPAIGN_ROOT" && pwd)"
	SIBLING_V2="$(dirname "$CAMP_ABS")/arm64_post_rq3_v2"
	if [ -d "$SIBLING_V2" ] && [ "$SIBLING_V2" != "$CAMP_ABS" ]; then
		V2_ROOT="$SIBLING_V2"
	fi
fi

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

paper_contains_regex() {
	local pattern="$1"
	local files=()
	while IFS= read -r f; do
		[ -f "$f" ] && files+=("$f")
	done < <(find "$PAPER_DIR/sections" "$PAPER_DIR/tables" -type f -name '*.tex' 2>/dev/null | LC_ALL=C sort)
	[ "${#files[@]}" -gt 0 ] || return 1
	grep -qE "$pattern" "${files[@]}"
}

# 1. Fail closed on any pending placeholder tags in paper sources (.tex and pcr.md)
while IFS= read -r srcf; do
	[ -f "$srcf" ] || continue
	while IFS=: read -r lineno content; do
		[ -n "$lineno" ] || continue
		add_violation "stale_placeholder" "$srcf" "$lineno" "Found pending placeholder: $content"
	done < <(grep -nE '\\pendingtag|\\pendingcell|\\pendingrqfour|\\begin\{pendingbox\}|PENDING_SERVER_24H_DATA|Pending 24' "$srcf" || true)
done < <(find "$PAPER_DIR" -maxdepth 2 -type f \( -name '*.tex' -o -name 'pcr.md' \) | LC_ALL=C sort)

# 2. Validate RQ1 granularity comparison & timeout sensitivity provenance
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

RQ1_TO="$CAMPAIGN_ROOT/rq1/rq1_solver_timeout_sensitivity.json"
if [ -s "$RQ1_TO" ]; then
	record_checksum "$RQ1_TO" "rq1_solver_timeout_sensitivity"
	if ! jq -e '(.unchanged_seed_negative_control_max_noise == 0) and ((.thresholds | length) >= 5)' "$RQ1_TO" >/dev/null 2>&1; then
		add_violation "rq1_timeout_mismatch" "$RQ1_TO" 0 "RQ1 timeout sensitivity lacks 5 thresholds or has non-zero negative control noise"
	fi
fi

# 3. Validate RQ2 & RQ3 wall-budget, repeat-count, six-arm coverage, 2x2 ablation, and n=5 power
for suite in rq2 rq3; do
	manifest="$CAMPAIGN_ROOT/$suite/runs_manifest.json"
	summary="$CAMPAIGN_ROOT/$suite/summary.json"
	[ -s "$manifest" ] || continue
	record_checksum "$manifest" "${suite}_runs_manifest"
	[ -s "$summary" ] && record_checksum "$summary" "${suite}_summary"

	wall_sec="$(jq -r '.wall_budget_sec // 0' "$manifest")"
	expected_hours=$((wall_sec / 3600))
	actual_repeats="$(jq -r '[.runs[] | select(.status=="ok")] | group_by([.target,.arm]) | map(length) | min // 0' "$manifest")"

	# Collect all valid repeat counts for this suite (primary root + optional v2 extensions)
	allowed_repeats=" ${actual_repeats} "
	if [ -n "$V2_ROOT" ]; then
		if [ "$suite" = "rq2" ]; then
			for sub in rq2_n5 rq2_bind9_2x2; do
				if [ -s "$V2_ROOT/$sub/runs_manifest.json" ]; then
					sub_rep="$(jq -r '[.runs[] | select(.status=="ok")] | group_by([.target,.arm]) | map(length) | min // 0' "$V2_ROOT/$sub/runs_manifest.json")"
					[ "$sub_rep" -gt 0 ] && allowed_repeats="${allowed_repeats}${sub_rep} "
				fi
			done
		elif [ "$suite" = "rq3" ]; then
			for sub in rq3_libpng_n5 rq3_libpcap_recal; do
				if [ -s "$V2_ROOT/$sub/runs_manifest.json" ]; then
					sub_rep="$(jq -r '[.runs[] | select(.status=="ok")] | group_by([.target,.arm]) | map(length) | min // 0' "$V2_ROOT/$sub/runs_manifest.json")"
					[ "$sub_rep" -gt 0 ] && allowed_repeats="${allowed_repeats}${sub_rep} "
				fi
			done
		fi
	fi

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

	# Check table captions for mismatched repeat count (supports multiple panels e.g. 6h x 3 and 3h x 5)
	while IFS= read -r tabf; do
		[ -f "$tabf" ] || continue
		while IFS=: read -r lineno content; do
			[ -n "$lineno" ] || continue
			while IFS= read -r token; do
				[ -n "$token" ] || continue
				claimed_reps="$(sed -nE 's/.*\\times[[:space:]]*([0-9]+)[[:space:]]*Repeats.*/\1/p' <<<"$token")"
				if [ -n "$claimed_reps" ] && [ "$actual_repeats" -gt 0 ]; then
					case "$allowed_repeats" in
						*" ${claimed_reps} "*) ;;
						*)
							add_violation "repeat_count_mismatch" "$tabf" "$lineno" \
								"Table claims ${claimed_reps} repeats for ${suite^^} but allowed manifest repeats are:${allowed_repeats}"
							;;
					esac
				fi
			done < <(grep -oE '\\times[[:space:]]*[0-9]+[[:space:]]*Repeats' <<<"$content" || true)
		done < <(grep -nE '\\times[[:space:]]*[0-9]+[[:space:]]*Repeats' "$tabf" || true)
	done < <(find "$PAPER_DIR/tables" -type f -name "*${suite}*.tex" 2>/dev/null | LC_ALL=C sort)

	# For RQ2, require all 6 arms (including selective_symcc_afl_mutator) in summary.json and main RQ2 table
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
		rq2_tables=()
		while IFS= read -r tf; do
			[ -f "$tf" ] && rq2_tables+=("$tf")
		done < <(find "$PAPER_DIR/tables" -type f -name '*rq2*.tex' ! -name '*2x2*.tex' 2>/dev/null | LC_ALL=C sort)
		if [ "${#rq2_tables[@]}" -eq 0 ]; then
			add_violation "missing_rq2_table" "$PAPER_DIR/tables" 0 "No RQ2 table (*rq2*.tex) found in paper tables/"
		else
			for tabf in "${rq2_tables[@]}"; do
				if ! grep -qE 'selective_symcc_afl_mutator|selective\\_symcc\\_afl\\_mutator|Selective[[:space:]]+SymCC[[:space:]]*\+[[:space:]]*(Structured|Mutator|DST1)|Structured[[:space:]]*\+[[:space:]]*Selective|Mutator[[:space:]]*\+[[:space:]]*Selective|Full[[:space:]]+Integrated' "$tabf"; then
					add_violation "missing_rq2_combined_arm_table" "$tabf" 0 "RQ2 table lacks 6th combined arm (selective_symcc_afl_mutator)"
				fi
			done
		fi
	fi
done

# 3b. Validate upgraded v2 artifacts when present (n=5 statistical power, 2x2 BIND9 ablation, libpcap recal)
if [ -n "$V2_ROOT" ]; then
	for n5_sub in rq2_n5 rq3_libpng_n5; do
		if [ -s "$V2_ROOT/$n5_sub/statistical_tests.json" ]; then
			record_checksum "$V2_ROOT/$n5_sub/runs_manifest.json" "v2_${n5_sub}_runs_manifest"
			record_checksum "$V2_ROOT/$n5_sub/summary.json" "v2_${n5_sub}_summary"
			record_checksum "$V2_ROOT/$n5_sub/statistical_tests.json" "v2_${n5_sub}_stats"
			if ! jq -e '[.comparisons[] | select(.status=="ok") | select((.mann_whitney_min_achievable_p_two_sided // 1) < 0.05)] | length > 0' \
				"$V2_ROOT/$n5_sub/statistical_tests.json" >/dev/null 2>&1; then
				add_violation "n5_power_missing" "$V2_ROOT/$n5_sub/statistical_tests.json" 0 \
					"$n5_sub lacks exact two-sided mann_whitney_min_achievable_p_two_sided < 0.05"
			fi
		fi
	done

	if [ -s "$V2_ROOT/rq2_bind9_2x2/summary.json" ]; then
		record_checksum "$V2_ROOT/rq2_bind9_2x2/summary.json" "v2_rq2_bind9_2x2_summary"
		[ -s "$V2_ROOT/rq2_bind9_2x2/statistical_tests.json" ] && record_checksum "$V2_ROOT/rq2_bind9_2x2/statistical_tests.json" "v2_rq2_bind9_2x2_stats"
		for cell_arm in full_symcc_afl_legacy selective_symcc_afl_legacy full_symcc_afl selective_symcc_afl; do
			if ! jq -e --arg a "$cell_arm" '[.groups[] | select(.target=="bind9" and .arm==$a and .status=="ok")] | length > 0' \
				"$V2_ROOT/rq2_bind9_2x2/summary.json" >/dev/null 2>&1; then
				add_violation "missing_2x2_cell" "$V2_ROOT/rq2_bind9_2x2/summary.json" 0 "Missing completed BIND9 2x2 cell: $cell_arm"
			fi
		done
	fi

	if [ -s "$V2_ROOT/rq3_libpcap_recal/summary.json" ]; then
		record_checksum "$V2_ROOT/rq3_libpcap_recal/runs_manifest.json" "v2_rq3_libpcap_recal_manifest"
		record_checksum "$V2_ROOT/rq3_libpcap_recal/summary.json" "v2_rq3_libpcap_recal_summary"
		[ -s "$V2_ROOT/rq3_libpcap_recal/statistical_tests.json" ] && record_checksum "$V2_ROOT/rq3_libpcap_recal/statistical_tests.json" "v2_rq3_libpcap_recal_stats"
	fi
fi

# 4. Verify SHA-256 parity for copied .tsv files under selective-dse-paper/data/
check_tsv_parity "$PAPER_DIR/data/rq1_granularity_comparison.tsv" "$CAMPAIGN_ROOT/rq1/rq1_granularity_comparison.tsv" "rq1_granularity"
check_tsv_parity "$PAPER_DIR/data/rq1_solver_timeout_sensitivity.tsv" "$CAMPAIGN_ROOT/rq1/rq1_solver_timeout_sensitivity.tsv" "rq1_timeout"
check_tsv_parity "$PAPER_DIR/data/rq2_summary.tsv" "$CAMPAIGN_ROOT/rq2/summary.tsv" "rq2_summary"
check_tsv_parity "$PAPER_DIR/data/rq2_delta_vs_baseline.tsv" "$CAMPAIGN_ROOT/rq2/delta_vs_baseline.tsv" "rq2_delta"
check_tsv_parity "$PAPER_DIR/data/rq3_summary.tsv" "$CAMPAIGN_ROOT/rq3/summary.tsv" "rq3_summary"
check_tsv_parity "$PAPER_DIR/data/rq3_delta_vs_baseline.tsv" "$CAMPAIGN_ROOT/rq3/delta_vs_baseline.tsv" "rq3_delta"
check_tsv_parity "$PAPER_DIR/data/libpcap_range_sweep.tsv" "$CAMPAIGN_ROOT/libpcap_range_sweep/libpcap_range_sweep.tsv" "libpcap_range_sweep"

if [ -n "$V2_ROOT" ]; then
	check_tsv_parity "$PAPER_DIR/data/rq2_n5_summary.tsv" "$V2_ROOT/rq2_n5/summary.tsv" "v2_rq2_n5_summary"
	check_tsv_parity "$PAPER_DIR/data/rq2_n5_delta_vs_baseline.tsv" "$V2_ROOT/rq2_n5/delta_vs_baseline.tsv" "v2_rq2_n5_delta"
	check_tsv_parity "$PAPER_DIR/data/rq2_bind9_2x2_summary.tsv" "$V2_ROOT/rq2_bind9_2x2/summary.tsv" "v2_rq2_bind9_2x2_summary"
	check_tsv_parity "$PAPER_DIR/data/rq2_bind9_2x2_delta_vs_baseline.tsv" "$V2_ROOT/rq2_bind9_2x2/delta_vs_baseline.tsv" "v2_rq2_bind9_2x2_delta"
	check_tsv_parity "$PAPER_DIR/data/rq3_libpcap_recal_summary.tsv" "$V2_ROOT/rq3_libpcap_recal/summary.tsv" "v2_rq3_libpcap_recal_summary"
	check_tsv_parity "$PAPER_DIR/data/rq3_libpng_n5_summary.tsv" "$V2_ROOT/rq3_libpng_n5/summary.tsv" "v2_rq3_libpng_n5_summary"
fi

# 5. Validate differential RQ4 dossiers (primary root + upgraded n=5 v2 dossiers)
validate_rq4_dossier() {
	local rq4_dir="$1" role_prefix="$2" paper_tsv="$3"
	local rq4_json="$rq4_dir/rq4_dossier.json"
	[ -s "$rq4_json" ] || return 0
	record_checksum "$rq4_json" "${role_prefix}_json"
	[ -n "$paper_tsv" ] && check_tsv_parity "$paper_tsv" "$rq4_dir/rq4_dossier.tsv" "${role_prefix}_tsv"

	local pos_count
	pos_count="$(jq -r '[.entries[] | select(.classification == "positive_exclusive")] | length' "$rq4_json")"
	if [ "$pos_count" -eq 0 ]; then
		add_violation "rq4_no_positive_entries" "$rq4_json" 0 "RQ4 dossier has zero positive_exclusive entries"
	fi

	while IFS= read -r bad_entry; do
		[ -n "$bad_entry" ] || continue
		add_violation "rq4_cov_incomplete" "$rq4_json" 0 "Positive RQ4 entry lacks llvm_cov_ok / differential baseline: $bad_entry"
	done < <(jq -r '.entries[] | select(.classification == "positive_exclusive") | select(.cov_status != "llvm_cov_ok" or (.greybox_baseline_status // "") != "applied") | "\(.suite)/\(.target)/\(.arm) (cov_status=\(.cov_status), baseline=\(.greybox_baseline_status // "missing"))"' "$rq4_json")
}

RQ4_FOUND=0
if [ -s "$CAMPAIGN_ROOT/rq4_dossier_diff/rq4_dossier.json" ]; then
	validate_rq4_dossier "$CAMPAIGN_ROOT/rq4_dossier_diff" "rq4_dossier_diff" "$PAPER_DIR/data/rq4_dossier.tsv"
	RQ4_FOUND=1
elif [ -s "$CAMPAIGN_ROOT/rq4_dossier/rq4_dossier.json" ]; then
	validate_rq4_dossier "$CAMPAIGN_ROOT/rq4_dossier" "rq4_dossier" "$PAPER_DIR/data/rq4_dossier.tsv"
	RQ4_FOUND=1
fi
if [ -n "$V2_ROOT" ]; then
	if [ -s "$V2_ROOT/rq2_n5/rq4_dossier_diff/rq4_dossier.json" ]; then
		validate_rq4_dossier "$V2_ROOT/rq2_n5/rq4_dossier_diff" "v2_rq4_n5_rq2" "$PAPER_DIR/data/rq4_n5_rq2_dossier.tsv"
		RQ4_FOUND=1
	fi
	if [ -s "$V2_ROOT/rq3_libpng_n5/rq4_dossier_diff/rq4_dossier.json" ]; then
		validate_rq4_dossier "$V2_ROOT/rq3_libpng_n5/rq4_dossier_diff" "v2_rq4_n5_libpng" "$PAPER_DIR/data/rq4_n5_libpng_dossier.tsv"
		RQ4_FOUND=1
	fi
fi
if [ "$RQ4_FOUND" -eq 1 ]; then
	while IFS= read -r rq4_tab; do
		[ -f "$rq4_tab" ] || continue
		if grep -qE 'no_profraw_generated|no\\_profraw\\_generated' "$rq4_tab"; then
			add_violation "rq4_table_stale_error" "$rq4_tab" 0 "RQ4 table references stale no_profraw_generated failure"
		fi
		if ! grep -qiE 'llvm-cov|llvm\\_cov|differential' "$rq4_tab"; then
			add_violation "rq4_table_missing_differential" "$rq4_tab" 0 "RQ4 table lacks differential llvm-cov attribution"
		fi
	done < <(find "$PAPER_DIR/tables" -type f -name '*rq4*.tex' 2>/dev/null | LC_ALL=C sort)
fi

# 6. Validate P1a layer ablation artifact & paper representation when present
P1A_JSON="$CAMPAIGN_ROOT/p1a_layer_ablation/p1a_layer_ablation.json"
if [ -s "$P1A_JSON" ]; then
	record_checksum "$P1A_JSON" "p1a_layer_ablation"
	check_tsv_parity "$PAPER_DIR/data/p1a_layer_ablation.tsv" "$CAMPAIGN_ROOT/p1a_layer_ablation/p1a_layer_ablation.tsv" "p1a_layer_ablation"
	if ! jq -e '
		.schema_version == "p1a-layer-ablation/v1" and
		((.summary | map(.config)) == ["Baseline", "+L1", "+L1+L2", "+L1+L2+L3"]) and
		((.summary | map(.seed_count) | unique) | length == 1) and
		((.summary[0].seed_count // 0) > 0)
	' "$P1A_JSON" >/dev/null 2>&1; then
		add_violation "p1a_ablation_schema_mismatch" "$P1A_JSON" 0 "P1a layer ablation JSON missing required 4-layer sequence (Baseline, +L1, +L1+L2, +L1+L2+L3) or uniform seed_count"
	fi
	for cfg_tok in 'Baseline' '\+L1' '\+L1\+L2' '\+L1\+L2\+L3'; do
		if ! paper_contains_regex "$cfg_tok"; then
			add_violation "missing_p1a_ablation_paper_entry" "$PAPER_DIR" 0 "Manuscript sections/tables missing P1a ablation layer token: $cfg_tok"
		fi
	done
fi

# 7. Validate dual-target CVE TTT lineage artifact & paper representation when present
CVE_JSON=""
CVE_TSV=""
if [ -n "$V2_ROOT" ] && [ -s "$V2_ROOT/cve_ttt/cve_ttt_summary.json" ]; then
	CVE_JSON="$V2_ROOT/cve_ttt/cve_ttt_summary.json"
	CVE_TSV="$V2_ROOT/cve_ttt/cve_ttt_summary.tsv"
elif [ -s "$CAMPAIGN_ROOT/cve_ttt/cve_ttt_summary.json" ]; then
	CVE_JSON="$CAMPAIGN_ROOT/cve_ttt/cve_ttt_summary.json"
	CVE_TSV="$CAMPAIGN_ROOT/cve_ttt/cve_ttt_summary.tsv"
fi

if [ -n "$CVE_JSON" ]; then
	record_checksum "$CVE_JSON" "cve_ttt_summary"
	check_tsv_parity "$PAPER_DIR/data/cve_ttt_summary.tsv" "$CVE_TSV" "cve_ttt_summary"
	if ! jq -e '
		.schema_version == "cve-ttt-summary/v1" and
		(.groups | length > 0) and
		([.groups[] | has("direct_symcc_count") and has("symcc_derived_count") and has("afl_native_only_count")] | all) and
		([.groups[] | ((.direct_symcc_count + .symcc_derived_count + .afl_native_only_count) == (.triggered_count // (.direct_symcc_count + .symcc_derived_count + .afl_native_only_count)))] | all)
	' "$CVE_JSON" >/dev/null 2>&1; then
		add_violation "cve_ttt_lineage_missing" "$CVE_JSON" 0 "CVE TTT summary JSON missing lineage count fields or lineage counts do not sum to triggered_count"
	fi
	if ! jq -e '
		([.groups[].defect_id] | unique | length >= 2) and
		([.groups[].defect_id | test("bind9|unbound"; "i")] | any) and
		([.groups[].defect_id | test("libpng|libpcap|zlib|c-ares"; "i")] | any) and
		([.groups[] | (.total_repeats // 0) >= 5] | all)
	' "$CVE_JSON" >/dev/null 2>&1; then
		add_violation "cve_ttt_dual_target_incomplete" "$CVE_JSON" 0 "CVE TTT summary must span >= 2 locked defects (DNS resolver + non-DNS parser) with total_repeats >= 5"
	fi
	while IFS= read -r defect_id; do
		[ -n "$defect_id" ] || continue
		cve_core="$(sed -nE 's/^(CVE-[0-9]{4}-[0-9]+).*/\1/p' <<<"$defect_id")"
		[ -n "$cve_core" ] || cve_core="$defect_id"
		if ! paper_contains_regex "$cve_core"; then
			add_violation "missing_cve_paper_entry" "$PAPER_DIR" 0 "Manuscript sections/tables missing locked defect reference: $cve_core (from $defect_id)"
		fi
	done < <(jq -r '[.groups[].defect_id] | unique[]' "$CVE_JSON")
	for lin_tok in 'direct(_|\\_)symcc' 'symcc(_|\\_)derived' 'afl(_|\\_)native(_|\\_)only'; do
		if ! paper_contains_regex "$lin_tok"; then
			add_violation "missing_cve_lineage_paper_entry" "$PAPER_DIR" 0 "Manuscript sections/tables missing CVE lineage category matching: $lin_tok"
		fi
	done
fi

ARTIFACTS_MANIFEST_SHA256="$(jq -sr 'sort_by(.role, .path) | map("\(.role)\t\(.path)\t\(.sha256)") | join("\n")' "$CHECKSUMS" | sha256sum | awk '{print $1}')"

mkdir -p "$(dirname "$REPORT_OUT")"
jq -n \
	--arg schema_version "paper-claim-alignment-report/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg campaign_root "$CAMPAIGN_ROOT" \
	--arg v2_campaign_root "$V2_ROOT" \
	--arg paper_dir "$PAPER_DIR" \
	--arg artifacts_manifest_sha256 "$ARTIFACTS_MANIFEST_SHA256" \
	--argjson passed "$([ "$FAIL_COUNT" -eq 0 ] && echo true || echo false)" \
	--argjson violation_count "$FAIL_COUNT" \
	--slurpfile violations "$VIOLATIONS" \
	--slurpfile verified_artifacts "$CHECKSUMS" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		campaign_root: $campaign_root,
		v2_campaign_root: (if $v2_campaign_root == "" then null else $v2_campaign_root end),
		paper_dir: $paper_dir,
		passed: $passed,
		violation_count: $violation_count,
		artifacts_manifest_sha256: $artifacts_manifest_sha256,
		violations: $violations,
		verified_artifacts: ($verified_artifacts | sort_by(.role, .path))
	}' >"$REPORT_OUT"

if [ "$FAIL_COUNT" -ne 0 ]; then
	printf 'FAIL: paper claim alignment failed with %d violation(s); report: %s\n' "$FAIL_COUNT" "$REPORT_OUT" >&2
	exit 1
fi

printf 'PASS: paper claim alignment verified with 0 violations (%d artifacts, manifest sha256=%s); report: %s\n' \
	"$(jq -r '.verified_artifacts | length' "$REPORT_OUT")" "$ARTIFACTS_MANIFEST_SHA256" "$REPORT_OUT"
