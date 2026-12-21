#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
DNSLABCTL_BIN="${DNSLABCTL_BIN:-$RELEASE_DIR/dnslabctl}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"
LLVM_PROFDATA_BIN="${LLVM_PROFDATA_BIN:-$(command -v llvm-profdata || echo /usr/lib/llvm-21/bin/llvm-profdata)}"
LLVM_COV_BIN="${LLVM_COV_BIN:-$(command -v llvm-cov || echo /usr/lib/llvm-21/bin/llvm-cov)}"

CAMPAIGN_ROOT=""
OUT_DIR=""
VERIFY_CASES=0
MAX_CASES_PER_ARM=10
PORT_BASE=59100
TIMEOUT_MS=2000

usage() {
	cat <<'EOF'
Usage: scripts/run_rq4_dossier.sh --campaign-root <dir> [options]
  --campaign-root <dir>     Completed campaign root containing rq2/ and/or rq3/ (or a direct suite dir containing runs/ and exclusive/)
  --output-dir <dir>        Output directory (default: <campaign-root>/rq4_dossier)
  --verify-cases            Perform 3-replay afl-showmap -e exclusivity verification against greybox union
  --max-cases-per-arm <N>   Max minimal set-cover case entries per (target, arm) (default: 10)
  --timeout-ms <MS>         afl-showmap timeout in ms (default: 2000)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--campaign-root) CAMPAIGN_ROOT="$2"; shift 2 ;;
		--output-dir) OUT_DIR="$2"; shift 2 ;;
		--verify-cases) VERIFY_CASES=1; shift ;;
		--max-cases-per-arm) MAX_CASES_PER_ARM="$2"; shift 2 ;;
		--timeout-ms) TIMEOUT_MS="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[rq4-dossier] %s\n' "$*"; }
die() { printf '[rq4-dossier][ERROR] %s\n' "$*" >&2; exit 1; }

[ -n "$CAMPAIGN_ROOT" ] || die "--campaign-root is required"
[ -d "$CAMPAIGN_ROOT" ] || die "campaign root not found: $CAMPAIGN_ROOT"
command -v jq >/dev/null 2>&1 || die "jq is required"
[ -x "$DNSLABCTL_BIN" ] || die "dnslabctl missing: $DNSLABCTL_BIN"

[ -n "$OUT_DIR" ] || OUT_DIR="$CAMPAIGN_ROOT/rq4_dossier"
mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "$OUT_DIR/.work.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

resolve_target_afl_bin() {
	local target="$1"
	jq -er --arg t "$target" '.targets[$t].build_recipes.afl.binary_relpath' "$LOCK_FILE" | sed "s|^|$ROOT_DIR/|"
}

resolve_target_afl_ld() {
	local target="$1"
	local out="" relp
	while IFS= read -r relp; do
		[ -n "$relp" ] || continue
		out="${out:+$out:}$ROOT_DIR/$relp"
	done < <(jq -r --arg t "$target" '(.targets[$t].build_recipes.afl.ld_library_paths_rel // [])[]' "$LOCK_FILE")
	printf '%s' "$out"
}

resolve_target_cov_bin() {
	local target="$1"
	if [ "${DISABLE_COV_AUTO:-0}" = "1" ]; then
		return 0
	fi
	if [ "$LOCK_FILE" != "$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json" ] && [ -z "${COV_BIN_OVERRIDE:-}" ]; then
		return 0
	fi
	local cand="${COV_BIN_OVERRIDE:-}"
	if [ -z "$cand" ]; then
		case "$target" in
			bind9) cand="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-cov/bin/named/.libs/named" ;;
			unbound) cand="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-cov/unbound-fuzzme" ;;
			libpng) cand="$ROOT_DIR/experiments/subjects/libpng/v1.6.45-build/libpng-cov" ;;
			libpcap) cand="$ROOT_DIR/experiments/subjects/libpcap/libpcap-1.10.5-build/libpcap-cov" ;;
			*) cand="" ;;
		esac
	fi
	if [ -n "$cand" ] && [ -x "$cand" ]; then
		printf '%s' "$cand"
	fi
}

render_bind9_conf() {
	local listen_port="$1" forward_port="$2" out_conf="$3"
	local state_dir="${out_conf%.conf}_state"
	mkdir -p "$state_dir"
	sed -e "s|__RUNTIME_STATE_DIR__|$state_dir|g" \
		-e "s/__LISTEN_PORT__/$listen_port/g" \
		-e "s/__FORWARD_PORT__/$forward_port/g" \
		"$ROOT_DIR/named_experiment/runtime/named.conf" >"$out_conf"
}

run_showmap_3x_counts() {
	local target="$1" afl_bin="$2" afl_ld="$3" mode="$4" input_path="$5" out_counts="$6"
	local wdir
	wdir="$(mktemp -d "$WORK_DIR/verify.XXXXXX")"
	local r
	for r in 1 2 3; do
		local mapf="$wdir/r${r}.map"
		local -a env_cmd=(env)
		[ -z "$afl_ld" ] || env_cmd+=(LD_LIBRARY_PATH="$afl_ld")
		local -a sm_cmd=("$AFL_SHOWMAP_BIN" -q -e -m none -t "$TIMEOUT_MS")
		if [ "$mode" = "dir" ]; then
			sm_cmd+=(-C -i "$input_path" -o "$mapf" --)
		else
			sm_cmd+=(-o "$mapf" --)
		fi
		if [ "$target" = "bind9" ]; then
			local fport="$PORT_BASE"
			local lport=$((PORT_BASE + 1))
			PORT_BASE=$((PORT_BASE + 2))
			render_bind9_conf "$lport" "$fport" "$wdir/named_${r}.conf"
			env_cmd+=(NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$lport" NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80)
			sm_cmd+=("$afl_bin" -n 1 -g -c "$wdir/named_${r}.conf" -A "resolver-afl-symcc:127.0.0.1:$fport")
		else
			sm_cmd+=("$afl_bin")
		fi
		if [ "$mode" = "dir" ]; then
			"${env_cmd[@]}" "${sm_cmd[@]}" >/dev/null 2>&1 || true
		else
			"${env_cmd[@]}" "${sm_cmd[@]}" <"$input_path" >/dev/null 2>&1 || true
		fi
		if [ -f "$mapf" ]; then
			cut -d: -f1 "$mapf" | sort -u >"$wdir/r${r}.edges"
		else
			: >"$wdir/r${r}.edges"
		fi
	done
	sort "$wdir/r1.edges" "$wdir/r2.edges" "$wdir/r3.edges" | uniq -c | awk '{print $2 "\t" $1}' >"$out_counts"
	rm -rf "$wdir"
}

classify_origin_provenance() {
	local arm="$1" input_name="$2"
	if [[ "$input_name" == *"sync:foreign_0"* ]]; then
		printf 'sync:foreign_0_symbolic_direct'
	elif [ "$arm" = "selective_symcc_afl_mutator" ]; then
		printf 'mutator_plus_symcc_derived'
	else
		printf 'afl_derived_from_symcc_frontier'
	fi
}

# Collect suite roots to inspect
SUITE_DIRS=()
if [ -d "$CAMPAIGN_ROOT/runs" ]; then
	SUITE_DIRS+=("$(basename "$CAMPAIGN_ROOT"):$CAMPAIGN_ROOT")
else
	for s in rq2 rq3; do
		if [ -d "$CAMPAIGN_ROOT/$s/runs" ]; then
			SUITE_DIRS+=("$s:$CAMPAIGN_ROOT/$s")
		fi
	done
fi
[ "${#SUITE_DIRS[@]}" -gt 0 ] || die "no runs/ directory found under $CAMPAIGN_ROOT"

TARGET_ENTRIES_NDJSON="$WORK_DIR/target_entries.ndjson"
: >"$TARGET_ENTRIES_NDJSON"
TSV_OUT="$OUT_DIR/rq4_dossier.tsv"
printf 'suite\ttarget\tarm\tclassification\texclusive_edge_count\tattributed_edge_count\tcase_input\tinput_sha256\torigin_provenance\tsemantic_bucket\tverified_exclusive\tverified_edge_count\tcovered_functions\n' >"$TSV_OUT"

for sspec in "${SUITE_DIRS[@]}"; do
	suite="${sspec%%:*}"
	sdir="${sspec#*:}"
	for tdir in "$sdir/runs"/*; do
		[ -d "$tdir" ] || continue
		target="$(basename "$tdir")"
		[ "$target" = "_third_party" ] && continue

		afl_bin="$(resolve_target_afl_bin "$target" 2>/dev/null || true)"
		[ -n "$afl_bin" ] && [ -x "$afl_bin" ] || { log "skipping $target: AFL binary missing"; continue; }
		afl_ld="$(resolve_target_afl_ld "$target")"
		cov_bin="$(resolve_target_cov_bin "$target")"

		# Cache 3-replay greybox union counts once per target when --verify-cases is enabled
		greybox_counts="$WORK_DIR/${suite}_${target}_greybox_counts.tsv"
		greybox_ready=0
		if [ "$VERIFY_CASES" -eq 1 ]; then
			gb_dir="$WORK_DIR/${suite}_${target}_greybox_union"
			mkdir -p "$gb_dir"
			gb_idx=0
			for garm in afl_pp afl_cmplog afl_dst1_mutator; do
				for rdir in "$tdir/$garm"/r*; do
					[ -d "$rdir/final_corpus" ] || continue
					rname="$(basename "$rdir")"
					for f in "$rdir/final_corpus"/*; do
						[ -f "$f" ] || continue
						base="$(basename "$f")"
						[ "$base" = "README.txt" ] && continue
						gb_idx=$((gb_idx + 1))
						dst="$gb_dir/${garm}_${rname}_${base}"
						ln -f "$f" "$dst" 2>/dev/null || cp -f "$f" "$dst" 2>/dev/null || true
					done
				done
			done
			if [ "$gb_idx" -gt 0 ]; then
				run_showmap_3x_counts "$target" "$afl_bin" "$afl_ld" "dir" "$gb_dir" "$greybox_counts"
				greybox_ready=1
			else
				: >"$greybox_counts"
				greybox_ready=1
			fi
		fi

		for arm_spec in "selective_symcc_afl:selective" "selective_symcc_afl_mutator:selective_mutator"; do
			arm="${arm_spec%%:*}"
			tag="${arm_spec#*:}"
			edges_file="$sdir/exclusive/${target}_${tag}_exclusive_vs_greybox.edges"
			if [ ! -d "$tdir/$arm" ] && [ ! -f "$edges_file" ]; then
				continue
			fi

			excl_cnt=0
			if [ -f "$edges_file" ]; then
				excl_cnt="$(awk 'NF>0 {c++} END {print c+0}' "$edges_file")"
			fi

			if [ "$excl_cnt" -eq 0 ]; then
				log "[$suite][$target][$arm] exclusive_edge_count=0 (documented zero-exclusive boundary)"
				jq -cn \
					--arg suite "$suite" \
					--arg target "$target" \
					--arg arm "$arm" \
					--arg edges_file "$edges_file" \
					'{
						suite: $suite,
						target: $target,
						arm: $arm,
						classification: "zero_exclusive_boundary",
						edges_file: $edges_file,
						exclusive_edge_count: 0,
						attributed_edge_count: 0,
						verified_exclusive_edge_count: 0,
						cov_status: "not_applicable",
						cases: []
					}' >>"$TARGET_ENTRIES_NDJSON"
				printf '%s\t%s\t%s\tzero_exclusive_boundary\t0\t0\t_\t_\t_\t_\tfalse\t0\t_\n' \
					"$suite" "$target" "$arm" >>"$TSV_OUT"
				continue
			fi

			# Stage selective arm's combined corpus preserving repeat + origin filename
			sel_corpus="$WORK_DIR/${suite}_${target}_${arm}_corpus"
			mkdir -p "$sel_corpus"
			sel_idx=0
			for rdir in "$tdir/$arm"/r*; do
				[ -d "$rdir/final_corpus" ] || continue
				rname="$(basename "$rdir")"
				for f in "$rdir/final_corpus"/*; do
					[ -f "$f" ] || continue
					base="$(basename "$f")"
					[ "$base" = "README.txt" ] && continue
					sel_idx=$((sel_idx + 1))
					dst="$sel_corpus/${rname}__${base}"
					ln -f "$f" "$dst" 2>/dev/null || cp -f "$f" "$dst" 2>/dev/null || true
				done
			done

			attr_out="$OUT_DIR/${suite}_${target}_${arm}"
			mkdir -p "$attr_out"
			attr_args=(
				rq4-attribute
				--edges "$edges_file"
				--corpus-dir "$sel_corpus"
				--afl-bin "$afl_bin"
				--output-dir "$attr_out"
				--afl-showmap "$AFL_SHOWMAP_BIN"
				--llvm-profdata "$LLVM_PROFDATA_BIN"
				--llvm-cov "$LLVM_COV_BIN"
				--timeout-ms "$TIMEOUT_MS"
			)
			[ -z "$afl_ld" ] || attr_args+=(--ld-library-path "$afl_ld")
			[ -z "$cov_bin" ] || attr_args+=(--cov-bin "$cov_bin")
			if [ "$target" = "bind9" ]; then
				local_fport="$PORT_BASE"
				local_lport=$((PORT_BASE + 1))
				PORT_BASE=$((PORT_BASE + 2))
				render_bind9_conf "$local_lport" "$local_fport" "$WORK_DIR/${suite}_${target}_${arm}_named.conf"
				attr_args+=(
					--target-args "-n,1,-g,-c,$WORK_DIR/${suite}_${target}_${arm}_named.conf,-A,resolver-afl-symcc:127.0.0.1:$local_fport"
					--env "NAMED_RESOLVER_AFL_SYMCC_TARGET=127.0.0.1:$local_lport"
					--env "NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80"
				)
			fi

			log "[$suite][$target][$arm] attributing $excl_cnt exclusive edges across $sel_idx inputs..."
			"$DNSLABCTL_BIN" "${attr_args[@]}" >/dev/null
			raw_dossier="$attr_out/rq4_dossier.json"
			[ -s "$raw_dossier" ] || die "rq4-attribute did not produce $raw_dossier"

			attr_cnt="$(jq -r '.attributed_edge_count // 0' "$raw_dossier")"
			cov_status="$(jq -r '.cov_status // "not_requested"' "$raw_dossier")"

			cases_ndjson="$WORK_DIR/${suite}_${target}_${arm}_cases.ndjson"
			: >"$cases_ndjson"
			total_verified_edges=0
			case_idx=0
			while IFS= read -r case_json; do
				[ -n "$case_json" ] || continue
				case_idx=$((case_idx + 1))
				[ "$case_idx" -le "$MAX_CASES_PER_ARM" ] || break

				c_name="$(jq -r '.input' <<<"$case_json")"
				c_path="$(jq -r '.input_path' <<<"$case_json")"
				c_bytes="$(jq -r '.input_bytes' <<<"$case_json")"
				c_bucket="$(jq -r '.semantic_bucket // "unknown"' <<<"$case_json")"
				c_funcs_csv="$(jq -r '(.covered_functions // []) | if length == 0 then "_" else join(",") end' <<<"$case_json")"
				c_sha="$(sha256sum "$c_path" | awk '{print $1}')"
				c_origin="$(classify_origin_provenance "$arm" "$c_name")"

				ver_status="not_verified"
				ver_bool="false"
				ver_edges_json="[]"
				rej_edges_json="[]"
				ver_edge_cnt=0

				if [ "$VERIFY_CASES" -eq 1 ] && [ "$greybox_ready" -eq 1 ]; then
					cand_counts="$WORK_DIR/cand_${case_idx}_counts.tsv"
					run_showmap_3x_counts "$target" "$afl_bin" "$afl_ld" "file" "$c_path" "$cand_counts"
					ver_list="$WORK_DIR/ver_edges_${case_idx}.txt"
					rej_list="$WORK_DIR/rej_edges_${case_idx}.txt"
					: >"$ver_list"
					: >"$rej_list"
					while IFS= read -r eid; do
						[ -n "$eid" ] || continue
						shits="$(awk -v e="$eid" '$1==e {print $2; f=1; exit} END {if(!f) print 0}' "$cand_counts")"
						ghits="$(awk -v e="$eid" '$1==e {print $2; f=1; exit} END {if(!f) print 0}' "$greybox_counts")"
						if [ "$shits" -eq 3 ] && [ "$ghits" -eq 0 ]; then
							printf '%s\n' "$eid" >>"$ver_list"
						else
							printf '%s\n' "$eid" >>"$rej_list"
						fi
					done < <(jq -r '.newly_covered_edges[]' <<<"$case_json")
					ver_edge_cnt="$(wc -l <"$ver_list")"
					total_verified_edges=$((total_verified_edges + ver_edge_cnt))
					ver_edges_json="$(jq -R -s 'split("\n") | map(select(length > 0))' <"$ver_list")"
					rej_edges_json="$(jq -R -s 'split("\n") | map(select(length > 0))' <"$rej_list")"
					if [ "$ver_edge_cnt" -gt 0 ]; then
						ver_bool="true"
						ver_status="verified_3of3_sel_0of3_greybox"
					else
						ver_bool="false"
						ver_status="rejected_flaky_or_non_exclusive"
					fi
				fi

				jq -cn \
					--arg input "$c_name" \
					--arg input_path "$c_path" \
					--arg input_sha256 "$c_sha" \
					--arg origin_provenance "$c_origin" \
					--arg semantic_bucket "$c_bucket" \
					--arg verification_status "$ver_status" \
					--argjson input_bytes "$c_bytes" \
					--argjson verified_exclusive "$ver_bool" \
					--argjson verified_exclusive_edges "$ver_edges_json" \
					--argjson rejected_edges "$rej_edges_json" \
					--argjson raw "$case_json" \
					'{
						input: $input,
						input_path: $input_path,
						input_sha256: $input_sha256,
						input_bytes: $input_bytes,
						origin_provenance: $origin_provenance,
						semantic_bucket: $semantic_bucket,
						claimed_exclusive_edges: ($raw.newly_covered_edges // []),
						covered_functions: ($raw.covered_functions // []),
						verified_exclusive: $verified_exclusive,
						verification_status: $verification_status,
						verified_exclusive_edges: $verified_exclusive_edges,
						rejected_edges: $rejected_edges
					}' >>"$cases_ndjson"

				printf '%s\t%s\t%s\tpositive_exclusive\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
					"$suite" "$target" "$arm" "$excl_cnt" "$attr_cnt" "$c_name" "$c_sha" \
					"$c_origin" "$c_bucket" "$ver_bool" "$ver_edge_cnt" "$c_funcs_csv" >>"$TSV_OUT"
			done < <(jq -c '.minimal_set_cover[]' "$raw_dossier")

			jq -n \
				--arg suite "$suite" \
				--arg target "$target" \
				--arg arm "$arm" \
				--arg edges_file "$edges_file" \
				--arg raw_dossier "$raw_dossier" \
				--arg cov_status "$cov_status" \
				--argjson exclusive_edge_count "$excl_cnt" \
				--argjson attributed_edge_count "$attr_cnt" \
				--argjson verified_exclusive_edge_count "$total_verified_edges" \
				--slurpfile cases "$cases_ndjson" \
				'{
					suite: $suite,
					target: $target,
					arm: $arm,
					classification: "positive_exclusive",
					edges_file: $edges_file,
					raw_attribution_json: $raw_dossier,
					exclusive_edge_count: $exclusive_edge_count,
					attributed_edge_count: $attributed_edge_count,
					verified_exclusive_edge_count: $verified_exclusive_edge_count,
					cov_status: $cov_status,
					cases: $cases
				}' >>"$TARGET_ENTRIES_NDJSON"
		done
	done
done

JSON_OUT="$OUT_DIR/rq4_dossier.json"
jq -n \
	--arg schema_version "rq4-campaign-dossier/v1" \
	--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	--arg campaign_root "$CAMPAIGN_ROOT" \
	--argjson verified_cases "$([ "$VERIFY_CASES" -eq 1 ] && echo true || echo false)" \
	--slurpfile entries "$TARGET_ENTRIES_NDJSON" \
	'{
		schema_version: $schema_version,
		generated_utc: $generated_utc,
		campaign_root: $campaign_root,
		verified_cases: $verified_cases,
		entries: $entries
	}' >"$JSON_OUT"

MD_OUT="$OUT_DIR/rq4_dossier.md"
{
	printf '# RQ4 Exclusive Deep-Branch Dossier\n\n'
	printf -- '- Campaign Root: `%s`\n' "$CAMPAIGN_ROOT"
	printf -- '- Generated UTC: `%s`\n' "$(jq -r '.generated_utc' "$JSON_OUT")"
	printf -- '- 3-Replay Verification (`--verify-cases`): `%s`\n\n' "$([ "$VERIFY_CASES" -eq 1 ] && echo enabled || echo disabled)"
	printf '## Summary by Target & Arm\n\n'
	printf '| Suite | Target | Arm | Classification | Exclusive Edges | Attributed | Verified (3/3 & 0/3) | llvm-cov |\n'
	printf '| --- | --- | --- | --- | ---: | ---: | ---: | --- |\n'
	jq -r '.entries[] | "| \(.suite) | \(.target) | `\(.arm)` | \(.classification) | \(.exclusive_edge_count) | \(.attributed_edge_count) | \(.verified_exclusive_edge_count) | \(.cov_status) |"' "$JSON_OUT"
	printf '\n## Minimal Triggering Case Studies\n\n'
	jq -r '.entries[] | select(.cases | length > 0) | "### \(.target) (`\(.arm)`)\n" + (.cases | map("- **`\(.input)`** (sha256: `\(.input_sha256[0:16])...`, \(.input_bytes)B, origin: `\(.origin_provenance)`, bucket: `\(.semantic_bucket)`, verified: `\(.verified_exclusive)`, edges: \(.claimed_exclusive_edges | length), funcs: `\(.covered_functions | join(", "))`)") | join("\n")) + "\n"' "$JSON_OUT"
} >"$MD_OUT"

log "Wrote RQ4 dossier:"
log "  $JSON_OUT"
log "  $TSV_OUT"
log "  $MD_OUT"
