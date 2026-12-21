#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rq4-dossier-test.XXXXXX")"
REPO_TMP="$(mktemp -d "$ROOT_DIR/build/rq4-dossier-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT" "$REPO_TMP"' EXIT

mkdir -p "$REPO_TMP/bin" "$TMP_ROOT/campaign/rq2/exclusive" "$TMP_ROOT/campaign/rq3/exclusive"

# Mock AFL binary (no-op; mock afl-showmap reads input contents)
cat >"$REPO_TMP/bin/mock_afl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$REPO_TMP/bin/mock_afl"

rel_bin="${REPO_TMP#"$ROOT_DIR"/}/bin/mock_afl"
LOCK_PATH="$TMP_ROOT/lock.json"
jq -n --arg bin "$rel_bin" '{
	targets: {
		"unbound": { build_recipes: { afl: { binary_relpath: $bin, ld_library_paths_rel: [] } } },
		"zlib": { build_recipes: { afl: { binary_relpath: $bin, ld_library_paths_rel: [] } } }
	}
}' >"$LOCK_PATH"

# Populate synthetic RQ2 positive exclusive target (unbound: both selective_symcc_afl & selective_symcc_afl_mutator)
mkdir -p "$TMP_ROOT/campaign/rq2/runs/unbound/afl_pp/r1/final_corpus"
mkdir -p "$TMP_ROOT/campaign/rq2/runs/unbound/selective_symcc_afl/r1/final_corpus"
mkdir -p "$TMP_ROOT/campaign/rq2/runs/unbound/selective_symcc_afl_mutator/r1/final_corpus"
printf 'GREYBOX_ONLY\n' >"$TMP_ROOT/campaign/rq2/runs/unbound/afl_pp/r1/final_corpus/id:000001"
printf 'SEL_DIRECT_EXCL\n' >"$TMP_ROOT/campaign/rq2/runs/unbound/selective_symcc_afl/r1/final_corpus/master_id:000002,sync:foreign_0,src:000001"
printf 'SEL_MUT_EXCL\n' >"$TMP_ROOT/campaign/rq2/runs/unbound/selective_symcc_afl_mutator/r1/final_corpus/master_id:000003,src:000001"
printf '5001\n5002\n' >"$TMP_ROOT/campaign/rq2/exclusive/unbound_selective_exclusive_vs_greybox.edges"
printf '6001\n' >"$TMP_ROOT/campaign/rq2/exclusive/unbound_selective_mutator_exclusive_vs_greybox.edges"

# Populate synthetic RQ3 zero-exclusive boundary target (zlib)
mkdir -p "$TMP_ROOT/campaign/rq3/runs/zlib/afl_pp/r1/final_corpus"
mkdir -p "$TMP_ROOT/campaign/rq3/runs/zlib/selective_symcc_afl/r1/final_corpus"
printf 'ZLIB_BASE\n' >"$TMP_ROOT/campaign/rq3/runs/zlib/afl_pp/r1/final_corpus/id:000001"
printf 'ZLIB_BASE\n' >"$TMP_ROOT/campaign/rq3/runs/zlib/selective_symcc_afl/r1/final_corpus/id:000001"
: >"$TMP_ROOT/campaign/rq3/exclusive/zlib_selective_exclusive_vs_greybox.edges"

# Mock afl-showmap supporting both directory (-i) and stdin modes; edge 5002 is flaky (only hits on 1st call)
FLAKY_STATE="$TMP_ROOT/flaky_counter"
printf '0\n' >"$FLAKY_STATE"
cat >"$TMP_ROOT/mock_showmap" <<EOF
#!/usr/bin/env bash
set -euo pipefail
in_dir=""; out_path=""; collect=0
while [ "\$#" -gt 0 ]; do
	case "\$1" in
		-i) in_dir="\$2"; shift 2 ;;
		-o) out_path="\$2"; shift 2 ;;
		-C) collect=1; shift ;;
		--) break ;;
		*) shift ;;
	esac
done
emit_for_content() {
	local content="\$1"
	printf '1001:1\n'
	if grep -q 'SEL_DIRECT_EXCL' <<<"\$content"; then
		printf '5001:1\n'
		local c
		c="\$(cat "$FLAKY_STATE")"
		c=\$((c + 1))
		printf '%s\n' "\$c" >"$FLAKY_STATE"
		if [ "\$c" -le 2 ]; then
			printf '5002:1\n'
		fi
	fi
	if grep -q 'SEL_MUT_EXCL' <<<"\$content"; then
		printf '6001:1\n'
	fi
}
if [ -n "\$in_dir" ] && [ "\$collect" -eq 0 ]; then
	mkdir -p "\$out_path"
	for f in "\$in_dir"/*; do
		[ -f "\$f" ] || continue
		emit_for_content "\$(cat "\$f")" >"\$out_path/\$(basename "\$f")"
	done
elif [ -n "\$in_dir" ] && [ "\$collect" -eq 1 ]; then
	: >"\$out_path"
	for f in "\$in_dir"/*; do
		[ -f "\$f" ] || continue
		emit_for_content "\$(cat "\$f")" >>"\$out_path"
	done
else
	emit_for_content "\$(cat)" >"\$out_path"
fi
EOF
chmod +x "$TMP_ROOT/mock_showmap"

LOCK_FILE="$LOCK_PATH" \
AFL_SHOWMAP_BIN="$TMP_ROOT/mock_showmap" \
bash "$ROOT_DIR/scripts/run_rq4_dossier.sh" \
	--campaign-root "$TMP_ROOT/campaign" \
	--output-dir "$TMP_ROOT/dossier_out" \
	--verify-cases

DOSSIER_JSON="$TMP_ROOT/dossier_out/rq4_dossier.json"
DOSSIER_TSV="$TMP_ROOT/dossier_out/rq4_dossier.tsv"
DOSSIER_MD="$TMP_ROOT/dossier_out/rq4_dossier.md"

[ -s "$DOSSIER_JSON" ] && [ -s "$DOSSIER_TSV" ] && [ -s "$DOSSIER_MD" ]

# Assert:
# 1) unbound selective_symcc_afl: 5001 verified_exclusive (3/3 sel, 0/3 gb), flaky 5002 rejected, origin sync:foreign_0_symbolic_direct
# 2) unbound selective_symcc_afl_mutator: 6001 verified_exclusive, origin mutator_plus_symcc_derived
# 3) zlib selective_symcc_afl: zero_exclusive_boundary with exclusive_edge_count == 0
jq -e '
	.schema_version == "rq4-campaign-dossier/v1" and
	.verified_cases == true and
	(.entries | map(select(.target=="unbound" and .arm=="selective_symcc_afl")) | length == 1) and
	(.entries[] | select(.target=="unbound" and .arm=="selective_symcc_afl") |
		.classification == "positive_exclusive" and
		.exclusive_edge_count == 2 and
		.verified_exclusive_edge_count == 1 and
		.cases[0].origin_provenance == "sync:foreign_0_symbolic_direct" and
		.cases[0].verified_exclusive == true and
		(.cases[0].verified_exclusive_edges == ["5001"]) and
		(.cases[0].rejected_edges == ["5002"])) and
	(.entries[] | select(.target=="unbound" and .arm=="selective_symcc_afl_mutator") |
		.classification == "positive_exclusive" and
		.exclusive_edge_count == 1 and
		.verified_exclusive_edge_count == 1 and
		.cases[0].origin_provenance == "mutator_plus_symcc_derived" and
		.cases[0].verified_exclusive == true) and
	(.entries[] | select(.target=="zlib" and .arm=="selective_symcc_afl") |
		.classification == "zero_exclusive_boundary" and
		.exclusive_edge_count == 0 and
		(.cases | length == 0))
' "$DOSSIER_JSON" >/dev/null || {
	printf 'FAIL: RQ4 dossier JSON assertions failed\n' >&2
	cat "$DOSSIER_JSON" >&2
	exit 1
}

grep -q 'zero_exclusive_boundary' "$DOSSIER_MD"
printf 'PASS: RQ4 exclusive deep-branch dossier pipeline (positive, combined arm, flaky rejection, zero-exclusive boundary) verified\n'
