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

# Phase 2 test: isolated --cov-ld-library-path, --cov-object, and greybox-union differential subtraction
FAKE_COV_OBJ="$TMP_ROOT/libdns-mock.so"
printf 'mock_so' >"$FAKE_COV_OBJ"
cat >"$TMP_ROOT/mock_cov_bin" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${LD_LIBRARY_PATH:-}" != "/isolated/cov/lib" ]; then
	echo "WRONG_COV_LD=${LD_LIBRARY_PATH:-}" >&2
	exit 91
fi
inp="$(cat)"
printf '%s\n' "$inp" >"$LLVM_PROFILE_FILE"
EOF
chmod +x "$TMP_ROOT/mock_cov_bin"

cat >"$TMP_ROOT/mock_profdata" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""; inputs=()
while [ "$#" -gt 0 ]; do
	case "$1" in
		merge|-sparse) shift ;;
		-o) out="$2"; shift 2 ;;
		*) inputs+=("$1"); shift ;;
	esac
done
cat "${inputs[@]}" >"$out"
EOF
chmod +x "$TMP_ROOT/mock_profdata"

cat >"$TMP_ROOT/mock_llvm_cov" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
has_obj=0; prof=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--skip-branches) exit 92 ;;
		-object) [[ "$2" == *libdns-mock.so ]] && has_obj=1; shift 2 ;;
		-instr-profile=*) prof="${1#-instr-profile=}"; shift ;;
		*) shift ;;
	esac
done
[ "$has_obj" -eq 1 ] || exit 93
content="$(cat "$prof")"
if grep -q 'SEL_DIRECT_EXCL' <<<"$content"; then
	cat <<'JSON'
{"data":[{"files":[{"filename":"/src/dns/qpcache.c","segments":[[10,1,3,true,true,false],[88,1,1,true,true,false]],"branches":[]}],"functions":[{"branches":[[88,5,88,20,1,0,0,0,4]],"count":1,"filenames":["/src/dns/qpcache.c"],"name":"qpcache_exclusive_fn"},{"branches":[[10,5,10,20,0,3,0,0,4]],"count":3,"filenames":["/src/dns/qpcache.c"],"name":"shared_gb_fn"}]}]}
JSON
elif grep -q 'SEL_MUT_EXCL' <<<"$content"; then
	cat <<'JSON'
{"data":[{"files":[{"filename":"/src/dns/qpcache.c","segments":[[10,1,3,true,true,false],[99,1,1,true,true,false]],"branches":[]}],"functions":[{"branches":[[99,5,99,20,1,0,0,0,4]],"count":1,"filenames":["/src/dns/qpcache.c"],"name":"qpcache_mut_fn"},{"branches":[[10,5,10,20,0,3,0,0,4]],"count":3,"filenames":["/src/dns/qpcache.c"],"name":"shared_gb_fn"}]}]}
JSON
else
	cat <<'JSON'
{"data":[{"files":[{"filename":"/src/dns/qpcache.c","segments":[[10,1,5,true,true,false],[88,1,0,true,true,false],[99,1,0,true,true,false]],"branches":[]}],"functions":[{"branches":[[10,5,10,20,0,5,0,0,4]],"count":5,"filenames":["/src/dns/qpcache.c"],"name":"shared_gb_fn"}]}]}
JSON
fi
EOF
chmod +x "$TMP_ROOT/mock_llvm_cov"

printf '0\n' >"$FLAKY_STATE"
LOCK_FILE="$LOCK_PATH" \
AFL_SHOWMAP_BIN="$TMP_ROOT/mock_showmap" \
COV_BIN_OVERRIDE="$TMP_ROOT/mock_cov_bin" \
COV_LD_OVERRIDE="/isolated/cov/lib" \
COV_OBJECTS_OVERRIDE="$FAKE_COV_OBJ" \
LLVM_PROFDATA_BIN="$TMP_ROOT/mock_profdata" \
LLVM_COV_BIN="$TMP_ROOT/mock_llvm_cov" \
COV_JOBS=1 \
bash "$ROOT_DIR/scripts/run_rq4_dossier.sh" \
	--campaign-root "$TMP_ROOT/campaign" \
	--output-dir "$TMP_ROOT/dossier_diff_out" \
	--verify-cases

DIFF_JSON="$TMP_ROOT/dossier_diff_out/rq4_dossier.json"
jq -e '
	(.entries[] | select(.target=="unbound" and .arm=="selective_symcc_afl") |
		.cov_status == "llvm_cov_ok" and
		.greybox_baseline_status == "applied" and
		(.merged_differential_functions == ["qpcache.c:qpcache_exclusive_fn"]) and
		(.merged_differential_lines == ["qpcache.c:88"]) and
		(.merged_differential_branches == ["qpcache.c:88:5:T"]) and
		(.cases[0].differential_functions == ["qpcache.c:qpcache_exclusive_fn"]) and
		(.cases[0].differential_lines == ["qpcache.c:88"])) and
	(.entries[] | select(.target=="unbound" and .arm=="selective_symcc_afl_mutator") |
		.cov_status == "llvm_cov_ok" and
		.greybox_baseline_status == "applied" and
		(.merged_differential_functions == ["qpcache.c:qpcache_mut_fn"]) and
		(.merged_differential_lines == ["qpcache.c:99"]))
' "$DIFF_JSON" >/dev/null || {
	printf 'FAIL: RQ4 differential llvm-cov assertions failed\n' >&2
	cat "$DIFF_JSON" >&2
	exit 1
}

printf 'PASS: RQ4 exclusive deep-branch dossier pipeline (positive, combined arm, flaky rejection, isolated cov libs, differential subtraction, zero-exclusive boundary) verified\n'
