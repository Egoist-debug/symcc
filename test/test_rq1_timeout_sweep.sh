#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="$(experiment_release_dir "$ROOT_DIR")"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rq1-sweep-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

SEED_DIR="$TMP_ROOT/seeds"
BIN_DIR="$TMP_ROOT/bin"
WORK_DIR="$TMP_ROOT/work"
OUT_DIR="$TMP_ROOT/out"
mkdir -p "$SEED_DIR" "$BIN_DIR" "$OUT_DIR"

# Compile validator and generate genuine curated DST1 seeds
VALIDATOR="$TMP_ROOT/curated_dst1"
"${CLANGXX_BIN:-clang++}" -std=c++17 -O2 -I"$ROOT_DIR/gen_input/include" \
	"$ROOT_DIR/test/curated_dst1_corpus_builder.cpp" \
	"$RELEASE_DIR/libgeninput.a" \
	-o "$VALIDATOR"
"$VALIDATOR" --generate "$SEED_DIR" >/dev/null

# Pick a distinct valid seed to serve as a valid mutated candidate different from each parent
ALT_VALID_1="$SEED_DIR/01_a_aaaa_answer.dst1"
ALT_VALID_2="$SEED_DIR/02_cname_dname_chain.dst1"

cat >"$BIN_DIR/mock_named_afl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$BIN_DIR/mock_named_afl"

cat >"$BIN_DIR/mock_named_sym" <<EOF
#!/usr/bin/env bash
set -euo pipefail
parent_tmp="\$(mktemp)"
cat >"\$parent_tmp"
psha="\$(sha256sum "\$parent_tmp" | awk '{print \$1}')"
# 1) copy identical to parent (must be filtered out)
cp "\$parent_tmp" "\$SYMCC_OUTPUT_DIR/000001"
# 2) distinct valid DST1 candidate
alt="$ALT_VALID_1"
if [ "\$(sha256sum "$ALT_VALID_1" | awk '{print \$1}')" = "\$psha" ]; then
	alt="$ALT_VALID_2"
fi
cp "\$alt" "\$SYMCC_OUTPUT_DIR/000002"
# 3) exact byte duplicate of candidate 2 (must be deduplicated)
cp "\$alt" "\$SYMCC_OUTPUT_DIR/000003"
# 4) malformed non-DST1 garbage (must fail validatePoisonEligible)
printf 'BAD_DST1_GARBAGE' >"\$SYMCC_OUTPUT_DIR/000004"
rm -f "\$parent_tmp"
cat >"\$SYMCC_SELECTIVE_STATS_FILE" <<JSON
{"symbolic_bytes":24,"total_bytes":120,"constraints":12,"solver_time_us":15000}
JSON
EOF
chmod +x "$BIN_DIR/mock_named_sym"

cat >"$BIN_DIR/mock_showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
in_dir=""
out_file=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-i) in_dir="$2"; shift 2 ;;
		-o) out_file="$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
if ls "$in_dir"/copy_01.dst1 >/dev/null 2>&1; then
	printf '00000100:1\n00000101:1\n' >"$out_file"
else
	printf '00000100:1\n00000101:1\n00000200:1\n' >"$out_file"
fi
EOF
chmod +x "$BIN_DIR/mock_showmap"

SEED_DIR="$SEED_DIR" \
WORK_DIR="$WORK_DIR" \
OUT_DIR="$OUT_DIR" \
NAMED_AFL="$BIN_DIR/mock_named_afl" \
NAMED_SYM="$BIN_DIR/mock_named_sym" \
AFL_SHOWMAP_BIN="$BIN_DIR/mock_showmap" \
bash "$ROOT_DIR/scripts/run_rq1_solver_timeout_sensitivity.sh" \
	--seeds 11,23 \
	--timeouts 100,500 \
	--skip-granularity

SENS_JSON="$OUT_DIR/rq1_solver_timeout_sensitivity.json"
jq -e '
	.unchanged_seed_negative_control_max_noise == 0 and
	(.protocol.random_seeds == [11, 23]) and
	(.thresholds | length == 2) and
	(.paired_blocks | length == 10) and
	([.thresholds[] | .seed_count == 10 and .total_generated == 40 and .total_distinct_generated == 20 and .total_poison_eligible == 10 and .total_stable_new_concrete_edges == 10] | all) and
	([.paired_blocks[] | (.trials | length == 2) and (.block_timeout_order | length == 2)] | all)
' "$SENS_JSON" >/dev/null

printf 'PASS: RQ1 multi-seed paired-block sweep and batched C++ candidate validation verified\n'
