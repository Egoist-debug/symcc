#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/cve-ttt-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

mkdir -p "$TMP_ROOT/seeds" "$TMP_ROOT/bin"
printf 'BENIGN_SEED\n' >"$TMP_ROOT/seeds/seed_01.bin"
printf 'TRIGGER_CVE_MAGIC\n' >"$TMP_ROOT/poc.bin"

cat >"$TMP_ROOT/bin/mock_oracle" <<'EOF'
#!/usr/bin/env bash
if grep -q 'TRIGGER_CVE_MAGIC'; then
	printf 'ERROR: AddressSanitizer: heap-buffer-overflow\n' >&2
	exit 1
fi
exit 0
EOF
chmod +x "$TMP_ROOT/bin/mock_oracle"

seed_sha="$(cd "$TMP_ROOT/seeds" && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')"
poc_sha="$(sha256sum "$TMP_ROOT/poc.bin" | awk '{print $1}')"
GOOD_SHA="0123456789abcdef0123456789abcdef01234567"

write_lock() {
	local out="$1" commit="$2" ssha="$3" psha="$4" pocp="$5"
	jq -n \
		--arg commit "$commit" \
		--arg sdir "$TMP_ROOT/seeds" \
		--arg ssha "$ssha" \
		--arg poc "$pocp" \
		--arg psha "$psha" \
		--arg obin "$TMP_ROOT/bin/mock_oracle" \
		'{
			schema_version: "cve-defects-lock/v1",
			defects: {
				"cve_demo": {
					commit_sha: $commit,
					is_dns_target: false,
					seed_dir: $sdir,
					seed_corpus_sha256: $ssha,
					poc_path: $poc,
					poc_sha256: $psha,
					oracle_binary_relpath: $obin,
					trigger_predicate: {
						type: "sanitizer_or_crash",
						regex: "AddressSanitizer: heap-buffer-overflow"
					}
				}
			}
		}' >"$out"
}

# 1. Valid manifest MUST pass --verify-only
write_lock "$TMP_ROOT/good.lock.json" "$GOOD_SHA" "$seed_sha" "$poc_sha" "$TMP_ROOT/poc.bin"
bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --lock-file "$TMP_ROOT/good.lock.json" --verify-only >/dev/null

# 2. Short (non-40-char) commit SHA MUST fail closed
write_lock "$TMP_ROOT/bad_commit.lock.json" "deadbeef" "$seed_sha" "$poc_sha" "$TMP_ROOT/poc.bin"
if bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --lock-file "$TMP_ROOT/bad_commit.lock.json" --verify-only >/dev/null 2>&1; then
	printf 'FAIL: accepted non-40-char commit SHA\n' >&2; exit 1
fi

# 3. PoC that does NOT trigger MUST fail closed
write_lock "$TMP_ROOT/bad_poc.lock.json" "$GOOD_SHA" "$seed_sha" "$(sha256sum "$TMP_ROOT/seeds/seed_01.bin" | awk '{print $1}')" "$TMP_ROOT/seeds/seed_01.bin"
if bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --lock-file "$TMP_ROOT/bad_poc.lock.json" --verify-only >/dev/null 2>&1; then
	printf 'FAIL: accepted non-triggering PoC\n' >&2; exit 1
fi

# 4. Initial seed that triggers unexpectedly MUST fail closed
mkdir -p "$TMP_ROOT/bad_seeds"
cp "$TMP_ROOT/poc.bin" "$TMP_ROOT/bad_seeds/seed_01.bin"
bad_seed_sha="$(cd "$TMP_ROOT/bad_seeds" && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')"
jq --arg sdir "$TMP_ROOT/bad_seeds" --arg ssha "$bad_seed_sha" \
	'.defects.cve_demo.seed_dir = $sdir | .defects.cve_demo.seed_corpus_sha256 = $ssha' \
	"$TMP_ROOT/good.lock.json" >"$TMP_ROOT/dirty_seed.lock.json"
if bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --lock-file "$TMP_ROOT/dirty_seed.lock.json" --verify-only >/dev/null 2>&1; then
	printf 'FAIL: accepted initial seed that triggers oracle\n' >&2; exit 1
fi

# 5. Test right-censored survival summary calculation (zero Python)
RES="$TMP_ROOT/ttt_out"
emit_run() {
	local arm="$1" rep="$2" trig="$3" ttt="$4" sha="$5" lineage="${6:-}"
	mkdir -p "$RES/runs/cve_demo/$arm/r$rep"
	jq -n --arg arm "$arm" --argjson rep "$rep" --argjson trig "$trig" --argjson ttt "$ttt" --arg sha "$sha" --arg lin "$lineage" \
		'{defect_id:"cve_demo", arm:$arm, repeat_index:$rep, wall_budget_sec:3600, triggered:$trig, ttt_sec:$ttt, trigger_lineage:(if $lin == "" then null else $lin end), triggering_input_sha256:(if $trig then $sha else null end)}' \
		>"$RES/runs/cve_demo/$arm/r$rep/ttt_result.json"
}
# Arm A: 3/3 triggered (100, 200, 600) -> median = 200 (1 direct, 1 derived, 1 native)
emit_run "selective_symcc_afl" 1 true 600 "aaa1" "direct_symcc"
emit_run "selective_symcc_afl" 2 true 100 "aaa2" "symcc_derived"
emit_run "selective_symcc_afl" 3 true 200 "aaa3" "afl_native_only"
# Arm B: 2/3 triggered (120, 480, censored) -> sorted [120, 480, >3600], median = 480
emit_run "full_symcc_afl" 1 true 480 "bbb1" "afl_native_only"
emit_run "full_symcc_afl" 2 false null "" ""
emit_run "full_symcc_afl" 3 true 120 "bbb3" "symcc_derived"
# Arm C: 1/3 triggered (300, censored, censored) -> sorted [300, >3600, >3600], median = ">3600"
emit_run "afl_cmplog" 1 true 300 "ccc1" "afl_native_only"
emit_run "afl_cmplog" 2 false null "" ""
emit_run "afl_cmplog" 3 false null "" ""
# Arm D: 0/3 triggered -> median = ">3600", min = ">3600"
emit_run "afl_pp" 1 false null "" ""
emit_run "afl_pp" 2 false null "" ""
emit_run "afl_pp" 3 false null "" ""

bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --summarize-only --output-dir "$RES" >/dev/null
jq -e '
	.schema_version == "cve-ttt-summary/v1" and
	(.groups[] | select(.arm == "selective_symcc_afl") | .triggered_count == 3 and .total_repeats == 3 and .median_ttt_sec == 200 and .min_ttt_sec == 100 and .direct_symcc_count == 1 and .symcc_derived_count == 1 and .afl_native_only_count == 1 and (.triggering_input_sha256s | length == 3)) and
	(.groups[] | select(.arm == "full_symcc_afl") | .triggered_count == 2 and .total_repeats == 3 and .median_ttt_sec == 480 and .min_ttt_sec == 120 and .symcc_derived_count == 1 and .afl_native_only_count == 1) and
	(.groups[] | select(.arm == "afl_cmplog") | .triggered_count == 1 and .total_repeats == 3 and .median_ttt_sec == ">3600" and .min_ttt_sec == 300 and .afl_native_only_count == 1) and
	(.groups[] | select(.arm == "afl_pp") | .triggered_count == 0 and .total_repeats == 3 and .median_ttt_sec == ">3600" and .min_ttt_sec == ">3600")
' "$RES/cve_ttt_summary.json" >/dev/null || {
	printf 'FAIL: censored survival summary assertions failed\n' >&2
	cat "$RES/cve_ttt_summary.json" >&2
	exit 1
}
[ "$(wc -l <"$RES/cve_ttt_summary.tsv")" -eq 5 ]

# 6. Test automated AFL/SymCC queue ancestry lineage attribution (direct_symcc, symcc_derived, afl_native_only)
LIN_RUN="$TMP_ROOT/lineage_run"
mkdir -p "$LIN_RUN/afl_out/master/queue" "$LIN_RUN/afl_out/secondary/queue" "$LIN_RUN/symcc_sync/queue"
: >"$LIN_RUN/afl_out/master/queue/id:000000,orig:seed0"
: >"$LIN_RUN/afl_out/master/queue/id:000001,src:000000,op:havoc"
: >"$LIN_RUN/afl_out/master/queue/id:000002,sync:foreign_0,src:id:000010,src:000001,+cov"
: >"$LIN_RUN/afl_out/secondary/queue/id:000005,sync:master,src:000002,+cov"
: >"$LIN_RUN/afl_out/master/queue/id:000009,src:000001+000005,sync:secondary,op:splice"
: >"$LIN_RUN/afl_out/master/queue/id:000010,src:000001,op:havoc,rep:4"
: >"$LIN_RUN/symcc_sync/queue/id:000010,src:000001"

lin_direct="$(bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --trace-lineage "$LIN_RUN" "$LIN_RUN/afl_out/master/queue/id:000002,sync:foreign_0,src:id:000010,src:000001,+cov")"
jq -e '.trigger_lineage == "direct_symcc" and .symcc_ancestor_count == 1' <<<"$lin_direct" >/dev/null || { echo "FAIL direct: $lin_direct" >&2; exit 1; }

lin_symcc_q="$(bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --trace-lineage "$LIN_RUN" "$LIN_RUN/symcc_sync/queue/id:000010,src:000001")"
jq -e '.trigger_lineage == "direct_symcc" and .symcc_ancestor_count == 1' <<<"$lin_symcc_q" >/dev/null || { echo "FAIL symcc_q: $lin_symcc_q" >&2; exit 1; }

lin_derived="$(bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --trace-lineage "$LIN_RUN" "$LIN_RUN/afl_out/master/queue/id:000009,src:000001+000005,sync:secondary,op:splice")"
jq -e '.trigger_lineage == "symcc_derived" and .symcc_ancestor_count >= 1' <<<"$lin_derived" >/dev/null || { echo "FAIL derived: $lin_derived" >&2; exit 1; }

lin_native="$(bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" --trace-lineage "$LIN_RUN" "$LIN_RUN/afl_out/master/queue/id:000010,src:000001,op:havoc,rep:4")"
jq -e '.trigger_lineage == "afl_native_only" and .symcc_ancestor_count == 0' <<<"$lin_native" >/dev/null || { echo "FAIL native: $lin_native" >&2; exit 1; }

# 7. Exercise raw_dns_wire arm selection and per-binary shared-library paths.
mkdir -p "$TMP_ROOT/lib/afl" "$TMP_ROOT/lib/cmplog" "$TMP_ROOT/lib/symcc" "$TMP_ROOT/lib/release"
cat >"$TMP_ROOT/bin/mock_afl_fuzz" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=("$@")
role=""
out_dir=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-M|-S) role="$2"; shift 2 ;;
		-o) out_dir="$2"; shift 2 ;;
		*) shift ;;
	esac
done
printf 'role=%s ld=%s args=%s\n' "$role" "${LD_LIBRARY_PATH:-}" "${args[*]}" >>"$AFL_TEST_LOG"
mkdir -p "$out_dir/$role"
: >"$out_dir/$role/fuzzer_stats"
if [ "$role" = "master" ] && [ "${MOCK_WAIT_FOR_HELPER:-0}" -eq 1 ]; then
	for ((attempt = 0; attempt < 200; attempt++)); do
		[ -s "$HELPER_TEST_LOG" ] && break
		sleep 0.05
	done
fi
EOF
cat >"$TMP_ROOT/bin/mock_helper" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ld=%s target_ld=%s args=%s\n' "${LD_LIBRARY_PATH:-}" "${SYMCC_TARGET_LD_LIBRARY_PATH:-}" "$*" >>"$HELPER_TEST_LOG"
EOF
chmod +x "$TMP_ROOT/bin/mock_afl_fuzz" "$TMP_ROOT/bin/mock_helper"

jq --arg libroot "$TMP_ROOT/lib" '.defects.cve_demo.is_dns_target = true
  | .defects.cve_demo.input_format = "raw_dns_wire"
  | .defects.cve_demo.oracle_ld_library_paths_rel = ["build"]
  | .defects.cve_demo.binaries = {afl:"/bin/true", cmplog:"/bin/true", symcc:"/bin/true"}
  | .defects.cve_demo.binaries_ld_library_paths_rel = {
      afl:[$libroot + "/afl"], cmplog:[$libroot + "/cmplog"], symcc:[$libroot + "/symcc"]
    }' \
	"$TMP_ROOT/good.lock.json" >"$TMP_ROOT/raw_dns.lock.json"

run_raw_dns() {
	local name="$1" arms_arg="${2:-}" wall_sec="${3:-0}" wait_for_helper="${4:-0}"
	local -a arms_option=()
	[ -z "$arms_arg" ] || arms_option=(--arms "$arms_arg")
	AFL_TEST_LOG="$TMP_ROOT/afl-test.log" HELPER_TEST_LOG="$TMP_ROOT/helper-test.log" \
	AFL_FUZZ_BIN="$TMP_ROOT/bin/mock_afl_fuzz" HELPER_BIN="$TMP_ROOT/bin/mock_helper" \
	RELEASE_DIR="$TMP_ROOT/lib/release" MOCK_WAIT_FOR_HELPER="$wait_for_helper" \
		bash "$ROOT_DIR/scripts/run_cve_ttt_benchmark.sh" \
		--lock-file "$TMP_ROOT/raw_dns.lock.json" --wall-sec "$wall_sec" --repeats 1 \
		--output-dir "$TMP_ROOT/$name" "${arms_option[@]}" >/dev/null
}

run_raw_dns raw_dns_default
[ "$(find "$TMP_ROOT/raw_dns_default/runs/cve_demo" -name ttt_result.json | wc -l)" -eq 4 ]
[ ! -d "$TMP_ROOT/raw_dns_default/runs/cve_demo/afl_dst1_mutator" ]
grep -F "role=master ld=$TMP_ROOT/lib/afl args=" "$TMP_ROOT/afl-test.log" >/dev/null

: >"$TMP_ROOT/afl-test.log"
run_raw_dns raw_dns_cmplog afl_cmplog
grep -F "role=master ld=$TMP_ROOT/lib/cmplog args=" "$TMP_ROOT/afl-test.log" >/dev/null
grep -F "role=master" "$TMP_ROOT/afl-test.log" | grep -F -- "-c 0" >/dev/null

: >"$TMP_ROOT/helper-test.log"
run_raw_dns raw_dns_symcc selective_symcc_afl 5 1
grep -F "ld=$TMP_ROOT/lib/afl target_ld=$TMP_ROOT/lib/symcc:$TMP_ROOT/lib/release" \
	"$TMP_ROOT/helper-test.log" >/dev/null

printf 'PASS: CVE TTT manifest validation, right-censored survival summary, raw_dns_wire arm selection, shared-library isolation, and 3-way lineage attribution verified\n'
