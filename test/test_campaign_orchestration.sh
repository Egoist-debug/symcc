#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
source "$ROOT_DIR/scripts/lib/experiment_cpu_affinity.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

# 1. Verify bash syntax across all scripts
bash -n "$ROOT_DIR"/scripts/*.sh "$ROOT_DIR"/scripts/lib/*.sh

# 2. Verify run_campaigns.sh passes --include-producer-ablation and --include-combined-mutator-arm in dry-run
dry_out="$(bash "$ROOT_DIR/scripts/run_campaigns.sh" \
	--suites rq2,rq3 --duration 10m --repeats 3 --parallel-slots 2 \
	--include-producer-ablation --include-combined-mutator-arm --dry-run)"
grep -Fq -- '--include-producer-ablation' <<<"$dry_out"
grep -Fq -- '--include-combined-mutator-arm' <<<"$dry_out"

# 3. Verify architecture-aware release dir resolution
rel_dir="$(experiment_release_dir "$ROOT_DIR")"
[ -n "$rel_dir" ] || { printf 'ASSERT FAIL: empty release dir\n' >&2; exit 1; }

# 4. Verify run_server_24h_campaigns.sh resolves LOCK_FILE without env export and uses >REPEATS slots concurrently
experiment_load_allowed_cpus "$$"
avail_pairs=$((${#EXPERIMENT_ALLOWED_CPUS[@]} / 2))
if [ "$avail_pairs" -lt 2 ]; then
	printf 'ASSERT FAIL: need at least 2 CPU pairs to verify multi-slot concurrency\n' >&2
	exit 1
fi

MOCK_BIN="$TMP_ROOT/bin"
MOCK_SEEDS="$TMP_ROOT/seeds"
MOCK_OUT="$TMP_ROOT/out"
CONCURRENCY_DIR="$TMP_ROOT/concurrency"
mkdir -p "$MOCK_BIN" "$MOCK_SEEDS" "$MOCK_OUT" "$CONCURRENCY_DIR"
printf 'seed\n' >"$MOCK_SEEDS/s1"
for b in afl cmplog symcc; do
	printf '#!/usr/bin/env bash\nexit 0\n' >"$MOCK_BIN/$b"
	chmod +x "$MOCK_BIN/$b"
done

# Test 4a: verify LOCK_FILE default is defined inside run_server_24h_campaigns.sh (unset env)
(
	unset LOCK_FILE
	grep -q '^LOCK_FILE=' "$ROOT_DIR/scripts/run_server_24h_campaigns.sh"
)

# Build a temporary lockfile and smoke report referencing our mock symcc binary
sym_sha="$(sha256sum "$MOCK_BIN/symcc" | awk '{print $1}')"
LOCK_PATH="$TMP_ROOT/lock.json"
SMOKE_PATH="$TMP_ROOT/smoke.json"
rel_bin="${MOCK_BIN#"$ROOT_DIR"/}"
# Place mock binaries under a temp dir inside repo so $ROOT_DIR/$binary_rel works cleanly
REPO_TMP="$(mktemp -d "$ROOT_DIR/build/campaign-orch-test.XXXXXX")"
trap 'rm -rf "$TMP_ROOT" "$REPO_TMP"' EXIT
cp -r "$MOCK_BIN" "$REPO_TMP/bin"
cp -r "$MOCK_SEEDS" "$REPO_TMP/seeds"
rel_tmp="${REPO_TMP#"$ROOT_DIR"/}"
sym_sha="$(sha256sum "$REPO_TMP/bin/symcc" | awk '{print $1}')"

jq -n \
	--arg seed_dir "$rel_tmp/seeds" \
	--arg afl "$rel_tmp/bin/afl" \
	--arg cmplog "$rel_tmp/bin/cmplog" \
	--arg symcc "$rel_tmp/bin/symcc" \
	'{
		targets: {
			"libpcap": {
				commit_sha: "test-commit",
				seed_dir: $seed_dir,
				selective_config: {symcc_symbolic_ranges:"40:"},
				build_recipes: {
					afl: {binary_relpath:$afl, ld_library_paths_rel:[]},
					cmplog: {binary_relpath:$cmplog, ld_library_paths_rel:[]},
					symcc: {binary_relpath:$symcc, ld_library_paths_rel:[]}
				}
			}
		}
	}' >"$LOCK_PATH"

jq -n --arg sha "$sym_sha" \
	'{all_targets_passed:true, targets:[{target:"libpcap", passed:true, symcc_binary_sha256:$sha, symcc_artifact_sha256:$sha}]}' \
	>"$SMOKE_PATH"

cat >"$TMP_ROOT/mock_third_party.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--output-dir) out="$2"; shift 2 ;;
		*) shift ;;
	esac
done
mkdir -p "$out"
for b in resolverfuzz resolfuzz symqemu; do
	printf '{"status":"unavailable_upstream_artifact","reason":"mock"}\n' >"$out/${b}_status.json"
done
EOF
chmod +x "$TMP_ROOT/mock_third_party.sh"

cat >"$TMP_ROOT/mock_equal_wall.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target=""; arm=""; rep=1; out=""; manifest_only=0; cpu_set=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--target) target="$2"; shift 2 ;;
		--arm) arm="$2"; shift 2 ;;
		--repeat-index) rep="$2"; shift 2 ;;
		--output-dir) out="$2"; shift 2 ;;
		--cpu-set) cpu_set="$2"; shift 2 ;;
		--manifest-only) manifest_only=1; shift ;;
		*) shift ;;
	esac
done
mkdir -p "$out"
fp="fp_${target}_${arm}_r${rep}"
printf '{"fingerprint":"%s","cpu_set":"%s"}\n' "$fp" "$cpu_set" >"$out/run_manifest.json"
if [ "$manifest_only" -eq 1 ]; then
	exit 0
fi
marker="$CONCURRENCY_DIR/active_${arm}_r${rep}"
touch "$marker"
active_now="$(find "$CONCURRENCY_DIR" -maxdepth 1 -name 'active_*' | wc -l)"
printf '%s\t%s\t%s\n' "$active_now" "$arm" "$cpu_set" >>"$CONCURRENCY_DIR/observed.tsv"
sleep 1
rm -f "$marker"
printf '1\n2\n' >"$out/denoised_edges.txt"
jq -n --arg t "$target" --arg a "$arm" --argjson r "$rep" --arg fp "$fp" \
	'{target:$t, arm:$a, repeat_index:$r, status:"ok", random_seed:1438, run_fingerprint:$fp, metrics:{stable_unique_edges:2, exclusive_edges:0, valid_corpus_size:1, corpus_imported:0, execs_done:10, wall_sec:1, total_cpu_sec:1, worker_cpu_sec:1, sampling_cpu_sec:0, evaluation_cpu_sec:0, total_measured_cpu_sec:1, solver_time_sec:0}}' \
	>"$out/run_result.json"
EOF
chmod +x "$TMP_ROOT/mock_equal_wall.sh"

cat >"$TMP_ROOT/mock_dnslabctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$TMP_ROOT/mock_dnslabctl"

# Run with REPEATS=1 and PARALLEL_SLOTS=2 across 4 RQ3 arms -> must observe max_active == 2 (> REPEATS!) and 2 distinct cpu_sets
CONCURRENCY_DIR="$CONCURRENCY_DIR" \
LOCK_FILE="$LOCK_PATH" \
SMOKE_PREGATE_REPORT="$SMOKE_PATH" \
EQUAL_WALL_RUNNER="$TMP_ROOT/mock_equal_wall.sh" \
THIRD_PARTY_RUNNER="$TMP_ROOT/mock_third_party.sh" \
DNSLABCTL_BIN="$TMP_ROOT/mock_dnslabctl" \
bash "$ROOT_DIR/scripts/run_server_24h_campaigns.sh" \
	--suite rq3 \
	--rq3-targets libpcap \
	--wall-sec 1 \
	--repeats 1 \
	--parallel-slots 2 \
	--output-dir "$MOCK_OUT" >/dev/null

max_active="$(awk '{if ($1 > m) m = $1} END {print m+0}' "$CONCURRENCY_DIR/observed.tsv")"
distinct_cpus="$(cut -f3 "$CONCURRENCY_DIR/observed.tsv" | sort -u | wc -l)"
[ "$max_active" -ge 2 ] || {
	printf 'ASSERT FAIL: expected >=2 concurrent slots when REPEATS=1 PARALLEL_SLOTS=2, got %s\n' "$max_active" >&2
	exit 1
}
[ "$distinct_cpus" -ge 2 ] || {
	printf 'ASSERT FAIL: expected >=2 distinct CPU pairs used, got %s\n' "$distinct_cpus" >&2
	exit 1
}

# 5. Verify BIND9 afl_cmplog decouples secondary binary from CMPLOG_BIN
BIND_BIN="$REPO_TMP/bind9/bin/named/.libs"
BIND_CMP="$REPO_TMP/bind9-cmp/bin/named/.libs"
BIND_SYM="$REPO_TMP/bind9-sym/bin/named/.libs"
mkdir -p "$BIND_BIN" "$BIND_CMP" "$BIND_SYM"
for p in "$BIND_BIN/named" "$BIND_CMP/named" "$BIND_SYM/named"; do
	printf '#!/usr/bin/env bash\nexit 0\n' >"$p"
	chmod +x "$p"
done
BIND_LOCK="$TMP_ROOT/bind_lock.json"
jq -n \
	--arg seed_dir "$rel_tmp/seeds" \
	--arg afl "$rel_tmp/bind9/bin/named/.libs/named" \
	--arg cmplog "$rel_tmp/bind9-cmp/bin/named/.libs/named" \
	--arg symcc "$rel_tmp/bind9-sym/bin/named/.libs/named" \
	'{
		targets: {
			"bind9": {
				commit_sha: "test-bind9",
				seed_dir: $seed_dir,
				selective_config: {symcc_selective_mode:"dst1_response_sections"},
				build_recipes: {
					afl: {binary_relpath:$afl, ld_library_paths_rel:[]},
					cmplog: {binary_relpath:$cmplog, ld_library_paths_rel:[]},
					symcc: {binary_relpath:$symcc, ld_library_paths_rel:[]}
				}
			}
		}
	}' >"$BIND_LOCK"

cat >"$TMP_ROOT/mock_afl_fuzz" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""; inst=""; target=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
	case "${args[$i]}" in
		-o) out="${args[$((i+1))]}" ;;
		-M|-S) inst="${args[$((i+1))]}" ;;
		--) target="${args[$((i+1))]}"; break ;;
	esac
done
mkdir -p "$out/$inst/queue"
printf 'seed\n' >"$out/$inst/queue/id:000000"
printf 'execs_done : 10\ncorpus_imported : 0\n' >"$out/$inst/fuzzer_stats"
printf '%s\t%s\n' "$inst" "$target" >>"$AFL_CALL_LOG"
sleep 1
EOF
chmod +x "$TMP_ROOT/mock_afl_fuzz"

cat >"$TMP_ROOT/mock_afl_showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-o) out="$2"; shift 2 ;;
		--) break ;;
		*) shift ;;
	esac
done
printf '1:1\n' >"$out"
EOF
chmod +x "$TMP_ROOT/mock_afl_showmap"

AFL_CALL_LOG="$TMP_ROOT/afl_calls.tsv"
AFL_CALL_LOG="$AFL_CALL_LOG" \
LOCK_FILE="$BIND_LOCK" \
AFL_FUZZ_BIN="$TMP_ROOT/mock_afl_fuzz" \
AFL_SHOWMAP_BIN="$TMP_ROOT/mock_afl_showmap" \
bash "$ROOT_DIR/scripts/run_equal_wall_benchmark.sh" \
	--target bind9 \
	--arm afl_cmplog \
	--wall-sec 1 \
	--repeat-index 1 \
	--output-dir "$TMP_ROOT/bind9_cmplog_run" >/dev/null

master_target="$(awk -F'\t' '$1=="master"{print $2}' "$AFL_CALL_LOG")"
secondary_target="$(awk -F'\t' '$1=="secondary"{print $2}' "$AFL_CALL_LOG")"
[[ "$master_target" == *"bind9-cmp"* ]] || {
	printf 'ASSERT FAIL: BIND9 afl_cmplog master did not use CMPLOG_BIN: %s\n' "$master_target" >&2
	exit 1
}
[[ "$secondary_target" == *"/bind9/bin/"* ]] || {
	printf 'ASSERT FAIL: BIND9 afl_cmplog secondary should use plain AFL_BIN, got: %s\n' "$secondary_target" >&2
	exit 1
}

# 6. Verify --include-combined-mutator-arm runs selective_symcc_afl_mutator and emits its exclusive edge file
RQ2_COMB_OUT="$TMP_ROOT/rq2_combined"
BIND_SMOKE="$TMP_ROOT/bind_smoke.json"
bind_sym_sha="$(sha256sum "$BIND_SYM/named" | awk '{print $1}')"
bind_sym_art="$(source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"; experiment_locked_binary_digest "$BIND_SYM/named" bind9)"
jq -n --arg sha "$bind_sym_sha" --arg art "$bind_sym_art" \
	'{all_targets_passed:true, targets:[{target:"bind9", passed:true, symcc_binary_sha256:$sha, symcc_artifact_sha256:$art}]}' \
	>"$BIND_SMOKE"
cat >"$TMP_ROOT/mock_equal_wall_rq2.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target=""; arm=""; rep=1; out=""; manifest_only=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--target) target="$2"; shift 2 ;;
		--arm) arm="$2"; shift 2 ;;
		--repeat-index) rep="$2"; shift 2 ;;
		--output-dir) out="$2"; shift 2 ;;
		--manifest-only) manifest_only=1; shift ;;
		*) shift ;;
	esac
done
mkdir -p "$out"
fp="fp_${target}_${arm}_r${rep}"
printf '{"fingerprint":"%s"}\n' "$fp" >"$out/run_manifest.json"
[ "$manifest_only" -eq 1 ] && exit 0
case "$arm" in
	selective_symcc_afl) printf '1\n2\n30\n' >"$out/denoised_edges.txt" ;;
	selective_symcc_afl_mutator) printf '1\n2\n40\n41\n' >"$out/denoised_edges.txt" ;;
	*) printf '1\n2\n' >"$out/denoised_edges.txt" ;;
esac
jq -n --arg t "$target" --arg a "$arm" --argjson r "$rep" --arg fp "$fp" \
	'{target:$t, arm:$a, repeat_index:$r, status:"ok", random_seed:1438, run_fingerprint:$fp, metrics:{stable_unique_edges:2, exclusive_edges:0, valid_corpus_size:1, corpus_imported:0, execs_done:10, wall_sec:1, total_cpu_sec:1, worker_cpu_sec:1, sampling_cpu_sec:0, evaluation_cpu_sec:0, total_measured_cpu_sec:1, solver_time_sec:0}}' \
	>"$out/run_result.json"
EOF
chmod +x "$TMP_ROOT/mock_equal_wall_rq2.sh"

LOCK_FILE="$BIND_LOCK" \
SMOKE_PREGATE_REPORT="$BIND_SMOKE" \
EQUAL_WALL_RUNNER="$TMP_ROOT/mock_equal_wall_rq2.sh" \
THIRD_PARTY_RUNNER="$TMP_ROOT/mock_third_party.sh" \
DNSLABCTL_BIN="$TMP_ROOT/mock_dnslabctl" \
bash "$ROOT_DIR/scripts/run_server_24h_campaigns.sh" \
	--suite rq2 \
	--rq2-targets bind9 \
	--wall-sec 1 \
	--repeats 1 \
	--parallel-slots 2 \
	--include-combined-mutator-arm \
	--output-dir "$RQ2_COMB_OUT" >/dev/null

[ -f "$RQ2_COMB_OUT/exclusive/bind9_selective_exclusive_vs_greybox.edges" ] || {
	printf 'ASSERT FAIL: missing selective_exclusive_vs_greybox.edges\n' >&2
	exit 1
}
[ -f "$RQ2_COMB_OUT/exclusive/bind9_selective_mutator_exclusive_vs_greybox.edges" ] || {
	printf 'ASSERT FAIL: missing selective_mutator_exclusive_vs_greybox.edges\n' >&2
	exit 1
}
[ "$(wc -l <"$RQ2_COMB_OUT/exclusive/bind9_selective_mutator_exclusive_vs_greybox.edges")" -eq 2 ] || {
	printf 'ASSERT FAIL: expected 2 exclusive edges for selective_symcc_afl_mutator\n' >&2
	exit 1
}

printf 'PASS: campaign orchestration LOCK_FILE, multi-slot concurrency (%s slots), producer ablation & combined-arm pass-through, and BIND9 secondary decoupling\n' "$max_active"
