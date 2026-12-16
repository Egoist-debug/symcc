#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
BUILD_REL="${BUILD_REL:-$(experiment_release_dir "$ROOT_DIR")}"
SYMCC_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-symcc"
AFL_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl"
NAMED_SYM="$SYMCC_TREE/bin/named/.libs/named"
NAMED_AFL="$AFL_TREE/bin/named/.libs/named"
HELPER_BIN="$BUILD_REL/symcc_fuzzing_helper"
DST1_MUTATOR_LIB="$BUILD_REL/libafl_dst1_mutator.so"
CLANG_BIN="${CLANG_BIN:-/usr/lib/llvm-21/bin/clang}"
CLANGXX_BIN="${CLANGXX_BIN:-/usr/lib/llvm-21/bin/clang++}"
AFL_FUZZ_BIN="${AFL_FUZZ_BIN:-/usr/local/bin/afl-fuzz}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-/usr/local/bin/afl-showmap}"

CLOSURE_PORT_BASE="${CLOSURE_PORT_BASE:-56100}"
CLOSURE_SEED_TIMEOUT_SEC="${CLOSURE_SEED_TIMEOUT_SEC:-45}"
CLOSURE_REPLY_TIMEOUT_MS="${CLOSURE_REPLY_TIMEOUT_MS:-5000}"
CLOSURE_SOLVER_TIMEOUT_MS="${CLOSURE_SOLVER_TIMEOUT_MS:-500}"
CLOSURE_STAGE6_MODE="${CLOSURE_STAGE6_MODE:-dst1_response_sections}"
CLOSURE_STAGE6_WAIT_SEC="${CLOSURE_STAGE6_WAIT_SEC:-120}"
CLOSURE_REPORT_OUT="${CLOSURE_REPORT_OUT:-}"
ONLY_ORACLE_FAIL_CLOSED_TEST=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--test-oracle-fail-closed)
			ONLY_ORACLE_FAIL_CLOSED_TEST=1
			shift
			;;
		*)
			printf 'ERROR: unknown argument: %s\n' "$1" >&2
			exit 2
			;;
	esac
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-bind9-closure.XXXXXX")"
BG_PIDS=()

cleanup() {
	local pid
	for pid in "${BG_PIDS[@]}"; do
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
			sleep 0.2
			kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
		fi
	done
	rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

for req in "$NAMED_SYM" "$NAMED_AFL" "$HELPER_BIN" "$DST1_MUTATOR_LIB" "$CLANG_BIN" "$CLANGXX_BIN" "$AFL_FUZZ_BIN" "$AFL_SHOWMAP_BIN"; do
	[ -x "$req" ] || [ -f "$req" ] || { printf 'ERROR: missing %s\n' "$req" >&2; exit 1; }
done
command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

SYM_LD="$SYMCC_TREE/lib/isc/.libs:$SYMCC_TREE/lib/dns/.libs:$SYMCC_TREE/lib/ns/.libs:$SYMCC_TREE/lib/isccc/.libs:$SYMCC_TREE/lib/isccfg/.libs:$SYMCC_TREE/lib/bind9/.libs:$BUILD_REL"
AFL_LD="$AFL_TREE/lib/isc/.libs:$AFL_TREE/lib/dns/.libs:$AFL_TREE/lib/ns/.libs:$AFL_TREE/lib/isccc/.libs:$AFL_TREE/lib/isccfg/.libs:$AFL_TREE/lib/bind9/.libs:$BUILD_REL"

BUILDER_BIN="$WORKDIR/curated_dst1_corpus_builder"
PROBE_SO="$WORKDIR/libbind9_rdata_shadow_probe.so"

"$CLANGXX_BIN" -std=c++17 -O2 -Wall -Wextra \
	-I"$ROOT_DIR/gen_input/include" \
	"$ROOT_DIR/test/curated_dst1_corpus_builder.cpp" \
	"$ROOT_DIR/gen_input/src/DST1Mutator.cpp" \
	"$ROOT_DIR/gen_input/src/BinaryFormat.cpp" \
	"$ROOT_DIR/gen_input/src/FormatAwareGenerator.cpp" \
	"$ROOT_DIR/gen_input/src/SymCCRunner.cpp" \
	-o "$BUILDER_BIN"

"$CLANG_BIN" -shared -fPIC -O2 -Wall -Wextra -Werror \
	-I"$SYMCC_TREE" -I"$SYMCC_TREE/include" \
	-I"$SYMCC_TREE/lib/isc/include" -I"$SYMCC_TREE/lib/dns/include" \
	-include "$SYMCC_TREE/config.h" \
	"$ROOT_DIR/test/bind9_rdata_shadow_probe.c" \
	-o "$PROBE_SO" -ldl

SEEDS_DIR="$WORKDIR/seeds"
SEED_LIST_TSV="$WORKDIR/seeds.tsv"
"$BUILDER_BIN" --generate "$SEEDS_DIR" >"$SEED_LIST_TSV"

SEED_COUNT="$(wc -l < "$SEED_LIST_TSV")"
if [ "$SEED_COUNT" -lt 5 ]; then
	printf 'ERROR: expected >= 5 curated seeds, got %s\n' "$SEED_COUNT" >&2
	exit 1
fi

extract_oracle_json() {
	local err_file="$1"
	if [ ! -f "$err_file" ]; then
		printf 'ERROR: missing Oracle stderr log %s\n' "$err_file" >&2
		return 1
	fi
	local stats_tsv
	if ! stats_tsv="$(awk '
		index($0, "[resolver-afl-symcc] Statistics:") > 0 {
			in_block = 1
			has_block = 1
			for (k in vals) delete vals[k]
			next
		}
		in_block {
			line = $0
			if (line ~ /^[[:space:]]+[A-Za-z0-9_ ]+:[[:space:]]+[0-9]+[[:space:]]*$/) {
				sub(/^[[:space:]]+/, "", line)
				sub(/[[:space:]]+$/, "", line)
				sep = index(line, ":")
				key = substr(line, 1, sep - 1)
				val = substr(line, sep + 1)
				sub(/^[[:space:]]+/, "", val)
				vals[key] = val
			} else if (line !~ /^[[:space:]]*$/) {
				in_block = 0
			}
		}
		END {
			if (!has_block) {
				exit 2
			}
			n = split("Requests sent|Replies received|Reply timeouts|Send failures|Transcript cases|Transcript parse errors|Oracle parse_ok|Oracle resolver_fetch_started|Oracle response_accepted|Oracle second_query_hit|Oracle cache_entry_created|Oracle timeout|Received|Replied|Parse errors", keys, "|")
			for (i = 1; i <= n; i++) {
				k = keys[i]
				if (!(k in vals) || vals[k] !~ /^[0-9]+$/) {
					exit 3
				}
			}
			if ((vals["Requests sent"] + vals["Transcript cases"] + vals["Transcript parse errors"]) < 1) {
				exit 4
			}
			printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				vals["Oracle parse_ok"],
				vals["Oracle resolver_fetch_started"],
				vals["Oracle response_accepted"],
				vals["Oracle second_query_hit"],
				vals["Oracle cache_entry_created"],
				vals["Oracle timeout"],
				vals["Replied"]
		}
	' "$err_file")"; then
		printf 'ERROR: missing or incomplete [resolver-afl-symcc] Oracle statistics in %s\n' "$err_file" >&2
		return 1
	fi
	local parse_ok fetch_started resp_acc second_hit cache_created timeouts replied
	IFS=$'\t' read -r parse_ok fetch_started resp_acc second_hit cache_created timeouts replied <<<"$stats_tsv"
	jq -cn \
		--argjson parse_ok "$parse_ok" \
		--argjson fetch_started "$fetch_started" \
		--argjson response_accepted "$resp_acc" \
		--argjson second_query_hit "$second_hit" \
		--argjson cache_entry_created "$cache_created" \
		--argjson timeout "$timeouts" \
		--argjson replied "$replied" \
		'{
			parse_ok: $parse_ok,
			resolver_fetch_started: $fetch_started,
			response_accepted: $response_accepted,
			second_query_hit: $second_query_hit,
			cache_entry_created: $cache_entry_created,
			timeout: $timeout,
			replied: $replied
		}'
}

render_named_conf() {
	local state_dir="$1"
	local listen_port="$2"
	local forward_port="$3"
	local dest="$4"
	mkdir -p "$state_dir"
	sed "s|__RUNTIME_STATE_DIR__|$state_dir|g; s|__LISTEN_PORT__|$listen_port|g; s|__FORWARD_PORT__|$forward_port|g; s|55301|$listen_port|g; s|55300|$forward_port|g" \
		"$ROOT_DIR/named_experiment/runtime/named.conf" >"$dest"
}

now_ms() {
	awk '{printf "%.0f\n", $1 * 1000}' /proc/uptime
}

PORT_CURSOR="$CLOSURE_PORT_BASE"
alloc_port_pair() {
	if [ "$PORT_CURSOR" -ge 65000 ]; then
		PORT_CURSOR="$CLOSURE_PORT_BASE"
	fi
	local _alloc_pm="$PORT_CURSOR"
	local _alloc_pt=$((PORT_CURSOR + 1))
	PORT_CURSOR=$((PORT_CURSOR + 2))
	printf -v "$1" '%s' "$_alloc_pm"
	printf -v "$2" '%s' "$_alloc_pt"
}

# Identical afl-showmap -e -C -q -i execution mode for baseline AND candidates.
run_showmap_corpus_once() {
	local corpus_dir="$1"
	local work_dir="$2"
	local out_edges="$3"
	mkdir -p "$work_dir"
	local pm pt
	alloc_port_pair pm pt
	render_named_conf "$work_dir/run" "$pt" "$pm" "$work_dir/named.conf"
	local rc=0
	env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$pt" \
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=2000 \
		timeout -k 3 45 "$AFL_SHOWMAP_BIN" -e -C -q -m none -t 5000 \
		-i "$corpus_dir" -o "$work_dir/showmap.txt" -- \
		"$NAMED_AFL" -n 1 -g -c "$work_dir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$pm" \
		>"$work_dir/out" 2>"$work_dir/err" || rc=$?
	if [ "$rc" -ne 0 ] || [ ! -s "$work_dir/showmap.txt" ]; then
		printf 'ERROR: afl-showmap replay failed (rc=%d, corpus=%s, listen=127.0.0.1:%s, mutator=127.0.0.1:%s)\n' \
			"$rc" "$corpus_dir" "$pt" "$pm" >&2
		tail -n 20 "$work_dir/err" >&2 || true
		return 1
	fi
	cut -d: -f1 "$work_dir/showmap.txt" | sort -u >"$out_edges"
}

# Baseline union across 5 repeated -e -C -i runs of 4x identical seed copies
# eliminates persistent-loop iteration skew and low-probability thread/timer noise.
measure_baseline_union_edges() {
	local seed_file="$1"
	local base_work="$2"
	local out_union="$3"
	mkdir -p "$base_work/seed_corpus"
	cp "$seed_file" "$base_work/seed_corpus/copy_01.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_02.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_03.dst1"
	cp "$seed_file" "$base_work/seed_corpus/copy_04.dst1"
	run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep1" "$base_work/edges_1.sorted"
	run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep2" "$base_work/edges_2.sorted"
	run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep3" "$base_work/edges_3.sorted"
	run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep4" "$base_work/edges_4.sorted"
	run_showmap_corpus_once "$base_work/seed_corpus" "$base_work/rep5" "$base_work/edges_5.sorted"
	sort -u \
		"$base_work/edges_1.sorted" \
		"$base_work/edges_2.sorted" \
		"$base_work/edges_3.sorted" \
		"$base_work/edges_4.sorted" \
		"$base_work/edges_5.sorted" >"$out_union"
}

# Candidate stable edges = intersection of 3 repeated -e -C -i runs, ensuring
# transient replay noise cannot masquerade as new coverage.
measure_candidate_stable_edges() {
	local cand_dir="$1"
	local cand_work="$2"
	local out_inter="$3"
	run_showmap_corpus_once "$cand_dir" "$cand_work/rep1" "$cand_work/edges_1.sorted"
	run_showmap_corpus_once "$cand_dir" "$cand_work/rep2" "$cand_work/edges_2.sorted"
	run_showmap_corpus_once "$cand_dir" "$cand_work/rep3" "$cand_work/edges_3.sorted"
	comm -12 "$cand_work/edges_1.sorted" "$cand_work/edges_2.sorted" >"$cand_work/inter_12.sorted"
	comm -12 "$cand_work/inter_12.sorted" "$cand_work/edges_3.sorted" >"$out_inter"
}

run_single_oracle() {
	local input_file="$1"
	local work_dir="$2"
	local pm="${3:-}"
	local pt="${4:-}"
	rm -rf "$work_dir"
	mkdir -p "$work_dir"
	if [ -z "$pm" ] || [ -z "$pt" ]; then
		alloc_port_pair pm pt
	fi
	render_named_conf "$work_dir/run" "$pt" "$pm" "$work_dir/named.conf"
	local rc=0
	env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
		NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$pt" \
		NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=1000 \
		NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS=1 \
		timeout -k 3 10 "$NAMED_AFL" -n 1 -g -c "$work_dir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$pm" \
		<"$input_file" >"$work_dir/out" 2>"$work_dir/err" || rc=$?
	if [ "$rc" -ne 0 ]; then
		printf 'ERROR: Oracle replay failed (rc=%d, input=%s, listen=127.0.0.1:%s, mutator=127.0.0.1:%s)\n' \
			"$rc" "$input_file" "$pt" "$pm" >&2
		tail -n 20 "$work_dir/err" >&2 || true
		return "$rc"
	fi
	extract_oracle_json "$work_dir/err"
}

verify_oracle_fail_closed() {
	local sample_seed
	sample_seed="$(awk -F'\t' 'NR==1{print $2}' "$SEED_LIST_TSV")"
	local neg_dir="$WORKDIR/oracle_fail_closed_check"
	mkdir -p "$neg_dir"

	# 1. Missing/empty/incomplete/zero-case Oracle stderr must fail closed.
	: >"$neg_dir/empty.err"
	if out="$(extract_oracle_json "$neg_dir/empty.err" 2>/dev/null)" || [ -n "$out" ]; then
		printf 'ASSERT FAIL: extract_oracle_json accepted empty stderr (out=%s)\n' "$out" >&2
		return 1
	fi

	cat >"$neg_dir/incomplete.err" <<'EOF'
[resolver-afl-symcc] Statistics:
  Requests sent: 1
  Oracle parse_ok: 1
EOF
	if out="$(extract_oracle_json "$neg_dir/incomplete.err" 2>/dev/null)" || [ -n "$out" ]; then
		printf 'ASSERT FAIL: extract_oracle_json accepted incomplete stats (out=%s)\n' "$out" >&2
		return 1
	fi

	cat >"$neg_dir/zero_cases.err" <<'EOF'
[resolver-afl-symcc] Statistics:
  Requests sent: 0
  Replies received: 0
  Reply timeouts: 0
  Send failures: 0
  Transcript cases: 0
  Transcript parse errors: 0
  Oracle parse_ok: 0
  Oracle resolver_fetch_started: 0
  Oracle response_accepted: 0
  Oracle second_query_hit: 0
  Oracle cache_entry_created: 0
  Oracle timeout: 0
  Received: 0
  Replied: 0
  Parse errors: 0
EOF
	if out="$(extract_oracle_json "$neg_dir/zero_cases.err" 2>/dev/null)" || [ -n "$out" ]; then
		printf 'ASSERT FAIL: extract_oracle_json accepted zero-executed-case stats (out=%s)\n' "$out" >&2
		return 1
	fi

	# 2. Occupying the listen port triggers BIND9 startup failure; run_single_oracle
	# must exit non-zero with empty stdout instead of emitting all-zero JSON.
	cat >"$neg_dir/port_holder.c" <<'EOF'
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; }

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	int port = atoi(argv[1]);
	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int su = socket(AF_INET, SOCK_DGRAM, 0);
	int st = socket(AF_INET, SOCK_STREAM, 0);
	if (su < 0 || st < 0) return 3;
	if (bind(su, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 4;
	if (bind(st, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 5;
	if (listen(st, 1) != 0) return 6;
	puts("BOUND");
	fflush(stdout);
	while (!g_stop) {
		pause();
	}
	close(su);
	close(st);
	return 0;
}
EOF
	"$CLANG_BIN" -O2 -Wall -Wextra "$neg_dir/port_holder.c" -o "$neg_dir/port_holder"

	local busy_pm busy_pt
	alloc_port_pair busy_pm busy_pt
	"$neg_dir/port_holder" "$busy_pt" >"$neg_dir/holder.out" 2>"$neg_dir/holder.err" &
	local holder_pid=$!
	BG_PIDS+=("$holder_pid")

	local bound_ok=0
	for _ in $(seq 1 40); do
		if grep -qx 'BOUND' "$neg_dir/holder.out" 2>/dev/null; then
			bound_ok=1
			break
		fi
		sleep 0.05
	done
	if [ "$bound_ok" -ne 1 ]; then
		kill -TERM "$holder_pid" 2>/dev/null || true
		wait "$holder_pid" 2>/dev/null || true
		printf 'ERROR: port_holder failed to bind 127.0.0.1:%s\n' "$busy_pt" >&2
		return 1
	fi

	local busy_out=""
	local busy_rc=0
	busy_out="$(run_single_oracle "$sample_seed" "$neg_dir/busy_run" "$busy_pm" "$busy_pt" 2>"$neg_dir/busy_run.log")" || busy_rc=$?
	kill -TERM "$holder_pid" 2>/dev/null || true
	wait "$holder_pid" 2>/dev/null || true

	if [ "$busy_rc" -eq 0 ] || [ -n "$busy_out" ]; then
		printf 'ASSERT FAIL: occupied listen port did not fail closed (rc=%d, out=%s)\n' "$busy_rc" "$busy_out" >&2
		cat "$neg_dir/busy_run.log" >&2 || true
		return 1
	fi

	# 3. Normal valid replay on free ports must succeed with non-empty JSON.
	local ok_pm ok_pt ok_out=""
	alloc_port_pair ok_pm ok_pt
	if ! ok_out="$(run_single_oracle "$sample_seed" "$neg_dir/ok_run" "$ok_pm" "$ok_pt")" || [ -z "$ok_out" ]; then
		printf 'ASSERT FAIL: valid Oracle replay failed during self-check\n' >&2
		return 1
	fi
	jq -e '.parse_ok >= 1' <<<"$ok_out" >/dev/null || {
		printf 'ASSERT FAIL: unexpected valid Oracle JSON: %s\n' "$ok_out" >&2
		return 1
	}
	printf '[PASS] Oracle fail-closed guard verified (rejects startup failure & incomplete stats)\n'
}

verify_oracle_fail_closed
if [ "$ONLY_ORACLE_FAIL_CLOSED_TEST" -eq 1 ]; then
	exit 0
fi

RESULTS_JSON="$WORKDIR/closure_runs.json"
printf '[]\n' >"$RESULTS_JSON"
NEG_CTRL_MAX_NOISE=0

declare -A CLASS_SEED_PATH
declare -A CLASS_SEED_SHA
declare -A CLASS_BASE_EDGES_FILE
declare -A CLASS_BASE_ORACLE_JSON
declare -A CLASS_RDATA_REACHED

while IFS=$'\t' read -r seed_class seed_path seed_bytes; do
	seed_base="$(basename "$seed_path" .dst1)"
	seed_sha="$(sha256sum "$seed_path" | awk '{print $1}')"
	base_dir="$WORKDIR/base/$seed_base"

	# Matched-mode 3-run union baseline + unchanged-seed negative control
	measure_baseline_union_edges "$seed_path" "$base_dir" "$base_dir/edges_union.sorted"
	base_edge_count="$(wc -l <"$base_dir/edges_union.sorted")"

	mkdir -p "$base_dir/neg_ctrl_corpus"
	cp "$seed_path" "$base_dir/neg_ctrl_corpus/copy_01.dst1"
	cp "$seed_path" "$base_dir/neg_ctrl_corpus/copy_02.dst1"
	cp "$seed_path" "$base_dir/neg_ctrl_corpus/copy_03.dst1"
	cp "$seed_path" "$base_dir/neg_ctrl_corpus/copy_04.dst1"
	measure_candidate_stable_edges "$base_dir/neg_ctrl_corpus" "$base_dir/neg_ctrl_eval" "$base_dir/neg_ctrl_inter.sorted"
	neg_ctrl_noise="$(comm -13 "$base_dir/edges_union.sorted" "$base_dir/neg_ctrl_inter.sorted" | wc -l)"
	if [ "$neg_ctrl_noise" -gt "$NEG_CTRL_MAX_NOISE" ]; then
		NEG_CTRL_MAX_NOISE="$neg_ctrl_noise"
	fi
	if [ "$neg_ctrl_noise" -ne 0 ]; then
		printf 'ASSERT FAIL: unchanged-seed negative control for %s reported %d false-positive edges!\n' \
			"$seed_class" "$neg_ctrl_noise" >&2
		exit 1
	fi

	alloc_port_pair base_or_pm base_or_pt
	if ! base_oracle_json="$(run_single_oracle "$seed_path" "$base_dir/oracle" "$base_or_pm" "$base_or_pt")"; then
		printf 'ERROR: baseline Oracle replay failed for %s (%s)\n' "$seed_class" "$seed_path" >&2
		exit 1
	fi

	CLASS_SEED_PATH["$seed_class"]="$seed_path"
	CLASS_SEED_SHA["$seed_class"]="$seed_sha"
	CLASS_BASE_EDGES_FILE["$seed_class"]="$base_dir/edges_union.sorted"
	CLASS_BASE_ORACLE_JSON["$seed_class"]="$base_oracle_json"
	CLASS_RDATA_REACHED["$seed_class"]=0

	for sel_mode in dst1_response_rdata dst1_response_sections; do
		run_dir="$WORKDIR/runs/${seed_base}_${sel_mode}"
		mkdir -p "$run_dir/symout" "$run_dir/valid"
		alloc_port_pair sym_pm sym_pt
		render_named_conf "$run_dir/run" "$sym_pt" "$sym_pm" "$run_dir/named.conf"

		t0_ms="$(now_ms)"
		sym_rc=0
		env -u NAMED_RESOLVER_AFL_SYMCC_MARK_SYMBOLIC \
			LD_LIBRARY_PATH="$SYM_LD" \
			LD_PRELOAD="$PROBE_SO" \
			NAMED_RESOLVER_AFL_SYMCC_SHADOW_PROBE=1 \
			SYMCC_ENABLE_LINEARIZATION=1 \
			SYMCC_SOLVER_TIMEOUT_MS="$CLOSURE_SOLVER_TIMEOUT_MS" \
			SYMCC_OUTPUT_DIR="$run_dir/symout" \
			SYMCC_SELECTIVE_MODE="$sel_mode" \
			SYMCC_SELECTIVE_STATS_FILE="$run_dir/stats.json" \
			NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$sym_pt" \
			NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS="$CLOSURE_REPLY_TIMEOUT_MS" \
			timeout -k 5 "$CLOSURE_SEED_TIMEOUT_SEC" \
			"$NAMED_SYM" -n 1 -g -c "$run_dir/named.conf" -A "resolver-afl-symcc:127.0.0.1:$sym_pm" \
			<"$seed_path" >"$run_dir/out" 2>"$run_dir/err" || sym_rc=$?
		t1_ms="$(now_ms)"
		wall_ms=$((t1_ms - t0_ms))

		hop1_sym="$(grep -m1 "hop=orchestrator_read " "$run_dir/err" | grep -oE 'sym_bytes=[0-9]+' | cut -d= -f2 || echo 0)"
		hop2_sym="$(grep -m1 "hop=mutator_response " "$run_dir/err" | grep -oE 'sym_bytes=[0-9]+' | cut -d= -f2 || echo 0)"
		hop3_sym="$(grep -m1 "hop=dispatch_udpresphook " "$run_dir/err" | grep -oE 'sym_bytes=[0-9]+' | cut -d= -f2 || echo 0)"
		hop4_hits="$(grep -c "hop=dns_rdata_fromwire .*src_sym=[1-9]" "$run_dir/err" || true)"
		hop4_out_hits="$(grep -c "hop=dns_rdata_fromwire .*out_sym=[1-9]" "$run_dir/err" || true)"
		db_hits="$(grep -c "hop=dns_db_addrdataset " "$run_dir/err" || true)"

		if [ "${hop4_hits:-0}" -gt 0 ]; then
			CLASS_RDATA_REACHED["$seed_class"]=1
		fi

		if [ -s "$run_dir/stats.json" ]; then
			sym_bytes="$(jq -r '.symbolic_bytes // 0' "$run_dir/stats.json")"
			constraints="$(jq -r '.constraints // 0' "$run_dir/stats.json")"
			solver_us="$(jq -r '.solver_time_us // 0' "$run_dir/stats.json")"
		else
			sym_bytes=0
			constraints=0
			solver_us=0
		fi

		generated_cnt=0
		valid_cnt=0
		kept_for_replay=0
		while IFS= read -r cand; do
			[ -f "$cand" ] || continue
			generated_cnt=$((generated_cnt + 1))
			if "$BUILDER_BIN" --validate "$cand" >/dev/null 2>&1; then
				csha="$(sha256sum "$cand" | awk '{print $1}')"
				[ "$csha" != "$seed_sha" ] || continue
				valid_cnt=$((valid_cnt + 1))
				if [ "$kept_for_replay" -lt 25 ]; then
					kept_for_replay=$((kept_for_replay + 1))
					cp "$cand" "$run_dir/valid/cand_$(printf '%04d' "$kept_for_replay").dst1"
				fi
			fi
		done < <(find "$run_dir/symout" -maxdepth 1 -type f ! -name '*.tmp.*' | sort)

		new_edges=0
		oracle_delta=0
		sample_cand_sha=""
		if [ "$kept_for_replay" -gt 0 ]; then
			measure_candidate_stable_edges "$run_dir/valid" "$run_dir/cand_eval" "$run_dir/cand_inter.sorted"
			new_edges="$(comm -13 "$base_dir/edges_union.sorted" "$run_dir/cand_inter.sorted" | wc -l)"

			check_idx=0
			for vc in "$run_dir/valid"/*.dst1; do
				[ -f "$vc" ] || continue
				check_idx=$((check_idx + 1))
				[ "$check_idx" -le 3 ] || break
				alloc_port_pair cand_or_pm cand_or_pt
				if ! cand_oracle="$(run_single_oracle "$vc" "$run_dir/orun" "$cand_or_pm" "$cand_or_pt")"; then
					printf 'ERROR: candidate Oracle replay failed for %s (%s)\n' "$seed_class" "$vc" >&2
					exit 1
				fi
				if [ "$cand_oracle" != "$base_oracle_json" ]; then
					oracle_delta=1
					sample_cand_sha="$(sha256sum "$vc" | awk '{print $1}')"
					break
				fi
			done
			if [ -z "$sample_cand_sha" ]; then
				first_vc="$(find "$run_dir/valid" -maxdepth 1 -type f | sort | head -n 1)"
				sample_cand_sha="$(sha256sum "$first_vc" | awk '{print $1}')"
			fi
		fi

		jq --arg seed_class "$seed_class" \
			--arg mode "$sel_mode" \
			--arg seed_sha "$seed_sha" \
			--arg cand_sha "$sample_cand_sha" \
			--argjson seed_bytes "$seed_bytes" \
			--argjson base_edges "$base_edge_count" \
			--argjson neg_ctrl_noise "$neg_ctrl_noise" \
			--argjson rc "$sym_rc" \
			--argjson wall_ms "$wall_ms" \
			--argjson hop1_sym "${hop1_sym:-0}" \
			--argjson hop2_sym "${hop2_sym:-0}" \
			--argjson hop3_sym "${hop3_sym:-0}" \
			--argjson hop4_hits "${hop4_hits:-0}" \
			--argjson hop4_out_hits "${hop4_out_hits:-0}" \
			--argjson db_hits "${db_hits:-0}" \
			--argjson sym_bytes "${sym_bytes:-0}" \
			--argjson constraints "${constraints:-0}" \
			--argjson solver_us "${solver_us:-0}" \
			--argjson generated "$generated_cnt" \
			--argjson poison_valid "$valid_cnt" \
			--argjson new_edges "$new_edges" \
			--argjson oracle_delta "$oracle_delta" \
			'. += [{
				seed_class: $seed_class,
				mode: $mode,
				seed_sha256: $seed_sha,
				seed_bytes: $seed_bytes,
				baseline_union_edges: $base_edges,
				unchanged_seed_noise_edges: $neg_ctrl_noise,
				exit_code: $rc,
				wall_ms: $wall_ms,
				symbolic_bytes: $sym_bytes,
				constraints: $constraints,
				solver_time_us: $solver_us,
				hop1_orchestrator_sym: $hop1_sym,
				hop2_mutator_sym: $hop2_sym,
				hop3_dispatch_sym: $hop3_sym,
				hop4_rdata_fromwire_sym_hits: $hop4_hits,
				hop4_rdata_out_sym_hits: $hop4_out_hits,
				hop5_db_addrdataset_hits: $db_hits,
				generated_count: $generated,
				poison_eligible_count: $poison_valid,
				stable_new_concrete_edges: $new_edges,
				oracle_state_delta: ($oracle_delta == 1),
				sample_valid_candidate_sha256: $cand_sha
			}]' "$RESULTS_JSON" >"$RESULTS_JSON.tmp" && mv "$RESULTS_JSON.tmp" "$RESULTS_JSON"

		printf '[CLOSURE] %-30s | %-22s | rc=%3d | wall=%5dms | hop4=%2d | cand=%3d | valid=%3d | +stable_edges=%3d | neg_noise=%d | oracle_delta=%d\n' \
			"$seed_class" "$sel_mode" "$sym_rc" "$wall_ms" "${hop4_hits:-0}" "$generated_cnt" "$valid_cnt" "$new_edges" "$neg_ctrl_noise" "$oracle_delta"
	done
done <"$SEED_LIST_TSV"

# ============================================================================
# Stage 6: Live symcc_fuzzing_helper (--require-poison-eligible) across >= 2
# distinct seed classes, tracking exact src_id -> seed_class lineage.
# ============================================================================
STAGE6_DIR="$WORKDIR/stage6"
STAGE6_EXP_NAME="exp"
STAGE6_AFL_OUT="$STAGE6_DIR/$STAGE6_EXP_NAME"
STAGE6_IN="$STAGE6_DIR/in"
mkdir -p "$STAGE6_IN" "$STAGE6_AFL_OUT"
cp "$SEEDS_DIR"/*.dst1 "$STAGE6_IN/"

alloc_port_pair s6_afl_pm s6_afl_pt
render_named_conf "$STAGE6_DIR/afl_run" "$s6_afl_pt" "$s6_afl_pm" "$STAGE6_DIR/named_afl.conf"
alloc_port_pair s6_sym_pm s6_sym_pt
render_named_conf "$STAGE6_DIR/sym_run" "$s6_sym_pt" "$s6_sym_pm" "$STAGE6_DIR/named_sym.conf"

env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
	AFL_NO_UI=1 AFL_IMPORT_FIRST=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_OLD_CHILD_SYNC=1 \
	AFL_CUSTOM_MUTATOR_LIBRARY="$DST1_MUTATOR_LIB" AFL_CUSTOM_MUTATOR_ONLY=1 \
	NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$s6_afl_pt" \
	NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=200 \
	NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS=100000 \
	setsid "$AFL_FUZZ_BIN" -M master -s 11 -i "$STAGE6_IN" -o "$STAGE6_AFL_OUT" -m none -t 7000 -- \
	"$NAMED_AFL" -n 1 -g -c "$STAGE6_DIR/named_afl.conf" -A "resolver-afl-symcc:127.0.0.1:$s6_afl_pm" \
	>"$STAGE6_DIR/afl.log" 2>&1 &
S6_AFL_PID=$!
BG_PIDS+=("$S6_AFL_PID")

for _ in $(seq 1 40); do
	[ -s "$STAGE6_AFL_OUT/master/fuzzer_stats" ] && grep -q 'command_line' "$STAGE6_AFL_OUT/master/fuzzer_stats" && break
	sleep 0.5
done
[ -s "$STAGE6_AFL_OUT/master/fuzzer_stats" ] || { printf 'ERROR: Stage 6 afl master failed to init\n' >&2; cat "$STAGE6_DIR/afl.log" >&2; exit 1; }

kill -TERM -- "-$S6_AFL_PID" 2>/dev/null || kill -TERM "$S6_AFL_PID" 2>/dev/null || true
wait "$S6_AFL_PID" 2>/dev/null || true

# Map every initial master queue item id:XXXXXX -> exact seed_class (by filename / SHA-256).
declare -A QUEUE_ID_TO_CLASS
declare -A QUEUE_ID_TO_PARENT_ID
while IFS= read -r qf; do
	[ -f "$qf" ] || continue
	qbase="$(basename "$qf")"
	qid="$(printf '%s' "$qbase" | sed -n 's/^id:\([0-9]*\).*/\1/p')"
	[ -n "$qid" ] || continue
	if printf '%s' "$qbase" | grep -q ',orig:'; then
		orig_name="$(printf '%s' "$qbase" | sed -n 's/.*orig:\([^,]*\).*/\1/p')"
		while IFS=$'\t' read -r sc sp _; do
			if [ "$(basename "$sp")" = "$orig_name" ]; then
				QUEUE_ID_TO_CLASS["$qid"]="$sc"
				break
			fi
		done <"$SEED_LIST_TSV"
	elif printf '%s' "$qbase" | grep -q ',src:'; then
		parent_id="$(printf '%s' "$qbase" | sed -n 's/.*,src:\([0-9]*\).*/\1/p')"
		[ -n "$parent_id" ] && QUEUE_ID_TO_PARENT_ID["$qid"]="$parent_id"
	fi
done < <(find "$STAGE6_AFL_OUT/master/queue" -maxdepth 1 -type f -name 'id:*' | sort)

resolve_queue_id_to_class() {
	local cur="$1"
	local hops=0
	while [ -n "$cur" ] && [ "$hops" -lt 20 ]; do
		if [ -n "${QUEUE_ID_TO_CLASS[$cur]:-}" ]; then
			printf '%s\n' "${QUEUE_ID_TO_CLASS[$cur]}"
			return 0
		fi
		cur="${QUEUE_ID_TO_PARENT_ID[$cur]:-}"
		hops=$((hops + 1))
	done
	return 1
}

# Remove any mutated non-orig files from Stage 6 init queue so helper solves
# directly over the 5 exact curated orig seeds with clean 1-to-1 class lineage.
find "$STAGE6_AFL_OUT/master/queue" -maxdepth 1 -type f -name 'id:*' ! -name '*,orig:*' -delete

HELPER_TARGET_CSV="$NAMED_AFL,-n,1,-g,-c,$STAGE6_DIR/named_sym.conf,-A,resolver-afl-symcc:127.0.0.1:$s6_sym_pm"
env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
	SYMCC_TARGET_LD_LIBRARY_PATH="$SYM_LD" \
	SYMCC_ENABLE_LINEARIZATION=1 \
	SYMCC_SOLVER_TIMEOUT_MS="$CLOSURE_SOLVER_TIMEOUT_MS" \
	SYMCC_SELECTIVE_MODE="$CLOSURE_STAGE6_MODE" \
	NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$s6_sym_pt" \
	NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=1500 \
	setsid "$HELPER_BIN" \
	-o "$STAGE6_DIR" -n "$STAGE6_EXP_NAME" -a master -v --require-poison-eligible \
	-t "$HELPER_TARGET_CSV" -- \
	"$NAMED_SYM" -n 1 -g -c "$STAGE6_DIR/named_sym.conf" -A "resolver-afl-symcc:127.0.0.1:$s6_sym_pm" \
	>"$STAGE6_DIR/helper.log" 2>&1 &
S6_HLP_PID=$!
BG_PIDS+=("$S6_HLP_PID")

HELPER_SYMC_Q="$STAGE6_AFL_OUT/${STAGE6_EXP_NAME}_symcc/queue"
S6_DEADLINE_MS=$(( $(now_ms) + CLOSURE_STAGE6_WAIT_SEC * 1000 ))
while [ "$(now_ms)" -lt "$S6_DEADLINE_MS" ]; do
	if [ -d "$HELPER_SYMC_Q" ]; then
		distinct_s6_classes="$(
			find "$HELPER_SYMC_Q" -maxdepth 1 -type f ! -name '.*' | while IFS= read -r hf; do
				src_id="$(basename "$hf" | sed -n 's/.*,src:\([0-9]*\).*/\1/p')"
				if [ -n "$src_id" ]; then
					resolve_queue_id_to_class "$src_id" || true
				fi
			done | sort -u | wc -l
		)"
		if [ "${distinct_s6_classes:-0}" -ge 3 ]; then
			sleep 2
			break
		fi
	fi
	sleep 1
done

kill -TERM -- "-$S6_HLP_PID" 2>/dev/null || kill -TERM "$S6_HLP_PID" 2>/dev/null || true
wait "$S6_HLP_PID" 2>/dev/null || true

HELPER_QUEUE_FILES=()
declare -A HELPER_SHA_TO_FILE
declare -A HELPER_SHA_TO_CLASS
if [ -d "$HELPER_SYMC_Q" ]; then
	while IFS= read -r hf; do
		HELPER_QUEUE_FILES+=("$hf")
		"$BUILDER_BIN" --validate "$hf" >/dev/null || {
			printf 'ERROR: Stage 6 helper output failed strict validatePoisonEligible: %s\n' "$hf" >&2
			exit 1
		}
		hsha="$(sha256sum "$hf" | awk '{print $1}')"
		hsrc="$(basename "$hf" | sed -n 's/.*,src:\([0-9]*\).*/\1/p')"
		hclass="$(resolve_queue_id_to_class "$hsrc" || echo "")"
		HELPER_SHA_TO_FILE["$hsha"]="$(basename "$hf")"
		HELPER_SHA_TO_CLASS["$hsha"]="$hclass"
	done < <(find "$HELPER_SYMC_Q" -maxdepth 1 -type f ! -name '.*' | sort)
fi
HELPER_COPIED_COUNT="${#HELPER_QUEUE_FILES[@]}"
HELPER_DISTINCT_CLASSES="$(printf '%s\n' "${HELPER_SHA_TO_CLASS[@]}" | grep -v '^$' | sort -u | wc -l || echo 0)"
printf '[STAGE 6] symcc_fuzzing_helper (%s) exp_symcc/queue files=%d distinct_classes=%d\n' \
	"$CLOSURE_STAGE6_MODE" "$HELPER_COPIED_COUNT" "$HELPER_DISTINCT_CLASSES"
if [ "$HELPER_COPIED_COUNT" -lt 2 ] || [ "$HELPER_DISTINCT_CLASSES" -lt 2 ]; then
	printf 'ERROR: Stage 6 helper produced insufficient multi-class candidates (files=%d, distinct_classes=%d)\n' \
		"$HELPER_COPIED_COUNT" "$HELPER_DISTINCT_CLASSES" >&2
	tail -n 60 "$STAGE6_DIR/helper.log" >&2 || true
	exit 1
fi

# ============================================================================
# Stage 7: Live afl-fuzz -M master -F <helper_symcc_queue> starting from ALL
# 5 curated baseline seeds, then verifying exact per-candidate SHA-256 chain
# (seed_class -> RDATA shadow -> validatePoisonEligible -> noise-free concrete
# BIND9 edge/oracle delta -> live sync:foreign_0 import) across >= 2 distinct
# seed classes.
# ============================================================================
STAGE7_DIR="$WORKDIR/stage7"
STAGE7_IN="$STAGE7_DIR/in"
STAGE7_OUT="$STAGE7_DIR/afl_out"
mkdir -p "$STAGE7_IN" "$STAGE7_OUT"
cp "$SEEDS_DIR"/*.dst1 "$STAGE7_IN/"

alloc_port_pair s7_pm s7_pt
render_named_conf "$STAGE7_DIR/run" "$s7_pt" "$s7_pm" "$STAGE7_DIR/named.conf"

env -u LD_LIBRARY_PATH LD_LIBRARY_PATH="$AFL_LD" \
	AFL_NO_UI=1 AFL_IMPORT_FIRST=1 AFL_FINAL_SYNC=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_OLD_CHILD_SYNC=1 \
	AFL_CUSTOM_MUTATOR_LIBRARY="$DST1_MUTATOR_LIB" AFL_CUSTOM_MUTATOR_ONLY=1 \
	NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$s7_pt" \
	NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=200 \
	NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS=100000 \
	setsid "$AFL_FUZZ_BIN" -M master -F "$HELPER_SYMC_Q" -s 11 -V 12 \
	-i "$STAGE7_IN" -o "$STAGE7_OUT" -m none -t 7000 -- \
	"$NAMED_AFL" -n 1 -g -c "$STAGE7_DIR/named.conf" -A "resolver-afl-symcc:127.0.0.1:$s7_pm" \
	>"$STAGE7_DIR/afl.log" 2>&1 &
S7_PID=$!
BG_PIDS+=("$S7_PID")
wait "$S7_PID" || true

CORPUS_IMPORTED=0
if [ -f "$STAGE7_OUT/master/fuzzer_stats" ]; then
	CORPUS_IMPORTED="$(awk -F: '/^corpus_imported/{gsub(/ /,"",$2); print $2}' "$STAGE7_OUT/master/fuzzer_stats" || echo 0)"
fi

C3_CHAIN_JSON="$WORKDIR/c3_chain.json"
printf '[]\n' >"$C3_CHAIN_JSON"

IMPORTED_IDX=0
while IFS= read -r imp_file; do
	[ -f "$imp_file" ] || continue
	IMPORTED_IDX=$((IMPORTED_IDX + 1))
	imp_base="$(basename "$imp_file")"
	imp_sha="$(sha256sum "$imp_file" | awk '{print $1}')"
	helper_match="${HELPER_SHA_TO_FILE[$imp_sha]:-}"
	seed_class="${HELPER_SHA_TO_CLASS[$imp_sha]:-}"
	sha_matched=0
	[ -n "$helper_match" ] && sha_matched=1

	valid_ok=0
	if "$BUILDER_BIN" --validate "$imp_file" >/dev/null 2>&1; then
		valid_ok=1
	fi

	parent_sha="${CLASS_SEED_SHA[$seed_class]:-}"
	distinct_from_parent=0
	if [ -n "$parent_sha" ] && [ "$imp_sha" != "$parent_sha" ]; then
		distinct_from_parent=1
	fi

	parent_rdata_ok="${CLASS_RDATA_REACHED[$seed_class]:-0}"
	stable_new_edges=0
	oracle_changed=0
	if [ "$sha_matched" -eq 1 ] && [ -n "$seed_class" ] && [ -f "${CLASS_BASE_EDGES_FILE[$seed_class]:-}" ]; then
		ceval_dir="$STAGE7_DIR/cand_eval_${IMPORTED_IDX}"
		mkdir -p "$ceval_dir/corpus"
		cp "$imp_file" "$ceval_dir/corpus/copy_01.dst1"
		cp "$imp_file" "$ceval_dir/corpus/copy_02.dst1"
		cp "$imp_file" "$ceval_dir/corpus/copy_03.dst1"
		cp "$imp_file" "$ceval_dir/corpus/copy_04.dst1"
		measure_candidate_stable_edges "$ceval_dir/corpus" "$ceval_dir/showmap" "$ceval_dir/inter.sorted"
		stable_new_edges="$(comm -13 "${CLASS_BASE_EDGES_FILE[$seed_class]}" "$ceval_dir/inter.sorted" | wc -l)"
		alloc_port_pair s7_or_pm s7_or_pt
		if ! cand_oracle="$(run_single_oracle "$imp_file" "$ceval_dir/oracle" "$s7_or_pm" "$s7_or_pt")"; then
			printf 'ERROR: Stage 7 C3 candidate Oracle replay failed for %s (%s)\n' "$seed_class" "$imp_file" >&2
			exit 1
		fi
		if [ "$cand_oracle" != "${CLASS_BASE_ORACLE_JSON[$seed_class]}" ]; then
			oracle_changed=1
		fi
	fi

	full_chain_closed=0
	if [ "$sha_matched" -eq 1 ] && [ "$valid_ok" -eq 1 ] && [ "$distinct_from_parent" -eq 1 ] && \
	   [ "$parent_rdata_ok" -eq 1 ] && { [ "$stable_new_edges" -gt 0 ] || [ "$oracle_changed" -eq 1 ]; }; then
		full_chain_closed=1
	fi

	jq --arg seed_class "$seed_class" \
		--arg parent_sha "$parent_sha" \
		--arg helper_file "$helper_match" \
		--arg afl_file "$imp_base" \
		--arg cand_sha "$imp_sha" \
		--argjson sha_matched "$sha_matched" \
		--argjson valid_ok "$valid_ok" \
		--argjson distinct_from_parent "$distinct_from_parent" \
		--argjson parent_rdata_ok "$parent_rdata_ok" \
		--argjson stable_new_edges "$stable_new_edges" \
		--argjson oracle_changed "$oracle_changed" \
		--argjson full_chain_closed "$full_chain_closed" \
		'. += [{
			seed_class: $seed_class,
			parent_seed_sha256: $parent_sha,
			helper_file: $helper_file,
			afl_imported_file: $afl_file,
			candidate_sha256: $cand_sha,
			helper_sha256_matched: ($sha_matched == 1),
			validate_poison_eligible: ($valid_ok == 1),
			distinct_from_parent: ($distinct_from_parent == 1),
			parent_rdata_shadow_reached: ($parent_rdata_ok == 1),
			stable_new_concrete_edges: $stable_new_edges,
			oracle_state_delta: ($oracle_changed == 1),
			full_chain_closed: ($full_chain_closed == 1)
		}]' "$C3_CHAIN_JSON" >"$C3_CHAIN_JSON.tmp" && mv "$C3_CHAIN_JSON.tmp" "$C3_CHAIN_JSON"

	printf '[STAGE 7 CAND] class=%-28s | afl=%s | helper=%s | sha=%s | +stable_edges=%3d | oracle=%d | closed=%d\n' \
		"${seed_class:-UNKNOWN}" "$imp_base" "${helper_match:-NONE}" "${imp_sha:0:16}" "$stable_new_edges" "$oracle_changed" "$full_chain_closed"
done < <(find "$STAGE7_OUT/master/queue" -maxdepth 1 -type f -name '*sync:foreign_0*' 2>/dev/null | sort)

C3_CLOSED_CANDIDATE_COUNT="$(jq '[.[] | select(.full_chain_closed)] | length' "$C3_CHAIN_JSON")"
C3_CLOSED_DISTINCT_CLASSES="$(jq '[.[] | select(.full_chain_closed) | .seed_class] | unique | length' "$C3_CHAIN_JSON")"

if [ "${CORPUS_IMPORTED:-0}" -lt 2 ] || [ "$C3_CLOSED_DISTINCT_CLASSES" -lt 2 ]; then
	printf 'ERROR: Stage 7 C3 chain failed (corpus_imported=%s, closed_candidates=%s, closed_distinct_classes=%s < 2)\n' \
		"${CORPUS_IMPORTED:-0}" "$C3_CLOSED_CANDIDATE_COUNT" "$C3_CLOSED_DISTINCT_CLASSES" >&2
	cat "$C3_CHAIN_JSON" >&2
	cat "$STAGE7_OUT/master/fuzzer_stats" >&2 || true
	exit 1
fi

# Quantitative assertions matching spec
RDATA_REACH_CLASSES="$(jq '[.[] | select(.mode == "dst1_response_rdata" and .hop4_rdata_fromwire_sym_hits > 0)] | length' "$RESULTS_JSON")"
DISTINCT_EFFECTIVE_CLASSES="$(jq '[.[] | select(.poison_eligible_count > 0 and (.stable_new_concrete_edges > 0 or .oracle_state_delta))] | map(.seed_class) | unique | length' "$RESULTS_JSON")"

if [ "$RDATA_REACH_CLASSES" -lt 4 ]; then
	printf 'ASSERT FAIL: RDATA shadow reach count %s < 4\n' "$RDATA_REACH_CLASSES" >&2
	exit 1
fi
if [ "$DISTINCT_EFFECTIVE_CLASSES" -lt 2 ]; then
	printf 'ASSERT FAIL: distinct effective seed classes %s < 2\n' "$DISTINCT_EFFECTIVE_CLASSES" >&2
	exit 1
fi

if [ -n "$CLOSURE_REPORT_OUT" ]; then
	mkdir -p "$(dirname "$CLOSURE_REPORT_OUT")"
	jq -n \
		--slurpfile runs "$RESULTS_JSON" \
		--slurpfile c3_chain "$C3_CHAIN_JSON" \
		--argjson seed_count "$SEED_COUNT" \
		--argjson neg_ctrl_max_noise "$NEG_CTRL_MAX_NOISE" \
		--argjson rdata_reach_classes "$RDATA_REACH_CLASSES" \
		--argjson distinct_effective_classes "$DISTINCT_EFFECTIVE_CLASSES" \
		--arg stage6_mode "$CLOSURE_STAGE6_MODE" \
		--argjson stage6_helper_copied "$HELPER_COPIED_COUNT" \
		--argjson stage6_distinct_classes "$HELPER_DISTINCT_CLASSES" \
		--argjson stage7_corpus_imported "${CORPUS_IMPORTED:-0}" \
		--argjson c3_closed_candidates "$C3_CLOSED_CANDIDATE_COUNT" \
		--argjson c3_closed_distinct_classes "$C3_CLOSED_DISTINCT_CLASSES" \
		'{
			seed_count: $seed_count,
			unchanged_seed_negative_control_max_noise_edges: $neg_ctrl_max_noise,
			rdata_reach_classes: $rdata_reach_classes,
			distinct_effective_classes: $distinct_effective_classes,
			stage6_mode: $stage6_mode,
			stage6_helper_copied: $stage6_helper_copied,
			stage6_distinct_classes: $stage6_distinct_classes,
			stage7_corpus_imported: $stage7_corpus_imported,
			c3_closed_candidate_count: $c3_closed_candidates,
			c3_closed_distinct_classes: $c3_closed_distinct_classes,
			c3_closed_candidates: $c3_chain[0],
			runs: $runs[0]
		}' >"$CLOSURE_REPORT_OUT"
fi

printf 'PASS: BIND9 7-stage selective symbolic closure verified (rdata_reach=%d/%d, neg_ctrl_noise=%d, c3_closed_classes=%d, stage7_imported=%s)\n' \
	"$RDATA_REACH_CLASSES" "$SEED_COUNT" "$NEG_CTRL_MAX_NOISE" "$C3_CLOSED_DISTINCT_CLASSES" "$CORPUS_IMPORTED"
