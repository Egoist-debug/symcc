#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-port-isolation.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

command -v jq >/dev/null 2>&1 || { printf 'ERROR: missing jq\n' >&2; exit 1; }

# 1. Verify named.conf template parameterization
TEMPLATE="$ROOT_DIR/named_experiment/runtime/named.conf"
grep -Fq 'listen-on port __LISTEN_PORT__' "$TEMPLATE" || {
	printf 'ASSERT FAIL: named.conf template missing __LISTEN_PORT__\n' >&2
	exit 1
}
grep -Fq 'forwarders { 127.0.0.1 port __FORWARD_PORT__; };' "$TEMPLATE" || {
	printf 'ASSERT FAIL: named.conf template missing __FORWARD_PORT__\n' >&2
	exit 1
}
if grep -Eq '55300|55301' "$TEMPLATE"; then
	printf 'ASSERT FAIL: named.conf template still contains hardcoded 55300/55301\n' >&2
	exit 1
fi
printf '[PASS] 1. named.conf template parameterized\n'

make_stub() {
	local stub="$1"
	cat >"$stub" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
role="symcc"
for a in "$@"; do
	case "$a" in
		-M) role="master"; break ;;
		-S) role="secondary" ;;
	esac
done
argv_json="$(printf '%s\0' "$@" | jq -Rs 'split("\u0000")[:-1]')"
jq -n \
	--argjson argv "$argv_json" \
	--arg target "${NAMED_RESOLVER_AFL_SYMCC_TARGET-}" \
	--arg rtimeout "${NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS-}" \
	--arg smode "${SYMCC_SELECTIVE_MODE-}" --arg smode_set "${SYMCC_SELECTIVE_MODE+set}" \
	--arg sranges "${SYMCC_SYMBOLIC_RANGES-}" --arg sranges_set "${SYMCC_SYMBOLIC_RANGES+set}" \
	--arg stimeout "${SYMCC_SOLVER_TIMEOUT_MS-}" --arg stimeout_set "${SYMCC_SOLVER_TIMEOUT_MS+set}" \
	'{
	  argv: $argv,
	  target: $target,
	  reply_timeout_ms: $rtimeout,
	  selective_mode: (if $smode_set == "set" then $smode else null end),
	  symbolic_ranges: (if $sranges_set == "set" then $sranges else null end),
	  solver_timeout_ms: (if $stimeout_set == "set" then $stimeout else null end)
	}' >"$WORK_DIR/$role.json"

if [ "$role" = "master" ]; then
	mkdir -p "$WORK_DIR/afl_out/master/queue"
	printf 'seed' >"$WORK_DIR/afl_out/master/queue/id:000000"
	printf 'fixture\n' >"$WORK_DIR/afl_out/master/fuzzer_stats"
fi
trap 'exit 0' TERM INT
while :; do sleep 1; done
SH
	chmod +x "$stub"
}

run_case() {
	local work="$1"
	shift
	mkdir -p "$work"
	make_stub "$work/stub"
	env WORK_DIR="$work" BIND9_WORK_DIR="$work" USE_TMUX=0 SHOW_AFL_UI=0 \
		PRODUCER_RANDOM_SEED=12345 FUZZ_PROFILE=poison-stateful \
		ENABLE_SECONDARY=1 ENABLE_SYMCC=1 "$@" \
		bash -c '
set -euo pipefail
source "$1/named_experiment/run_named_afl_symcc.sh"
AFL_FUZZ_BIN="$WORK_DIR/stub"
HELPER_BIN="$WORK_DIR/stub"
AFL_TREE="$WORK_DIR/afl"
SYMCC_TREE="$WORK_DIR/symcc"
DST1_MUTATOR_LIBRARY="$WORK_DIR/mutator.so"
prepare_all() {
	mkdir -p "$LOG_DIR" "$PID_DIR" "$STABLE_TRANSCRIPT_CORPUS_DIR"
	printf seed >"$STABLE_TRANSCRIPT_CORPUS_DIR/seed"
}
afl_ld_library_path() { printf "%s" "$WORK_DIR/libs"; }
status_all() { :; }
attach_master_ui() { :; }
wait_for_master_queue() {
	for _ in $(seq 1 100); do
		[ ! -f "$AFL_OUT_DIR/master/fuzzer_stats" ] || return 0
		sleep 0.01
	done
	return 1
}
trap stop_all EXIT
load_profile
validate_component_switches
start_all
for role in master secondary symcc; do
	for _ in $(seq 1 100); do
		[ ! -f "$WORK_DIR/$role.json" ] || break
		sleep 0.01
	done
	[ -f "$WORK_DIR/$role.json" ]
done
' _ "$ROOT_DIR"
}

# 2. Default poison-stateful port isolation + decoupled timeout + selective defaults
W_DEF="$WORKDIR/default"
run_case "$W_DEF" WORKER_PORT_BASE=56100

for conf_spec in "master:56101:56100" "secondary:56103:56102" "symcc:56105:56104"; do
	IFS=':' read -r role lp fp <<<"$conf_spec"
	conf="$W_DEF/runtime/$role/named.conf"
	[ -f "$conf" ] || { printf 'ASSERT FAIL: missing %s\n' "$conf" >&2; exit 1; }
	grep -Fq "listen-on port $lp { 127.0.0.1; };" "$conf" || {
		printf 'ASSERT FAIL: %s listen port mismatch (expected %s)\n' "$conf" "$lp" >&2
		cat "$conf" >&2
		exit 1
	}
	grep -Fq "forwarders { 127.0.0.1 port $fp; };" "$conf" || {
		printf 'ASSERT FAIL: %s forward port mismatch (expected %s)\n' "$conf" "$fp" >&2
		cat "$conf" >&2
		exit 1
	}
	if grep -Eq '__LISTEN_PORT__|__FORWARD_PORT__|__RUNTIME_STATE_DIR__' "$conf"; then
		printf 'ASSERT FAIL: unexpanded placeholder in %s\n' "$conf" >&2
		cat "$conf" >&2
		exit 1
	fi
done

jq -e --arg conf "$W_DEF/runtime/master/named.conf" '
	.target == "127.0.0.1:56101" and
	.reply_timeout_ms == "80" and
	(.argv | index($conf) != null) and
	(.argv | index("resolver-afl-symcc:127.0.0.1:56100") != null)
' "$W_DEF/master.json" >/dev/null || {
	printf 'ASSERT FAIL: master port/timeout isolation invalid\n' >&2
	cat "$W_DEF/master.json" >&2
	exit 1
}

jq -e --arg conf "$W_DEF/runtime/secondary/named.conf" '
	.target == "127.0.0.1:56103" and
	.reply_timeout_ms == "80" and
	(.argv | index($conf) != null) and
	(.argv | index("resolver-afl-symcc:127.0.0.1:56102") != null)
' "$W_DEF/secondary.json" >/dev/null || {
	printf 'ASSERT FAIL: secondary port/timeout isolation invalid\n' >&2
	cat "$W_DEF/secondary.json" >&2
	exit 1
}

jq -e --arg conf "$W_DEF/runtime/symcc/named.conf" '
	.target == "127.0.0.1:56105" and
	.reply_timeout_ms == "5000" and
	.selective_mode == "dst1_response_sections" and
	.solver_timeout_ms == "500" and
	(.argv | index($conf) != null) and
	(.argv | index("resolver-afl-symcc:127.0.0.1:56104") != null) and
	((.argv[(.argv | index("-t")) + 1]) | contains($conf) and contains("resolver-afl-symcc:127.0.0.1:56104"))
' "$W_DEF/symcc.json" >/dev/null || {
	printf 'ASSERT FAIL: symcc port/timeout/selective isolation invalid\n' >&2
	cat "$W_DEF/symcc.json" >&2
	exit 1
}
printf '[PASS] 2. Per-worker isolated ports, decoupled SYMCC_REPLY_TIMEOUT_MS=5000, and selective defaults\n'

# 3. Explicit SYMCC_SELECTIVE_MODE=full control switch clears selective ranges while preserving solver timeout
W_FULL="$WORKDIR/full_mode"
run_case "$W_FULL" WORKER_PORT_BASE=56200 SYMCC_SELECTIVE_MODE=full SYMCC_SYMBOLIC_RANGES="12:"
jq -e '
	.target == "127.0.0.1:56205" and
	.reply_timeout_ms == "5000" and
	.selective_mode == "all" and
	.symbolic_ranges == null and
	.solver_timeout_ms == "500"
' "$W_FULL/symcc.json" >/dev/null || {
	printf 'ASSERT FAIL: SYMCC_SELECTIVE_MODE=full control switch failed\n' >&2
	cat "$W_FULL/symcc.json" >&2
	exit 1
}
printf '[PASS] 3. Explicit SYMCC_SELECTIVE_MODE=full control switch\n'

# 4. Fail-closed checks for invalid selective mode and colliding worker ports
if run_case "$WORKDIR/bad_mode" SYMCC_SELECTIVE_MODE=bogus >/dev/null 2>&1; then
	printf 'ASSERT FAIL: invalid SYMCC_SELECTIVE_MODE did not fail closed\n' >&2
	exit 1
fi
if run_case "$WORKDIR/bad_ports" WORKER_PORT_BASE=56300 MASTER_LISTEN_PORT=56301 SECONDARY_LISTEN_PORT=56301 >/dev/null 2>&1; then
	printf 'ASSERT FAIL: colliding worker ports did not fail closed\n' >&2
	exit 1
fi
printf '[PASS] 4. Fail-closed validation for invalid selective mode and port collision\n'

printf 'PASS: named worker port isolation and decoupled timeout suite passed\n'
