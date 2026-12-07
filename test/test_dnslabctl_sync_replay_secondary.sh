#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-sync-replay-secondary.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

assert_file_exists() {
	local path="$1"
	if [ ! -f "$path" ]; then
		printf 'ASSERT FAIL: 缺少文件 %s\n' "$path" >&2
		exit 1
	fi
}

write_fake_bind9_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dump_path="${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}"
if [ -z "$dump_path" ]; then
	printf 'missing dump path\n' >&2
	exit 9
fi
has_input=0
for arg in "$@"; do
	case "$arg" in
	*input=*) has_input=1 ;;
	esac
done
stage="before"
ttl="300"
if [ "$has_input" -eq 1 ]; then
	stage="after"
	ttl="299"
fi
if [ "${FAKE_MISSING_CACHE_STAGE:-}" = "$stage" ]; then
	if [ "${FAKE_MISSING_CACHE_MODE:-}" = "zero-byte" ]; then
		: >"$dump_path"
	fi
	exit 0
fi
printf ';\n; Cache dump of view '\''_default'\'' (cache _default)\n;\nexample.com. %s IN A 1.2.3.4\n' "$ttl" >"$dump_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
EOF
	chmod +x "$path"
}

write_fake_dnsmasq_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_dnsmasq_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cache_dump_path=""
dnsmasq_stderr_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--cache-dump-path)
		cache_dump_path="$2"
		shift 2
		;;
	--dnsmasq-stderr-path)
		dnsmasq_stderr_path="$2"
		shift 2
		;;
	--mode|--transcript|--dnsmasq-bin)
		shift 2
		;;
	*)
		shift
		;;
	esac
done
cat >"$cache_dump_path" <<'DUMP'
May 10 05:49:01 dnsmasq[250875]: Host                           Address                                  Flags      Expires                  Source
May 10 05:49:01 dnsmasq[250875]: ------------------------------ ---------------------------------------- ---------- ------------------------ ------------
May 10 05:49:01 dnsmasq[250875]: example.com                    1.2.3.4                                  4F         Sun May 10 05:50:01 2026
DUMP
printf 'dnsmasq-native\n' >"$dnsmasq_stderr_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
EOF
	chmod +x "$path"
}

write_fake_unbound_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'SCRIPT'
#!/usr/bin/env bash
set -euo pipefail
dump_path="${UNBOUND_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}"
if [ -z "$dump_path" ]; then
	printf 'missing unbound dump path\n' >&2
	exit 9
fi
ttl="300"
if [ -n "$(head -c 1 | tr '\0' 'x')" ]; then
	ttl="299"
fi
cat >"$dump_path" <<DUMP
START_RRSET_CACHE
example.com. $ttl IN A 1.2.3.4
END_RRSET_CACHE
START_MSG_CACHE
msg example.com. IN A NOERROR 1 300 0 1 0 0 0 ok
EOF
DUMP
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
SCRIPT
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
UNBOUND_BUILD="$WORKDIR/unbound-afl"
UNBOUND_BIN="$UNBOUND_BUILD/.libs/unbound-fuzzme"
DNSMASQ_BUILD="$WORKDIR/dnsmasq-build"
DNSMASQ_BIN="$DNSMASQ_BUILD/dnsmasq"
DNSMASQ_HARNESS="$WORKDIR/dnsmasq-harness.sh"
RESPONSE_CORPUS_DIR="$WORKDIR/response-corpus"
mkdir -p "$WORKDIR/bind9-source" "$WORKDIR/dnsmasq-source" "$WORKDIR/unbound-source" "$WORKDIR/run"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RUN_ROOT="$WORKDIR/run"
SAMPLE_FILE="$WORKDIR/sample.bin"

write_fake_bind9_binary "$BIND9_BIN"
write_fake_unbound_binary "$UNBOUND_BIN"
write_fake_dnsmasq_binary "$DNSMASQ_BIN"
write_fake_dnsmasq_harness "$DNSMASQ_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

(
	cd "$ROOT_DIR"
	env \
		AFL_TREE="$UNBOUND_BUILD" \
		DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
		RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
		UNBOUND_SRC_TREE="$WORKDIR/unbound-source" \
		"$DNSLABCTL_BIN" sync-replay \
			--sample "$(realpath --relative-to="$ROOT_DIR" "$SAMPLE_FILE")" \
			--run-root "$(realpath --relative-to="$ROOT_DIR" "$RUN_ROOT")" \
			--bind9-build-root "$BIND9_TREE" \
			--secondary-resolver dnsmasq \
			--secondary-build-root "$DNSMASQ_BUILD" \
			--bind9-source-root "$WORKDIR/bind9-source" \
			--secondary-source-root "$WORKDIR/dnsmasq-source" \
			--unbound-build-root "$DNSMASQ_BUILD" \
			--resolvers bind9,unbound,dnsmasq \
			>"$WORKDIR/sync-replay.json"
)

assert_file_exists "$WORKDIR/sync-replay.json"
assert_file_exists "$RUN_ROOT/sample.meta.json"
assert_file_exists "$RUN_ROOT/oracle.json"
assert_file_exists "$RUN_ROOT/bind9/bind9.stderr"
assert_file_exists "$RUN_ROOT/unbound/unbound.stderr"
assert_file_exists "$RUN_ROOT/dnsmasq/dnsmasq.stderr"
assert_file_exists "$RUN_ROOT/dnsmasq/dnsmasq.after.cache.txt"

RUN_ROOT_REAL="$(cd "$RUN_ROOT" && pwd -P)"
jq -e --arg rr "$RUN_ROOT_REAL" '
  .secondary_resolver == "dnsmasq" and
  has("dnsmasq") and
  (.artifact_dir | type == "string" and startswith("/") and . == $rr) and
  (.resolvers | type == "object" and has("bind9") and has("unbound") and has("dnsmasq")) and
  (.executed_resolvers == ["bind9","dnsmasq","unbound"] or .executed_resolvers == ["bind9","unbound","dnsmasq"]) and
  .diff_detected == true and
  (.resolver_diffs | type == "array" and length > 0) and
  .dnsmasq.run_sample_exit_code == 0 and
  (.dnsmasq.oracle | type == "object" and
    .["dnsmasq.parse_ok"] == true and
    .["dnsmasq.response_accepted"] == true and
    .["dnsmasq.second_query_hit"] == true and
    .["dnsmasq.cache_entry_created"] == true)
' "$WORKDIR/sync-replay.json" >/dev/null || {
	printf 'ASSERT FAIL: sync-replay.json 校验失败\n' >&2
	cat "$WORKDIR/sync-replay.json" >&2
	exit 1
}

jq -e --slurpfile sr "$WORKDIR/sync-replay.json" '
  .executed_resolvers == $sr[0].executed_resolvers and
  .diff_detected == true and
  (.resolver_diffs | type == "array" and length > 0) and
  .artifacts.bind9_stderr == "bind9/bind9.stderr" and
  .artifacts.unbound_stderr == "unbound/unbound.stderr" and
  .artifacts.dnsmasq_stderr == "dnsmasq/dnsmasq.stderr"
' "$RUN_ROOT/sample.meta.json" >/dev/null || {
	printf 'ASSERT FAIL: sample.meta.json 校验失败\n' >&2
	cat "$RUN_ROOT/sample.meta.json" >&2
	exit 1
}

jq -e --slurpfile sr "$WORKDIR/sync-replay.json" '
  .executed_resolvers == $sr[0].executed_resolvers and
  .diff_detected == true and
  (.resolvers | type == "object" and has("unbound"))
' "$RUN_ROOT/oracle.json" >/dev/null || {
	printf 'ASSERT FAIL: oracle.json 校验失败\n' >&2
	cat "$RUN_ROOT/oracle.json" >&2
	exit 1
}

for stage in before after; do
	for mode in absent zero-byte; do
		missing_run="$WORKDIR/missing-${stage}-${mode}"
		set +e
		env \
			DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
			RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
			FAKE_MISSING_CACHE_STAGE="$stage" \
			FAKE_MISSING_CACHE_MODE="$mode" \
			"$DNSLABCTL_BIN" sync-replay \
				--sample "$SAMPLE_FILE" \
				--run-root "$missing_run" \
				--bind9-build-root "$BIND9_TREE" \
				--bind9-source-root "$WORKDIR/bind9-source" \
				--secondary-resolver dnsmasq \
				--secondary-build-root "$DNSMASQ_BUILD" \
				--secondary-source-root "$WORKDIR/dnsmasq-source" \
				--resolvers bind9,dnsmasq >/dev/null 2>"$WORKDIR/missing-${stage}-${mode}.stderr"
		rc=$?
		set -e
		if [ "$rc" -ne 5 ]; then
			printf 'ASSERT FAIL: missing %s/%s exit_code=%s != 5\n' "$stage" "$mode" "$rc" >&2
			cat "$WORKDIR/missing-${stage}-${mode}.stderr" >&2
			exit 1
		fi
		jq -e '
		  .cache_comparison_status == "unknown" and
		  .bind9.cache_comparison_status == "unknown" and
		  .bind9.cache_comparison_reason == "missing_snapshot" and
		  (.diff_detected | not) and
		  ((.resolver_diffs // []) | length == 0)
		' "$missing_run/cache_diff.json" >/dev/null || {
			printf 'ASSERT FAIL: missing %s/%s cache_diff 校验失败\n' "$stage" "$mode" >&2
			exit 1
		}
		jq -e '
		  .failure_bucket_detail == "replay_missing_artifact" and
		  (.case_study_candidate | not)
		' "$missing_run/triage.json" >/dev/null || {
			printf 'ASSERT FAIL: missing %s/%s triage 校验失败\n' "$stage" "$mode" >&2
			exit 1
		}
	done
done
printf 'PASS: C++ sync-replay before/after 缺失与零字节快照均保持 unknown\n'

printf 'PASS: dnslabctl sync-replay secondary regression test passed\n'
