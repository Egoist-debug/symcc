#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-campaign-secondary-knot.XXXXXX")"
QUEUE_DIR="$WORKDIR/bind9-work/afl_out/master/queue"
WORK_STATEFUL="$WORKDIR/work"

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
ttl="300"
for arg in "$@"; do
	case "$arg" in
	*input=*) ttl="299" ;;
	esac
done
printf ';\n; Cache dump of view '\''_default'\'' (cache _default)\n;\nexample.com. %s IN A 1.2.3.4\n' "$ttl" >"$dump_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0\n' >&2
exit 0
EOF
	chmod +x "$path"
}

write_fake_knot_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_knot_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mode=""
cache_dump_path=""
kresd_log_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--mode) mode="$2"; shift 2 ;;
	--cache-dump-path) cache_dump_path="$2"; shift 2 ;;
	--kresd-log-path) kresd_log_path="$2"; shift 2 ;;
	--kresd-bin|--transcript) shift 2 ;;
	*) shift ;;
	esac
done
if [ "$mode" = "run" ]; then
	printf 'KNOT_RESOLVER_CACHE_DUMP\nCACHE_ENTRY\texample.com\tA\t_\n' >"$cache_dump_path"
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
else
	printf 'KNOT_RESOLVER_CACHE_DUMP\n' >"$cache_dump_path"
	printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=0 response_accepted=0 second_query_hit=0 cache_entry_created=0 timeout=0\n'
fi
printf 'knot-native\n' >"$kresd_log_path"
EOF
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
KNOT_BUILD="$WORKDIR/knot-build"
KNOT_BIN="$KNOT_BUILD/knot-build/daemon/kresd"
KNOT_HARNESS="$WORKDIR/knot-harness.sh"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
RESPONSE_CORPUS_DIR="$WORKDIR/response_corpus"
SAMPLE_FILE="$QUEUE_DIR/id:000001,orig:seed"

mkdir -p "$QUEUE_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_knot_binary "$KNOT_BIN"
write_fake_knot_harness "$KNOT_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"
mkdir -p "$RESPONSE_CORPUS_DIR"
printf 'seed\n' >"$RESPONSE_CORPUS_DIR/seed.txt"
printf '\x01\x02\x03\x04' >"$SAMPLE_FILE"

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	BIND9_WORK_DIR="$WORKDIR/bind9-work" \
	DNS_DIFF_SECONDARY_RESOLVER=knot-resolver \
	FOLLOW_DIFF_INTERVAL_SEC=0.1 \
	BIND9_AFL_TREE="$BIND9_TREE" \
	KNOT_RESOLVER_BUILD_TREE="$KNOT_BUILD" \
	KNOT_RESOLVER_HARNESS_SCRIPT="$KNOT_HARNESS" \
	BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
	RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
	"$DNSLABCTL_BIN" follow-diff-window --budget-sec 5 >/dev/null

env \
	ROOT_DIR="$ROOT_DIR" \
	WORK_DIR="$WORK_STATEFUL" \
	DNS_DIFF_SECONDARY_RESOLVER=knot-resolver \
	"$DNSLABCTL_BIN" campaign-report --root "$WORK_STATEFUL/follow_diff" >/dev/null

REPORT_DIR="$(find "$WORK_STATEFUL/follow_diff/campaign_reports" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"

assert_file_exists "$REPORT_DIR/summary.json"
assert_file_exists "$REPORT_DIR/oracle_audit.tsv"
assert_file_exists "$REPORT_DIR/evidence_bundle.json"

jq -e '
  .comparability.aggregation_key.resolver_pair == "bind9_vs_knot-resolver" and
  .comparability.baseline_compare_key.resolver_pair == "bind9_vs_knot-resolver"
' "$REPORT_DIR/summary.json" >/dev/null || {
	printf 'ASSERT FAIL: summary.comparability resolver_pair 校验失败\n' >&2
	exit 1
}

audit_rows="$(awk 'END {print NR - 1}' "$REPORT_DIR/oracle_audit.tsv")"
if [ "$audit_rows" -ne 1 ]; then
	printf 'ASSERT FAIL: 期望 1 条 oracle_audit 记录，实际 %s\n' "$audit_rows" >&2
	exit 1
fi

parse_ok_col="$(awk -F'\t' 'NR==1 {for(i=1;i<=NF;i++) if($i=="parse_ok_by_resolver_json") print i}' "$REPORT_DIR/oracle_audit.tsv")"
awk -F'\t' -v c="$parse_ok_col" 'NR==2 {print $c}' "$REPORT_DIR/oracle_audit.tsv" | jq -e '.["knot-resolver"] == true' >/dev/null || {
	printf 'ASSERT FAIL: knot-resolver parse_ok 未映射到 audit 列\n' >&2
	exit 1
}

jq -e '.raw_sample_root.claim_review_artifacts | index("knot-resolver.stderr") != null' "$REPORT_DIR/evidence_bundle.json" >/dev/null || {
	printf 'ASSERT FAIL: evidence bundle 缺少 knot-resolver.stderr\n' >&2
	exit 1
}

printf 'PASS: campaign secondary knot smoke test passed\n'
