#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-batch-sync-replay.XXXXXX")"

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

write_fake_smartdns_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	printf '#!/bin/sh\nexit 0\n' >"$path"
	chmod +x "$path"
}

write_fake_smartdns_harness() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cache_dump_path=""
smartdns_log_path=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--cache-dump-path)
		cache_dump_path="$2"
		shift 2
		;;
	--smartdns-log-path)
		smartdns_log_path="$2"
		shift 2
		;;
	--mode|--transcript|--smartdns-bin)
		shift 2
		;;
	*)
		shift
		;;
	esac
done
z245="$(printf '%.0s00' {1..245})"
z32="$(printf '%.0s00' {1..32})"
z16="$(printf '%.0s00' {1..16})"
hex_payload="446e536341634865"
hex_payload+="63616368652076657220312e3300000000000000000000000000000000000000"
hex_payload+="0100000000000000"
hex_payload+="5263526400000000"
hex_payload+="6578616d706c652e636f6d${z245}"
hex_payload+="01000000${z32}00000000580200000000000006000000ffffffff${z16}6f00000000000000de00000000000000"
hex_payload+="01000000000000002d000000000000004461546100000000"
hex_payload+="567881800001000100000000076578616d706c6503636f6d0000010001c00c0001000100000258000401020304"
printf '%s' "$hex_payload" | xxd -r -p >"$cache_dump_path"
printf 'smartdns-native\n' >"$smartdns_log_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
EOF
	chmod +x "$path"
}

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
DNSMASQ_BUILD="$WORKDIR/dnsmasq-build"
DNSMASQ_BIN="$DNSMASQ_BUILD/dnsmasq"
DNSMASQ_HARNESS="$WORKDIR/dnsmasq-harness.sh"
SMARTDNS_BUILD_ROOT="$WORKDIR/smartdns-build"
SMARTDNS_BUILD="$SMARTDNS_BUILD_ROOT/smartdns-build"
SMARTDNS_BIN="$SMARTDNS_BUILD/src/smartdns"
SMARTDNS_HARNESS="$WORKDIR/smartdns-harness.sh"
SAMPLE_DIR="$WORKDIR/samples"
RUN_ROOT="$WORKDIR/run"
SAMPLE_FILE="$SAMPLE_DIR/id:000001,orig:seed"
RESPONSE_CORPUS_DIR="$WORKDIR/response-corpus"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"

mkdir -p "$WORKDIR/bind9-source" "$WORKDIR/dnsmasq-source" "$WORKDIR/smartdns-source" "$SAMPLE_DIR" "$RESPONSE_CORPUS_DIR"
write_fake_bind9_binary "$BIND9_BIN"
write_fake_dnsmasq_binary "$DNSMASQ_BIN"
write_fake_dnsmasq_harness "$DNSMASQ_HARNESS"
write_fake_smartdns_binary "$SMARTDNS_BIN"
write_fake_smartdns_harness "$SMARTDNS_HARNESS"
printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"

printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$SAMPLE_FILE"

SMARTDNS_BUILD_ROOT_REAL="$(cd "$SMARTDNS_BUILD_ROOT" && pwd -P)"
SMARTDNS_SOURCE_ROOT_REAL="$(cd "$WORKDIR/smartdns-source" && pwd -P)"
DNSLABCTL_REAL="$(cd "$(dirname "$DNSLABCTL_BIN")" && pwd -P)/$(basename "$DNSLABCTL_BIN")"

(
	cd /tmp
	env \
		DNSMASQ_HARNESS_SCRIPT="$DNSMASQ_HARNESS" \
		SMARTDNS_HARNESS_SCRIPT="$SMARTDNS_HARNESS" \
		SMARTDNS_BUILD_TREE="$(realpath --relative-to=/tmp "$SMARTDNS_BUILD_ROOT_REAL")" \
		SMARTDNS_SRC_TREE="$(realpath --relative-to=/tmp "$SMARTDNS_SOURCE_ROOT_REAL")" \
		RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
		BIND9_NAMED_CONF_TEMPLATE="$NAMED_CONF_TEMPLATE" \
		"$DNSLABCTL_BIN" batch-sync-replay \
			--sample-dir "$SAMPLE_DIR" \
			--run-root "$RUN_ROOT" \
			--bind9-build-root "$BIND9_TREE" \
			--secondary-resolver dnsmasq \
			--secondary-build-root "$DNSMASQ_BUILD" \
			--bind9-source-root "$WORKDIR/bind9-source" \
			--secondary-source-root "$WORKDIR/dnsmasq-source" \
			--unbound-build-root "$DNSMASQ_BUILD" \
			--resolvers bind9,dnsmasq,smartdns \
			>"$WORKDIR/batch-sync-replay.json"
)

assert_file_exists "$WORKDIR/batch-sync-replay.json"
assert_file_exists "$RUN_ROOT/evidence_bundle.json"
assert_file_exists "$RUN_ROOT/case_studies/index.tsv"

jq -e --arg cmd "$DNSLABCTL_REAL batch-sync-replay" '
  (.artifacts | type == "array" and length > 0) and
  ([.artifacts[] | (type == "object" and .regenerate_command == $cmd)] | all)
' "$RUN_ROOT/evidence_bundle.json" >/dev/null || {
	printf 'ASSERT FAIL: evidence_bundle.artifacts 校验失败\n' >&2
	cat "$RUN_ROOT/evidence_bundle.json" >&2
	exit 1
}

expected_hdr=$'sample_id\tsemantic_outcome\tselection_reason\tcase_study_path\treplay_command\texecuted_resolvers\tdiff_detected\tresolver_diffs_json'
actual_hdr="$(head -n 1 "$RUN_ROOT/case_studies/index.tsv")"
if [ "$actual_hdr" != "$expected_hdr" ]; then
	printf 'ASSERT FAIL: case_studies/index.tsv 列顺序不符合预期:\nactual=%s\nexpected=%s\n' "$actual_hdr" "$expected_hdr" >&2
	exit 1
fi

replay_cmd="$(awk -F'\t' 'NR==2 {print $5}' "$RUN_ROOT/case_studies/index.tsv")"
if [ -z "$replay_cmd" ]; then
	printf 'ASSERT FAIL: case_studies/index.tsv 期望至少 1 条样本\n' >&2
	exit 1
fi
for substr in \
	"$DNSLABCTL_REAL sync-replay " \
	"SMARTDNS_BUILD_TREE=$SMARTDNS_BUILD_ROOT_REAL" \
	"SMARTDNS_SRC_TREE=$SMARTDNS_SOURCE_ROOT_REAL" \
	"--resolvers bind9,dnsmasq,smartdns"
do
	case "$replay_cmd" in
	*"$substr"*) ;;
	*)
		printf 'ASSERT FAIL: replay_command=%s 缺少 %s\n' "$replay_cmd" "$substr" >&2
		exit 1
		;;
	esac
done

printf 'PASS: dnslabctl batch-sync-replay command path regression test passed\n'
