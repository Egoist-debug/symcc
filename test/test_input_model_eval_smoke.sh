#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-input-model-eval.XXXXXX")"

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

BIND9_TREE="$WORKDIR/bind9-afl"
BIND9_BIN="$BIND9_TREE/bin/named/.libs/named"
NAMED_CONF_TEMPLATE="$WORKDIR/named.conf.template"
LEGACY_RESPONSE_DIR="$WORKDIR/legacy_responses"
OUTPUT_DIR="$WORKDIR/out"

mkdir -p "$BIND9_TREE/bin/named/.libs" "$LEGACY_RESPONSE_DIR"

cat >"$BIND9_BIN" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sample_path=""
for arg in "$@"; do
	case "$arg" in
	*input=*)
		sample_path="${arg#*input=}"
		break
		;;
	esac
done
if [ -z "$sample_path" ]; then
	printf 'missing input path\n' >&2
	exit 1
fi
magic4="$(head -c 4 "$sample_path" | tr '\0' '?')"
first2_hex="$(head -c 2 "$sample_path" | od -An -tx1 | tr -d ' \n')"
if [ "${TEST_ORACLE_MODE:-}" = "missing" ]; then
	summary='原始失败日志：缺少 oracle'
elif [ "$magic4" = "DST1" ]; then
	summary='ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0'
elif [ "$first2_hex" = "1234" ]; then
	if [ -n "${NAMED_RESOLVER_AFL_SYMCC_RESPONSE_TAIL_DIR:-}" ]; then
		summary='ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=0 cache_entry_created=0 timeout=0'
	else
		summary='ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=0 second_query_hit=0 cache_entry_created=0 timeout=0'
	fi
else
	summary='ORACLE_SUMMARY parse_ok=0 resolver_fetch_started=0 response_accepted=0 second_query_hit=0 cache_entry_created=0 timeout=0'
fi
if [ -n "${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}" ]; then
	printf 'cache\n' >"$NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH"
fi
printf '%s\n' "$summary" >&2
exit 0
EOF
chmod +x "$BIND9_BIN"

printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$NAMED_CONF_TEMPLATE"

printf '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$WORKDIR/query.bin"
printf '\x56\x78\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04' >"$LEGACY_RESPONSE_DIR/resp.bin"
printf '\x9a\xbc\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$WORKDIR/post.bin"
{
	printf 'DST1\x01\x00\x1d\x00\x1d\x00\x2d\x00'
	cat "$WORKDIR/query.bin" "$LEGACY_RESPONSE_DIR/resp.bin" "$WORKDIR/post.bin"
} >"$WORKDIR/dst1.bin"
cp "$WORKDIR/query.bin" "$WORKDIR/legacy.bin"
printf '\x99\x88\x77\x66\x55' >"$WORKDIR/random.bin"

"$DNSLABCTL_BIN" input-model-eval \
  --output-dir "$OUTPUT_DIR" \
  --bind9-tree "$BIND9_TREE" \
  --named-conf-template "$NAMED_CONF_TEMPLATE" \
  --dst1-input "$WORKDIR/dst1.bin" \
  --query-only-input "$WORKDIR/query.bin" \
  --random-input "$WORKDIR/random.bin" \
  --legacy-input "$WORKDIR/legacy.bin" \
  --legacy-response-dir "$LEGACY_RESPONSE_DIR" >/dev/null

assert_file_exists "$OUTPUT_DIR/summary.tsv"
assert_file_exists "$OUTPUT_DIR/summary.json"

awk -F'\t' '
  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
  {
    m=$c["model_name"]
    par[m]=$c["parse_accept_rate"]
    epc[m]=$c["effective_post_check_rate"]
    rar[m]=$c["response_accept_rate"]
  }
  END {
    if (par["dst1_transcript"] != "1.000000") exit 1
    if (epc["dst1_transcript"] != "1.000000") exit 2
    if (rar["query_only"] != "0.000000") exit 3
    if (rar["legacy_response_tail"] != "1.000000") exit 4
    if (par["random_packet"] != "0.000000") exit 5
  }
' "$OUTPUT_DIR/summary.tsv" || {
	printf 'ASSERT FAIL: summary.tsv 指标不符合预期\n' >&2
	cat "$OUTPUT_DIR/summary.tsv" >&2
	exit 1
}

for model in dst1_transcript query_only legacy_response_tail random_packet; do
	meta="$OUTPUT_DIR/$model/sample-01/sample.meta.json"
	snapshot="$(jq -r '.snapshot_path' "$meta")"
	sha="$(sha256sum "$snapshot" | awk '{print $1}')"
	sz="$(stat -c%s "$snapshot")"
	jq -e --arg sha "$sha" --argjson sz "$sz" --arg m "$model" '
	  .snapshot_path as $sp |
	  .sha256 == $sha and
	  .byte_length == $sz and
	  $sp != .source_path and
	  (.command[-1] | contains("input=" + $sp)) and
	  (if ($m == "query_only" or $m == "legacy_response_tail") then .input_relation.status == "verified" else true end) and
	  (if $m == "random_packet" then (.input_relation.status == "negative_control" and .input_relation.semantic_equivalence_claimed == false) else true end)
	' "$meta" >/dev/null || {
		printf 'ASSERT FAIL: %s sample.meta.json 校验失败\n' "$model" >&2
		cat "$meta" >&2
		exit 1
	}
done

set +e
TEST_ORACLE_MODE=missing "$DNSLABCTL_BIN" input-model-eval \
  --output-dir "$WORKDIR/missing" \
  --bind9-tree "$BIND9_TREE" \
  --named-conf-template "$NAMED_CONF_TEMPLATE" \
  --dst1-input "$WORKDIR/dst1.bin" \
  --query-only-input "$WORKDIR/query.bin" \
  --random-input "$WORKDIR/random.bin" \
  --legacy-input "$WORKDIR/legacy.bin" \
  --legacy-response-dir "$LEGACY_RESPONSE_DIR" >/dev/null
status=$?
set -e
test "$status" -eq 4

jq -e '[.rows[] | .parse_accept_rate == null] | all' "$WORKDIR/missing/summary.json" >/dev/null
awk -F'\t' 'NR==1 {for(i=1;i<=NF;i++) if($i=="parse_accept_rate") c=i; next} {if($c!="NA") exit 1}' "$WORKDIR/missing/summary.tsv"
[ "$(cat "$WORKDIR/missing/dst1_transcript/sample-01/bind9.stderr")" = "原始失败日志：缺少 oracle" ]

printf 'PASS: input model eval smoke test passed\n'
