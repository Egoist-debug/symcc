#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-variant-name.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

write_fake_bind9_binary() {
	local path="$1"
	mkdir -p "$(dirname "$path")"
	cat >"$path" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dump_path="${NAMED_RESOLVER_AFL_SYMCC_CACHE_DUMP_PATH:-}"
printf ';\n; Cache dump\n;\nexample.com. 299 IN A 1.2.3.4\n' >"$dump_path"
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
printf 'example.com. 1.2.3.4\n' >"$cache_dump_path"
printf 'dnsmasq\n' >"$dnsmasq_stderr_path"
printf 'ORACLE_SUMMARY parse_ok=1 resolver_fetch_started=1 response_accepted=1 second_query_hit=1 cache_entry_created=1 timeout=0\n'
EOF
	chmod +x "$path"
}

assert_variant() {
	local variant_name="$1"
	local mutator="$2"
	local cache_delta="$3"
	local symcc="$4"
	local run_root="$WORKDIR/$variant_name"
	local bind9_tree="$WORKDIR/bind9-afl"
	local bind9_src="$WORKDIR/bind9-src"
	local dnsmasq_build="$WORKDIR/dnsmasq-build"
	local dnsmasq_src="$WORKDIR/dnsmasq-src"
	local dnsmasq_harness="$WORKDIR/dnsmasq-harness.sh"
	local queue_dir="$run_root/bind9-work/afl_out/master/queue"
	local sample_file="$queue_dir/id:000001,orig:seed"
	mkdir -p "$queue_dir" "$WORKDIR/named_experiment/runtime" "$WORKDIR/named_experiment/work/response_corpus"
	printf 'options { directory "__RUNTIME_STATE_DIR__"; };\n' >"$WORKDIR/named_experiment/runtime/named.conf"
	printf 'seed\n' >"$WORKDIR/named_experiment/work/response_corpus/seed.txt"
	write_fake_bind9_binary "$bind9_tree/bin/named/.libs/named"
	write_fake_dnsmasq_binary "$dnsmasq_build/dnsmasq"
	write_fake_dnsmasq_harness "$dnsmasq_harness"
	printf 'DST1\x01\x02\x1d\x00\x2d\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$sample_file"
	env \
		DNSMASQ_HARNESS_SCRIPT="$dnsmasq_harness" \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$run_root/work" \
		BIND9_WORK_DIR="$run_root/bind9-work" \
		DNS_DIFF_SECONDARY_RESOLVER=dnsmasq \
		DNSLABCTL_BIN="$DNSLABCTL_BIN" \
		BIND9_AFL_TREE="$bind9_tree" \
		BIND9_SRC_TREE="$bind9_src" \
		BIND9_NAMED_CONF_TEMPLATE="$WORKDIR/named_experiment/runtime/named.conf" \
		RESPONSE_CORPUS_DIR="$WORKDIR/named_experiment/work/response_corpus" \
		DNSMASQ_BUILD_TREE="$dnsmasq_build" \
		DNSMASQ_SRC_TREE="$dnsmasq_src" \
		ENABLE_DST1_MUTATOR="$mutator" \
		ENABLE_CACHE_DELTA="$cache_delta" \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC="$symcc" \
		FOLLOW_DIFF_INTERVAL_SEC=0.1 \
		FOLLOW_DIFF_WINDOW_IDLE_ROUNDS=1 \
		"$DNSLABCTL_BIN" campaign-close --budget-sec 2 >/dev/null || true
	local sample_dir
	sample_dir="$(find "$run_root/work/follow_diff" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
	jq -e --arg v "$variant_name" '.aggregation_key.variant_name == $v' "$sample_dir/sample.meta.json" >/dev/null || {
		printf 'ASSERT FAIL: variant_name != %s\n' "$variant_name" >&2
		cat "$sample_dir/sample.meta.json" >&2
		exit 1
	}
}

assert_variant full_stack 1 1 1
assert_variant afl_only 1 1 0
assert_variant no_mutator 0 1 1
assert_variant no_cache_delta 1 0 1

printf 'PASS: dnslabctl variant_name contract test passed\n'
