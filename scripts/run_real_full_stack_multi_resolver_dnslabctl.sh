#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/cleanup_run_root.sh"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
BASE_DIR="$ROOT_DIR/experiments/results/real_full_stack_multi_resolver_dnslabctl/$STAMP"
TRANSCRIPT_SOURCE_DIR="${TRANSCRIPT_SOURCE_DIR:-$ROOT_DIR/named_experiment/work/stable_transcript_corpus}"
QUEUE_LIMIT="${QUEUE_LIMIT:-4}"
REPEAT_COUNT="${REPEAT_COUNT:-5}"
BUDGET_SEC="${BUDGET_SEC:-12}"
RESOLVERS="${RESOLVERS:-unbound dnsmasq smartdns maradns knot}"
DNSLABCTL_BIN="${DNSLABCTL_BIN:-$ROOT_DIR/build/linux/x86_64/release/dnslabctl}"
STATUS_TSV="$BASE_DIR/status.tsv"
mkdir -p "$BASE_DIR"
printf 'resolver\trepeat\tstatus\trun_root\treport_dir\n' >"$STATUS_TSV"

prepare_queue() {
	local queue_dir="$1"
	"$DNSLABCTL_BIN" queue-snapshot-digest \
		--prepare-shared-queue \
		--source-dir "$TRANSCRIPT_SOURCE_DIR" \
		--queue-dir "$queue_dir" \
		--limit "$QUEUE_LIMIT" \
		--mode full-stack
}

resolve_report_dir() {
	local run_root="$1"
	find "$run_root" -type f -path '*/campaign_reports/*/summary.json' \
		-printf '%h\n' | sort | tail -n 1
}

salvage_run() {
	local run_root="$1" env_resolver="$2"
	if ! find "$run_root/follow_diff" -name sample.meta.json -print -quit | grep -q .; then
		return 1
	fi
	env ROOT_DIR="$ROOT_DIR" WORK_DIR="$run_root" DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" ENABLE_DST1_MUTATOR=1 ENABLE_CACHE_DELTA=1 ENABLE_TRIAGE=1 ENABLE_SYMCC=1 "$DNSLABCTL_BIN" triage-report >/dev/null
	env ROOT_DIR="$ROOT_DIR" WORK_DIR="$run_root" DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" ENABLE_DST1_MUTATOR=1 ENABLE_CACHE_DELTA=1 ENABLE_TRIAGE=1 ENABLE_SYMCC=1 "$DNSLABCTL_BIN" campaign-report --root "$run_root/follow_diff" >/dev/null
}

run_resolver() {
	local resolver="$1" src_var="" build_var="" src="" build="" env_resolver="" queue_dir="$BASE_DIR/$resolver/afl_out/master/queue" agg_root="$BASE_DIR/$resolver/aggregate_input"
	case "$resolver" in
		unbound) src="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2"; build="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-build/unbound-afl" ;;
		dnsmasq) src="$ROOT_DIR/experiments/subjects/dnsmasq/v2.92"; build="$ROOT_DIR/experiments/subjects/dnsmasq/v2.92-build"; env_resolver="dnsmasq" ;;
		smartdns) src="$ROOT_DIR/experiments/subjects/smartdns/Release47.1"; build="$ROOT_DIR/experiments/subjects/smartdns/Release47.1-build"; env_resolver="smartdns" ;;
		maradns) src="$ROOT_DIR/experiments/subjects/maradns/deadwood-3.3.02"; build="$ROOT_DIR/experiments/subjects/maradns/deadwood-3.3.02-build"; env_resolver="maradns" ;;
		knot) src="$ROOT_DIR/experiments/subjects/knot-resolver/v6.2.0"; build="$ROOT_DIR/experiments/subjects/knot-resolver/v6.2.0-build"; env_resolver="knot-resolver" ;;
		*) printf 'ASSERT FAIL: 未知 resolver %s\n' "$resolver" >&2; exit 1 ;;
	esac
	prepare_queue "$queue_dir"
	mkdir -p "$agg_root"
	for repeat in $(seq 1 "$REPEAT_COUNT"); do
		local run_root="$BASE_DIR/$resolver/run-$(printf '%02d' "$repeat")" report_dir="" run_status="fail"
		mkdir -p "$run_root"
		if env ROOT_DIR="$ROOT_DIR" WORK_DIR="$run_root" FOLLOW_DIFF_SOURCE_DIR="$queue_dir" ENABLE_DST1_MUTATOR=1 ENABLE_CACHE_DELTA=1 ENABLE_TRIAGE=1 ENABLE_SYMCC=1 DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" BIND9_AFL_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-build/bind9-afl" BIND9_SRC_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22" BIND9_NAMED_CONF_TEMPLATE="$ROOT_DIR/named_experiment/runtime/named.conf" RESPONSE_CORPUS_DIR="$ROOT_DIR/named_experiment/work/response_corpus" UNBOUND_SRC_TREE="$src" DNSMASQ_SRC_TREE="$src" SMARTDNS_SRC_TREE="$src" MARADNS_SRC_TREE="$src" KNOT_RESOLVER_SRC_TREE="$src" AFL_TREE="$build" DNSMASQ_BUILD_TREE="$build" SMARTDNS_BUILD_TREE="$build" MARADNS_BUILD_TREE="$build" KNOT_RESOLVER_BUILD_TREE="$build" "$DNSLABCTL_BIN" campaign-close --budget-sec "$BUDGET_SEC"; then
			run_status="pass"
		elif salvage_run "$run_root" "$env_resolver"; then
			run_status="salvaged"
		fi
		report_dir="$(resolve_report_dir "$run_root" || true)"
		if [ -n "$report_dir" ]; then
			ln -sfn "$report_dir" "$agg_root/run-$(printf '%02d' "$repeat")"
		fi
		printf '%s\t%s\t%s\t%s\t%s\n' "$resolver" "$repeat" "$run_status" "$run_root" "${report_dir:--}" >>"$STATUS_TSV"
		cleanup_run_root_artifacts "$run_root"
	done
	if find "$agg_root" -maxdepth 1 -mindepth 1 | grep -q .; then
		"$DNSLABCTL_BIN" campaign-aggregate --reports-root "$agg_root" --output-dir "$BASE_DIR/$resolver" >/dev/null
	fi
}

for resolver in $RESOLVERS; do
	run_resolver "$resolver"
done

"$DNSLABCTL_BIN" batch-summary-rollup \
	--mode full-stack \
	--base-dir "$BASE_DIR" \
	--queue-limit "$QUEUE_LIMIT" \
	--budget-sec "$BUDGET_SEC"

printf 'PASS: real full-stack multi-resolver batch generated at %s\n' "$BASE_DIR"

cleanup_experiment_base "$BASE_DIR"
