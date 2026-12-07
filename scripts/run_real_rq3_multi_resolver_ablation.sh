#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/cleanup_run_root.sh"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
BASE_DIR="$ROOT_DIR/experiments/results/real_rq3_multi_resolver_ablation/$STAMP"
TRANSCRIPT_SOURCE_DIR="${TRANSCRIPT_SOURCE_DIR:-$ROOT_DIR/named_experiment/work/stable_transcript_corpus}"
QUEUE_LIMIT="${QUEUE_LIMIT:-2}"
REPEAT_COUNT="${REPEAT_COUNT:-5}"
BUDGET_SEC="${BUDGET_SEC:-12}"
RESOLVERS="${RESOLVERS:-dnsmasq maradns knot}"
DNSLABCTL_BIN="${DNSLABCTL_BIN:-$ROOT_DIR/build/linux/x86_64/release/dnslabctl}"
STATUS_TSV="$BASE_DIR/status.tsv"
mkdir -p "$(dirname "$BASE_DIR")"
# 同秒重复启动也不能覆盖已有批次。
mkdir "$BASE_DIR"
printf 'resolver\tvariant\trepeat\tstatus\trun_root\treport_dir\texecution_mode\tgeneration_evidence\n' >"$STATUS_TSV"

prepare_queue() {
	local queue_dir="$1"
	"$DNSLABCTL_BIN" queue-snapshot-digest \
		--prepare-shared-queue \
		--source-dir "$TRANSCRIPT_SOURCE_DIR" \
		--queue-dir "$queue_dir" \
		--limit "$QUEUE_LIMIT" \
		--mode rq3
}

variant_env_value() {
	local variant="$1" key="$2"
	case "$variant/$key" in
		full_stack/ENABLE_DST1_MUTATOR|afl_only/ENABLE_DST1_MUTATOR) printf '1' ;;
		no_mutator/ENABLE_DST1_MUTATOR) printf '0' ;;
		full_stack/ENABLE_CACHE_DELTA|afl_only/ENABLE_CACHE_DELTA|no_mutator/ENABLE_CACHE_DELTA) printf '1' ;;
		full_stack/ENABLE_TRIAGE|afl_only/ENABLE_TRIAGE|no_mutator/ENABLE_TRIAGE) printf '1' ;;
		full_stack/ENABLE_SYMCC|no_mutator/ENABLE_SYMCC) printf '1' ;;
		afl_only/ENABLE_SYMCC) printf '0' ;;
		*) printf 'ASSERT FAIL: 未知 variant/key %s %s\n' "$variant" "$key" >&2; exit 1 ;;
	esac
}

resolve_report_dir() {
	local run_root="$1"
	find "$run_root" -type f -path '*/campaign_reports/*/summary.json' \
		-printf '%h\n' | sort | tail -n 1
}

salvage_run() {
	local run_root="$1" env_resolver="$2" variant="$3"
	if ! find "$run_root/follow_diff" -name sample.meta.json -print -quit | grep -q .; then
		return 1
	fi
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$run_root" \
		DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" \
		ENABLE_DST1_MUTATOR="$(variant_env_value "$variant" ENABLE_DST1_MUTATOR)" \
		ENABLE_CACHE_DELTA="$(variant_env_value "$variant" ENABLE_CACHE_DELTA)" \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC="$(variant_env_value "$variant" ENABLE_SYMCC)" \
		"$DNSLABCTL_BIN" triage-report >/dev/null
	env \
		ROOT_DIR="$ROOT_DIR" \
		WORK_DIR="$run_root" \
		DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" \
		ENABLE_DST1_MUTATOR="$(variant_env_value "$variant" ENABLE_DST1_MUTATOR)" \
		ENABLE_CACHE_DELTA="$(variant_env_value "$variant" ENABLE_CACHE_DELTA)" \
		ENABLE_TRIAGE=1 \
		ENABLE_SYMCC="$(variant_env_value "$variant" ENABLE_SYMCC)" \
		"$DNSLABCTL_BIN" campaign-report --root "$run_root/follow_diff" >/dev/null
}

run_resolver() {
	local resolver="$1" src="" build="" env_resolver="" queue_dir="$BASE_DIR/$resolver/afl_out/master/queue"
	case "$resolver" in
		unbound) src="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2"; build="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-build/unbound-afl"; env_resolver="unbound" ;;
		dnsmasq) src="$ROOT_DIR/experiments/subjects/dnsmasq/v2.92"; build="$ROOT_DIR/experiments/subjects/dnsmasq/v2.92-build"; env_resolver="dnsmasq" ;;
		smartdns) src="$ROOT_DIR/experiments/subjects/smartdns/Release47.1"; build="$ROOT_DIR/experiments/subjects/smartdns/Release47.1-build"; env_resolver="smartdns" ;;
		maradns) src="$ROOT_DIR/experiments/subjects/maradns/deadwood-3.3.02"; build="$ROOT_DIR/experiments/subjects/maradns/deadwood-3.3.02-build"; env_resolver="maradns" ;;
		knot) src="$ROOT_DIR/experiments/subjects/knot-resolver/v6.2.0"; build="$ROOT_DIR/experiments/subjects/knot-resolver/v6.2.0-build"; env_resolver="knot-resolver" ;;
		*) printf 'ASSERT FAIL: 未知 resolver %s\n' "$resolver" >&2; exit 1 ;;
	esac
	prepare_queue "$queue_dir"
	for variant in full_stack afl_only no_mutator; do
		local agg_root="$BASE_DIR/$resolver/$variant/aggregate_input"
		mkdir -p "$agg_root"
		for repeat in $(seq 1 "$REPEAT_COUNT"); do
			local run_root="$BASE_DIR/$resolver/$variant/run-$(printf '%02d' "$repeat")" report_dir="" run_status="fail"
			mkdir -p "$run_root"
			if env \
				ROOT_DIR="$ROOT_DIR" \
				WORK_DIR="$run_root" \
				FOLLOW_DIFF_SOURCE_DIR="$queue_dir" \
				DNS_DIFF_SECONDARY_RESOLVER="$env_resolver" \
				ENABLE_DST1_MUTATOR="$(variant_env_value "$variant" ENABLE_DST1_MUTATOR)" \
				ENABLE_CACHE_DELTA="$(variant_env_value "$variant" ENABLE_CACHE_DELTA)" \
				ENABLE_TRIAGE=1 \
				ENABLE_SYMCC="$(variant_env_value "$variant" ENABLE_SYMCC)" \
				BIND9_AFL_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl" \
					BIND9_SRC_TREE="$ROOT_DIR/experiments/subjects/bind9/v9.20.22" \
					BIND9_NAMED_CONF_TEMPLATE="$ROOT_DIR/named_experiment/runtime/named.conf" \
					RESPONSE_CORPUS_DIR="$ROOT_DIR/named_experiment/work/response_corpus" \
					UNBOUND_SRC_TREE="$src" \
					DNSMASQ_SRC_TREE="$src" \
					SMARTDNS_SRC_TREE="$src" \
					MARADNS_SRC_TREE="$src" \
					KNOT_RESOLVER_SRC_TREE="$src" \
					AFL_TREE="$build" \
					DNSMASQ_BUILD_TREE="$build" \
					SMARTDNS_BUILD_TREE="$build" \
					MARADNS_BUILD_TREE="$build" \
				KNOT_RESOLVER_BUILD_TREE="$build" \
				"$DNSLABCTL_BIN" campaign-close --budget-sec "$BUDGET_SEC"; then
				run_status="pass"
			elif salvage_run "$run_root" "$env_resolver" "$variant"; then
				run_status="salvaged"
			fi
			report_dir="$(resolve_report_dir "$run_root" || true)"
			if [ -n "$report_dir" ]; then
				ln -sfn "$report_dir" "$agg_root/run-$(printf '%02d' "$repeat")"
			fi
			printf '%s\t%s\t%s\t%s\t%s\t%s\tshared_queue_replay\tfalse\n' "$env_resolver" "$variant" "$repeat" "$run_status" "$run_root" "${report_dir:--}" >>"$STATUS_TSV"
			cleanup_run_root_artifacts "$run_root"
		done
		if find "$agg_root" -maxdepth 1 -mindepth 1 | grep -q .; then
			"$DNSLABCTL_BIN" campaign-aggregate --reports-root "$agg_root" --output-dir "$BASE_DIR/$resolver/$variant" >/dev/null
		fi
	done
}

for resolver in $RESOLVERS; do
	run_resolver "$resolver"
done

"$DNSLABCTL_BIN" batch-summary-rollup \
	--mode rq3-ablation \
	--base-dir "$BASE_DIR" \
	--queue-limit "$QUEUE_LIMIT" \
	--budget-sec "$BUDGET_SEC"

printf 'PASS: RQ3 shared_queue_replay 汇总已生成（非生成证据）: %s\n' "$BASE_DIR"

cleanup_experiment_base "$BASE_DIR"
