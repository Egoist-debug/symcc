#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/real_experiment_paths.sh"

STAMP="${STAMP:-$(date -u +%Y%m%d_%H%M%S)}"
DNSLABCTL_BIN="${DNSLABCTL_BIN:-$ROOT_DIR/build/linux/x86_64/release/dnslabctl}"
DEFAULT_RESULT_ROOT_BASE="$ROOT_DIR/experiments/results/real_campaign_matrix_batch"
RESULT_ROOT_BASE="${RESULT_ROOT_BASE:-$DEFAULT_RESULT_ROOT_BASE}"
BASE_DIR="$RESULT_ROOT_BASE/$STAMP"
STATUS_TSV="$BASE_DIR/matrix_run_status.tsv"
SUCCESSFUL_ROOTS=()

REPEAT_COUNT="${REPEAT_COUNT:-2}"
BUDGET_SEC="${BUDGET_SEC:-5}"
QUEUE_LIMIT="${QUEUE_LIMIT:-0}"
RESOLVERS="${RESOLVERS:-unbound dnsmasq smartdns maradns knot-resolver}"
PRODUCER_QUEUE_DIR="${PRODUCER_QUEUE_DIR:-}"
PRODUCER_PROVENANCE_FILE="${PRODUCER_PROVENANCE_FILE:-}"
TRANSCRIPT_SOURCE_DIR="${TRANSCRIPT_SOURCE_DIR:-}"
RESPONSE_CORPUS_DIR="${RESPONSE_CORPUS_DIR:-$(default_response_corpus_dir)}"
BIND9_SRC_TREE="${BIND9_SRC_TREE:-$(resolver_src_root bind9)}"
BIND9_AFL_TREE="${BIND9_AFL_TREE:-$(bind9_afl_tree)}"

mkdir -p "$BASE_DIR"
cat >"$STATUS_TSV" <<'EOF'
resolver	status	work_root	matrix_file
EOF

matrix_file_for() {
	case "$(resolver_normalize_name "$1")" in
		unbound) printf '%s\n' "$ROOT_DIR/experiments/matrices/poison_stateful_longbudget_matrix.json" ;;
		dnsmasq) printf '%s\n' "$ROOT_DIR/experiments/matrices/poison_stateful_dnsmasq_matrix.json" ;;
		smartdns) printf '%s\n' "$ROOT_DIR/experiments/matrices/poison_stateful_smartdns_matrix.json" ;;
		maradns) printf '%s\n' "$ROOT_DIR/experiments/matrices/poison_stateful_maradns_matrix.json" ;;
		knot-resolver) printf '%s\n' "$ROOT_DIR/experiments/matrices/poison_stateful_knot_matrix.json" ;;
		*)
			printf '未知 resolver: %s\n' "$1" >&2
			return 1
			;;
	esac
}

prepare_work_root() {
	local work_root="$1"
	env \
		PRODUCER_QUEUE_DIR="$PRODUCER_QUEUE_DIR" \
		PRODUCER_PROVENANCE_FILE="$PRODUCER_PROVENANCE_FILE" \
		TRANSCRIPT_SOURCE_DIR="$TRANSCRIPT_SOURCE_DIR" \
		QUEUE_LIMIT="$QUEUE_LIMIT" \
		"$DNSLABCTL_BIN" queue-snapshot-digest \
			--prepare-work-root \
			--work-root "$work_root"
}

run_matrix() {
	local resolver="$1"
	local normalized_resolver
	local matrix_file
	local work_root
	local secondary_src
	local secondary_build

	normalized_resolver="$(resolver_normalize_name "$resolver")"
	matrix_file="$(matrix_file_for "$normalized_resolver")"
	work_root="$BASE_DIR/$normalized_resolver"
	secondary_src="$(resolver_src_root "$normalized_resolver")"
	if [ "$normalized_resolver" = "unbound" ]; then
		secondary_build="${AFL_TREE:-$(unbound_afl_tree)}"
	else
		secondary_build="$(resolver_build_root "$normalized_resolver")"
	fi

	prepare_work_root "$work_root" >/dev/null
	if env \
		ROOT_DIR="$ROOT_DIR" \
		BIND9_AFL_TREE="$BIND9_AFL_TREE" \
		BIND9_SRC_TREE="$BIND9_SRC_TREE" \
		BIND9_NAMED_CONF_TEMPLATE="$ROOT_DIR/named_experiment/runtime/named.conf" \
		RESPONSE_CORPUS_DIR="$RESPONSE_CORPUS_DIR" \
		UNBOUND_SRC_TREE="$secondary_src" \
		DNSMASQ_SRC_TREE="$secondary_src" \
		SMARTDNS_SRC_TREE="$secondary_src" \
		MARADNS_SRC_TREE="$secondary_src" \
		KNOT_RESOLVER_SRC_TREE="$secondary_src" \
		AFL_TREE="$secondary_build" \
		DNSMASQ_BUILD_TREE="$secondary_build" \
		SMARTDNS_BUILD_TREE="$secondary_build" \
		MARADNS_BUILD_TREE="$secondary_build" \
		KNOT_RESOLVER_BUILD_TREE="$secondary_build" \
		CAMPAIGN_MATRIX_LIVE_SOURCE_QUEUE_DIR="$PRODUCER_QUEUE_DIR" \
		CAMPAIGN_MATRIX_LIVE_SOURCE_QUEUE_LIMIT="$QUEUE_LIMIT" \
		"$DNSLABCTL_BIN" campaign-matrix \
			--matrix-file "$matrix_file" \
			--budget-sec "$BUDGET_SEC" \
			--repeat "$REPEAT_COUNT" \
			--work-root "$work_root"; then
		printf '%s\tpass\t%s\t%s\n' "$normalized_resolver" "$work_root" "$matrix_file" >>"$STATUS_TSV"
		SUCCESSFUL_ROOTS+=("$work_root")
	else
		printf '%s\tfail\t%s\t%s\n' "$normalized_resolver" "$work_root" "$matrix_file" >>"$STATUS_TSV"
	fi
}

for resolver in $RESOLVERS; do
	run_matrix "$resolver"
done

if [ "${#SUCCESSFUL_ROOTS[@]}" -eq 0 ]; then
	printf 'ASSERT FAIL: 没有任何 resolver matrix 成功落盘\n' >&2
	exit 1
fi

AGGREGATE_ARGS=()
for work_root in "${SUCCESSFUL_ROOTS[@]}"; do
	AGGREGATE_ARGS+=(--matrix-root "$work_root")
done

"$DNSLABCTL_BIN" resolver-matrix-aggregate \
	"${AGGREGATE_ARGS[@]}" \
	--output-dir "$BASE_DIR/_resolver_summary"

printf '%s\n' "$BASE_DIR"
