#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAMED_WRAPPER="$ROOT_DIR/named_experiment/run_named_afl_symcc.sh"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-seed-provenance.XXXXXX")"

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

assert_seed_provenance_payload() {
	local path="$1"
	local expected_cold_start="$2"
	local expected_source_dir="$3"
	local expected_stable_input_dir="$4"
	local expected_method="$5"
	local exp_src exp_stable src_val stable_val
	exp_src="$(cd "$expected_source_dir" && pwd -P)"
	exp_stable="$(cd "$expected_stable_input_dir" && pwd -P)"
	src_val="$(jq -r '.seed_source_dir // ""' "$path")"
	stable_val="$(jq -r '.stable_input_dir // ""' "$path")"
	[ -d "$src_val" ] && src_val="$(cd "$src_val" && pwd -P)"
	[ -d "$stable_val" ] && stable_val="$(cd "$stable_val" && pwd -P)"

	jq -e --argjson cs "$expected_cold_start" --arg m "$expected_method" '
	  has("cold_start") and has("seed_source_dir") and has("seed_materialization_method") and
	  has("seed_snapshot_id") and has("regen_seeds") and has("refilter_queries") and
	  has("stable_input_dir") and has("recorded_at") and
	  .cold_start == $cs and
	  .seed_materialization_method == $m and
	  .regen_seeds == false and
	  .refilter_queries == false and
	  (.seed_snapshot_id | type == "string" and length == 40) and
	  (.recorded_at | type == "string" and length > 0)
	' "$path" >/dev/null || {
		printf 'ASSERT FAIL: seed provenance 校验失败: %s\n' "$path" >&2
		cat "$path" >&2
		exit 1
	}
	[ "$src_val" = "$exp_src" ] || {
		printf 'ASSERT FAIL: seed_source_dir=%s != %s\n' "$src_val" "$exp_src" >&2
		exit 1
	}
	[ "$stable_val" = "$exp_stable" ] || {
		printf 'ASSERT FAIL: stable_input_dir=%s != %s\n' "$stable_val" "$exp_stable" >&2
		exit 1
	}
}

SCENARIO_WORK="$WORKDIR/work"
export BIND9_WORK_DIR="$SCENARIO_WORK"
STABLE_INPUT_DIR="$SCENARIO_WORK/stable_transcript_corpus"
SOURCE_DIR="$SCENARIO_WORK/transcript_corpus"
RESPONSE_DIR="$SCENARIO_WORK/response_corpus"
SIDE_CAR="$SCENARIO_WORK/producer_seed_provenance.json"
STATUS_OUT="$WORKDIR/status.txt"

mkdir -p "$STABLE_INPUT_DIR" "$SOURCE_DIR" "$RESPONSE_DIR"
printf 'stable-seed\n' >"$STABLE_INPUT_DIR/id_000000_seed"

env \
	WORK_DIR="$SCENARIO_WORK" \
	FUZZ_PROFILE=poison-stateful \
	REGEN_SEEDS=0 \
	REFILTER_QUERIES=0 \
	bash -c '
		set -euo pipefail
		source "$1"
		write_seed_provenance_sidecar \
			0 \
			"$2" \
			"$2" \
			"reused_filtered_corpus"
	' _ "$NAMED_WRAPPER" "$STABLE_INPUT_DIR" >/dev/null

assert_file_exists "$SIDE_CAR"
assert_seed_provenance_payload \
	"$SIDE_CAR" \
	false \
	"$STABLE_INPUT_DIR" \
	"$STABLE_INPUT_DIR" \
	"reused_filtered_corpus"

env \
	WORK_DIR="$SCENARIO_WORK" \
	FUZZ_PROFILE=poison-stateful \
	bash -c '
		set -euo pipefail
		source "$1"
		show_seed_provenance_summary
	' _ "$NAMED_WRAPPER" >"$STATUS_OUT"

grep -Fq -- "$SIDE_CAR" "$STATUS_OUT" || {
	printf 'ASSERT FAIL: status 输出未包含 provenance sidecar 路径\n' >&2
	cat "$STATUS_OUT" >&2
	exit 1
}
grep -Fq -- 'reused_filtered_corpus' "$STATUS_OUT" || {
	printf 'ASSERT FAIL: status 输出未包含 provenance materialization method\n' >&2
	cat "$STATUS_OUT" >&2
	exit 1
}

# 显式 seed 保持原值；执行身份独立生成，不能拿内容摘要代替。
for seed in 0 7 0007 2147483648 4294967295 9223372036854775807; do
	env WORK_DIR="$SCENARIO_WORK" PRODUCER_RANDOM_SEED="$seed" \
		bash -c '
			source "$1"
			initialize_execution_identity
			[ "$PRODUCER_RANDOM_SEED" = "$2" ] || {
				printf "ASSERT FAIL: 显式 seed %s 被覆盖为 %s\n" "$2" "$PRODUCER_RANDOM_SEED" >&2
				exit 1
			}
			[[ "$PRODUCER_RUN_ID" =~ ^[0-9a-f]{32}$ ]]
		' _ "$NAMED_WRAPPER" "$seed"
done

env -u PRODUCER_RANDOM_SEED WORK_DIR="$SCENARIO_WORK" bash -c '
	source "$1"
	initialize_execution_identity
	[[ "$PRODUCER_RANDOM_SEED" =~ ^[0-9]+$ ]]
	[ "$PRODUCER_RANDOM_SEED" -le 9223372036854775807 ]
	[[ "$PRODUCER_RUN_ID" =~ ^[0-9a-f]{32}$ ]]
' _ "$NAMED_WRAPPER"

# 非法输入必须在 prepare/stop/cleanup 和 manifest 写入之前拒绝。
for seed in -1 +1 1.5 1e2 0x10 ' 7' '7 ' $'7\n' nope 9223372036854775808 18446744073709551616; do
	for action in initialize_execution_identity start_all run_for_duration; do
		printf '旧 manifest 不可改写\n' >"$SCENARIO_WORK/producer_execution_manifest.json"
		cp "$SCENARIO_WORK/producer_execution_manifest.json" "$WORKDIR/manifest.before"
		rm -f "$SCENARIO_WORK/unexpected-action"
		if env WORK_DIR="$SCENARIO_WORK" PRODUCER_RANDOM_SEED="$seed" \
			bash -c '
				source "$1"
				prepare_all() { touch "$WORK_DIR/unexpected-action"; exit 91; }
				stop_all() { touch "$WORK_DIR/unexpected-action"; }
				cleanup_output() { touch "$WORK_DIR/unexpected-action"; }
				"$2"
			' _ "$NAMED_WRAPPER" "$action" >"$WORKDIR/invalid.log" 2>&1; then
			printf 'ASSERT FAIL: %s 接受非法 seed %q\n' "$action" "$seed" >&2
			exit 1
		fi
		grep -q 'PRODUCER_RANDOM_SEED' "$WORKDIR/invalid.log"
		[ ! -e "$SCENARIO_WORK/unexpected-action" ]
		cmp "$WORKDIR/manifest.before" "$SCENARIO_WORK/producer_execution_manifest.json"
	done
done

printf 'PASS: named seed provenance regression test passed\n'
