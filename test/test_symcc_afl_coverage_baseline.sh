#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

resolve_helper_bin() {
	find \
		"$ROOT_DIR/build/linux/x86_64/release/symcc_fuzzing_helper" \
		"$ROOT_DIR/util/symcc_fuzzing_cpp/build/linux/x86_64/release/symcc_fuzzing_helper" \
		-maxdepth 0 -type f -executable 2>/dev/null | xargs -r ls -1t | head -n 1 | grep .
}

ensure_helper_bin() {
	xmake f -P "$ROOT_DIR/util/symcc_fuzzing_cpp" -m release >/dev/null
	xmake b -P "$ROOT_DIR/util/symcc_fuzzing_cpp" symcc_fuzzing_helper >/dev/null
	local helper_bin=""
	helper_bin="$(resolve_helper_bin || true)"
	if [ -z "$helper_bin" ]; then
		printf 'ASSERT FAIL: 未找到 symcc_fuzzing_helper\n' >&2
		exit 1
	fi
	printf '%s\n' "$helper_bin"
}

assert_file_contains() {
	local path="$1"
	local expected="$2"
	if ! grep -Fq -- "$expected" "$path"; then
		printf 'ASSERT FAIL: 期望 %s 包含 %s\n' "$path" "$expected" >&2
		cat "$path" >&2
		exit 1
	fi
}

assert_no_symcc_feedback() {
	local queue_dir="$1"
	if find "$queue_dir" -maxdepth 1 -type f -name '*,symcc' -print -quit | grep -q .; then
		printf 'ASSERT FAIL: AFL 已知覆盖不应作为 SymCC 新覆盖回流\n' >&2
		find "$queue_dir" -maxdepth 1 -type f -print >&2
		exit 1
	fi
}

write_fixture_tools() {
	local bin_dir="$1"
	mkdir -p "$bin_dir"

	cat >"$bin_dir/afl-fuzz" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
	cat >"$bin_dir/afl-showmap" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
bitmap_out=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then
		bitmap_out="$2"
		shift 2
		continue
	fi
	last="$1"
	shift
done
printf '%s\n' "$last" >>"$SHOWMAP_LOG"
if [ -n "${SHOWMAP_LD_PATH_LOG:-}" ]; then
	printf '%s\n' "${LD_LIBRARY_PATH-}" >>"$SHOWMAP_LD_PATH_LOG"
fi
if [ -n "${SHOWMAP_RECOVER_DIR:-}" ] && [ -n "${SHOWMAP_RECOVER_AFTER_OUTPUT_CALL:-}" ]; then
	case "$last" in
	*/output/*)
		count_file="${SHOWMAP_COUNTER_FILE:?SHOWMAP_COUNTER_FILE required}"
		count=0
		if [ -f "$count_file" ]; then
			count="$(cat "$count_file")"
		fi
		count=$((count + 1))
		printf '%s\n' "$count" >"$count_file"
		if [ "$count" -ge "$SHOWMAP_RECOVER_AFTER_OUTPUT_CALL" ]; then
			chmod 0755 "$SHOWMAP_RECOVER_DIR"
		fi
		;;
	esac
fi
src_file="${TEST_RESPONSE_TAIL:-$last}"
idx="$(od -An -t u1 -v "$src_file" | awk '{for(i=1;i<=NF;i++) s+=$i} END{print (s+0)%64}')"
dd if=/dev/zero of="$bitmap_out" bs=1 count=64 status=none
printf '\x01' | dd of="$bitmap_out" bs=1 seek="$idx" count=1 conv=notrunc status=none
EOF
	cat >"$bin_dir/symcc-target" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${LD_LIBRARY_PATH-}" >"$LD_PATH_LOG"
if [ "${MAKE_SYMCC_QUEUE_READONLY:-0}" = "1" ]; then
	chmod 0555 "${SYMCC_QUEUE_DIR:?SYMCC_QUEUE_DIR required}"
fi
mkdir -p "$SYMCC_OUTPUT_DIR/not-a-testcase"
if [ "${OUTPUT_INVALID_DST1:-0}" = "1" ]; then
	printf 'not-a-dst1-transcript\n' >"$SYMCC_OUTPUT_DIR/id:000001"
elif [ "${OUTPUT_FROM_RESPONSE_TAIL:-0}" = "1" ]; then
	cp "$TEST_RESPONSE_TAIL" "$SYMCC_OUTPUT_DIR/id:000001"
elif [ "${ADD_RUNTIME_QUEUE:-0}" = "1" ]; then
	printf 'new\n' >"$AFL_QUEUE_DIR/id:000002,src:000001,+cov"
	printf 'new\n' >"$SYMCC_OUTPUT_DIR/id:000001"
elif [ "${OUTPUT_TWO_NEW_BYTES:-0}" = "1" ]; then
	printf 'B\n' >"$SYMCC_OUTPUT_DIR/id:000001"
	printf 'B\n' >"$SYMCC_OUTPUT_DIR/id:000002"
elif [ "${OUTPUT_NEW_BYTES:-0}" = "1" ]; then
	printf 'B\n' >"$SYMCC_OUTPUT_DIR/id:000001"
else
	cp "$1" "$SYMCC_OUTPUT_DIR/id:000001"
fi
EOF
	chmod +x "$bin_dir/afl-fuzz" "$bin_dir/afl-showmap" "$bin_dir/symcc-target"
}

write_valid_dst1() {
	local path="$1"
	{
		qname='\x05cache\x07example\x04test\x00'
		query='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'"$qname"'\x00\x01\x00\x01'
		response='\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00'"$qname"'\x00\x01\x00\x01'
		# length(query)=36 (0x0024)
		printf 'DST1\x01\x00\x24\x00\x24\x00\x24\x00'
		printf '%b%b%b' "$query" "$response" "$query"
	} >"$path"
}

run_helper_poison_contract() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$3"
	local queue_dir="$work_root/afl_out/exp/master/queue"

	env \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		OUTPUT_INVALID_DST1=1 \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v \
			--require-poison-eligible -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true
}

prepare_fixture() {
	local work_root="$1"
	local bin_dir="$2"
	local queue_dir="$work_root/afl_out/exp/master/queue"
	mkdir -p "$queue_dir"
	printf 'command_line : %s -i in -o out -- %s @@\n' \
		"$bin_dir/afl-fuzz" "$bin_dir/symcc-target" \
		>"$work_root/afl_out/exp/master/fuzzer_stats"
	printf '%s\n' "$queue_dir"
}

run_helper() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$3"
	local add_runtime_queue="$4"
	local queue_dir="$work_root/afl_out/exp/master/queue"

	env \
		LD_LIBRARY_PATH="$work_root/runtime-libs" \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		ADD_RUNTIME_QUEUE="$add_runtime_queue" \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true
}

run_helper_with_response_tails() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$3"
	local queue_dir="$work_root/afl_out/exp/master/queue"
	local response_dir="$work_root/response-tails"

	env \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		OUTPUT_FROM_RESPONSE_TAIL=1 \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v \
			-r "$response_dir" -e TEST_RESPONSE_TAIL -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true
}

scenario_initial_afl_baseline() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'new\n' >"$queue_dir/id:000001,orig:seed"
	run_helper "$helper_bin" "$work_root" "$bin_dir" 0

	assert_file_contains "$work_root/helper.log" 'Merged AFL queue coverage baseline: scanned=1 coverage_updates=1 total_scanned=1'
	assert_file_contains "$work_root/helper.log" 'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$queue_dir"
	if grep -Fq 'not-a-testcase' "$work_root/showmap.log"; then
		printf 'ASSERT FAIL: SymCC 输出目录不应作为 testcase 交给 showmap\n' >&2
		cat "$work_root/showmap.log" >&2
		exit 1
	fi
	if [ "$(cat "$work_root/ld-path.log")" != "$work_root/runtime-libs" ]; then
		printf 'ASSERT FAIL: SymCC target 未完整继承调用方 LD_LIBRARY_PATH\n' >&2
		cat "$work_root/ld-path.log" >&2
		exit 1
	fi
}

scenario_runtime_afl_queue_merge() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'old\n' >"$queue_dir/id:000001,orig:seed"
	run_helper "$helper_bin" "$work_root" "$bin_dir" 1

	assert_file_contains "$work_root/helper.log" 'total_scanned=1'
	assert_file_contains "$work_root/helper.log" 'Merged AFL queue coverage baseline: scanned=1 coverage_updates=1 total_scanned=2'
	assert_file_contains "$work_root/helper.log" 'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$queue_dir"
}

scenario_response_tail_is_part_of_baseline_identity() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'request-one\n' >"$queue_dir/id:000001,orig:seed"
	printf 'request-two\n' >"$queue_dir/id:000002,orig:seed"
	mkdir -p "$work_root/response-tails"
	printf 'tail-one\n' >"$work_root/response-tails/01.bin"
	printf 'tail-two\n' >"$work_root/response-tails/02.bin"

	run_helper_with_response_tails "$helper_bin" "$work_root" "$bin_dir"

	assert_file_contains "$work_root/helper.log" 'total_scanned=2 response_tail='
	assert_file_contains "$work_root/helper.log" 'total_scanned=4 response_tail='
	assert_file_contains "$work_root/helper.log" 'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$queue_dir"
}

scenario_poison_ineligible_output_rejected() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	write_valid_dst1 "$queue_dir/id:000001,orig:seed"
	run_helper_poison_contract "$helper_bin" "$work_root" "$bin_dir"

	assert_file_contains "$work_root/helper.log" \
		'Rejected poison-ineligible SymCC output'
	assert_file_contains "$work_root/helper.log" 'invalid_magic'
	assert_file_contains "$work_root/helper.log" \
		'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$queue_dir"
}

scenario_symcc_target_ld_library_path_isolation() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'A\n' >"$queue_dir/id:000001,orig:seed"

	env \
		LD_LIBRARY_PATH="$work_root/afl-libs" \
		SYMCC_TARGET_LD_LIBRARY_PATH="$work_root/symcc-libs" \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LD_PATH_LOG="$work_root/showmap-ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true

	if [ "$(cat "$work_root/ld-path.log")" != "$work_root/symcc-libs" ]; then
		printf 'ASSERT FAIL: SymCC target 未使用 SYMCC_TARGET_LD_LIBRARY_PATH\n' >&2
		cat "$work_root/ld-path.log" >&2
		exit 1
	fi
	assert_file_contains "$work_root/showmap-ld-path.log" "$work_root/afl-libs"
	if grep -Fq "$work_root/symcc-libs" "$work_root/showmap-ld-path.log"; then
		printf 'ASSERT FAIL: afl-showmap 不应继承 SYMCC_TARGET_LD_LIBRARY_PATH\n' >&2
		cat "$work_root/showmap-ld-path.log" >&2
		exit 1
	fi
}

scenario_unwritable_afl_queue_fails_honestly() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'A\n' >"$queue_dir/id:000001,orig:seed"
	chmod 0555 "$queue_dir"

	env \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		OUTPUT_NEW_BYTES=1 \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true

	chmod 0755 "$queue_dir"
	assert_file_contains "$work_root/helper.log" 'Failed to copy to AFL queue:'
	assert_file_contains "$work_root/helper.log" 'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$queue_dir"
	if [ "$(find "$work_root/afl_out/exp/exp_symcc/queue" -maxdepth 1 -type f | wc -l)" -ne 0 ]; then
		printf 'ASSERT FAIL: AFL 队列失败后 SymCC 队列未回滚\n' >&2
		ls -la "$work_root/afl_out/exp/exp_symcc/queue" >&2
		exit 1
	fi
}

scenario_afl_queue_recovery_preserves_new_coverage() {
	local helper_bin="$1"
	local work_root="$2"
	local bin_dir="$work_root/bin"
	local queue_dir=""

	write_fixture_tools "$bin_dir"
	queue_dir="$(prepare_fixture "$work_root" "$bin_dir")"
	printf 'A\n' >"$queue_dir/id:000001,orig:seed"
	chmod 0555 "$queue_dir"

	env \
		LD_PATH_LOG="$work_root/ld-path.log" \
		SHOWMAP_LOG="$work_root/showmap.log" \
		AFL_QUEUE_DIR="$queue_dir" \
		OUTPUT_TWO_NEW_BYTES=1 \
		SHOWMAP_RECOVER_DIR="$queue_dir" \
		SHOWMAP_RECOVER_AFTER_OUTPUT_CALL=2 \
		SHOWMAP_COUNTER_FILE="$work_root/showmap.counter" \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$work_root/afl_out" -n exp -v -- \
			"$bin_dir/symcc-target" @@ >"$work_root/helper.log" 2>&1 || true

	chmod 0755 "$queue_dir"
	assert_file_contains "$work_root/helper.log" 'Failed to copy to AFL queue:'
	assert_file_contains "$work_root/helper.log" 'Generated 2 test cases, copied 1 to AFL queue'
	if [ "$(find "$queue_dir" -maxdepth 1 -type f -name '*,symcc' | wc -l)" -ne 1 ]; then
		printf 'ASSERT FAIL: 恢复 AFL 队列写权限后同一新边未成功回流\n' >&2
		ls -la "$queue_dir" >&2
		cat "$work_root/helper.log" >&2
		exit 1
	fi
	if [ "$(find "$work_root/afl_out/exp/exp_symcc/queue" -maxdepth 1 -type f | wc -l)" -ne 1 ]; then
		printf 'ASSERT FAIL: SymCC 队列文件数应为 1\n' >&2
		ls -la "$work_root/afl_out/exp/exp_symcc/queue" >&2
		exit 1
	fi
}

scenario_unwritable_symcc_queue_fails_honestly_and_recovers() {
	local helper_bin="$1"
	local work_root="$2"

	# Subcase 1: SymCC queue stays unwritable -> fails honestly, does not copy to AFL or count New
	local sub1="$work_root/sub1"
	local bin1="$sub1/bin"
	local q1=""
	write_fixture_tools "$bin1"
	q1="$(prepare_fixture "$sub1" "$bin1")"
	printf 'A\n' >"$q1/id:000001,orig:seed"

	env \
		LD_PATH_LOG="$sub1/ld-path.log" \
		SHOWMAP_LOG="$sub1/showmap.log" \
		AFL_QUEUE_DIR="$q1" \
		MAKE_SYMCC_QUEUE_READONLY=1 \
		SYMCC_QUEUE_DIR="$sub1/afl_out/exp/exp_symcc/queue" \
		OUTPUT_NEW_BYTES=1 \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$sub1/afl_out" -n exp -v -- \
			"$bin1/symcc-target" @@ >"$sub1/helper.log" 2>&1 || true

	chmod 0755 "$sub1/afl_out/exp/exp_symcc/queue" 2>/dev/null || true
	assert_file_contains "$sub1/helper.log" 'Failed to copy to SymCC queue:'
	assert_file_contains "$sub1/helper.log" 'Generated 1 test cases, copied 0 to AFL queue'
	assert_no_symcc_feedback "$q1"
	if [ "$(find "$sub1/afl_out/exp/exp_symcc/queue" -maxdepth 1 -type f | wc -l)" -ne 0 ]; then
		printf 'ASSERT FAIL: SymCC 队列只读失败场景不应保留队列文件\n' >&2
		exit 1
	fi

	# Subcase 2: SymCC queue recovers before second same-edge candidate -> second succeeds cleanly
	local sub2="$work_root/sub2"
	local bin2="$sub2/bin"
	local q2=""
	write_fixture_tools "$bin2"
	q2="$(prepare_fixture "$sub2" "$bin2")"
	printf 'A\n' >"$q2/id:000001,orig:seed"

	env \
		LD_PATH_LOG="$sub2/ld-path.log" \
		SHOWMAP_LOG="$sub2/showmap.log" \
		AFL_QUEUE_DIR="$q2" \
		MAKE_SYMCC_QUEUE_READONLY=1 \
		SYMCC_QUEUE_DIR="$sub2/afl_out/exp/exp_symcc/queue" \
		OUTPUT_TWO_NEW_BYTES=1 \
		SHOWMAP_RECOVER_DIR="$sub2/afl_out/exp/exp_symcc/queue" \
		SHOWMAP_RECOVER_AFTER_OUTPUT_CALL=2 \
		SHOWMAP_COUNTER_FILE="$sub2/showmap.counter" \
		timeout -k 1 2 "$helper_bin" \
			-a master -o "$sub2/afl_out" -n exp -v -- \
			"$bin2/symcc-target" @@ >"$sub2/helper.log" 2>&1 || true

	chmod 0755 "$sub2/afl_out/exp/exp_symcc/queue" 2>/dev/null || true
	assert_file_contains "$sub2/helper.log" 'Failed to copy to SymCC queue:'
	assert_file_contains "$sub2/helper.log" 'Generated 2 test cases, copied 1 to AFL queue'
	if [ "$(find "$q2" -maxdepth 1 -type f -name '*,symcc' | wc -l)" -ne 1 ]; then
		printf 'ASSERT FAIL: SymCC 队列恢复后同边候选未回流到 AFL 队列\n' >&2
		ls -la "$q2" >&2
		cat "$sub2/helper.log" >&2
		exit 1
	fi
	if [ "$(find "$sub2/afl_out/exp/exp_symcc/queue" -maxdepth 1 -type f | wc -l)" -ne 1 ]; then
		printf 'ASSERT FAIL: SymCC 队列恢复后队列文件数应为 1\n' >&2
		ls -la "$sub2/afl_out/exp/exp_symcc/queue" >&2
		exit 1
	fi
}

main() {
	local helper_bin=""
	local work_root=""
	helper_bin="$(ensure_helper_bin)"
	work_root="$(mktemp -d "${TMPDIR:-/tmp}/symcc-afl-baseline.XXXXXX")"
	trap 'chmod -R u+rwx "${work_root:-}" 2>/dev/null || true; rm -rf "${work_root:-}"' EXIT

	scenario_initial_afl_baseline "$helper_bin" "$work_root/initial"
	scenario_runtime_afl_queue_merge "$helper_bin" "$work_root/runtime"
	scenario_response_tail_is_part_of_baseline_identity "$helper_bin" "$work_root/response-tail"
	scenario_poison_ineligible_output_rejected "$helper_bin" "$work_root/poison-contract"
	scenario_symcc_target_ld_library_path_isolation "$helper_bin" "$work_root/ld-isolation"
	scenario_unwritable_afl_queue_fails_honestly "$helper_bin" "$work_root/unwritable-queue"
	scenario_afl_queue_recovery_preserves_new_coverage "$helper_bin" "$work_root/afl-recovery"
	scenario_unwritable_symcc_queue_fails_honestly_and_recovers "$helper_bin" "$work_root/symcc-queue-fail"
	printf 'PASS: SymCC AFL-relative coverage regression test passed\n'
}

main "$@"
