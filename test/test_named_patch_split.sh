#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_PATH="$ROOT_DIR/named_experiment/run_named_afl_symcc.sh"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-patch-split.XXXXXX")"
EVIDENCE_DIR="$ROOT_DIR/.sisyphus/evidence/task-3-patch-split"
PATCH_VARIANT_REQUESTED="${PATCH_VARIANT:-fuzz}"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

source "$SCRIPT_PATH"
PATCH_VARIANT_UNDER_TEST="$(normalize_patch_variant "$PATCH_VARIANT_REQUESTED")"

assert_same_file() {
	local expected="$1"
	local actual="$2"
	if ! cmp -s "$expected" "$actual"; then
		printf 'ASSERT FAIL: 文件内容不一致: %s <-> %s\n' "$expected" "$actual" >&2
		exit 1
	fi
}

assert_file_contains_text() {
	local path="$1"
	local text="$2"
	if ! grep -Fq -- "$text" "$path"; then
		printf 'ASSERT FAIL: 期望 %s 包含 %s\n' "$path" "$text" >&2
		exit 1
	fi
}

prepare_baseline_tree() {
	local tree="$1"
	mkdir -p \
		"$tree/bin/named/include/named" \
		"$tree/lib/dns/include/dns" \
		"$tree/lib/isc/include/isc" \
		"$tree/lib/ns"
	printf 'baseline makefile\n' >"$tree/bin/named/Makefile.am"
	printf 'baseline main\n' >"$tree/bin/named/main.c"
	printf 'baseline fuzz\n' >"$tree/bin/named/fuzz.c"
	printf 'baseline orchestrator\n' >"$tree/bin/named/resolver_afl_symcc_orchestrator.c"
	printf 'baseline mutator\n' >"$tree/bin/named/resolver_afl_symcc_mutator_server.c"
	printf 'baseline orchestrator header\n' >"$tree/bin/named/include/named/resolver_afl_symcc_orchestrator.h"
	printf 'baseline mutator header\n' >"$tree/bin/named/include/named/resolver_afl_symcc_mutator_server.h"
	printf 'baseline dispatch\n' >"$tree/lib/dns/dispatch.c"
	printf 'baseline dispatch header\n' >"$tree/lib/dns/include/dns/dispatch.h"
	printf 'baseline print header\n' >"$tree/lib/isc/include/isc/print.h"
	printf 'baseline managers\n' >"$tree/lib/isc/managers.c"
	printf 'baseline client\n' >"$tree/lib/ns/client.c"
}

assert_diff_variant_tree() {
	local tree="$1"
	assert_same_file "$PATCH_ROOT/cache/bind9/bin/named/Makefile.am" "$tree/bin/named/Makefile.am"
	assert_same_file "$PATCH_ROOT/cache/bind9/bin/named/main.c" "$tree/bin/named/main.c"
	assert_same_file "$PATCH_ROOT/cache/bind9/bin/named/resolver_afl_symcc_orchestrator.c" "$tree/bin/named/resolver_afl_symcc_orchestrator.c"
	assert_same_file "$PATCH_ROOT/cache/bind9/bin/named/resolver_afl_symcc_mutator_server.c" "$tree/bin/named/resolver_afl_symcc_mutator_server.c"
	assert_same_file "$PATCH_ROOT/cache/bind9/include/named/resolver_afl_symcc_orchestrator.h" "$tree/bin/named/include/named/resolver_afl_symcc_orchestrator.h"
	assert_same_file "$PATCH_ROOT/cache/bind9/include/named/resolver_afl_symcc_mutator_server.h" "$tree/bin/named/include/named/resolver_afl_symcc_mutator_server.h"
	assert_same_file "$PATCH_ROOT/cache/bind9/lib/dns/dispatch.c" "$tree/lib/dns/dispatch.c"
	assert_same_file "$PATCH_ROOT/cache/bind9/lib/dns/include/dns/dispatch.h" "$tree/lib/dns/include/dns/dispatch.h"
	assert_same_file "$PATCH_ROOT/cache/bind9/lib/isc/managers.c" "$tree/lib/isc/managers.c"
	# client.c 自 sendcb 拦截修复后由两个 variant 共同覆盖
	assert_same_file "$PATCH_ROOT/cache/bind9/lib/ns/client.c" "$tree/lib/ns/client.c"
	assert_file_contains_text "$tree/bin/named/fuzz.c" "baseline fuzz"
}

assert_fuzz_variant_tree() {
	local tree="$1"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/bin/named/Makefile.am" "$tree/bin/named/Makefile.am"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/bin/named/main.c" "$tree/bin/named/main.c"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/bin/named/resolver_afl_symcc_orchestrator.c" "$tree/bin/named/resolver_afl_symcc_orchestrator.c"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/bin/named/resolver_afl_symcc_mutator_server.c" "$tree/bin/named/resolver_afl_symcc_mutator_server.c"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/include/named/resolver_afl_symcc_orchestrator.h" "$tree/bin/named/include/named/resolver_afl_symcc_orchestrator.h"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/include/named/resolver_afl_symcc_mutator_server.h" "$tree/bin/named/include/named/resolver_afl_symcc_mutator_server.h"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/lib/dns/dispatch.c" "$tree/lib/dns/dispatch.c"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/lib/dns/include/dns/dispatch.h" "$tree/lib/dns/include/dns/dispatch.h"
	assert_same_file "$PATCH_ROOT/fuzz/bind9/lib/isc/managers.c" "$tree/lib/isc/managers.c"
	# client.c 自 sendcb 拦截修复后由两个 variant 共同覆盖
	assert_same_file "$PATCH_ROOT/fuzz/bind9/lib/ns/client.c" "$tree/lib/ns/client.c"
	assert_file_contains_text "$tree/bin/named/fuzz.c" "baseline fuzz"
}

run_variant_case() {
	local variant="$1"
	local src_tree="$WORKDIR/$variant/src"
	local afl_tree="$WORKDIR/$variant/afl"
	local symcc_tree="$WORKDIR/$variant/symcc"
	local evidence_file="$EVIDENCE_DIR/$variant.txt"

	prepare_baseline_tree "$src_tree"
	prepare_baseline_tree "$afl_tree"
	prepare_baseline_tree "$symcc_tree"

	SRC_TREE="$src_tree"
	AFL_TREE="$afl_tree"
	SYMCC_TREE="$symcc_tree"
	sync_patch "$variant"

	case "$variant" in
	cache)
		assert_diff_variant_tree "$src_tree"
		assert_diff_variant_tree "$afl_tree"
		assert_diff_variant_tree "$symcc_tree"
		mkdir -p "$(dirname "$evidence_file")"
		cat >"$evidence_file" <<'EOF'
variant=cache
resolver=bind9
overwritten=cache/bind9/bin/named/Makefile.am
overwritten=cache/bind9/bin/named/main.c
overwritten=cache/bind9/bin/named/resolver_afl_symcc_orchestrator.c
overwritten=cache/bind9/bin/named/resolver_afl_symcc_mutator_server.c
overwritten=cache/bind9/include/named/resolver_afl_symcc_orchestrator.h
overwritten=cache/bind9/include/named/resolver_afl_symcc_mutator_server.h
overwritten=cache/bind9/lib/dns/dispatch.c
overwritten=cache/bind9/lib/dns/include/dns/dispatch.h
overwritten=cache/bind9/lib/isc/managers.c
overwritten=cache/bind9/lib/ns/client.c
retained=bin/named/fuzz.c
EOF
		;;
	fuzz)
		assert_fuzz_variant_tree "$src_tree"
		assert_fuzz_variant_tree "$afl_tree"
		assert_fuzz_variant_tree "$symcc_tree"
		mkdir -p "$(dirname "$evidence_file")"
		cat >"$evidence_file" <<'EOF'
variant=fuzz
resolver=bind9
overwritten=fuzz/bind9/bin/named/Makefile.am
overwritten=fuzz/bind9/bin/named/main.c
overwritten=fuzz/bind9/bin/named/resolver_afl_symcc_orchestrator.c
overwritten=fuzz/bind9/bin/named/resolver_afl_symcc_mutator_server.c
overwritten=fuzz/bind9/include/named/resolver_afl_symcc_orchestrator.h
overwritten=fuzz/bind9/include/named/resolver_afl_symcc_mutator_server.h
overwritten=fuzz/bind9/lib/dns/dispatch.c
overwritten=fuzz/bind9/lib/dns/include/dns/dispatch.h
overwritten=fuzz/bind9/lib/isc/managers.c
overwritten=fuzz/bind9/lib/ns/client.c
retained=bin/named/fuzz.c
EOF
		;;
	*)
		printf 'ASSERT FAIL: 不支持的 PATCH_VARIANT=%s\n' "$variant" >&2
		exit 1
		;;
	esac
}

run_variant_switch_case() {
	local from_variant="$1"
	local to_variant="$2"
	local case_name="${from_variant}-to-${to_variant}"
	local src_tree="$WORKDIR/$case_name/src"
	local afl_tree="$WORKDIR/$case_name/afl"
	local symcc_tree="$WORKDIR/$case_name/symcc"
	local evidence_file="$EVIDENCE_DIR/$case_name.txt"

	prepare_baseline_tree "$src_tree"
	prepare_baseline_tree "$afl_tree"
	prepare_baseline_tree "$symcc_tree"

	SRC_TREE="$src_tree"
	AFL_TREE="$afl_tree"
	SYMCC_TREE="$symcc_tree"
	sync_patch "$from_variant"
	sync_patch "$to_variant"

	case "$to_variant" in
	cache)
		assert_diff_variant_tree "$src_tree"
		assert_diff_variant_tree "$afl_tree"
		assert_diff_variant_tree "$symcc_tree"
		;;
	fuzz)
		assert_fuzz_variant_tree "$src_tree"
		assert_fuzz_variant_tree "$afl_tree"
		assert_fuzz_variant_tree "$symcc_tree"
		;;
	*)
		printf 'ASSERT FAIL: 不支持的 PATCH_VARIANT 切换目标=%s\n' "$to_variant" >&2
		exit 1
		;;
	esac

	mkdir -p "$(dirname "$evidence_file")"
	printf 'from=%s\nto=%s\nresult=pass\n' "$from_variant" "$to_variant" >"$evidence_file"
}

case "$PATCH_VARIANT_UNDER_TEST" in
cache|fuzz)
	run_variant_case "$PATCH_VARIANT_UNDER_TEST"
	run_variant_switch_case cache fuzz
	run_variant_switch_case fuzz cache
	printf 'PASS: patch split variant %s verified\n' "$PATCH_VARIANT_REQUESTED"
	;;
*)
	printf 'ASSERT FAIL: 不支持的 PATCH_VARIANT=%s\n' "$PATCH_VARIANT_REQUESTED" >&2
	exit 1
	;;
esac
