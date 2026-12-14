#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_run_manifest.sh"
LOCK_FILE="${LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
RELEASE_DIR="$ROOT_DIR/build/linux/x86_64/release"
SYMCC_BIN="$RELEASE_DIR/symcc"
SYMCXX_BIN="$RELEASE_DIR/sym++"
AFL_CC_BIN="${AFL_CC_BIN:-$(command -v afl-clang-fast || echo /usr/local/bin/afl-clang-fast)}"
JOBS="${JOBS:-$(nproc)}"
VERIFY_ONLY=0
REBUILD=0
TARGETS_CSV="zlib,libpng,c-ares,libpcap,dnsmasq,unbound,bind9"

usage() {
	cat <<'EOF'
Usage: scripts/build_structured_benchmarks.sh [options]
  --verify-only         Skip builds; verify commits, patch SHA-256 & clean apply, seed SHA-256, binaries, and dynamic linkage.
  --targets <csv>       Comma-separated subset of targets (default: zlib,libpng,c-ares,libpcap,dnsmasq,unbound,bind9).
  --jobs <N>            Parallel build jobs (default: nproc).
  --rebuild             Force clean rebuild of selected targets.
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--verify-only) VERIFY_ONLY=1; shift ;;
		--rebuild) REBUILD=1; shift ;;
		--targets) TARGETS_CSV="$2"; shift 2 ;;
		--jobs) JOBS="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[bench-build] %s\n' "$*"; }
die() { printf '[bench-build][ERROR] %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || die "jq is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v patch >/dev/null 2>&1 || die "GNU patch is required"
[ -f "$LOCK_FILE" ] || die "missing lockfile: $LOCK_FILE"
jq empty "$LOCK_FILE" || die "invalid JSON in $LOCK_FILE"

ensure_core_tools() {
	if [ ! -x "$SYMCC_BIN" ] || [ ! -f "$RELEASE_DIR/libsymcc-rt.so" ] || \
	   [ ! -x "$RELEASE_DIR/symcc_fuzzing_helper" ] || [ ! -x "$RELEASE_DIR/dnslabctl" ] || \
	   [ ! -f "$RELEASE_DIR/libafl_dst1_mutator.so" ]; then
		log "building core SymCC / dnslabctl release artifacts via xmake"
		(
			cd "$ROOT_DIR"
			xmake b SymCCRuntime_shared
			xmake b SymCC
			xmake b symcc_fuzzing_helper
			xmake b dnslabctl
			xmake b afl_dst1_mutator
		)
	fi
	[ -x "$AFL_CC_BIN" ] || die "afl-clang-fast not found at $AFL_CC_BIN"
	[ -x "$SYMCC_BIN" ] || die "symcc not found at $SYMCC_BIN"
	[ -f "$RELEASE_DIR/libsymcc-rt.so" ] || die "libsymcc-rt.so missing"
}

lock_get() {
	local target="$1"
	local expr="$2"
	jq -er --arg t "$target" ".targets[\$t] | $expr" "$LOCK_FILE"
}

ensure_source_checkout() {
	local target="$1"
	local src_rel repo_url tag expected_sha src_dir actual_sha
	src_rel="$(lock_get "$target" '.source_relpath')"
	repo_url="$(lock_get "$target" '.repo_url')"
	tag="$(lock_get "$target" '.tag')"
	expected_sha="$(lock_get "$target" '.commit_sha')"
	src_dir="$ROOT_DIR/$src_rel"

	if [ ! -d "$src_dir/.git" ]; then
		if [ "$VERIFY_ONLY" -eq 1 ]; then
			die "[$target] source tree missing: $src_dir"
		fi
		log "[$target] cloning $repo_url ($tag) -> $src_dir"
		mkdir -p "$(dirname "$src_dir")"
		git clone --depth 1 --branch "$tag" "$repo_url" "$src_dir"
	fi
	actual_sha="$(git -C "$src_dir" rev-parse HEAD)"
	if [ "$actual_sha" != "$expected_sha" ]; then
		die "[$target] commit SHA mismatch: got $actual_sha, expected $expected_sha"
	fi
	log "[$target] source commit verified: $actual_sha ($tag)"
}

# Materialize an immutable pristine copy directly from the locked git HEAD commit
# (immune to any untracked/local edits in the source checkout).
materialize_pristine_tree() {
	local src_dir="$1"
	local dst_dir="$2"
	rm -rf "$dst_dir"
	mkdir -p "$dst_dir"
	git -C "$src_dir" archive HEAD | tar -x -C "$dst_dir"
}

# Unified standard patch workflow: verify every locked .patch SHA-256 and apply
# sequentially via `patch -p1 --batch --forward --no-backup-if-mismatch`.
apply_target_patches() {
	local target="$1"
	local dst_dir="$2"
	local patch_rel expected_sha patch_abs actual_sha count=0
	while IFS=$'\t' read -r patch_rel expected_sha; do
		[ -n "$patch_rel" ] || continue
		patch_abs="$ROOT_DIR/$patch_rel"
		[ -f "$patch_abs" ] || die "[$target] missing patch file: $patch_abs"
		actual_sha="$(sha256sum "$patch_abs" | awk '{print $1}')"
		if [ "$actual_sha" != "$expected_sha" ]; then
			die "[$target] patch SHA-256 mismatch for $patch_rel: got $actual_sha, expected $expected_sha"
		fi
		patch -d "$dst_dir" -p1 --batch --forward --no-backup-if-mismatch <"$patch_abs" >/dev/null
		count=$((count + 1))
	done < <(jq -r --arg t "$target" '(.targets[$t].patches // [])[] | "\(.path)\t\(.sha256)"' "$LOCK_FILE")
	if [ "$count" -gt 0 ]; then
		log "[$target] applied $count locked unified patch(es) cleanly to $dst_dir"
	fi
}

verify_target_patches() {
	local target="$1"
	local src_dir="$ROOT_DIR/$(lock_get "$target" '.source_relpath')"
	local patch_count
	patch_count="$(jq -r --arg t "$target" '(.targets[$t].patches // []) | length' "$LOCK_FILE")"
	if [ "$patch_count" -eq 0 ]; then
		return 0
	fi
	local tmp_tree
	tmp_tree="$(mktemp -d)"
	materialize_pristine_tree "$src_dir" "$tmp_tree"
	apply_target_patches "$target" "$tmp_tree"
	rm -rf "$tmp_tree"
	log "[$target] verified $patch_count patch(es) SHA-256 + clean apply against pristine HEAD"
}

verify_seed_corpus() {
	local target="$1"
	local seed_rel expected_corpus_sha seed_dir actual_corpus_sha
	seed_rel="$(lock_get "$target" '.seed_dir')"
	expected_corpus_sha="$(lock_get "$target" '.seed_corpus_sha256')"
	seed_dir="$ROOT_DIR/$seed_rel"
	[ -d "$seed_dir" ] || die "[$target] seed dir missing: $seed_dir"

	while IFS=$'\t' read -r fname fsha; do
		local fpath="$seed_dir/$fname"
		[ -f "$fpath" ] || die "[$target] missing seed file: $fpath"
		local got
		got="$(sha256sum "$fpath" | awk '{print $1}')"
		if [ "$got" != "$fsha" ]; then
			die "[$target] seed SHA-256 mismatch for $fname: got $got, expected $fsha"
		fi
	done < <(jq -r --arg t "$target" '.targets[$t].seed_files[] | "\(.name)\t\(.sha256)"' "$LOCK_FILE")

	actual_corpus_sha="$(cd "$seed_dir" && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')"
	if [ "$actual_corpus_sha" != "$expected_corpus_sha" ]; then
		die "[$target] seed corpus SHA-256 mismatch: got $actual_corpus_sha, expected $expected_corpus_sha"
	fi
	log "[$target] seed corpus verified: $actual_corpus_sha"
}

mode_compiler() {
	local mode="$1"
	case "$mode" in
		afl|cmplog) printf '%s\n' "$AFL_CC_BIN" ;;
		symcc) printf '%s\n' "$SYMCC_BIN" ;;
		*) die "unknown mode: $mode" ;;
	esac
}

mode_cflags() {
	local mode="$1"
	case "$mode" in
		afl|cmplog) printf '%s\n' "-O2 -g" ;;
		symcc) printf '%s\n' "-O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0" ;;
		*) die "unknown mode: $mode" ;;
	esac
}

mode_ldflags() {
	local mode="$1"
	case "$mode" in
		afl|cmplog) printf '%s\n' "" ;;
		symcc) printf '%s\n' "-Wl,-rpath,$RELEASE_DIR" ;;
		*) die "unknown mode: $mode" ;;
	esac
}

run_in_mode_env() {
	local mode="$1"
	shift
	case "$mode" in
		afl) env -u AFL_LLVM_CMPLOG -u SYMCC_NO_SYMBOLIC_INPUT "$@" ;;
		cmplog) env -u SYMCC_NO_SYMBOLIC_INPUT AFL_LLVM_CMPLOG=1 "$@" ;;
		symcc) env -u AFL_LLVM_CMPLOG SYMCC_NO_SYMBOLIC_INPUT=1 SYMCC_STRICT_IR=1 SYMCC_OUTPUT_DIR=/tmp "$@" ;;
		*) die "unknown mode: $mode" ;;
	esac
}

strict_ir_binary_current() {
	local binary="$1"
	local target="$2"
	local stamp="${binary}.strict-ir"
	[ -x "$binary" ] && [ -s "$stamp" ] || return 1
	[ "$(cat "$stamp")" = \
		"$STRICT_IR_SIGNATURE:$(experiment_locked_binary_digest "$binary" "$target")" ]
}

write_strict_ir_stamp() {
	local binary="$1" target="$2"
	printf '%s:%s\n' "$STRICT_IR_SIGNATURE" \
		"$(experiment_locked_binary_digest "$binary" "$target")" >"${binary}.strict-ir"
}

prepare_patched_source_if_needed() {
	local target="$1"
	local src_dir="$2"
	local out_dir="$3"
	local patch_count
	patch_count="$(jq -r --arg t "$target" '(.targets[$t].patches // []) | length' "$LOCK_FILE")"
	if [ "$patch_count" -eq 0 ]; then
		printf '%s\n' "$src_dir"
		return 0
	fi
	materialize_pristine_tree "$src_dir" "$out_dir"
	apply_target_patches "$target" "$out_dir" >&2
	printf '%s\n' "$out_dir"
}

build_zlib() {
	local src_dir="$ROOT_DIR/$(lock_get zlib '.source_relpath')"
	local out_root="$ROOT_DIR/experiments/subjects/zlib/v1.3.1-build"
	mkdir -p "$out_root"
	for mode in afl cmplog symcc; do
		local bin="$out_root/zlib-$mode"
		local work="$out_root/$mode"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] && [ -f "$work/libz.a" ] &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" zlib; }; then
			log "[zlib][$mode] up to date: $bin"
			continue
		fi
		log "[zlib][$mode] building..."
		materialize_pristine_tree "$src_dir" "$work"
		apply_target_patches zlib "$work"
		local cc cflags ldflags
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		(
			cd "$work"
			run_in_mode_env "$mode" env CC="$cc" CFLAGS="$cflags" ./configure --static >/dev/null
			run_in_mode_env "$mode" make -j"$JOBS" libz.a >/dev/null
			run_in_mode_env "$mode" "$cc" $cflags -I"$work" \
				"$ROOT_DIR/experiments/benchmarks/harnesses/zlib_fuzz.c" \
				"$ROOT_DIR/experiments/benchmarks/harnesses/stdin_driver_main.c" \
				"$work/libz.a" $ldflags -o "$bin"
		)
		[ -x "$bin" ] || die "[zlib][$mode] build failed"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" zlib
	done
}

build_libpng() {
	local src_dir="$ROOT_DIR/$(lock_get libpng '.source_relpath')"
	local zlib_root="$ROOT_DIR/experiments/subjects/zlib/v1.3.1-build"
	local out_root="$ROOT_DIR/experiments/subjects/libpng/v1.6.45-build"
	mkdir -p "$out_root"
	for mode in afl cmplog symcc; do
		local bin="$out_root/libpng-$mode"
		local work="$out_root/$mode"
		local zlib_work="$zlib_root/$mode"
		[ -f "$zlib_work/libz.a" ] || build_zlib
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" libpng; }; then
			log "[libpng][$mode] up to date: $bin"
			continue
		fi
		log "[libpng][$mode] building..."
		rm -rf "$work"
		mkdir -p "$work"
		local eff_src
		eff_src="$(prepare_patched_source_if_needed libpng "$src_dir" "$work/src")"
		local cc cflags ldflags
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		run_in_mode_env "$mode" cmake -S "$eff_src" -B "$work/build" \
			-DCMAKE_C_COMPILER="$cc" \
			-DCMAKE_C_FLAGS="$cflags" \
			-DDFA_XTRA="$eff_src/pngusr.dfa" \
			-DPNG_SHARED=OFF \
			-DPNG_STATIC=ON \
			-DPNG_TESTS=OFF \
			-DPNG_TOOLS=OFF \
			-DPNG_HARDWARE_OPTIMIZATIONS=OFF \
			-DZLIB_INCLUDE_DIR="$zlib_work" \
			-DZLIB_LIBRARY="$zlib_work/libz.a" >/dev/null
		run_in_mode_env "$mode" cmake --build "$work/build" --target png_static -j"$JOBS" >/dev/null
		local libpng_a="$work/build/libpng16.a"
		[ -f "$libpng_a" ] || libpng_a="$work/build/libpng.a"
		[ -f "$libpng_a" ] || die "[libpng][$mode] libpng16.a not produced"
		run_in_mode_env "$mode" "$cc" $cflags -I"$eff_src" -I"$work/build" -I"$zlib_work" \
			"$ROOT_DIR/experiments/benchmarks/harnesses/libpng_fuzz.c" \
			"$ROOT_DIR/experiments/benchmarks/harnesses/stdin_driver_main.c" \
			"$libpng_a" "$zlib_work/libz.a" -lm $ldflags -o "$bin"
		[ -x "$bin" ] || die "[libpng][$mode] build failed"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" libpng
	done
}

build_c_ares() {
	local src_dir="$ROOT_DIR/$(lock_get c-ares '.source_relpath')"
	local out_root="$ROOT_DIR/experiments/subjects/c-ares/v1.34.4-build"
	mkdir -p "$out_root"
	for mode in afl cmplog symcc; do
		local bin="$out_root/c-ares-$mode"
		local work="$out_root/$mode"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" c-ares; }; then
			log "[c-ares][$mode] up to date: $bin"
			continue
		fi
		log "[c-ares][$mode] building..."
		rm -rf "$work"
		mkdir -p "$work"
		local eff_src
		eff_src="$(prepare_patched_source_if_needed c-ares "$src_dir" "$work/src")"
		local cc cflags ldflags
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		run_in_mode_env "$mode" cmake -S "$eff_src" -B "$work/build" \
			-DCMAKE_C_COMPILER="$cc" \
			-DCMAKE_C_FLAGS="$cflags" \
			-DCARES_STATIC=ON \
			-DCARES_SHARED=OFF \
			-DCARES_BUILD_TESTS=OFF \
			-DCARES_BUILD_TOOLS=OFF >/dev/null
		run_in_mode_env "$mode" cmake --build "$work/build" -j"$JOBS" >/dev/null
		local libcares_a="$work/build/lib/libcares.a"
		[ -f "$libcares_a" ] || libcares_a="$(find "$work/build" -name 'libcares.a' | head -n 1)"
		[ -f "$libcares_a" ] || die "[c-ares][$mode] libcares.a not produced"
		run_in_mode_env "$mode" "$cc" $cflags \
			-I"$eff_src/include" -I"$work/build" -I"$eff_src/src/lib" -I"$eff_src/src/lib/include" \
			-DCARES_STATICLIB \
			"$eff_src/test/ares-test-fuzz.c" \
			"$ROOT_DIR/experiments/benchmarks/harnesses/stdin_driver_main.c" \
			"$libcares_a" $ldflags -o "$bin"
		[ -x "$bin" ] || die "[c-ares][$mode] build failed"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" c-ares
	done
}

build_libpcap() {
	local src_dir="$ROOT_DIR/$(lock_get libpcap '.source_relpath')"
	local out_root="$ROOT_DIR/experiments/subjects/libpcap/libpcap-1.10.5-build"
	mkdir -p "$out_root"
	for mode in afl cmplog symcc; do
		local bin="$out_root/libpcap-$mode"
		local work="$out_root/$mode"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" libpcap; }; then
			log "[libpcap][$mode] up to date: $bin"
			continue
		fi
		log "[libpcap][$mode] building..."
		rm -rf "$work"
		mkdir -p "$work"
		local eff_src
		eff_src="$(prepare_patched_source_if_needed libpcap "$src_dir" "$work/src")"
		local cc cflags ldflags
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		run_in_mode_env "$mode" cmake -S "$eff_src" -B "$work/build" \
			-DCMAKE_C_COMPILER="$cc" \
			-DCMAKE_C_FLAGS="$cflags" \
			-DBUILD_SHARED_LIBS=OFF \
			-DDISABLE_DBUS=ON \
			-DDISABLE_RDMA=ON \
			-DDISABLE_BLUETOOTH=ON \
			-DDISABLE_USB=ON \
			-DDISABLE_NETMAP=ON \
			-DDISABLE_DPDK=ON \
			-DDISABLE_DAG=ON \
			-DDISABLE_SEPTEL=ON \
			-DDISABLE_SNF=ON \
			-DDISABLE_TC=ON >/dev/null
		run_in_mode_env "$mode" cmake --build "$work/build" --target pcap_static -j"$JOBS" >/dev/null
		local libpcap_a="$work/build/libpcap.a"
		[ -f "$libpcap_a" ] || libpcap_a="$(find "$work/build" -name 'libpcap.a' | head -n 1)"
		[ -f "$libpcap_a" ] || die "[libpcap][$mode] libpcap.a not produced"
		run_in_mode_env "$mode" "$cc" $cflags -I"$eff_src" -I"$work/build" \
			"$ROOT_DIR/experiments/benchmarks/harnesses/libpcap_fuzz.c" \
			"$libpcap_a" $ldflags -o "$bin"
		[ -x "$bin" ] || die "[libpcap][$mode] build failed"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" libpcap
	done
}

build_dnsmasq() {
	local src_dir="$ROOT_DIR/$(lock_get dnsmasq '.source_relpath')"
	local out_root="$ROOT_DIR/experiments/subjects/dnsmasq/v2.92-build"
	mkdir -p "$out_root"
	local srcs=(
		cache.c rfc1035.c util.c option.c forward.c network.c
		dnsmasq.c dhcp.c lease.c rfc2131.c netlink.c dbus.c bpf.c
		helper.c tftp.c log.c conntrack.c dhcp6.c rfc3315.c
		dhcp-common.c outpacket.c radv.c slaac.c auth.c ipset.c pattern.c
		domain.c dnssec.c blockdata.c tables.c loop.c inotify.c
		poll.c rrfilter.c edns0.c arp.c crypto.c dump.c ubus.c
		metrics.c domain-match.c nftset.c
	)
	for mode in afl cmplog symcc; do
		local bin="$out_root/dnsmasq-$mode"
		local work="$out_root/$mode"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" dnsmasq; }; then
			log "[dnsmasq][$mode] up to date: $bin"
			continue
		fi
		log "[dnsmasq][$mode] building..."
		rm -rf "$work"
		mkdir -p "$work"
		local eff_src
		eff_src="$(prepare_patched_source_if_needed dnsmasq "$src_dir" "$work/src")"
		local cc cflags ldflags
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		local objs=()
		for f in "${srcs[@]}"; do
			local extra=""
			if [ "$f" = "dnsmasq.c" ]; then
				extra="-Dmain=dnsmasq_orig_main"
			fi
			local obj="$work/${f%.c}.o"
			run_in_mode_env "$mode" "$cc" $cflags $extra \
				-DVERSION='"2.92"' -I"$eff_src/src" \
				-c "$eff_src/src/$f" -o "$obj"
			objs+=("$obj")
		done
		local harness_obj="$work/dnsmasq_fuzz.o"
		run_in_mode_env "$mode" "$cc" $cflags \
			-DVERSION='"2.92"' -I"$eff_src/src" \
			-c "$ROOT_DIR/experiments/benchmarks/harnesses/dnsmasq_fuzz.c" \
			-o "$harness_obj"
		run_in_mode_env "$mode" "$cc" $cflags "${objs[@]}" "$harness_obj" $ldflags -o "$bin"
		[ -x "$bin" ] || die "[dnsmasq][$mode] build failed"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" dnsmasq
	done
}

build_unbound() {
	local src_dir="$ROOT_DIR/$(lock_get unbound '.source_relpath')"
	for mode in afl cmplog symcc; do
		local tree="$ROOT_DIR/experiments/subjects/unbound/release-1.24.2-$mode"
		local bin="$tree/unbound-fuzzme"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] && file "$bin" | grep -F 'ELF' >/dev/null &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" unbound; }; then
			log "[unbound][$mode] up to date: $bin"
			continue
		fi
		log "[unbound][$mode] building in $tree ..."
		materialize_pristine_tree "$src_dir" "$tree"
		apply_target_patches unbound "$tree"

		local cc cflags ldflags cppflags=""
		cc="$(mode_compiler "$mode")"
		cflags="$(mode_cflags "$mode")"
		ldflags="$(mode_ldflags "$mode")"
		if [ "$mode" = "symcc" ]; then
			cppflags="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
		fi
		(
			cd "$tree"
			run_in_mode_env "$mode" env CC="$cc" CFLAGS="$cflags" CPPFLAGS="$cppflags" LDFLAGS="$ldflags" \
				./configure --disable-shared --enable-static --disable-flto --without-pythonmodule --without-pyunbound >/dev/null
			run_in_mode_env "$mode" make -j"$JOBS" unbound-fuzzme >/dev/null
		)
		if [ -f "$tree/.libs/unbound-fuzzme" ] && ! file "$bin" | grep -F 'ELF' >/dev/null; then
			cp -f "$tree/.libs/unbound-fuzzme" "$bin"
		fi
		file "$bin" | grep -F 'ELF' >/dev/null || die "[unbound][$mode] $bin is not an ELF binary"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" unbound
	done
}

build_bind9() {
	local src_dir="$ROOT_DIR/$(lock_get bind9 '.source_relpath')"
	for mode in afl cmplog symcc; do
		local tree="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-$mode"
		local bin="$tree/bin/named/.libs/named"
		if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] && file "$bin" | grep -F 'ELF' >/dev/null &&
			{ [ "$mode" != "symcc" ] || strict_ir_binary_current "$bin" bind9; }; then
			log "[bind9][$mode] up to date: $bin"
			continue
		fi
		log "[bind9][$mode] building in $tree ..."
		materialize_pristine_tree "$src_dir" "$tree"
		apply_target_patches bind9 "$tree"
		(
			cd "$tree"
			autoreconf -fi >/dev/null 2>&1
			if [ "$mode" = "symcc" ]; then
				run_in_mode_env "$mode" env \
					CC="$SYMCC_BIN" CXX="$SYMCXX_BIN" \
					CPPFLAGS='-DENABLE_AFL -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
					./configure --without-libxml2 --without-json-c --without-libidn2 --without-lmdb >/dev/null
			else
				run_in_mode_env "$mode" env \
					CC="$AFL_CC_BIN" CPPFLAGS= \
					./configure --enable-fuzzing=afl --without-libxml2 --without-json-c --without-libidn2 --without-lmdb >/dev/null
			fi
			run_in_mode_env "$mode" make bind.keys.h >/dev/null
			run_in_mode_env "$mode" make -C lib -j"$JOBS" >/dev/null
			run_in_mode_env "$mode" make -C bin/named -j"$JOBS" named >/dev/null
		)
		[ -x "$bin" ] || die "[bind9][$mode] build failed: missing $bin"
		[ "$mode" != "symcc" ] || write_strict_ir_stamp "$bin" bind9
	done
}

verify_target_binaries() {
	local target="$1"
	for mode in afl cmplog symcc; do
		local bin_rel bin ld_paths ldd_out syms_out
		bin_rel="$(lock_get "$target" ".build_recipes.$mode.binary_relpath")"
		bin="$ROOT_DIR/$bin_rel"
		[ -x "$bin" ] || die "[$target][$mode] missing binary: $bin"
		if [ "$mode" = "symcc" ]; then
			strict_ir_binary_current "$bin" "$target" ||
				die "[$target][symcc] binary lacks a current strict-IR build attestation: $bin"
		fi
		if ! file "$bin" | grep -F 'ELF' >/dev/null; then
			die "[$target][$mode] not an ELF binary: $bin"
		fi

		ld_paths=""
		while IFS= read -r relp; do
			[ -n "$relp" ] || continue
			if [ -z "$ld_paths" ]; then
				ld_paths="$ROOT_DIR/$relp"
			else
				ld_paths="$ld_paths:$ROOT_DIR/$relp"
			fi
		done < <(jq -r --arg t "$target" --arg m "$mode" '.targets[$t].build_recipes[$m].ld_library_paths_rel[]' "$LOCK_FILE")

		if [ -n "$ld_paths" ]; then
			ldd_out="$(LD_LIBRARY_PATH="$ld_paths" ldd "$bin")"
		else
			ldd_out="$(ldd "$bin")"
		fi
		if printf '%s\n' "$ldd_out" | grep -F 'not found' >/dev/null; then
			printf '%s\n' "$ldd_out" >&2
			die "[$target][$mode] unresolved dynamic libraries in $bin"
		fi
		if [ "$mode" = "symcc" ]; then
			printf '%s\n' "$ldd_out" | grep -F 'libsymcc-rt.so' >/dev/null || \
				die "[$target][symcc] binary does not link libsymcc-rt.so: $bin"
		fi
		if [ "$mode" = "cmplog" ]; then
			syms_out="$(nm -C "$bin" 2>/dev/null || readelf -sW "$bin" 2>/dev/null || true)"
			if ! printf '%s\n' "$syms_out" | grep -E '__cmplog_ins_hook|__afl_cmp_map' >/dev/null; then
				if [ "$target" = "bind9" ]; then
					syms_out="$(readelf -sW "$ROOT_DIR/experiments/subjects/bind9/v9.20.22-cmplog/lib/dns/.libs/libdns-9.20.22.so" 2>/dev/null || true)"
					printf '%s\n' "$syms_out" | grep -E '__cmplog_ins_hook|__afl_cmp_map' >/dev/null || \
						die "[$target][cmplog] missing CmpLog instrumentation"
				else
					die "[$target][cmplog] missing CmpLog instrumentation in $bin"
				fi
			fi
		fi
		log "[$target][$mode] binary & linkage verified: $bin_rel"
	done

	if [ "$target" = "libpng" ]; then
		for mode in afl cmplog symcc; do
			local pnglibconf="$ROOT_DIR/experiments/subjects/libpng/v1.6.45-build/$mode/build/pnglibconf.h"
			[ -s "$pnglibconf" ] || die "[libpng][$mode] missing generated pnglibconf.h"
			grep -F '#define PNG_READ_SUPPORTED' "$pnglibconf" >/dev/null ||
				die "[libpng][$mode] read support is disabled"
			grep -F '#define PNG_READ_pHYs_SUPPORTED' "$pnglibconf" >/dev/null ||
				die "[libpng][$mode] pHYs parsing is disabled"
			grep -F '#define PNG_FIXED_POINT_SUPPORTED' "$pnglibconf" >/dev/null ||
				die "[libpng][$mode] fixed-point support is disabled"
			if grep -E '^#define PNG_(WRITE_SUPPORTED|INCH_CONVERSIONS_SUPPORTED|FLOATING_POINT_SUPPORTED|FLOATING_ARITHMETIC_SUPPORTED)' \
				"$pnglibconf" >/dev/null; then
				die "[libpng][$mode] read-only fixed-point profile was not applied"
			fi
		done
	fi
}

IFS=',' read -r -a TARGETS <<< "$TARGETS_CSV"

if [ "$VERIFY_ONLY" -eq 0 ]; then
	ensure_core_tools
fi

[ -x "$SYMCC_BIN" ] || die "symcc not found at $SYMCC_BIN"
[ -f "$RELEASE_DIR/libsymcc.so" ] || die "libsymcc.so is missing"
STRICT_IR_SOURCE_SHA256="$(
	find "$ROOT_DIR/compiler" -type f -print0 |
		LC_ALL=C sort -z |
		xargs -0 sha256sum |
		sha256sum |
		awk '{print $1}'
)"
llvm_runtime_library="$(ldd "$RELEASE_DIR/libsymcc.so" |
	awk '$1 ~ /^libLLVM/ && $2 == "=>" {print $3; exit}')"
[ -n "$llvm_runtime_library" ] && [ -f "$llvm_runtime_library" ] ||
	die "cannot resolve the LLVM runtime library linked by libsymcc.so"
STRICT_IR_TOOLCHAIN_SHA256="$(
	sha256sum "$SYMCC_BIN" "$SYMCXX_BIN" "$RELEASE_DIR/libsymcc.so" \
		"$RELEASE_DIR/libsymcc-rt.so" "$llvm_runtime_library" |
		sha256sum | awk '{print $1}'
)"
STRICT_IR_LOCK_SHA256="$(sha256sum "$LOCK_FILE" | awk '{print $1}')"
STRICT_IR_BUILD_SCRIPT_SHA256="$(sha256sum "$ROOT_DIR/scripts/build_structured_benchmarks.sh" | awk '{print $1}')"
STRICT_IR_SIGNATURE="$(
	printf '%s\n' \
		"$(git -C "$ROOT_DIR" rev-parse HEAD)" \
		"$STRICT_IR_SOURCE_SHA256" \
		"$STRICT_IR_TOOLCHAIN_SHA256" \
		"$STRICT_IR_LOCK_SHA256" \
		"$STRICT_IR_BUILD_SCRIPT_SHA256" |
		sha256sum | awk '{print $1}'
)"

for target in "${TARGETS[@]}"; do
	ensure_source_checkout "$target"
	verify_target_patches "$target"
	verify_seed_corpus "$target"
	if [ "$VERIFY_ONLY" -eq 0 ]; then
		case "$target" in
			zlib) build_zlib ;;
			libpng) build_libpng ;;
			c-ares) build_c_ares ;;
			libpcap) build_libpcap ;;
			dnsmasq) build_dnsmasq ;;
			unbound) build_unbound ;;
			bind9) build_bind9 ;;
			*) die "unknown target: $target" ;;
		esac
	fi
	verify_target_binaries "$target"
done

if [ "$VERIFY_ONLY" -eq 0 ]; then
	STRICT_IR_TARGETS_NDJSON="$RELEASE_DIR/strict-ir-targets.ndjson"
	: >"$STRICT_IR_TARGETS_NDJSON"
	for target in "${TARGETS[@]}"; do
		bin_rel="$(lock_get "$target" '.build_recipes.symcc.binary_relpath')"
		bin="$ROOT_DIR/$bin_rel"
		jq -cn \
			--arg target "$target" \
			--arg binary_relpath "$bin_rel" \
			--arg binary_sha256 "$(sha256sum "$bin" | awk '{print $1}')" \
			--arg artifact_sha256 "$(experiment_locked_binary_digest "$bin" "$target")" \
			--argjson unsupported_ir_count 0 \
			'{target:$target, binary_relpath:$binary_relpath,
			  binary_sha256:$binary_sha256, artifact_sha256:$artifact_sha256,
			  unsupported_ir_count:$unsupported_ir_count}' \
			>>"$STRICT_IR_TARGETS_NDJSON"
	done
	mkdir -p "$ROOT_DIR/experiments/results"
	jq -n \
		--arg generated_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		--arg source_revision "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
		--arg source_sha256 "$STRICT_IR_SOURCE_SHA256" \
		--arg toolchain_sha256 "$STRICT_IR_TOOLCHAIN_SHA256" \
		--arg benchmark_lock_sha256 "$STRICT_IR_LOCK_SHA256" \
		--arg build_script_sha256 "$STRICT_IR_BUILD_SCRIPT_SHA256" \
		--argjson unsupported_ir_count 0 \
		--slurpfile target_binaries "$STRICT_IR_TARGETS_NDJSON" \
		'{
			schema_version:1,
			generated_utc:$generated_utc,
			source_revision:$source_revision,
			compiler_source_sha256:$source_sha256,
			toolchain_sha256:$toolchain_sha256,
			benchmark_lock_sha256:$benchmark_lock_sha256,
			build_script_sha256:$build_script_sha256,
			strict_ir_mode:true,
			unsupported_ir_count:$unsupported_ir_count,
			targets:$target_binaries
		}' >"$ROOT_DIR/experiments/results/strict_ir_build_report.json"
	rm -f "$STRICT_IR_TARGETS_NDJSON"
fi

log "ALL SELECTED TARGETS VERIFIED SUCCESSFULLY: $TARGETS_CSV"
