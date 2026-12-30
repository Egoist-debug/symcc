#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
RELEASE_DIR="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"

BIND9_REPO_URL="https://gitlab.isc.org/isc-projects/bind9.git"
BIND9_TAG="v9.20.8"
BIND9_EXPECTED_COMMIT="6400fd6c05506b7c67b9384ac659ba3af553e4ba"
EXPECTED_SEED_CORPUS_SHA256="2fa7ccbdc19bb05b2fbc4be8a475e4ef068be6283cc8969581e04b501db19bff"

OUT_ROOT="$ROOT_DIR/experiments/subjects/cve_defects/cve_2025_40775_bind9"
SRC_DIR="$OUT_ROOT/src"
SEED_DIR="$ROOT_DIR/experiments/benchmarks/seeds/bind9_cve_2025_40775"
HARNESS_C="$ROOT_DIR/experiments/benchmarks/harnesses/bind9_cve_2025_40775_fuzz.c"
DRIVER_C="$ROOT_DIR/experiments/benchmarks/harnesses/stdin_driver_main.c"

ASAN_CC_BIN="${ASAN_CC_BIN:-clang}"
AFL_CC_BIN="${AFL_CC_BIN:-$(command -v afl-clang-fast || echo /usr/local/bin/afl-clang-fast)}"
SYMCC_BIN="${SYMCC_BIN:-$RELEASE_DIR/symcc}"
SYMCXX_BIN="${SYMCXX_BIN:-$RELEASE_DIR/sym++}"

MODES_CSV="asan,afl,cmplog,symcc"
JOBS=1
NICE_LEVEL=10
REBUILD=0
VERIFY_ONLY=0
AUTO_CONCRETIZE_NONLINEAR=0
WITH_NAMED=0

usage() {
	cat <<'EOF'
Usage: scripts/build_bind9_cve_2025_40775.sh [options]
  --modes <csv>                 Comma-separated build modes (default: asan,afl,cmplog,symcc; optional: patched_check)
  --with-named                  Also build unmodified v9.20.8 bin/named in v9.20.8-asan for local regression checks
  --jobs <N>                    Parallel make jobs (default: 1 to avoid saturating shared hosts; use 4 when idle)
  --nice <N>                    Scheduling niceness for build commands (default: 10, 0 disables)
  --rebuild                     Clean and rebuild selected modes even if binaries exist
  --verify-only                 Skip builds; verify commit SHA, seed corpus SHA-256, binaries, and shared-lib linkage
  --auto-concretize-nonlinear   Enable opt-in SymCC Layer-1 auto-concretization during symcc mode build
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--modes) MODES_CSV="$2"; shift 2 ;;
		--with-named) WITH_NAMED=1; shift ;;
		--jobs) JOBS="$2"; shift 2 ;;
		--nice) NICE_LEVEL="$2"; shift 2 ;;
		--rebuild) REBUILD=1; shift ;;
		--verify-only) VERIFY_ONLY=1; shift ;;
		--auto-concretize-nonlinear) AUTO_CONCRETIZE_NONLINEAR=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

log() { printf '[bind9-cve-build] %s\n' "$*"; }
die() { printf '[bind9-cve-build][ERROR] %s\n' "$*" >&2; exit 1; }

run_throttled() {
	if [ "$NICE_LEVEL" -gt 0 ] && command -v nice >/dev/null 2>&1; then
		nice -n "$NICE_LEVEL" "$@"
	else
		"$@"
	fi
}

verify_sources_and_seeds() {
	[ -f "$HARNESS_C" ] || die "missing harness source: $HARNESS_C"
	[ -f "$DRIVER_C" ] || die "missing stdin driver: $DRIVER_C"
	[ -d "$SEED_DIR" ] || die "missing clean seed directory: $SEED_DIR"

	local got_seed_sha
	got_seed_sha="$(cd "$SEED_DIR" && LC_ALL=C sha256sum * | sha256sum | awk '{print $1}')"
	[ "$got_seed_sha" = "$EXPECTED_SEED_CORPUS_SHA256" ] || \
		die "seed_corpus_sha256 mismatch: got $got_seed_sha, expected $EXPECTED_SEED_CORPUS_SHA256"

	if [ ! -d "$SRC_DIR/.git" ]; then
		[ "$VERIFY_ONLY" -eq 0 ] || die "missing BIND9 v9.20.8 source clone: $SRC_DIR"
		log "cloning BIND9 $BIND9_TAG into $SRC_DIR ..."
		mkdir -p "$OUT_ROOT"
		git clone --depth 1 --branch "$BIND9_TAG" "$BIND9_REPO_URL" "$SRC_DIR"
	fi

	local got_commit
	got_commit="$(git -C "$SRC_DIR" rev-parse HEAD)"
	[ "$got_commit" = "$BIND9_EXPECTED_COMMIT" ] || \
		die "BIND9 commit mismatch in $SRC_DIR: got $got_commit, expected $BIND9_EXPECTED_COMMIT"

	log "verified BIND9 v9.20.8 commit=$got_commit and benign seed corpus sha256=$got_seed_sha"
}

materialize_pristine_tree() {
	local src="$1" dst="$2"
	rm -rf "$dst"
	mkdir -p "$dst"
	git -C "$src" archive HEAD | tar -x -C "$dst"
}

audit_mode_binary() {
	local mode="$1"
	local tree="$OUT_ROOT/v9.20.8-$mode"
	local bin="$OUT_ROOT/bind9-cve-$mode"
	[ -x "$bin" ] || die "[$mode] missing executable binary: $bin"
	file "$bin" | grep -F 'ELF' >/dev/null || die "[$mode] not an ELF binary: $bin"

	local ld_paths="$tree/lib/dns/.libs:$tree/lib/isc/.libs"
	if [ "$mode" = "symcc" ]; then
		ld_paths="$ld_paths:$RELEASE_DIR"
	fi

	local ldd_out
	ldd_out="$(LD_LIBRARY_PATH="$ld_paths" ldd "$bin")"
	grep -F 'not found' <<<"$ldd_out" >/dev/null && die "[$mode] unresolved dynamic dependency:\n$ldd_out"
	grep -F "$tree/lib/dns/.libs/libdns" <<<"$ldd_out" >/dev/null || \
		die "[$mode] libdns does not resolve to isolated mode tree $tree:\n$ldd_out"
	grep -F "$tree/lib/isc/.libs/libisc" <<<"$ldd_out" >/dev/null || \
		die "[$mode] libisc does not resolve to isolated mode tree $tree:\n$ldd_out"

	if [ "$mode" = "symcc" ]; then
		grep -F "$RELEASE_DIR/libsymcc-rt.so" <<<"$ldd_out" >/dev/null || \
			die "[$mode] libsymcc-rt.so does not resolve to $RELEASE_DIR:\n$ldd_out"
	fi

	if [ "$mode" = "asan" ]; then
		local sf
		for sf in "$SEED_DIR"/*.dns; do
			[ -f "$sf" ] || continue
			LD_LIBRARY_PATH="$ld_paths" ASAN_OPTIONS=detect_leaks=0 "$bin" <"$sf" >/dev/null 2>&1 || \
				die "[$mode] benign seed failed clean execution on oracle binary: $sf"
		done
	fi

	log "[$mode] linkage audit passed: $bin"
}

audit_patched_check() {
	local patched_tree="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl"
	local patched_bin="$OUT_ROOT/bind9-v9.20.22-patched-check"
	local ld_paths="$patched_tree/lib/dns/.libs:$patched_tree/lib/isc/.libs"
	[ -x "$patched_bin" ] || die "[patched_check] missing executable binary: $patched_bin"
	file "$patched_bin" | grep -F ELF >/dev/null || \
		die "[patched_check] not an ELF binary: $patched_bin"

	local ldd_out
	ldd_out="$(LD_LIBRARY_PATH="$ld_paths" ldd "$patched_bin")"
	grep -F 'not found' <<<"$ldd_out" >/dev/null && \
		die "[patched_check] unresolved dynamic dependency:\n$ldd_out"
	grep -F "$patched_tree/lib/dns/.libs/libdns" <<<"$ldd_out" >/dev/null || \
		die "[patched_check] libdns does not resolve to $patched_tree:\n$ldd_out"
	grep -F "$patched_tree/lib/isc/.libs/libisc" <<<"$ldd_out" >/dev/null || \
		die "[patched_check] libisc does not resolve to $patched_tree:\n$ldd_out"

	local sf
	for sf in "$SEED_DIR"/*.dns; do
		[ -f "$sf" ] || continue
		LD_LIBRARY_PATH="$ld_paths" "$patched_bin" <"$sf" >/dev/null 2>&1 || \
			die "[patched_check] benign seed failed on patched v9.20.22 harness: $sf"
	done
	log "[patched_check] linkage audit and benign seed checks passed: $patched_bin"
}

build_mode() {
	local mode="$1"
	local tree="$OUT_ROOT/v9.20.8-$mode"
	local bin="$OUT_ROOT/bind9-cve-$mode"

	if [ "$REBUILD" -eq 0 ] && [ -x "$bin" ] && file "$bin" | grep -F 'ELF' >/dev/null; then
		log "[$mode] up to date: $bin"
		audit_mode_binary "$mode"
		return 0
	fi

	log "[$mode] building BIND9 v9.20.8 libisc/libdns + offline harness in $tree (jobs=$JOBS, nice=$NICE_LEVEL) ..."
	materialize_pristine_tree "$SRC_DIR" "$tree"

	local -a mode_env=()
	local -a conf_flags=(--without-libxml2 --without-json-c --without-libidn2 --without-lmdb)
	local -a link_extra=()
	local cc_bin=""
	local rpath="$tree/lib/dns/.libs:$tree/lib/isc/.libs"

	case "$mode" in
		asan)
			cc_bin="$ASAN_CC_BIN"
			mode_env=(
				CC="$cc_bin"
				CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer"
				LDFLAGS="-fsanitize=address"
			)
			link_extra=(-O1 -g -fsanitize=address -fno-omit-frame-pointer)
			;;
		afl)
			cc_bin="$AFL_CC_BIN"
			mode_env=(CC="$cc_bin" CPPFLAGS=)
			conf_flags+=(--enable-fuzzing=afl)
			link_extra=(-O2 -g)
			;;
		cmplog)
			cc_bin="$AFL_CC_BIN"
			mode_env=(AFL_LLVM_CMPLOG=1 CC="$cc_bin" CPPFLAGS=)
			conf_flags+=(--enable-fuzzing=afl)
			link_extra=(-O2 -g)
			;;
		symcc)
			[ -x "$SYMCC_BIN" ] || die "missing symcc compiler wrapper: $SYMCC_BIN"
			cc_bin="$SYMCC_BIN"
			rpath="$rpath:$RELEASE_DIR"
			mode_env=(
				SYMCC_NO_SYMBOLIC_INPUT=1
				CC="$SYMCC_BIN"
				CXX="$SYMCXX_BIN"
				CPPFLAGS="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
			)
			if [ "$AUTO_CONCRETIZE_NONLINEAR" -eq 1 ]; then
				local l1_report="$OUT_ROOT/v9.20.8-symcc_auto_concretize_report.tsv"
				rm -f "$l1_report"
				mode_env+=(
					SYMCC_AUTO_CONCRETIZE_NONLINEAR=1
					SYMCC_AUTO_CONCRETIZE_REPORT="$l1_report"
				)
			fi
			link_extra=(-O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
			;;
		*)
			die "unsupported build mode: $mode"
			;;
	esac

	(
		cd "$tree"
		run_throttled autoreconf -fi >/dev/null 2>&1
		run_throttled env "${mode_env[@]}" ./configure "${conf_flags[@]}" >/dev/null
		run_throttled env "${mode_env[@]}" make bind.keys.h >/dev/null
		run_throttled env "${mode_env[@]}" make -C lib/isc -j"$JOBS" >/dev/null
		run_throttled env "${mode_env[@]}" make -C lib/dns -j"$JOBS" >/dev/null
		if [ "$WITH_NAMED" -eq 1 ] && [ "$mode" = "asan" ]; then
			run_throttled env "${mode_env[@]}" make -C lib -j"$JOBS" >/dev/null
			run_throttled env "${mode_env[@]}" make -C bin/named -j"$JOBS" named >/dev/null
		fi
	)

	run_throttled env "${mode_env[@]}" "$cc_bin" "${link_extra[@]}" \
		-I"$tree" \
		-I"$tree/lib/isc/include" \
		-I"$tree/lib/dns/include" \
		-I"$tree/lib/isc" \
		-I"$tree/lib/dns" \
		"$HARNESS_C" "$DRIVER_C" \
		-L"$tree/lib/dns/.libs" -ldns \
		-L"$tree/lib/isc/.libs" -lisc \
		-Wl,-rpath,"$rpath" \
		-o "$bin"

	audit_mode_binary "$mode"
}

build_patched_check() {
	local patched_tree="$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl"
	local patched_bin="$OUT_ROOT/bind9-v9.20.22-patched-check"
	[ -d "$patched_tree/lib/dns/.libs" ] || \
		die "[patched_check] missing prebuilt BIND9 v9.20.22 tree: $patched_tree"

	local rpath="$patched_tree/lib/dns/.libs:$patched_tree/lib/isc/.libs"
	log "[patched_check] linking identical offline harness against patched BIND9 v9.20.22 ..."
	run_throttled "$AFL_CC_BIN" -O1 -g -Wall -Wextra \
		-I"$patched_tree" \
		-I"$patched_tree/lib/isc/include" \
		-I"$patched_tree/lib/dns/include" \
		-I"$patched_tree/lib/isc" \
		-I"$patched_tree/lib/dns" \
		"$HARNESS_C" "$DRIVER_C" \
		-L"$patched_tree/lib/dns/.libs" -ldns \
		-L"$patched_tree/lib/isc/.libs" -lisc \
		-Wl,-rpath,"$rpath" \
		-o "$patched_bin"

	audit_patched_check
}

verify_sources_and_seeds

IFS=',' read -r -a MODES <<<"$MODES_CSV"
for mode in "${MODES[@]}"; do
	[ -n "$mode" ] || continue
	if [ "$VERIFY_ONLY" -eq 1 ]; then
		if [ "$mode" = "patched_check" ]; then
			audit_patched_check
		else
			audit_mode_binary "$mode"
		fi
	else
		if [ "$mode" = "patched_check" ]; then
			build_patched_check
		else
			build_mode "$mode"
		fi
	fi
done

log "DONE (modes=$MODES_CSV, verify_only=$VERIFY_ONLY)"
