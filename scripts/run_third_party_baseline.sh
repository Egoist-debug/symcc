#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/experiment_paths.sh"
LOCK_FILE="${BASELINES_LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/baselines.lock.json}"
BENCH_LOCK_FILE="${LOCK_FILE_BENCH:-$ROOT_DIR/experiments/benchmarks/benchmarks.lock.json}"
AFL_FUZZ_BIN="${AFL_FUZZ_BIN:-$(command -v afl-fuzz || echo /usr/local/bin/afl-fuzz)}"
AFL_SHOWMAP_BIN="${AFL_SHOWMAP_BIN:-$(command -v afl-showmap || echo /usr/local/bin/afl-showmap)}"
TIME_BIN="${TIME_BIN:-/usr/bin/time}"

SYMQEMU_IMAGE="${SYMQEMU_IMAGE:-symqemu-baseline:latest}"
THIRD_PARTY_WORK_ROOT="${THIRD_PARTY_WORK_ROOT:-$ROOT_DIR/experiments/runs/third_party_baselines}"
SYMQEMU_PLAIN_BINS_DIR="${SYMQEMU_PLAIN_BINS_DIR:-$THIRD_PARTY_WORK_ROOT/symqemu_targets}"
RESOLVERFUZZ_VENV_DIR="${RESOLVERFUZZ_VENV_DIR:-$THIRD_PARTY_WORK_ROOT/resolverfuzz_venv}"

BASELINE=""
OUTPUT_DIR=""
MODE="probe"
TARGET=""
WALL_SEC=300
REPEAT_INDEX=1
RANDOM_SEED=1337
PER_SEED_TIMEOUT=""
SOLVER_TIMEOUT_MS=500
GEN_UPPER_N=0
PORT_BASE=57100
REBUILD=0
AFL_TIMEOUT_MS=2000
CPU_SET=""

usage() {
	cat <<'EOF'
Usage: scripts/run_third_party_baseline.sh --baseline <resolverfuzz|resolfuzz|symqemu|all> --output-dir <dir> [options]
  --baseline <name>        resolverfuzz | resolfuzz | symqemu | all
  --output-dir <dir>       Output directory for status JSON, build logs, or run artifacts
  --mode <mode>            probe (default) | build | run | single-corpus (symqemu only)
  --probe-only             Alias for --mode probe (fail-closed prerequisite probe)
  --target <name>          RQ3 target for symqemu --mode run (c-ares|libpcap|libpng|zlib),
                           or CSV override for symqemu --mode single-corpus
  --wall-sec <sec>         Active wall-clock budget for --mode run (default: 300)
  --repeat-index <N>       Repeat index recorded in run_result.json (default: 1)
  --seed <S>               Random seed for symqemu_afl AFL++ master (default: 1337)
  --per-seed-timeout <S>   Per-seed timeout for SymQEMU (default: 30 in run, 60 in single-corpus)
  --solver-timeout-ms <MS> Z3 solver timeout for SymCC arms in single-corpus (default: 500)
  --gen-upper-n <N>        Optional pure-grammar upper bound count for resolverfuzz --mode run (default: 0)
  --port-base <P>          Base UDP port for locked BIND9 afl-showmap replay scoring (default: 57100)
  --cpu-set <CPU,CPU>      Two CPU IDs reserved for equal-wall SymQEMU runs
  --rebuild                Force rebuild of container images / plain binaries in --mode build
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--baseline) BASELINE="$2"; shift 2 ;;
		--output-dir) OUTPUT_DIR="$2"; shift 2 ;;
		--mode) MODE="$2"; shift 2 ;;
		--probe-only) MODE="probe"; shift ;;
		--target) TARGET="$2"; shift 2 ;;
		--wall-sec) WALL_SEC="$2"; shift 2 ;;
		--repeat-index) REPEAT_INDEX="$2"; shift 2 ;;
		--seed) RANDOM_SEED="$2"; shift 2 ;;
		--per-seed-timeout|--per-seed-timeout-sec) PER_SEED_TIMEOUT="$2"; shift 2 ;;
		--solver-timeout-ms) SOLVER_TIMEOUT_MS="$2"; shift 2 ;;
		--gen-upper-n) GEN_UPPER_N="$2"; shift 2 ;;
		--port-base) PORT_BASE="$2"; shift 2 ;;
		--cpu-set) CPU_SET="$2"; shift 2 ;;
		--rebuild) REBUILD=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

[ -n "$BASELINE" ] || { printf 'ERROR: --baseline is required\n' >&2; exit 2; }
[ -n "$OUTPUT_DIR" ] || { printf 'ERROR: --output-dir is required\n' >&2; exit 2; }
[ -f "$LOCK_FILE" ] || { printf 'ERROR: missing %s\n' "$LOCK_FILE" >&2; exit 1; }

case "$MODE" in
	probe|build|run|single-corpus) ;;
	*) printf 'ERROR: unsupported --mode: %s\n' "$MODE" >&2; exit 2 ;;
esac

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

log() { printf '[third-party][%s][%s] %s\n' "$BASELINE" "$MODE" "$*"; }
die() { printf '[third-party][ERROR] %s\n' "$*" >&2; exit 1; }

detect_llvm_versions() {
	local found=()
	local d v
	for d in /usr/lib/llvm-*; do
		[ -d "$d" ] || continue
		v="${d##*llvm-}"
		case "$v" in
			''|*[!0-9]*) continue ;;
			*) found+=("$v") ;;
		esac
	done
	if [ "${#found[@]}" -eq 0 ] && command -v llvm-config >/dev/null 2>&1; then
		v="$(llvm-config --version 2>/dev/null | cut -d. -f1 || true)"
		[ -n "$v" ] && found+=("$v")
	fi
	printf '%s\n' "${found[*]:-none}"
}

has_supported_llvm_12_17() {
	local v
	for v in $(detect_llvm_versions); do
		case "$v" in
			''|*[!0-9]*) continue ;;
		esac
		if [ "$v" -ge 12 ] && [ "$v" -le 17 ]; then
			return 0
		fi
	done
	return 1
}

ensure_baseline_checkout() {
	local name="$1"
	local diag_log="${2:-/dev/null}"
	local repo_url src_rel src_dir
	repo_url="$(jq -er --arg b "$name" '.baselines[$b].repo_url' "$LOCK_FILE")"
	src_rel="$(jq -er --arg b "$name" '.baselines[$b].source_relpath' "$LOCK_FILE")"
	src_dir="$ROOT_DIR/$src_rel"
	if [ ! -d "$src_dir/.git" ]; then
		printf 'Cloning %s -> %s\n' "$repo_url" "$src_dir" >>"$diag_log"
		mkdir -p "$(dirname "$src_dir")"
		git clone --depth 1 "$repo_url" "$src_dir" >>"$diag_log" 2>&1 || return 1
	fi
	return 0
}

score_locked_corpus_3run_denoised() {
	local target="$1"
	local corpus_dir="$2"
	local out_edges="$3"
	local score_port_base="${4:-57100}"
	local afl_bin ld_paths="" relp
	afl_bin="$ROOT_DIR/$(jq -er --arg t "$target" '.targets[$t].build_recipes.afl.binary_relpath' "$BENCH_LOCK_FILE")"
	while IFS= read -r relp; do
		[ -n "$relp" ] || continue
		ld_paths="${ld_paths:+$ld_paths:}$ROOT_DIR/$relp"
	done < <(jq -r --arg t "$target" '.targets[$t].build_recipes.afl.ld_library_paths_rel[]' "$BENCH_LOCK_FILE")

	local tmpd nfiles
	tmpd="$(mktemp -d)"
	nfiles="$(find "$corpus_dir" -maxdepth 1 -type f ! -name 'README.txt' | wc -l)"
	if [ "$nfiles" -eq 0 ]; then
		: >"$out_edges"
		rm -rf "$tmpd"
		printf '0\n'
		return 0
	fi
	local r
	for r in 1 2 3; do
		local raw_map="$tmpd/r${r}.map"
		if [ "$target" = "bind9" ]; then
			local lport=$((score_port_base + r * 2 + 1))
			local fport=$((score_port_base + r * 2))
			local sdir="$tmpd/st_${r}"
			mkdir -p "$sdir"
			sed -e "s|__RUNTIME_STATE_DIR__|$sdir|g" \
				-e "s/__LISTEN_PORT__/$lport/g" \
				-e "s/__FORWARD_PORT__/$fport/g" \
				"$ROOT_DIR/named_experiment/runtime/named.conf" >"$tmpd/named_${r}.conf"
			env ${ld_paths:+LD_LIBRARY_PATH="$ld_paths"} \
				NAMED_RESOLVER_AFL_SYMCC_TARGET="127.0.0.1:$lport" \
				NAMED_RESOLVER_AFL_SYMCC_REPLY_TIMEOUT_MS=80 \
				"$AFL_SHOWMAP_BIN" -q -e -C -m none -t "$AFL_TIMEOUT_MS" \
				-i "$corpus_dir" -o "$raw_map" -- \
				"$afl_bin" -n 1 -g -c "$tmpd/named_${r}.conf" -A "resolver-afl-symcc:127.0.0.1:$fport" >/dev/null 2>&1 || true
		else
			env ${ld_paths:+LD_LIBRARY_PATH="$ld_paths"} \
				"$AFL_SHOWMAP_BIN" -q -e -C -m none -t "$AFL_TIMEOUT_MS" \
				-i "$corpus_dir" -o "$raw_map" -- \
				"$afl_bin" >/dev/null 2>&1 || true
		fi
		if [ -f "$raw_map" ]; then
			cut -d: -f1 "$raw_map" | sort -u >"$tmpd/r${r}.edges"
		else
			: >"$tmpd/r${r}.edges"
		fi
	done
	comm -12 "$tmpd/r1.edges" "$tmpd/r2.edges" | comm -12 - "$tmpd/r3.edges" >"$out_edges"
	local cnt
	cnt="$(wc -l <"$out_edges")"
	rm -rf "$tmpd"
	printf '%s\n' "$cnt"
}

parse_fuzzer_stat() {
	local stats_file="$1"
	local key="$2"
	[ -f "$stats_file" ] || { printf '0\n'; return 0; }
	awk -F':' -v k="$key" '$1 ~ ("^" k "[[:space:]]*$") { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; found=1; exit } END { if (!found) print 0 }' "$stats_file"
}

parse_time_cpu() {
	local tf="$1"
	[ -f "$tf" ] || { printf '0\n'; return 0; }
	awk 'NF==3 && $1 ~ /^[0-9.]+$/ && $2 ~ /^[0-9.]+$/ { u=$1; s=$2; ok=1 } END { if (ok) printf "%.3f\n", u+s; else print "0" }' "$tf"
}

# ==============================================================================
# MODE: probe
# ==============================================================================
probe_one_baseline() {
	local name="$1"
	local repo_url commit_sha src_rel venue display_name src_dir diag_log status_json
	repo_url="$(jq -er --arg b "$name" '.baselines[$b].repo_url' "$LOCK_FILE")"
	commit_sha="$(jq -er --arg b "$name" '.baselines[$b].commit_sha' "$LOCK_FILE")"
	src_rel="$(jq -er --arg b "$name" '.baselines[$b].source_relpath' "$LOCK_FILE")"
	venue="$(jq -er --arg b "$name" '.baselines[$b].venue' "$LOCK_FILE")"
	display_name="$(jq -er --arg b "$name" '.baselines[$b].display_name' "$LOCK_FILE")"
	src_dir="$ROOT_DIR/$src_rel"
	diag_log="$OUTPUT_DIR/${name}_diagnostic.log"
	status_json="$OUTPUT_DIR/${name}_status.json"

	: >"$diag_log"
	{
		printf '=== Third-Party Baseline Diagnostic Probe ===\n'
		printf 'baseline=%s (%s, %s)\n' "$name" "$display_name" "$venue"
		printf 'repo_url=%s\n' "$repo_url"
		printf 'locked_commit_sha=%s\n' "$commit_sha"
		printf 'host_kernel=%s\n' "$(uname -a)"
		printf 'host_cpus=%s\n' "$(nproc)"
		printf 'probe_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	} >>"$diag_log"

	local checkout_ok=1
	if ! ensure_baseline_checkout "$name" "$diag_log"; then
		checkout_ok=0
	fi
	local actual_sha="missing"
	if [ "$checkout_ok" -eq 1 ] && [ -d "$src_dir/.git" ]; then
		actual_sha="$(git -C "$src_dir" rev-parse HEAD 2>>"$diag_log" || echo missing)"
		printf 'actual_commit_sha=%s\n' "$actual_sha" >>"$diag_log"
	fi

	local status="unavailable_upstream_artifact"
	local reason=""
	local docker_bin podman_bin cargo_bin py_ver llvm_vers
	local docker_ok=0 podman_ok=0
	docker_bin="$(command -v docker 2>/dev/null || echo MISSING)"
	podman_bin="$(command -v podman 2>/dev/null || echo MISSING)"
	cargo_bin="$(command -v cargo 2>/dev/null || echo MISSING)"
	py_ver="$(python3 --version 2>&1 || echo MISSING)"
	llvm_vers="$(detect_llvm_versions)"

	if [ "$docker_bin" != "MISSING" ] && docker info >/dev/null 2>&1; then
		docker_ok=1
	fi
	if [ "$podman_bin" != "MISSING" ] && podman info >/dev/null 2>&1; then
		podman_ok=1
	fi

	{
		printf 'docker=%s (daemon_ok=%s)\n' "$docker_bin" "$docker_ok"
		printf 'podman=%s (runtime_ok=%s)\n' "$podman_bin" "$podman_ok"
		printf 'cargo=%s\n' "$cargo_bin"
		printf 'python3=%s\n' "$py_ver"
		printf 'llvm_major_versions=%s\n' "$llvm_vers"
	} >>"$diag_log"

	case "$name" in
		resolverfuzz)
			printf '\n--- Checking ResolverFuzz prerequisites without running its build script ---\n' >>"$diag_log"
			local rf_py="${RESOLVERFUZZ_PYTHON:-}"
			if [ -z "$rf_py" ]; then
				if [ -x "$RESOLVERFUZZ_VENV_DIR/bin/python" ]; then
					rf_py="$RESOLVERFUZZ_VENV_DIR/bin/python"
				else
					rf_py="python3"
				fi
			fi
			local py_mods_ok=1
			if ! "$rf_py" -c "import scapy, dns, dnslib, docker" >>"$diag_log" 2>&1; then
				py_mods_ok=0
			fi
			if [ "$docker_bin" = "MISSING" ] || [ "$docker_ok" -eq 0 ]; then
				reason="Upstream ResolverFuzz requires accessible Docker Engine (docker=$docker_bin, daemon_ok=$docker_ok) and Python modules (scapy/dnspython/dnslib/docker), and pins legacy BIND 9.18.0 / Unbound 1.16.0 Docker images."
			elif [ "$py_mods_ok" -eq 0 ]; then
				reason="Host has Docker but lacks ResolverFuzz Python dependencies (scapy, dnspython, dnslib, docker) in $rf_py. Run --baseline resolverfuzz --mode build to create an isolated venv."
			else
				status="ready_for_container_execution"
				reason="Accessible Docker Engine and Python dependencies detected ($rf_py); ResolverFuzz BIND 9.18.0 / Unbound 1.16.0 containers can execute."
			fi
			;;
		resolfuzz)
			printf '\n--- Inspecting upstream ResolFuzz container prerequisite ---\n' >>"$diag_log"
			if [ -f "$src_dir/examples/build_fuzzing_container.sh" ]; then
				head -n 25 "$src_dir/examples/build_fuzzing_container.sh" >>"$diag_log" 2>&1 || true
			fi
			if [ "$podman_bin" = "MISSING" ] || [ "$podman_ok" -eq 0 ]; then
				reason="Upstream ResolFuzz Rust coordinator hardcodes podman (podman=$podman_bin, runtime_ok=$podman_ok) to build and remote-control fuzzees via fuzzer-protocol/libcoverage."
			elif [ "$cargo_bin" = "MISSING" ]; then
				reason="Upstream ResolFuzz coordinator requires Rust/Cargo (cargo=MISSING)."
			else
				status="ready_for_container_execution"
				reason="Accessible Podman runtime and Rust/Cargo toolchain detected; ResolFuzz containers and coordinator can execute."
			fi
			;;
		symqemu)
			printf '\n--- Inspecting upstream SymQEMU LLVM version gate ---\n' >>"$diag_log"
			if [ -f "$src_dir/Dockerfile" ]; then
				grep -n -C 3 'LLVM_VERSION' "$src_dir/Dockerfile" >>"$diag_log" 2>&1 || true
			fi
			if has_supported_llvm_12_17; then
				status="ready_for_native_build"
				reason="Supported native LLVM 12..17 detected for SymQEMU build."
			elif [ "$docker_ok" -eq 1 ] && [ -f "$src_dir/Dockerfile" ]; then
				status="ready_for_container_execution"
				reason="Host provides LLVM $llvm_vers (unsupported natively), but accessible Docker Engine can build upstream Ubuntu 22.04 + LLVM 15 SymQEMU container."
			else
				reason="Upstream SymQEMU Dockerfile explicitly rejects LLVM >= 18 ('LLVM >= 18 currently not supported'; supported range LLVM 12..17), whereas this host only provides LLVM major version(s): $llvm_vers and no accessible Docker daemon."
			fi
			;;
		*)
			die "unsupported baseline: $name"
			;;
	esac

	jq -n \
		--arg baseline "$name" \
		--arg display_name "$display_name" \
		--arg venue "$venue" \
		--arg repo_url "$repo_url" \
		--arg locked_commit_sha "$commit_sha" \
		--arg actual_commit_sha "$actual_sha" \
		--arg status "$status" \
		--arg reason "$reason" \
		--arg diagnostic_log "$diag_log" \
		--arg docker "$docker_bin" \
		--arg podman "$podman_bin" \
		--arg cargo "$cargo_bin" \
		--arg python3 "$py_ver" \
		--arg llvm_versions "$llvm_vers" \
		--arg kernel "$(uname -r)" \
		'{
			baseline: $baseline,
			display_name: $display_name,
			venue: $venue,
			repo_url: $repo_url,
			locked_commit_sha: $locked_commit_sha,
			actual_commit_sha: $actual_commit_sha,
			status: $status,
			reason: $reason,
			diagnostic_log: $diagnostic_log,
			host_environment: {
				kernel: $kernel,
				docker: $docker,
				podman: $podman,
				cargo: $cargo,
				python3: $python3,
				llvm_major_versions: $llvm_versions
			}
		}' >"$status_json"

	printf '[baseline-probe] %-13s status=%s (%s)\n' "$name" "$status" "$status_json"
}

# ==============================================================================
# MODE: build
# ==============================================================================
build_symqemu() {
	docker info >/dev/null 2>&1 || die "Docker daemon is not accessible"
	ensure_baseline_checkout symqemu || die "Failed to clone SymQEMU"
	local src_dir="$ROOT_DIR/$(jq -er '.baselines.symqemu.source_relpath' "$LOCK_FILE")"

	log "initializing subprojects/symcc-rt submodule..."
	git -C "$src_dir" submodule update --init --recursive subprojects/symcc-rt

	if [ "$REBUILD" -eq 1 ] || ! docker image inspect "$SYMQEMU_IMAGE" >/dev/null 2>&1; then
		log "building Docker image $SYMQEMU_IMAGE (Ubuntu 22.04 + LLVM 15 + QSYM)..."
		(cd "$src_dir" && docker build --target symqemu -t "$SYMQEMU_IMAGE" .)
	else
		log "reusing existing Docker image $SYMQEMU_IMAGE (pass --rebuild to force)"
	fi

	mkdir -p "$SYMQEMU_PLAIN_BINS_DIR"
	if [ "$REBUILD" -eq 1 ] \
		|| [ ! -x "$SYMQEMU_PLAIN_BINS_DIR/c-ares-plain" ] \
		|| [ ! -x "$SYMQEMU_PLAIN_BINS_DIR/libpcap-plain" ] \
		|| [ ! -x "$SYMQEMU_PLAIN_BINS_DIR/libpng-plain" ] \
		|| [ ! -x "$SYMQEMU_PLAIN_BINS_DIR/zlib-plain" ]; then
		log "compiling plain RQ3 binaries inside $SYMQEMU_IMAGE..."
		cat <<'EOF' >"$SYMQEMU_PLAIN_BINS_DIR/build_targets.sh"
#!/usr/bin/env bash
set -euo pipefail
git config --global --add safe.directory "*"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq flex bison >/dev/null

CC=clang-15
CFLAGS="-O2 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
mkdir -p /work /out

# 1. zlib v1.3.1
rm -rf /work/zlib && mkdir -p /work/zlib
git -C /repo/experiments/subjects/zlib/v1.3.1 archive HEAD | tar -x -C /work/zlib
(cd /work/zlib && CC="$CC" CFLAGS="$CFLAGS" ./configure --static >/dev/null && make -j4 libz.a >/dev/null)
"$CC" $CFLAGS -I/work/zlib \
  /repo/experiments/benchmarks/harnesses/zlib_fuzz.c \
  /repo/experiments/benchmarks/harnesses/stdin_driver_main.c \
  /work/zlib/libz.a -o /out/zlib-plain

# 2. libpng v1.6.45
rm -rf /work/libpng && mkdir -p /work/libpng/src
git -C /repo/experiments/subjects/libpng/v1.6.45 archive HEAD | tar -x -C /work/libpng/src
cmake -S /work/libpng/src -B /work/libpng/build \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CFLAGS" \
  -DPNG_SHARED=OFF -DPNG_STATIC=ON -DPNG_TESTS=OFF -DPNG_TOOLS=OFF \
  -DPNG_HARDWARE_OPTIMIZATIONS=OFF \
  -DZLIB_INCLUDE_DIR=/work/zlib -DZLIB_LIBRARY=/work/zlib/libz.a >/dev/null
cmake --build /work/libpng/build --target png_static -j4 >/dev/null
LIBPNG_A=/work/libpng/build/libpng16.a
[ -f "$LIBPNG_A" ] || LIBPNG_A=/work/libpng/build/libpng.a
"$CC" $CFLAGS -I/work/libpng/src -I/work/libpng/build -I/work/zlib \
  /repo/experiments/benchmarks/harnesses/libpng_fuzz.c \
  /repo/experiments/benchmarks/harnesses/stdin_driver_main.c \
  "$LIBPNG_A" /work/zlib/libz.a -lm -o /out/libpng-plain

# 3. c-ares v1.34.4
rm -rf /work/c-ares && mkdir -p /work/c-ares/src
git -C /repo/experiments/subjects/c-ares/v1.34.4 archive HEAD | tar -x -C /work/c-ares/src
cmake -S /work/c-ares/src -B /work/c-ares/build \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCARES_STATIC=ON -DCARES_SHARED=OFF -DCARES_BUILD_TESTS=OFF -DCARES_BUILD_TOOLS=OFF >/dev/null
cmake --build /work/c-ares/build -j4 >/dev/null
LIBCARES_A="$(find /work/c-ares/build -name 'libcares.a' | head -n 1)"
"$CC" $CFLAGS -I/work/c-ares/src/include -I/work/c-ares/build -I/work/c-ares/src/src/lib -I/work/c-ares/src/src/lib/include \
  -DCARES_STATICLIB \
  /work/c-ares/src/test/ares-test-fuzz.c \
  /repo/experiments/benchmarks/harnesses/stdin_driver_main.c \
  "$LIBCARES_A" -o /out/c-ares-plain

# 4. libpcap 1.10.5
rm -rf /work/libpcap && mkdir -p /work/libpcap/src
git -C /repo/experiments/subjects/libpcap/libpcap-1.10.5 archive HEAD | tar -x -C /work/libpcap/src
cmake -S /work/libpcap/src -B /work/libpcap/build \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CFLAGS" \
  -DBUILD_SHARED_LIBS=OFF -DDISABLE_DBUS=ON -DDISABLE_RDMA=ON -DDISABLE_BLUETOOTH=ON \
  -DDISABLE_USB=ON -DDISABLE_NETMAP=ON -DDISABLE_DPDK=ON -DDISABLE_DAG=ON \
  -DDISABLE_SEPTEL=ON -DDISABLE_SNF=ON -DDISABLE_TC=ON >/dev/null
cmake --build /work/libpcap/build --target pcap_static -j4 >/dev/null
LIBPCAP_A="$(find /work/libpcap/build -name 'libpcap.a' | head -n 1)"
"$CC" $CFLAGS -I/work/libpcap/src -I/work/libpcap/build \
  /repo/experiments/benchmarks/harnesses/libpcap_fuzz.c \
  "$LIBPCAP_A" -o /out/libpcap-plain
EOF
		chmod +x "$SYMQEMU_PLAIN_BINS_DIR/build_targets.sh"
		docker run --rm \
			-v "$ROOT_DIR:/repo:ro" \
			-v "$SYMQEMU_PLAIN_BINS_DIR:/out" \
			"$SYMQEMU_IMAGE" bash /out/build_targets.sh
	else
		log "reusing existing plain RQ3 binaries in $SYMQEMU_PLAIN_BINS_DIR"
	fi
	log "SymQEMU build ready."
}

build_resolverfuzz() {
	docker info >/dev/null 2>&1 || die "Docker daemon is not accessible"
	ensure_baseline_checkout resolverfuzz || die "Failed to clone ResolverFuzz"

	if [ "$REBUILD" -eq 1 ] || [ ! -x "$RESOLVERFUZZ_VENV_DIR/bin/python" ] || ! "$RESOLVERFUZZ_VENV_DIR/bin/python" -c "import scapy, docker, requests, dns, dnslib" >/dev/null 2>&1; then
		log "creating isolated Python venv at $RESOLVERFUZZ_VENV_DIR..."
		mkdir -p "$(dirname "$RESOLVERFUZZ_VENV_DIR")"
		python3 -m venv "$RESOLVERFUZZ_VENV_DIR"
		"$RESOLVERFUZZ_VENV_DIR/bin/pip" install -q --upgrade pip
		"$RESOLVERFUZZ_VENV_DIR/bin/pip" install -q scapy docker requests dnspython dnslib
	else
		log "reusing isolated Python venv at $RESOLVERFUZZ_VENV_DIR"
	fi

	local pair src_img dst_tag
	for pair in \
		"qifanz/resolverfuzz-bind9:9.18.0|bind9:9.18.0" \
		"qifanz/resolverfuzz-unbound:1.16.0|unbound:1.16.0" \
		"qifanz/resolverfuzz-dnstap-listener|dnstap-listener" \
		"qifanz/resolverfuzz-attacker|attacker" \
		"qifanz/resolverfuzz-auth-srv|auth-srv"; do
		src_img="${pair%%|*}"
		dst_tag="${pair##*|}"
		if [ "$REBUILD" -eq 1 ] || ! docker image inspect "$dst_tag" >/dev/null 2>&1; then
			log "pulling $src_img -> $dst_tag..."
			docker pull --quiet "$src_img"
			docker tag "$src_img" "$dst_tag"
		fi
	done

	if ! docker network inspect test_net_batch >/dev/null 2>&1; then
		log "creating Docker network test_net_batch (172.22.0.0/16)..."
		docker network create --subnet "172.22.0.0/16" test_net_batch >/dev/null
	fi
	log "ResolverFuzz build ready."
}

build_resolfuzz() {
	podman info >/dev/null 2>&1 || die "Podman runtime is not accessible"
	command -v cargo >/dev/null 2>&1 || die "Rust/Cargo is required for ResolFuzz"
	ensure_baseline_checkout resolfuzz || die "Failed to clone ResolFuzz"
	local rf_dir="$ROOT_DIR/$(jq -er '.baselines.resolfuzz.source_relpath' "$LOCK_FILE")"

	log "building ResolFuzz Rust workspace (coverage, dnsauth, fuzzer)..."
	(
		cd "$rf_dir"
		cargo build --release --package coverage
		cargo build --release --package dnsauth --bin dnsauth --features app
		cargo build --release --bin fuzzer
	)

	mkdir -p "$rf_dir/examples/tools"
	cp -f "$rf_dir/target/release/libcoverage.a" "$rf_dir/target/release/libcoverage.so" "$rf_dir/target/release/dnsauth" "$rf_dir/examples/tools/"

	# Reconstruct gitignored examples/tools/{cc,cxx,install_debug_tools.sh} using -fno-sanitize-link-runtime
	# so Clang links libcoverage.a rather than compiler-rt's weak SanitizerCoverage stubs.
	cat <<'EOF' >"$rf_dir/examples/tools/cc"
#!/usr/bin/env bash
set -euo pipefail
compile_only=0
is_shared=0
has_src=0
for arg in "$@"; do
  case "$arg" in
    -c|-E|-S|-M|-MM|--version|-v|-V|-dumpmachine|-dumpversion) compile_only=1 ;;
    -shared) is_shared=1 ;;
    *.c|*.cc|*.cpp|*.cxx|*.S|*.s) has_src=1 ;;
  esac
done
if [ "$compile_only" -eq 1 ]; then
  exec clang -fsanitize-coverage=trace-pc-guard "$@"
elif [ "$is_shared" -eq 1 ]; then
  exec clang -fsanitize-coverage=trace-pc-guard -fno-sanitize-link-runtime -Wl,--allow-shlib-undefined "$@"
elif [ "$has_src" -eq 1 ]; then
  exec clang -fsanitize-coverage=trace-pc-guard -fno-sanitize-link-runtime -rdynamic "$@" /usr/local/bin/libcoverage.a -lpthread -ldl -lm
else
  exec clang -rdynamic "$@" /usr/local/bin/libcoverage.a -lpthread -ldl -lm
fi
EOF
	sed 's/exec clang /exec clang++ /g' "$rf_dir/examples/tools/cc" >"$rf_dir/examples/tools/cxx"
	cat <<'EOF' >"$rf_dir/examples/tools/install_debug_tools.sh"
#!/usr/bin/env bash
set -euo pipefail
[ -n "${INSTALL_DEBUG_TOOLS:-}" ] || exit 0
EOF
	chmod +x "$rf_dir/examples/tools/cc" "$rf_dir/examples/tools/cxx" "$rf_dir/examples/tools/install_debug_tools.sh"

	local build_work="$THIRD_PARTY_WORK_ROOT/resolfuzz_build"
	mkdir -p "$build_work"
	# External Dockerfile fixing renamed upstream BIND9 tag v9_18_0 -> v9.18.0 without editing upstream repo
	sed 's/^ARG VERSION=v9_18_0$/ARG VERSION=v9.18.0/; s/curl --output/curl -fL --output/' \
		"$rf_dir/examples/bind9/Dockerfile.bind9" >"$build_work/Dockerfile.bind9.fixed"

	if [ "$REBUILD" -eq 1 ] || ! podman image exists localhost/bind9:latest; then
		log "building ResolFuzz Podman image bind9:latest (v9.18.0)..."
		(cd "$rf_dir/examples" && podman build -f "$build_work/Dockerfile.bind9.fixed" -t bind9 .)
	else
		log "reusing existing Podman image localhost/bind9:latest"
	fi
	if [ "$REBUILD" -eq 1 ] || ! podman image exists localhost/unbound:latest; then
		log "building ResolFuzz Podman image unbound:latest (release-1.15.0)..."
		(cd "$rf_dir/examples" && podman build -f ./unbound/Dockerfile.unbound -t unbound .)
	else
		log "reusing existing Podman image localhost/unbound:latest"
	fi

	log "verifying libcoverage guard registration in bind9 and unbound containers..."
	podman run --rm --network=none --entrypoint /bin/bash bind9:latest -c 'FUZZEE_STARTUP_DEBUG=1 timeout 2 /usr/local/bin/fuzzee 2>&1' | grep -q "Initialize __sanitizer_cov_trace_pc_guard_init" || die "bind9 libcoverage verification failed"
	podman run --rm --network=none --entrypoint /bin/bash unbound:latest -c 'FUZZEE_STARTUP_DEBUG=1 timeout 2 /usr/local/bin/fuzzee 2>&1' | grep -q "Initialize __sanitizer_cov_trace_pc_guard_init" || die "unbound libcoverage verification failed"
	log "ResolFuzz build ready."
}

# ==============================================================================
# MODE: run / single-corpus
# ==============================================================================
run_symqemu_afl() {
	[ -n "$TARGET" ] || die "--target is required for --baseline symqemu --mode run"
	case "$TARGET" in
		c-ares|libpcap|libpng|zlib) ;;
		*) die "SymQEMU RQ3 target must be c-ares|libpcap|libpng|zlib (got: $TARGET)" ;;
	esac
	docker info >/dev/null 2>&1 || die "Docker daemon is not accessible"
	docker image inspect "$SYMQEMU_IMAGE" >/dev/null 2>&1 || build_symqemu

	local plain_bin="$SYMQEMU_PLAIN_BINS_DIR/${TARGET}-plain"
	[ -x "$plain_bin" ] || build_symqemu
	local afl_bin seed_dir per_seed
	afl_bin="$ROOT_DIR/$(jq -er --arg t "$TARGET" '.targets[$t].build_recipes.afl.binary_relpath' "$BENCH_LOCK_FILE")"
	seed_dir="$ROOT_DIR/$(jq -er --arg t "$TARGET" '.targets[$t].seed_dir' "$BENCH_LOCK_FILE")"
	per_seed="${PER_SEED_TIMEOUT:-30}"
	[ -x "$afl_bin" ] || die "Missing AFL_BIN: $afl_bin"

	local afl_out="$OUTPUT_DIR/afl_out"
	local sync_dir="$OUTPUT_DIR/symcc_sync"
	local sync_q="$sync_dir/queue"
	local sq_tmp="$OUTPUT_DIR/symqemu_tmp"
	mkdir -p "$afl_out" "$sync_q" "$sq_tmp"

	local ts_file="$OUTPUT_DIR/timeseries.tsv"
	printf 'elapsed_sec\tstable_unique_edges\tcorpus_imported\tvalid_corpus_size\n' >"$ts_file"

	local uid_gid cid master_pid="" producer_pid=""
	local master_cpu="$CPU_SET" producer_cpu="$CPU_SET"
	local -a master_affinity=() producer_affinity=()
	if [ -n "$CPU_SET" ]; then
		master_cpu="${CPU_SET%,*}"
		producer_cpu="${CPU_SET#*,}"
		master_affinity=(taskset -c "$master_cpu")
		producer_affinity=(taskset -c "$producer_cpu")
	fi
	uid_gid="$(id -u):$(id -g)"
	local -a container_cpu_args=()
	[ -z "$producer_cpu" ] || container_cpu_args+=(--cpuset-cpus "$producer_cpu")
	cid="$(docker run -d --rm --user "$uid_gid" --cpus=1 "${container_cpu_args[@]}" \
		-v "$SYMQEMU_PLAIN_BINS_DIR:/bins:ro" \
		-v "$OUTPUT_DIR:/work" \
		"$SYMQEMU_IMAGE" sleep infinity)"

	cleanup_symqemu() {
		[ -n "$producer_pid" ] && kill -TERM "$producer_pid" 2>/dev/null || true
		[ -n "$master_pid" ] && kill -TERM "$master_pid" 2>/dev/null || true
		docker rm -f "$cid" >/dev/null 2>&1 || true
	}
	trap cleanup_symqemu EXIT

	local master_time="$OUTPUT_DIR/master.time"
	local worker2_time="$OUTPUT_DIR/worker2.time"
	local wall_start_s
	wall_start_s="$(date +%s)"
	log "starting symqemu_afl on $TARGET (repeat=$REPEAT_INDEX, wall=${WALL_SEC}s, 2-core equal-wall)"

	env -u AFL_CUSTOM_MUTATOR_LIBRARY -u AFL_CUSTOM_MUTATOR_ONLY -u AFL_PYTHON_MODULE \
		AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=0 AFL_OLD_CHILD_SYNC=1 \
		AFL_SYNC_TIME=1 AFL_FINAL_SYNC=1 \
		"$TIME_BIN" -f '%U %S %e' -o "$master_time" \
		"${master_affinity[@]}" "$AFL_FUZZ_BIN" -M master -F "$sync_q" \
		-V "$WALL_SEC" -s "$RANDOM_SEED" -i "$seed_dir" -o "$afl_out" -m none -t "$AFL_TIMEOUT_MS" -- \
		"$afl_bin" >"$OUTPUT_DIR/master.log" 2>&1 &
	master_pid=$!

	local wait_s=0
	while [ ! -f "$afl_out/master/fuzzer_stats" ] && [ "$wait_s" -lt 60 ]; do
		kill -0 "$master_pid" 2>/dev/null || die "AFL master exited prematurely; see $OUTPUT_DIR/master.log"
		sleep 0.5
		wait_s=$((wait_s + 1))
	done

	"$TIME_BIN" -f '%U %S %e' -o "$worker2_time" \
		"${producer_affinity[@]}" bash -c '
set -euo pipefail
CID="$1"; TARGET="$2"; OUTPUT_DIR="$3"; AFL_BIN="$4"; AFL_SHOWMAP_BIN="$5"; PER_SEED="$6"; WALL_END="$7"
QUEUE_DIR="$OUTPUT_DIR/afl_out/master/queue"
SYNC_Q="$OUTPUT_DIR/symcc_sync/queue"
TMP_ROOT="$OUTPUT_DIR/symqemu_tmp"
SEEN_SEEDS="$OUTPUT_DIR/seen_seeds.txt"
SEEN_EDGES="$OUTPUT_DIR/seen_edges.txt"
SEEN_HASHES="$OUTPUT_DIR/seen_hashes.txt"
: >"$SEEN_SEEDS"; : >"$SEEN_EDGES"; : >"$SEEN_HASHES"
seq_id=0
seed_idx=0
while [ "$(date +%s)" -lt "$WALL_END" ]; do
	picked=""
	for f in "$QUEUE_DIR"/id:*; do
		[ -f "$f" ] || continue
		base="$(basename "$f")"
		case "$base" in *sync:foreign_0*) continue ;; esac
		if ! grep -Fxq "$base" "$SEEN_SEEDS"; then
			picked="$f"
			printf "%s\n" "$base" >>"$SEEN_SEEDS"
			break
		fi
	done
	if [ -z "$picked" ]; then
		sleep 0.5
		continue
	fi
	seed_idx=$((seed_idx + 1))
	base="$(basename "$picked")"
	rem=$((WALL_END - $(date +%s)))
	[ "$rem" -gt 2 ] || break
	tmo="$PER_SEED"
	[ "$rem" -lt "$tmo" ] && tmo="$rem"
	out_sub="$TMP_ROOT/run_${seed_idx}"
	mkdir -p "$out_sub"
	docker exec \
		-e "SYMCC_INPUT_FILE=/work/afl_out/master/queue/$base" \
		-e "SYMCC_OUTPUT_DIR=/work/symqemu_tmp/run_${seed_idx}" \
		"$CID" timeout "$tmo" \
		/symqemu_source/build/qemu-x86_64 "/bins/${TARGET}-plain" "/work/afl_out/master/queue/$base" \
		>>"$OUTPUT_DIR/helper.log" 2>&1 || true

	for cand in "$out_sub"/*; do
		[ -f "$cand" ] || continue
		[ -s "$cand" ] || continue
		h="$(sha256sum "$cand" | awk "{print \$1}")"
		if grep -Fxq "$h" "$SEEN_HASHES"; then continue; fi
		printf "%s\n" "$h" >>"$SEEN_HASHES"
		mapf="$TMP_ROOT/edge.map"
		rm -f "$mapf"
		"$AFL_SHOWMAP_BIN" -q -e -m none -t 1000 -o "$mapf" -- "$AFL_BIN" <"$cand" >/dev/null 2>&1 || true
		[ -f "$mapf" ] || continue
		cut -d: -f1 "$mapf" | sort -u >"$TMP_ROOT/edge.cur"
		if [ "$(comm -23 "$TMP_ROOT/edge.cur" "$SEEN_EDGES" | wc -l)" -gt 0 ]; then
			sort -u "$SEEN_EDGES" "$TMP_ROOT/edge.cur" >"$TMP_ROOT/edge.merged"
			mv -f "$TMP_ROOT/edge.merged" "$SEEN_EDGES"
			seq_id=$((seq_id + 1))
			tmp_dst="$SYNC_Q/.tmp_sq_${seq_id}"
			final_dst="$SYNC_Q/$(printf "id_%06d" "$seq_id")"
			cp -f "$cand" "$tmp_dst" && mv -f "$tmp_dst" "$final_dst"
		fi
	done
	rm -rf "$out_sub"
done
' _ "$cid" "$TARGET" "$OUTPUT_DIR" "$afl_bin" "$AFL_SHOWMAP_BIN" "$per_seed" "$((wall_start_s + WALL_SEC - 2))" \
		>"$OUTPUT_DIR/producer_stdout.log" 2>&1 &
	producer_pid=$!

	wait "$master_pid" 2>/dev/null || true
	master_pid=""
	kill -TERM "$producer_pid" 2>/dev/null || true
	wait "$producer_pid" 2>/dev/null || true
	producer_pid=""
	docker rm -f "$cid" >/dev/null 2>&1 || true
	trap - EXIT

	local wall_actual_s m_cpu w2_cpu total_cpu final_corpus idx=0 valid_corpus edges_file stable_edges execs_done imported foreign_files helper_q
	wall_actual_s=$(( $(date +%s) - wall_start_s ))
	m_cpu="$(parse_time_cpu "$master_time")"
	w2_cpu="$(parse_time_cpu "$worker2_time")"
	total_cpu="$(awk -v a="$m_cpu" -v b="$w2_cpu" 'BEGIN { printf "%.3f", a+b }')"

	final_corpus="$OUTPUT_DIR/final_corpus"
	rm -rf "$final_corpus" && mkdir -p "$final_corpus"
	local f
	for f in "$afl_out/master/queue"/*; do
		[ -f "$f" ] || continue
		[ "$(basename "$f")" = "README.txt" ] && continue
		idx=$((idx + 1))
		cp -f "$f" "$final_corpus/$(printf '%06d' "$idx")_$(basename "$f")"
	done
	valid_corpus="$idx"
	edges_file="$OUTPUT_DIR/denoised_edges.txt"
	stable_edges="$(score_locked_corpus_3run_denoised "$TARGET" "$final_corpus" "$edges_file" "$PORT_BASE")"

	execs_done="$(parse_fuzzer_stat "$afl_out/master/fuzzer_stats" "execs_done")"
	imported="$(parse_fuzzer_stat "$afl_out/master/fuzzer_stats" "corpus_imported")"
	foreign_files="$(find "$afl_out/master/queue" -maxdepth 1 -type f -name '*sync:foreign_0*' | wc -l)"
	helper_q="$(find "$sync_q" -maxdepth 1 -type f ! -name '.tmp_*' | wc -l)"

	printf '%s\t%s\t%s\t%s\n' "$wall_actual_s" "$stable_edges" "$imported" "$valid_corpus" >>"$ts_file"

	jq -n \
		--arg target "$TARGET" \
		--arg arm "symqemu_afl" \
		--argjson repeat_index "$REPEAT_INDEX" \
		--arg status "ok" \
		--argjson stable_unique_edges "$stable_edges" \
		--argjson valid_corpus_size "$valid_corpus" \
		--argjson corpus_imported "$imported" \
		--argjson foreign_sync_files "$foreign_files" \
		--argjson helper_queue_files "$helper_q" \
		--argjson execs_done "$execs_done" \
		--argjson wall_sec "$wall_actual_s" \
		--argjson total_cpu_sec "$total_cpu" \
		--argjson worker1_cpu_sec "$m_cpu" \
		--argjson worker2_cpu_sec "$w2_cpu" \
		--arg denoised_edges_file "$edges_file" \
		--arg timeseries_file "$ts_file" \
		'{
			target: $target,
			arm: $arm,
			repeat_index: $repeat_index,
			status: $status,
			metrics: {
				stable_unique_edges: $stable_unique_edges,
				exclusive_edges: 0,
				valid_corpus_size: $valid_corpus_size,
				corpus_imported: $corpus_imported,
				execs_done: $execs_done,
				wall_sec: $wall_sec,
				total_cpu_sec: $total_cpu_sec,
				solver_time_sec: 0
			},
			cpu_breakdown: {
				worker1_cpu_sec: $worker1_cpu_sec,
				worker2_cpu_sec: $worker2_cpu_sec
			},
			foreign_sync_files: $foreign_sync_files,
			helper_queue_files: $helper_queue_files,
			denoised_edges_file: $denoised_edges_file,
			timeseries_file: $timeseries_file
		}' >"$OUTPUT_DIR/run_result.json"

	log "symqemu_afl $TARGET done: stable_edges=$stable_edges corpus=$valid_corpus imported=$imported helper_q=$helper_q execs=$execs_done wall=${wall_actual_s}s"
}

run_symqemu_single_corpus() {
	docker info >/dev/null 2>&1 || die "Docker daemon is not accessible"
	docker image inspect "$SYMQEMU_IMAGE" >/dev/null 2>&1 || build_symqemu
	[ -x "$SYMQEMU_PLAIN_BINS_DIR/c-ares-plain" ] || build_symqemu

	local targets_csv="${TARGET:-c-ares,libpcap,libpng,zlib}"
	local per_seed="${PER_SEED_TIMEOUT:-60}"
	local uid_gid cid
	uid_gid="$(id -u):$(id -g)"
	cid="$(docker run -d --rm --user "$uid_gid" \
		-v "$SYMQEMU_PLAIN_BINS_DIR:/bins:ro" \
		-v "$ROOT_DIR/experiments/benchmarks/seeds:/seeds:ro" \
		-v "$OUTPUT_DIR:/out" \
		"$SYMQEMU_IMAGE" sleep infinity)"
	trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT

	local summary_tsv="$OUTPUT_DIR/rq3_single_corpus_comparison.tsv"
	printf 'target\tmode\tseed_count\tseeds_timed_out\twall_sec\traw_candidates\tunique_candidates\theader_prefix_bytes\theader_preserved_count\theader_preserved_pct\tbaseline_edges\ttotal_edges\tdelta_edges\tdelta_edges_per_sec\n' >"$summary_tsv"

	local target_list
	IFS=',' read -r -a target_list <<< "$targets_csv"
	local t mode seed sbase s_out rc timed_out raw_count header_ok t_start_ns t_end_ns wall_sec uniq total_edges delta_edges hdr_pct eps
	for t in "${target_list[@]}"; do
		local symcc_bin seed_dir sel_range prefix_bytes symcc_ld t_dir base_edges seed_count
		symcc_bin="$ROOT_DIR/$(jq -er --arg t "$t" '.targets[$t].build_recipes.symcc.binary_relpath' "$BENCH_LOCK_FILE")"
		seed_dir="$ROOT_DIR/$(jq -er --arg t "$t" '.targets[$t].seed_dir' "$BENCH_LOCK_FILE")"
		sel_range="$(jq -er --arg t "$t" '.targets[$t].selective_config.symcc_symbolic_ranges' "$BENCH_LOCK_FILE")"
		prefix_bytes="$(jq -er --arg t "$t" '.targets[$t].selective_config.unselected_prefix_bytes' "$BENCH_LOCK_FILE")"
		symcc_ld="${RELEASE_DIR:-$(experiment_release_dir "$ROOT_DIR")}"
		t_dir="$OUTPUT_DIR/$t"
		mkdir -p "$t_dir"
		base_edges="$(score_locked_corpus_3run_denoised "$t" "$seed_dir" "$t_dir/baseline_edges.txt" "$PORT_BASE")"
		seed_count="$(find "$seed_dir" -maxdepth 1 -type f | wc -l)"
		log "single-corpus target=$t seeds=$seed_count baseline_edges=$base_edges range=$sel_range"

		for mode in symqemu full_symcc selective_symcc; do
			local m_dir="$t_dir/$mode"
			rm -rf "$m_dir"
			mkdir -p "$m_dir/raw" "$m_dir/dedup_with_seeds"
			cp -f "$seed_dir"/* "$m_dir/dedup_with_seeds/"
			timed_out=0; raw_count=0; header_ok=0
			t_start_ns="$(date +%s%N)"
			for seed in "$seed_dir"/*; do
				[ -f "$seed" ] || continue
				sbase="$(basename "$seed")"
				s_out="$m_dir/raw/$sbase"
				mkdir -p "$s_out"
				rc=0
				case "$mode" in
					symqemu)
						docker exec \
							-e "SYMCC_INPUT_FILE=/seeds/$t/$sbase" \
							-e "SYMCC_OUTPUT_DIR=/out/$t/$mode/raw/$sbase" \
							"$cid" timeout "$per_seed" \
							/symqemu_source/build/qemu-x86_64 "/bins/${t}-plain" "/seeds/$t/$sbase" \
							>"$m_dir/${sbase}.log" 2>&1 || rc=$?
						;;
					full_symcc)
						env -u SYMCC_SYMBOLIC_RANGES -u SYMCC_SELECTIVE_RESPONSE_INDEX \
							LD_LIBRARY_PATH="$symcc_ld" SYMCC_SELECTIVE_MODE=all \
							SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS" \
							SYMCC_INPUT_FILE="$seed" SYMCC_OUTPUT_DIR="$s_out" \
							timeout "$per_seed" "$symcc_bin" "$seed" >"$m_dir/${sbase}.log" 2>&1 || rc=$?
						;;
					selective_symcc)
						env -u SYMCC_SELECTIVE_RESPONSE_INDEX \
							LD_LIBRARY_PATH="$symcc_ld" SYMCC_SELECTIVE_MODE=all \
							SYMCC_SYMBOLIC_RANGES="$sel_range" \
							SYMCC_SOLVER_TIMEOUT_MS="$SOLVER_TIMEOUT_MS" \
							SYMCC_INPUT_FILE="$seed" SYMCC_OUTPUT_DIR="$s_out" \
							timeout "$per_seed" "$symcc_bin" "$seed" >"$m_dir/${sbase}.log" 2>&1 || rc=$?
						;;
				esac
				[ "$rc" -eq 124 ] && timed_out=$((timed_out + 1))
				local cand
				for cand in "$s_out"/*; do
					[ -f "$cand" ] || continue
					raw_count=$((raw_count + 1))
					if cmp -n "$prefix_bytes" -s "$seed" "$cand"; then
						header_ok=$((header_ok + 1))
					fi
				done
			done
			t_end_ns="$(date +%s%N)"
			wall_sec="$(awk -v s="$t_start_ns" -v e="$t_end_ns" 'BEGIN { printf "%.3f", (e - s) / 1e9 }')"

			# Deduplicate candidates by SHA-256 (excluding seed hashes) in pure bash
			local seen_h="$m_dir/seen_hashes.txt"
			: >"$seen_h"
			for seed in "$seed_dir"/*; do
				[ -f "$seed" ] && sha256sum "$seed" | awk '{print $1}' >>"$seen_h"
			done
			uniq=0
			while IFS= read -r -d '' cand; do
				[ -s "$cand" ] || continue
				local h
				h="$(sha256sum "$cand" | awk '{print $1}')"
				if ! grep -Fxq "$h" "$seen_h"; then
					printf '%s\n' "$h" >>"$seen_h"
					uniq=$((uniq + 1))
					cp -f "$cand" "$m_dir/dedup_with_seeds/$(printf 'cand_%06d_%s' "$uniq" "${h:0:12}")"
				fi
			done < <(find "$m_dir/raw" -type f -print0 | sort -z)

			total_edges="$(score_locked_corpus_3run_denoised "$t" "$m_dir/dedup_with_seeds" "$m_dir/denoised_edges.txt" "$PORT_BASE")"
			delta_edges=$((total_edges - base_edges))
			hdr_pct="$(awk -v ok="$header_ok" -v tot="$raw_count" 'BEGIN { if (tot > 0) printf "%.2f", 100.0*ok/tot; else print "0.00" }')"
			eps="$(awk -v d="$delta_edges" -v w="$wall_sec" 'BEGIN { if (w > 0) printf "%.2f", d/w; else print "0.00" }')"
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
				"$t" "$mode" "$seed_count" "$timed_out" "$wall_sec" "$raw_count" "$uniq" \
				"$prefix_bytes" "$header_ok" "$hdr_pct" "$base_edges" "$total_edges" "$delta_edges" "$eps" >>"$summary_tsv"
		done
	done
	docker rm -f "$cid" >/dev/null 2>&1 || true
	trap - EXIT
	log "single-corpus summary written to $summary_tsv"
}

emit_dns_baseline_run_result() {
	local target="$1" arm="$2" edges="$3" corpus_sz="$4" execs="$5" wall_s="$6" edges_file="$7" out_dir="$8"
	mkdir -p "$out_dir"
	local ts_file="$out_dir/timeseries.tsv"
	printf 'elapsed_sec\tstable_unique_edges\tcorpus_imported\tvalid_corpus_size\n%s\t%s\t0\t%s\n' \
		"$wall_s" "$edges" "$corpus_sz" >"$ts_file"
	jq -n \
		--arg target "$target" \
		--arg arm "$arm" \
		--argjson repeat_index "$REPEAT_INDEX" \
		--arg status "ok" \
		--argjson stable_unique_edges "$edges" \
		--argjson valid_corpus_size "$corpus_sz" \
		--argjson execs_done "$execs" \
		--argjson wall_sec "$wall_s" \
		--arg denoised_edges_file "$edges_file" \
		--arg timeseries_file "$ts_file" \
		'{
			target: $target,
			arm: $arm,
			repeat_index: $repeat_index,
			status: $status,
			metrics: {
				stable_unique_edges: $stable_unique_edges,
				exclusive_edges: 0,
				valid_corpus_size: $valid_corpus_size,
				corpus_imported: 0,
				execs_done: $execs_done,
				wall_sec: $wall_sec,
				total_cpu_sec: null,
				solver_time_sec: 0
			},
			denoised_edges_file: $denoised_edges_file,
			timeseries_file: $timeseries_file
		}' >"$out_dir/run_result.json"
}

run_resolverfuzz() {
	docker info >/dev/null 2>&1 || die "Docker daemon is not accessible"
	build_resolverfuzz
	local rf_repo="$ROOT_DIR/$(jq -er '.baselines.resolverfuzz.source_relpath' "$LOCK_FILE")"
	local venv_py="$RESOLVERFUZZ_VENV_DIR/bin/python"

	mkdir -p "$OUTPUT_DIR/dump" "$OUTPUT_DIR/res" "$OUTPUT_DIR/dst1_e2e" "$OUTPUT_DIR/dst1_gen"
	rm -f "$OUTPUT_DIR/dst1_e2e"/* "$OUTPUT_DIR/dst1_gen"/*

	# Generate clean non-sudo wall-clock-bounded copy of upstream main_cdns.py inside OUTPUT_DIR
	"$venv_py" - "$rf_repo/test_infra/main_cdns.py" "$OUTPUT_DIR/main_cdns_timed.py" "$OUTPUT_DIR/dump" "$WALL_SEC" <<'PY'
import sys
src_path, dst_path, dump_dir, wall_sec = sys.argv[1:5]
src = open(src_path).read()
src = src.replace("import multiprocessing as mp", "import multiprocessing as mp\nmp.set_start_method('fork', force=True)", 1)
src = src.replace("sudo ", "")
src = src.replace("dump_folder_path = os.path.abspath('./dump')", f"dump_folder_path = {dump_dir!r}")
src = src.replace("mkdir {res_folder}", "mkdir -p {res_folder}")
src = src.replace("mkdir {dump_folder}", "mkdir -p {dump_folder}")
src = src.replace("rm {dump_folder}", "rm -f {dump_folder}")
src = src.replace(
    "print('dump folder {dns_sw_name}/{unit_num} cleaned'.format(",
    "os.chmod('{dump_folder}/{dns_sw_name}/{unit_num}'.format(dump_folder=dump_folder_path, dns_sw_name=curr_dns_sw_name, unit_num=curr_unit_num), 0o777)\n\t\t\tprint('dump folder {dns_sw_name}/{unit_num} cleaned'.format("
)
for sw in ["bind9", "unbound", "powerdns", "knot", "maradns", "technitium"]:
    src = src.replace(f"self.{sw}_obj.stop()", f"if self.{sw}_obj: self.{sw}_obj.stop()")
    src = src.replace(f"self.{sw}_obj.remove()", f"if self.{sw}_obj: self.{sw}_obj.remove()")
target_loop = "\tdef test_payloads(self):\n\t\twhile not self.isFinished():\n\t\t\tself.test_next_payload()"
replacement = (
    "\tdef test_payloads(self):\n"
    f"\t\tdeadline = time.time() + {int(wall_sec)}\n"
    "\t\twhile not self.isFinished():\n"
    "\t\t\tif time.time() >= deadline:\n"
    f"\t\t\t\tprint('[wall-limit] reached {int(wall_sec)}s after', self.round_num, 'rounds', flush=True)\n"
    "\t\t\t\tbreak\n"
    "\t\t\tself.test_next_payload()"
)
assert target_loop in src, "Expected test_payloads loop not found in main_cdns.py"
src = src.replace(target_loop, replacement, 1)
open(dst_path, "w").write(src)
PY

	log "running ResolverFuzz Docker stack for ${WALL_SEC}s (BIND 9.18.0 + Unbound 1.16.0)..."
	local start_s end_s actual_wall_s
	start_s="$(date +%s)"
	(
		cd "$rf_repo/test_infra"
		PYTHONPATH="$PWD" "$venv_py" "$OUTPUT_DIR/main_cdns_timed.py" \
			--disable_knot --disable_powerdns --disable_maradns --disable_technitium \
			--unit_size 1 --payload_num 100000 \
			--res_folder "$OUTPUT_DIR/res"
	) >"$OUTPUT_DIR/resolverfuzz_run.log" 2>&1 || true
	end_s="$(date +%s)"
	actual_wall_s=$((end_s - start_s))

	PYTHONPATH="$rf_repo/test_infra" "$venv_py" - "$OUTPUT_DIR" "$GEN_UPPER_N" "$actual_wall_s" <<'PY'
import glob, json, os, struct, sys
from input_generation import dns_fuzzer_old as dns_fuzzer

out_dir, gen_n, actual_wall = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
res_dir = os.path.join(out_dir, "res", "0")
e2e_dir = os.path.join(out_dir, "dst1_e2e")
gen_dir = os.path.join(out_dir, "dst1_gen")

def to_bytes(x):
    return x if isinstance(x, bytes) else bytes.fromhex(str(x).strip())

def build_dst1(qbytes, rbytes):
    if not qbytes or not rbytes or len(qbytes) > 65535 or len(rbytes) > 65535:
        return b""
    post = qbytes
    hdr = b"DST1" + bytes([1, 0]) + struct.pack("<HHH", len(qbytes), len(post), len(rbytes))
    wire = hdr + qbytes + rbytes + post
    return wire if len(wire) <= 16384 else b""

def response_from_pair(qbytes, h0, h1):
    txid = qbytes[:2] if len(qbytes) >= 2 else b"\x12\x34"
    qsec = qbytes[12:] if len(qbytes) > 12 else b""
    return txid + to_bytes(h0) + qsec + to_bytes(h1)

rounds = sorted([d for d in glob.glob(os.path.join(res_dir, "*")) if os.path.isdir(d) and os.path.basename(d).isdigit()],
                key=lambda p: int(os.path.basename(p)))
e2e_written = b_resp_ok = u_resp_ok = b_crash = u_crash = diffs = b_cache_ok = u_cache_ok = 0
for rd in rounds:
    rnum = int(os.path.basename(rd))
    qf, af = os.path.join(rd, "query.txt"), os.path.join(rd, "auth_payload.txt")
    if os.path.exists(qf) and os.path.exists(af):
        try:
            qbytes = bytes.fromhex(open(qf).read().strip())
            parts = open(af).readline().strip().split("\t")
            if len(parts) == 2:
                wire = build_dst1(qbytes, response_from_pair(qbytes, parts[0], parts[1]))
                if wire:
                    open(os.path.join(e2e_dir, f"rf_e2e_{rnum:05d}.dst1"), "wb").write(wire)
                    e2e_written += 1
        except Exception:
            pass
    bf, uf = os.path.join(rd, "bind9", "response.txt"), os.path.join(rd, "unbound", "response.txt")
    br = open(bf, "rb").read() if os.path.exists(bf) else b""
    ur = open(uf, "rb").read() if os.path.exists(uf) else b""
    if br and b"timed out" not in br: b_resp_ok += 1
    if ur and b"timed out" not in ur: u_resp_ok += 1
    if br and ur and br != ur: diffs += 1
    if os.path.exists(os.path.join(rd, "bind9", "bind9_crash_report.txt")): b_crash += 1
    if os.path.exists(os.path.join(rd, "unbound", "unbound_crash_report.txt")): u_crash += 1
    bc, uc = os.path.join(rd, "bind9", "named_dump.db"), os.path.join(rd, "unbound", "unbound.cache.db")
    if os.path.exists(bc) and "qifanzhang.com" in open(bc, errors="ignore").read(): b_cache_ok += 1
    if os.path.exists(uc) and "qifanzhang.com" in open(uc, errors="ignore").read(): u_cache_ok += 1

gen_written = 0
if gen_n > 0:
    os.chdir(os.path.join(os.path.dirname(dns_fuzzer.__file__), ".."))
    fz = dns_fuzzer.DNSFuzzer(
        public_suffix="./input_generation/public_suffix_list.dat",
        domain_list="./input_generation/tlds-alpha-by-domain.txt",
        top_1m="./input_generation/top-1m.csv",
        domain_self="test0.qifanzhang.com",
    )
    for i in range(gen_n):
        try:
            fz.Unset()
            qbytes = to_bytes(fz.Query())
            rpair = fz.Response()
            if isinstance(rpair, (tuple, list)) and len(rpair) == 2:
                wire = build_dst1(qbytes, response_from_pair(qbytes, rpair[0], rpair[1]))
                if wire:
                    open(os.path.join(gen_dir, f"rf_gen_{i:05d}.dst1"), "wb").write(wire)
                    gen_written += 1
        except Exception:
            pass

stats = {
    "wall_sec": actual_wall,
    "completed_rounds": len(rounds),
    "e2e_dst1_exported": e2e_written,
    "bind9_responses": b_resp_ok,
    "unbound_responses": u_resp_ok,
    "bind9_crashes": b_crash,
    "unbound_crashes": u_crash,
    "response_diffs_bind9_vs_unbound": diffs,
    "cache_hits_bind9_9_18_0": b_cache_ok,
    "cache_hits_unbound_1_16_0": u_cache_ok,
    "gen_upper_bound_requested": gen_n,
    "gen_upper_bound_exported": gen_written,
}
open(os.path.join(out_dir, "resolverfuzz_native_stats.json"), "w").write(json.dumps(stats, indent=2) + "\n")
PY

	local b_e2e u_e2e b_gen=0 u_gen=0 completed e2e_cnt
	b_e2e="$(score_locked_corpus_3run_denoised bind9 "$OUTPUT_DIR/dst1_e2e" "$OUTPUT_DIR/bind9_e2e_edges.txt" "$PORT_BASE")"
	u_e2e="$(score_locked_corpus_3run_denoised unbound "$OUTPUT_DIR/dst1_e2e" "$OUTPUT_DIR/unbound_e2e_edges.txt" "$((PORT_BASE + 20))")"
	if [ "$GEN_UPPER_N" -gt 0 ]; then
		b_gen="$(score_locked_corpus_3run_denoised bind9 "$OUTPUT_DIR/dst1_gen" "$OUTPUT_DIR/bind9_gen_edges.txt" "$((PORT_BASE + 40))")"
		u_gen="$(score_locked_corpus_3run_denoised unbound "$OUTPUT_DIR/dst1_gen" "$OUTPUT_DIR/unbound_gen_edges.txt" "$((PORT_BASE + 60))")"
	fi

	completed="$(jq -er '.completed_rounds' "$OUTPUT_DIR/resolverfuzz_native_stats.json")"
	e2e_cnt="$(jq -er '.e2e_dst1_exported' "$OUTPUT_DIR/resolverfuzz_native_stats.json")"
	emit_dns_baseline_run_result bind9 resolverfuzz "$b_e2e" "$e2e_cnt" "$completed" "$actual_wall_s" "$OUTPUT_DIR/bind9_e2e_edges.txt" "$OUTPUT_DIR/bind9"
	emit_dns_baseline_run_result unbound resolverfuzz "$u_e2e" "$e2e_cnt" "$completed" "$actual_wall_s" "$OUTPUT_DIR/unbound_e2e_edges.txt" "$OUTPUT_DIR/unbound"

	jq --argjson b_e2e "$b_e2e" --argjson u_e2e "$u_e2e" --argjson b_gen "$b_gen" --argjson u_gen "$u_gen" \
		'. + {replayed_denoised_edges: {bind9_v9_20_22_e2e: $b_e2e, unbound_1_24_2_e2e: $u_e2e, bind9_v9_20_22_gen_upper: $b_gen, unbound_1_24_2_gen_upper: $u_gen}}' \
		"$OUTPUT_DIR/resolverfuzz_native_stats.json" >"$OUTPUT_DIR/resolverfuzz_summary.json"
	log "ResolverFuzz done: rounds=$completed bind9_edges=$b_e2e unbound_edges=$u_e2e wall=${actual_wall_s}s"
}

run_resolfuzz() {
	podman info >/dev/null 2>&1 || die "Podman runtime is not accessible"
	local rf_dir="$ROOT_DIR/$(jq -er '.baselines.resolfuzz.source_relpath' "$LOCK_FILE")"
	if [ ! -x "$rf_dir/target/release/fuzzer" ] || ! podman image exists localhost/bind9:latest || ! podman image exists localhost/unbound:latest; then
		build_resolfuzz
	fi

	mkdir -p "$OUTPUT_DIR/diffs" "$OUTPUT_DIR/dst1_corpus"
	rm -f "$OUTPUT_DIR/dst1_corpus"/*

	log "running ResolFuzz Podman campaign (${WALL_SEC}s active fuzzing after calibration, bind9 + unbound)..."
	python3 - "$OUTPUT_DIR" "$WALL_SEC" "$rf_dir/target/release/fuzzer" <<'PY'
import json, os, pty, select, signal, subprocess, sys, time

out_dir, active_dur, fuzzer_bin = sys.argv[1], int(sys.argv[2]), sys.argv[3]
log_path = os.path.join(out_dir, "fuzzer.log")
master, slave = pty.openpty()
cmd = [fuzzer_bin, "--reset-state", "--dump-diffs", os.path.join(out_dir, "diffs"), "--resolvers", "bind9", "unbound"]
t_start = time.time()
p = subprocess.Popen(cmd, cwd=out_dir, stdin=slave, stdout=slave, stderr=slave, close_fds=True, start_new_session=True)
os.close(slave)

fuzz_start = None
max_calib_deadline = t_start + 240
sent_int = False
drain_deadline = None

while True:
    if p.poll() is not None:
        break
    now = time.time()
    if fuzz_start is None:
        if os.path.exists(log_path):
            try:
                if "Start fuzzing epoch 0" in open(log_path, errors="ignore").read():
                    fuzz_start = now
            except OSError:
                pass
        if fuzz_start is None and now >= max_calib_deadline:
            fuzz_start = now
    if fuzz_start is not None and not sent_int and now >= fuzz_start + active_dur:
        os.killpg(os.getpgid(p.pid), signal.SIGINT)
        sent_int = True
        drain_deadline = now + 90
    elif sent_int and now >= drain_deadline:
        os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        break
    r, _, _ = select.select([master], [], [], 0.5)
    if r:
        try:
            os.read(master, 4096)
        except OSError:
            break

os.close(master)
p.wait()
t_end = time.time()
meta = {
    "returncode": p.returncode,
    "total_wall_sec": round(t_end - t_start, 2),
    "calibration_sec": round((fuzz_start - t_start) if fuzz_start else (t_end - t_start), 2),
    "active_fuzzing_sec": round((t_end - fuzz_start) if fuzz_start else 0.0, 2),
}
open(os.path.join(out_dir, "run_timing.json"), "w").write(json.dumps(meta, indent=2) + "\n")
PY
	podman ps -q --filter "label=dns-fuzzer=fuzzee" | xargs -r podman rm -f >/dev/null 2>&1 || true

	# Export all dumped ResolFuzz postcard suites into unique DST1 transcripts
	python3 - "$OUTPUT_DIR" <<'PY'
import glob, gzip, hashlib, json, os, struct, sys

out_dir = sys.argv[1]
dst1_dir = os.path.join(out_dir, "dst1_corpus")

def read_varint(buf, pos):
    val = shift = 0
    while True:
        b = buf[pos]; pos += 1
        val |= (b & 0x7f) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7

def read_bytes(buf, pos):
    n, pos = read_varint(buf, pos)
    return buf[pos:pos+n], pos + n

def build_dst1(qbytes, resps):
    resps = [r for r in resps if r and len(r) <= 65535][:16]
    if not qbytes or not resps or len(qbytes) > 65535:
        return b""
    post = qbytes
    hdr = b"DST1" + bytes([len(resps), 0]) + struct.pack("<HH", len(qbytes), len(post))
    for r in resps:
        hdr += struct.pack("<H", len(r))
    wire = hdr + qbytes + b"".join(resps) + post
    return wire if len(wire) <= 16384 else b""

seen = set()
written = 0
for p in sorted(glob.glob(os.path.join(out_dir, "diffs", "*", "*", "fuzz-suite.postcard"))):
    try:
        buf = open(p, "rb").read()
        pos = 0
        _, pos = read_bytes(buf, pos)
        ncases, pos = read_varint(buf, pos)
        if ncases >= 1:
            _, pos = read_bytes(buf, pos)
            cq, pos = read_bytes(buf, pos)
            nr, pos = read_varint(buf, pos)
            resps = []
            for _ in range(nr):
                r, pos = read_bytes(buf, pos)
                resps.append(r)
            wire = build_dst1(cq, resps)
            if wire:
                h = hashlib.sha256(wire).hexdigest()
                if h not in seen:
                    seen.add(h); written += 1
                    open(os.path.join(dst1_dir, f"rf_{written:05d}_{h[:12]}.dst1"), "wb").write(wire)
    except Exception:
        pass

for p in sorted(glob.glob(os.path.join(out_dir, "diffs", "*", "*", "fuzz-suite-full.postcard.gz"))):
    try:
        buf = gzip.open(p, "rb").read()
        pos = 0
        _, pos = read_bytes(buf, pos)
        ncases, pos = read_varint(buf, pos)
        for _ in range(ncases):
            _, pos = read_bytes(buf, pos)
            cq, pos = read_bytes(buf, pos)
            nr, pos = read_varint(buf, pos)
            resps = []
            for _ in range(nr):
                r, pos = read_bytes(buf, pos)
                resps.append(r)
            ncc, pos = read_varint(buf, pos)
            for _ in range(ncc):
                _, pos = read_bytes(buf, pos)
                rt_tag, pos = read_varint(buf, pos)
                if rt_tag == 50:
                    _, pos = read_varint(buf, pos)
                _, pos = read_bytes(buf, pos)
            wire = build_dst1(cq, resps)
            if wire:
                h = hashlib.sha256(wire).hexdigest()
                if h not in seen:
                    seen.add(h); written += 1
                    open(os.path.join(dst1_dir, f"rf_{written:05d}_{h[:12]}.dst1"), "wb").write(wire)
    except Exception:
        pass

open(os.path.join(out_dir, "export_stats.json"), "w").write(json.dumps({"exported_unique_dst1": written}, indent=2) + "\n")
PY

	local b_edges u_edges dst1_cnt latest_stats fuzz_cases active_s
	b_edges="$(score_locked_corpus_3run_denoised bind9 "$OUTPUT_DIR/dst1_corpus" "$OUTPUT_DIR/bind9_replayed_edges.txt" "$PORT_BASE")"
	u_edges="$(score_locked_corpus_3run_denoised unbound "$OUTPUT_DIR/dst1_corpus" "$OUTPUT_DIR/unbound_replayed_edges.txt" "$((PORT_BASE + 20))")"
	dst1_cnt="$(jq -er '.exported_unique_dst1' "$OUTPUT_DIR/export_stats.json")"
	latest_stats="$(ls -1t "$OUTPUT_DIR/diffs/stats/"*.json 2>/dev/null | head -n 1 || true)"
	active_s="$(jq -er '.active_fuzzing_sec | floor' "$OUTPUT_DIR/run_timing.json")"

	if [ -n "$latest_stats" ]; then
		fuzz_cases="$(jq -er '.fuzz_case_count' "$latest_stats")"
		jq -n \
			--slurpfile timing "$OUTPUT_DIR/run_timing.json" \
			--slurpfile native "$latest_stats" \
			--argjson dst1_cnt "$dst1_cnt" \
			--argjson b_edges "$b_edges" \
			--argjson u_edges "$u_edges" \
			'{
				timing: $timing[0],
				fuzz_case_count: $native[0].fuzz_case_count,
				population_size: $native[0].population_size,
				fingerprints: $native[0].fingerprints,
				native_llvm_coverage: $native[0].coverage,
				executor_stats: $native[0].executor,
				oracles: $native[0].oracles,
				differences_summary: ($native[0].differences[0][1] // null),
				exported_unique_dst1: $dst1_cnt,
				replayed_denoised_edges: {bind9_v9_20_22: $b_edges, unbound_1_24_2: $u_edges}
			}' >"$OUTPUT_DIR/resolfuzz_summary.json"
	else
		fuzz_cases=0
		jq -n \
			--slurpfile timing "$OUTPUT_DIR/run_timing.json" \
			--argjson dst1_cnt "$dst1_cnt" \
			--argjson b_edges "$b_edges" \
			--argjson u_edges "$u_edges" \
			'{
				timing: $timing[0],
				fuzz_case_count: 0,
				exported_unique_dst1: $dst1_cnt,
				replayed_denoised_edges: {bind9_v9_20_22: $b_edges, unbound_1_24_2: $u_edges}
			}' >"$OUTPUT_DIR/resolfuzz_summary.json"
	fi

	emit_dns_baseline_run_result bind9 resolfuzz "$b_edges" "$dst1_cnt" "$fuzz_cases" "$active_s" "$OUTPUT_DIR/bind9_replayed_edges.txt" "$OUTPUT_DIR/bind9"
	emit_dns_baseline_run_result unbound resolfuzz "$u_edges" "$dst1_cnt" "$fuzz_cases" "$active_s" "$OUTPUT_DIR/unbound_replayed_edges.txt" "$OUTPUT_DIR/unbound"
	log "ResolFuzz done: fuzz_cases=$fuzz_cases exported_dst1=$dst1_cnt bind9_edges=$b_edges unbound_edges=$u_edges active=${active_s}s"
}

# ==============================================================================
# Dispatch
# ==============================================================================
case "$MODE" in
	probe)
		if [ "$BASELINE" = "all" ]; then
			for b in resolverfuzz resolfuzz symqemu; do
				probe_one_baseline "$b"
			done
		else
			probe_one_baseline "$BASELINE"
		fi
		;;
	build)
		if [ "$BASELINE" = "all" ]; then
			build_symqemu
			build_resolverfuzz
			build_resolfuzz
		else
			case "$BASELINE" in
				symqemu) build_symqemu ;;
				resolverfuzz) build_resolverfuzz ;;
				resolfuzz) build_resolfuzz ;;
				*) die "unsupported baseline: $BASELINE" ;;
			esac
		fi
		;;
	run)
		case "$BASELINE" in
			symqemu) run_symqemu_afl ;;
			resolverfuzz) run_resolverfuzz ;;
			resolfuzz) run_resolfuzz ;;
			*) die "--mode run requires a single baseline: symqemu | resolverfuzz | resolfuzz" ;;
		esac
		;;
	single-corpus)
		[ "$BASELINE" = "symqemu" ] || die "--mode single-corpus is only supported for --baseline symqemu"
		run_symqemu_single_corpus
		;;
esac
