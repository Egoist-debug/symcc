#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK_FILE="${BASELINES_LOCK_FILE:-$ROOT_DIR/experiments/benchmarks/baselines.lock.json}"
BASELINE=""
OUTPUT_DIR=""
PROBE_ONLY=1

usage() {
	cat <<'EOF'
Usage: scripts/run_third_party_baseline.sh --baseline <resolverfuzz|resolfuzz|symqemu|all> --output-dir <dir> [--probe-only]
Probes host prerequisites against locked upstream third-party baselines and emits
fail-closed status JSON + verbatim diagnostic logs (never fabricates proxy metrics).
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--baseline) BASELINE="$2"; shift 2 ;;
		--output-dir) OUTPUT_DIR="$2"; shift 2 ;;
		--probe-only) PROBE_ONLY=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) printf 'ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

[ -n "$BASELINE" ] || { printf 'ERROR: --baseline is required\n' >&2; exit 2; }
[ -n "$OUTPUT_DIR" ] || { printf 'ERROR: --output-dir is required\n' >&2; exit 2; }
[ -f "$LOCK_FILE" ] || { printf 'ERROR: missing %s\n' "$LOCK_FILE" >&2; exit 1; }
mkdir -p "$OUTPUT_DIR"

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
	if [ ! -d "$src_dir/.git" ]; then
		printf 'Cloning %s -> %s\n' "$repo_url" "$src_dir" >>"$diag_log"
		mkdir -p "$(dirname "$src_dir")"
		if ! git clone --depth 1 "$repo_url" "$src_dir" >>"$diag_log" 2>&1; then
			checkout_ok=0
		fi
	fi
	local actual_sha="missing"
	if [ "$checkout_ok" -eq 1 ] && [ -d "$src_dir/.git" ]; then
		actual_sha="$(git -C "$src_dir" rev-parse HEAD 2>>"$diag_log" || echo missing)"
		printf 'actual_commit_sha=%s\n' "$actual_sha" >>"$diag_log"
	fi

	local status="unavailable_upstream_artifact"
	local reason=""
	local docker_bin podman_bin cargo_bin py_ver llvm_vers
	docker_bin="$(command -v docker 2>/dev/null || echo MISSING)"
	podman_bin="$(command -v podman 2>/dev/null || echo MISSING)"
	cargo_bin="$(command -v cargo 2>/dev/null || echo MISSING)"
	py_ver="$(python3 --version 2>&1 || echo MISSING)"
	llvm_vers="$(detect_llvm_versions)"

	{
		printf 'docker=%s\n' "$docker_bin"
		printf 'podman=%s\n' "$podman_bin"
		printf 'cargo=%s\n' "$cargo_bin"
		printf 'python3=%s\n' "$py_ver"
		printf 'llvm_major_versions=%s\n' "$llvm_vers"
	} >>"$diag_log"

	case "$name" in
		resolverfuzz)
			printf '\n--- Executing upstream build.sh prerequisite check ---\n' >>"$diag_log"
			local py_mods_ok=1
			if ! python3 -c "import dns, dnslib, docker" >>"$diag_log" 2>&1; then
				py_mods_ok=0
			fi
			if [ "$docker_bin" = "MISSING" ]; then
				(cd "$src_dir" && bash ./build.sh) >>"$diag_log" 2>&1 || true
				reason="Upstream ResolverFuzz build.sh requires Docker Engine (docker=MISSING) and Conda Python 3.8 modules (dnspython/dnslib/docker missing on $py_ver), and pins legacy BIND 9.18.0 / Unbound 1.16.0 Docker images."
			elif [ "$py_mods_ok" -eq 0 ]; then
				reason="Host has Docker but lacks ResolverFuzz Conda Python dependencies (dnspython, dnslib, docker)."
			else
				status="ready_for_container_execution"
				reason="Docker Engine and Python dependencies detected; container images can be built via upstream build.sh."
			fi
			;;
		resolfuzz)
			printf '\n--- Inspecting upstream ResolFuzz container prerequisite ---\n' >>"$diag_log"
			if [ -f "$src_dir/examples/build_fuzzing_container.sh" ]; then
				head -n 25 "$src_dir/examples/build_fuzzing_container.sh" >>"$diag_log" 2>&1 || true
			fi
			if [ "$docker_bin" = "MISSING" ] && [ "$podman_bin" = "MISSING" ]; then
				reason="Upstream ResolFuzz requires Docker or Podman containers (docker=MISSING, podman=MISSING) to build and remote-control fuzzees via fuzzer-protocol/libcoverage."
			elif [ "$cargo_bin" = "MISSING" ]; then
				reason="Upstream ResolFuzz coordinator requires Rust/Cargo (cargo=MISSING)."
			else
				status="ready_for_container_execution"
				reason="Container runtime and Rust toolchain detected; ResolFuzz containers can be built via examples/build_fuzzing_container.sh."
			fi
			;;
		symqemu)
			printf '\n--- Inspecting upstream SymQEMU LLVM version gate ---\n' >>"$diag_log"
			if [ -f "$src_dir/Dockerfile" ]; then
				grep -n -C 3 'LLVM_VERSION' "$src_dir/Dockerfile" >>"$diag_log" 2>&1 || true
			fi
			if ! has_supported_llvm_12_17; then
				reason="Upstream SymQEMU Dockerfile explicitly rejects LLVM >= 18 ('LLVM >= 18 currently not supported'; supported range LLVM 12..17), whereas this host only provides LLVM major version(s): $llvm_vers."
			else
				status="ready_for_native_build"
				reason="Supported LLVM 12..17 detected for SymQEMU build."
			fi
			;;
		*)
			printf 'ERROR: unsupported baseline: %s\n' "$name" >&2
			exit 2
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

if [ "$BASELINE" = "all" ]; then
	for b in resolverfuzz resolfuzz symqemu; do
		probe_one_baseline "$b"
	done
else
	probe_one_baseline "$BASELINE"
fi
