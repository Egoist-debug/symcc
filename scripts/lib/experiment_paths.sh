#!/usr/bin/env bash

experiment_host_arch() {
	local raw_arch
	raw_arch="$(uname -m)"
	case "$raw_arch" in
		aarch64|arm64) printf 'arm64\n' ;;
		x86_64|amd64) printf 'x86_64\n' ;;
		*) printf '%s\n' "$raw_arch" ;;
	esac
}

experiment_release_dir() {
	local root_dir="$1"
	if [ -n "${RELEASE_DIR_OVERRIDE:-}" ]; then
		printf '%s\n' "$RELEASE_DIR_OVERRIDE"
		return 0
	fi
	local arch
	arch="$(experiment_host_arch)"
	local arch_dir="$root_dir/build/linux/$arch/release"
	local x86_dir="$root_dir/build/linux/x86_64/release"
	if [ -d "$arch_dir" ]; then
		printf '%s\n' "$arch_dir"
	elif [ -d "$x86_dir" ]; then
		printf '%s\n' "$x86_dir"
	else
		printf '%s\n' "$arch_dir"
	fi
}
