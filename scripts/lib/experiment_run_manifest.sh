#!/usr/bin/env bash

experiment_run_manifest_matches() {
	local run_dir="$1"
	local result_json="$2"
	local expected_fingerprint="$3"
	local manifest_path="$run_dir/run_manifest.json"

	[ -s "$manifest_path" ] &&
		[ -s "$result_json" ] &&
		[ "$(jq -r '.status // ""' "$result_json" 2>/dev/null || true)" = "ok" ] &&
		[ "$(jq -r '.fingerprint // ""' "$manifest_path" 2>/dev/null || true)" = "$expected_fingerprint" ] &&
		[ "$(jq -r '.run_fingerprint // ""' "$result_json" 2>/dev/null || true)" = "$expected_fingerprint" ]
}

experiment_locked_binary_digest() {
	local binary="$1"
	local target="$2"
	[ -f "$binary" ] || return 1

	if [ "$target" = "bind9" ]; then
		local artifact_root="${binary%/bin/named/.libs/named}"
		[ "$artifact_root" != "$binary" ] || return 1
		(
			cd "$artifact_root"
			find . -type f \
				\( -name 'named' -o -name '*.so' -o -name '*.so.*' \) \
				-print0 |
				LC_ALL=C sort -z |
				xargs -0 sha256sum |
				sha256sum |
				awk '{print $1}'
		)
	else
		sha256sum "$binary" | awk '{print $1}'
	fi
}
