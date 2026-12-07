#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-dnslabctl-prepare-subjects.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

assert_json_array_size() {
	local path="$1"
	local expected="$2"
	jq -e --argjson n "$expected" '(type == "array") and (length == $n)' "$path" >/dev/null || {
		printf 'ASSERT FAIL: JSON 数组长度非预期 (%s, expected=%s)\n' "$path" "$expected" >&2
		cat "$path" >&2
		exit 1
	}
}

assert_json_record() {
	local path="$1"
	local resolver="$2"
	local expected_tag="$3"
	local expected_root="$4"
	jq -e --arg r "$resolver" --arg t "$expected_tag" --arg root "$expected_root" '
	  ([.[] | select(.resolver == $r)] | length == 1) and
	  ([.[] | select(.resolver == $r) | (.tag == $t and .subject_root == $root)] | all)
	' "$path" >/dev/null || {
		printf 'ASSERT FAIL: resolver 记录校验失败 (%s)\n' "$resolver" >&2
		cat "$path" >&2
		exit 1
	}
}

mkdir -p \
	"$WORKDIR/experiments/subjects/bind9/v9.20.22" \
	"$WORKDIR/experiments/subjects/unbound/release-1.24.2"

cat >"$WORKDIR/experiments/resolvers.lock.json" <<'EOF'
{
  "generated_at": "2026-05-10T00:00:00Z",
  "generator": "test",
  "resolvers": [
    {
      "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "desired_tag": "v9.20.22",
      "note": "bind9",
      "repo_url": "https://example/bind9.git",
      "resolved_tag": "v9.20.22",
      "resolver": "bind9",
      "status": "locked"
    },
    {
      "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "desired_tag": "release-1.24.2",
      "note": "unbound",
      "repo_url": "https://example/unbound.git",
      "resolved_tag": "release-1.24.2",
      "resolver": "unbound",
      "status": "locked"
    }
  ]
}
EOF

(
	cd "$WORKDIR"
	"$DNSLABCTL_BIN" prepare-subjects >"$WORKDIR/prepare-subjects.json"
)

assert_json_array_size "$WORKDIR/prepare-subjects.json" 2
assert_json_record \
	"$WORKDIR/prepare-subjects.json" \
	bind9 \
	v9.20.22 \
	"$WORKDIR/experiments/subjects/bind9/v9.20.22"
assert_json_record \
	"$WORKDIR/prepare-subjects.json" \
	unbound \
	release-1.24.2 \
	"$WORKDIR/experiments/subjects/unbound/release-1.24.2"

(
	cd "$WORKDIR"
	"$DNSLABCTL_BIN" prepare-subjects --resolvers bind9 >"$WORKDIR/prepare-subjects-filtered.json"
)

assert_json_array_size "$WORKDIR/prepare-subjects-filtered.json" 1
assert_json_record \
	"$WORKDIR/prepare-subjects-filtered.json" \
	bind9 \
	v9.20.22 \
	"$WORKDIR/experiments/subjects/bind9/v9.20.22"

printf 'PASS: dnslabctl prepare-subjects regression test passed\n'
