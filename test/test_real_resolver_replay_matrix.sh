#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-real-resolver-replay-matrix.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

OUT_DIR="$(
	env RESULT_ROOT_BASE="$WORKDIR/out" \
		"$ROOT_DIR/scripts/run_real_resolver_replay_matrix.sh"
)"

[ -f "$OUT_DIR/matrix.tsv" ] || {
	printf 'ASSERT FAIL: 缺少 matrix.tsv\n' >&2
	exit 1
}
[ -f "$OUT_DIR/manifest.json" ] || {
	printf 'ASSERT FAIL: 缺少 manifest.json\n' >&2
	exit 1
}

row_count="$(awk -F'\t' 'NR>1 {n++} END {print n+0}' "$OUT_DIR/matrix.tsv")"
[ "$row_count" -gt 0 ] || {
	printf 'ASSERT FAIL: replay matrix 为空\n' >&2
	exit 1
}
jq -e --argjson rc "$row_count" '.record_count == $rc' "$OUT_DIR/manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: manifest.record_count != %s\n' "$row_count" >&2
	cat "$OUT_DIR/manifest.json" >&2
	exit 1
}
for pair in \
	"unbound:build_real" "unbound:replay_real" \
	"dnsmasq:build_real" "dnsmasq:replay_real" \
	"smartdns:build_real" "smartdns:replay_real" \
	"maradns:build_real" "maradns:replay_real" \
	"knot-resolver:build_real" "knot-resolver:replay_real" "knot-resolver:sync_secondary_real"; do
	r="${pair%%:*}"
	c="${pair#*:}"
	awk -F'\t' -v r="$r" -v c="$c" '
	  NR==1 {for(i=1;i<=NF;i++) col[$i]=i; next}
	  $col["resolver"]==r && $col["capability"]==c {found=1; exit}
	  END {exit (found ? 0 : 1)}
	' "$OUT_DIR/matrix.tsv" || {
		printf 'ASSERT FAIL: replay matrix 缺少记录 (%s, %s)\n' "$r" "$c" >&2
		exit 1
	}
done

printf 'PASS: real resolver replay matrix generated at %s\n' "$OUT_DIR"
