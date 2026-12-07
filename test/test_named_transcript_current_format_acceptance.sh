#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAMED_WRAPPER="$ROOT_DIR/named_experiment/run_named_afl_symcc.sh"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-named-transcript-current.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

SAMPLE_PATH="$WORKDIR/id:000001,orig:current-dst1"

{
	qname='\x07example\x03com\x00'
	query='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'"$qname"'\x00\x01\x00\x01'
	response='\x56\x78\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'"$qname"'\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04'
	post_check='\x9a\xbc\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'"$qname"'\x00\x01\x00\x01'
	# 10-byte header: "DST1" + count(1) + reserved(0) + qlen(29=0x001d) + plen(29=0x001d) + rlen(45=0x002d)
	printf 'DST1\x01\x00\x1d\x00\x1d\x00\x2d\x00'
	printf '%b%b%b' "$query" "$response" "$post_check"
} >"$SAMPLE_PATH"

bash -c '
	set -euo pipefail
	source "$1"
	validate_transcript_seed_v2_two_part "$2"
' _ "$NAMED_WRAPPER" "$SAMPLE_PATH"

printf 'PASS: named current DST1 transcript acceptance test passed\n'
