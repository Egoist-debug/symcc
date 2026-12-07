#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
# 默认路径保持 CI 宿主机布局；本地/其他环境用 env 覆盖。
OUT_BASE="${REAL_RQ1_OUT_BASE:-${TMPDIR:-/tmp}/rq1_input_model_snapshot}"
BIND9_TREE="${REAL_RQ1_BIND9_TREE:-$ROOT_DIR/experiments/subjects/bind9/v9.20.22-afl}"
OUT_DIR="$OUT_BASE/$STAMP"
RESP_DIR="$OUT_DIR/legacy_responses"
mkdir -p "$RESP_DIR"

DNSLABCTL_BIN="${DNSLABCTL_BIN:-$ROOT_DIR/build/linux/x86_64/release/dnslabctl}"

printf '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$OUT_DIR/query.bin"
printf '\x56\x78\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04' >"$RESP_DIR/resp.bin"
printf '\x9a\xbc\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >"$OUT_DIR/post.bin"
{
	printf 'DST1\x01\x00\x1d\x00\x1d\x00\x2d\x00'
	cat "$OUT_DIR/query.bin" "$RESP_DIR/resp.bin" "$OUT_DIR/post.bin"
} >"$OUT_DIR/dst1.bin"
cp "$OUT_DIR/query.bin" "$OUT_DIR/legacy.bin"
printf '\x99\x88\x77\x66\x55\x44\x33\x22' >"$OUT_DIR/random.bin"

"$DNSLABCTL_BIN" input-model-eval \
  --output-dir "$OUT_DIR/out" \
  --bind9-tree "$BIND9_TREE" \
  --named-conf-template "$ROOT_DIR/named_experiment/runtime/named.conf" \
  --dst1-input "$OUT_DIR/dst1.bin" \
  --query-only-input "$OUT_DIR/query.bin" \
  --random-input "$OUT_DIR/random.bin" \
  --legacy-input "$OUT_DIR/legacy.bin" \
  --legacy-response-dir "$RESP_DIR"

printf 'PASS: real RQ1 input model snapshot generated at %s\n' "$OUT_DIR"
