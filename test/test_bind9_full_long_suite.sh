#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-bind9-full-long-suite.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

OUT="$(
	env \
		DRY_RUN=1 \
		SUITE_ROOT="$WORKDIR/suite" \
		PRODUCER_LONG_SEC=7200 \
		PRODUCER_SMOKE_SEC=9 \
		RESOLVER_LONG_BUDGET_SEC=600 \
		RESOLVER_REPEAT_COUNT=5 \
		LIVE_SEED_SYNC_INTERVAL_SEC=300 \
		RESOLVER_FEEDBACK_SCAN_INTERVAL_SEC=300 \
		RESOLVERS="dnsmasq smartdns" \
		"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" all
)"

printf '%s\n' "$OUT" | grep -F "DRY-RUN producer-smoke duration=9" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未包含 producer-smoke duration\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "DRY-RUN producer-long duration=7200" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未包含 producer-long duration\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "FUZZ_PROFILE=poison-stateful" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未包含 poison-stateful producer profile\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "DST1_MUTATOR_ONLY=1" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未启用 DST1 mutator-only producer 默认值\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS=100000" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未包含 persistent iters producer 默认值\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "DRY-RUN producer-long background=1" >/dev/null || {
	printf 'ASSERT FAIL: all dry-run 未说明 producer-long 后台运行\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "DRY-RUN live-seed-sync interval_sec=300" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未说明 live seed 周期同步\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "source_queue=$WORKDIR/suite/producer/work/afl_out/master/queue" >/dev/null || {
	printf 'ASSERT FAIL: dry-run live seed source queue 不正确\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "target_queue=$WORKDIR/suite/live_handoff/producer_queue" >/dev/null || {
	printf 'ASSERT FAIL: dry-run live seed target queue 不正确\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "DRY-RUN resolver-feedback-sync interval_sec=300" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未说明 resolver feedback 周期扫描\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "feedback_result_root=$WORKDIR/suite/resolver_long_matrix/" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver feedback 结果根目录不正确\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "PRODUCER_QUEUE_DIR=$WORKDIR/suite/live_handoff/producer_queue" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未指向 live handoff queue\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "PRODUCER_PROVENANCE_FILE=$WORKDIR/suite/live_handoff/producer_seed_provenance.json" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未指向 live handoff provenance\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "BUDGET_SEC=600" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未包含长预算\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "REPEAT_COUNT=5" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未包含 repeat=5\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "QUEUE_LIMIT=8" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未包含默认 queue limit\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "RESOLVERS=dnsmasq smartdns" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未保留 resolver 列表\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "command=$ROOT_DIR/scripts/run_real_campaign_matrix_multi_resolver.sh" >/dev/null || {
	printf 'ASSERT FAIL: dry-run resolver 未打印 matrix 命令路径\n' >&2
	exit 1
}
printf '%s\n' "$OUT" | grep -F "_resolver_summary" >/dev/null || {
	printf 'ASSERT FAIL: dry-run 未说明 resolver summary 输出\n' >&2
	exit 1
}
if printf '%s\n' "$OUT" | grep -F "background=1" >/dev/null; then
	:
else
	printf 'ASSERT FAIL: all 应后台启动 producer-long 以便 resolver-long 同步消费新 seed\n' >&2
	exit 1
fi
if printf '%s\n' "$OUT" | grep -F "freeze-seeds" >/dev/null; then
	printf 'ASSERT FAIL: all 不应再包含 freeze-seeds\n' >&2
	exit 1
fi
printf '%s\n' "$OUT" | awk '
  index($0, "DRY-RUN producer-long duration=7200") == 1 && !p { p = NR }
  index($0, "DRY-RUN live-seed-sync interval_sec=300") == 1 && !s { s = NR }
  index($0, "DRY-RUN resolver-long") == 1 && !r { r = NR }
  END {
    if (!p) { print "ASSERT FAIL: 缺少输出行: DRY-RUN producer-long duration=7200" > "/dev/stderr"; exit 1 }
    if (!s) { print "ASSERT FAIL: 缺少输出行: DRY-RUN live-seed-sync interval_sec=300" > "/dev/stderr"; exit 1 }
    if (!r) { print "ASSERT FAIL: 缺少输出行: DRY-RUN resolver-long" > "/dev/stderr"; exit 1 }
    if (!(p < s && s < r)) {
      print "ASSERT FAIL: all 必须启动 producer-long 后建立 live seed handoff，再启动 resolver-long" > "/dev/stderr"
      exit 1
    }
  }
'

"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" --help | grep -F "producer-long" >/dev/null || {
	printf 'ASSERT FAIL: help 未包含 producer-long\n' >&2
	exit 1
}
if "$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" --help | grep -F "freeze-seeds" >/dev/null; then
	printf 'ASSERT FAIL: help 不应再包含 freeze-seeds\n' >&2
	exit 1
fi
"$ROOT_DIR/scripts/run_bind9_rq3_long_suite.sh" --help | grep -F "run_bind9_full_long_suite.sh" >/dev/null || {
	printf 'ASSERT FAIL: 旧 RQ3 入口未转发到 full long suite\n' >&2
	exit 1
}

PRODUCER_WORK="$WORKDIR/producer-work"
QUEUE_DIR="$PRODUCER_WORK/afl_out/master/queue"
mkdir -p "$QUEUE_DIR"
printf 'seed-a\n' >"$QUEUE_DIR/id:000001,orig:a"
printf 'seed-b\n' >"$QUEUE_DIR/id:000002,orig:b"
printf '{"seed_materialization_method":"cold_start"}\n' >"$PRODUCER_WORK/producer_seed_provenance.json"

SYNC_OUT="$(
	env \
		PRODUCER_WORK_DIR="$PRODUCER_WORK" \
		SUITE_ROOT="$WORKDIR/live-suite" \
		"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" sync-live-seeds
)"
LIVE_HANDOFF_DIR="$WORKDIR/live-suite/live_handoff"
LIVE_QUEUE_DIR="$LIVE_HANDOFF_DIR/producer_queue"
[ -f "$LIVE_QUEUE_DIR/id:000001,orig:a" ] || {
	printf 'ASSERT FAIL: sync-live-seeds 未复制 queue seed a\n' >&2
	exit 1
}
[ -f "$LIVE_QUEUE_DIR/id:000002,orig:b" ] || {
	printf 'ASSERT FAIL: sync-live-seeds 未复制 queue seed b\n' >&2
	exit 1
}
[ -f "$LIVE_HANDOFF_DIR/producer_seed_provenance.json" ] || {
	printf 'ASSERT FAIL: sync-live-seeds 未复制 provenance\n' >&2
	exit 1
}
[ -f "$LIVE_HANDOFF_DIR/live_seed_manifest.json" ] || {
	printf 'ASSERT FAIL: sync-live-seeds 未写 manifest\n' >&2
	exit 1
}
printf '%s\n' "$SYNC_OUT" | grep -F "live seed handoff: $LIVE_QUEUE_DIR" >/dev/null || {
	printf 'ASSERT FAIL: sync-live-seeds 未输出 live handoff queue\n' >&2
	exit 1
}
jq -e '.file_count == 2 and (.live_seed_batch_id | type == "string" and length > 0)' "$LIVE_HANDOFF_DIR/live_seed_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: live_seed_manifest.json 校验失败\n' >&2
	cat "$LIVE_HANDOFF_DIR/live_seed_manifest.json" >&2
	exit 1
}

printf 'seed-c\n' >"$QUEUE_DIR/id:000003,orig:c"
env \
	PRODUCER_WORK_DIR="$PRODUCER_WORK" \
	SUITE_ROOT="$WORKDIR/live-suite" \
	"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" sync-live-seeds >/dev/null
[ -f "$LIVE_QUEUE_DIR/id:000003,orig:c" ] || {
	printf 'ASSERT FAIL: sync-live-seeds 未增量复制新 seed c\n' >&2
	exit 1
}

RESOLVER_ONLY_OUT="$(
	env \
		DRY_RUN=1 \
		SUITE_ROOT="$WORKDIR/live-suite" \
		STAMP=resolver-only \
		"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" resolver-long
)"
printf '%s\n' "$RESOLVER_ONLY_OUT" | grep -F "PRODUCER_QUEUE_DIR=$LIVE_QUEUE_DIR" >/dev/null || {
	printf 'ASSERT FAIL: standalone resolver-long 未使用 live handoff queue\n' >&2
	exit 1
}
printf '%s\n' "$RESOLVER_ONLY_OUT" | grep -F "PRODUCER_PROVENANCE_FILE=$LIVE_HANDOFF_DIR/producer_seed_provenance.json" >/dev/null || {
	printf 'ASSERT FAIL: standalone resolver-long 未使用 live handoff provenance\n' >&2
	exit 1
}

FEEDBACK_SUITE="$WORKDIR/feedback-suite"
FEEDBACK_STAMP=feedback-test
FEEDBACK_ROOT="$FEEDBACK_SUITE/resolver_long_matrix/$FEEDBACK_STAMP"
RUN_ROOT="$FEEDBACK_ROOT/dnsmasq/matrix_runs/full_stack/run-01/follow_diff"
mkdir -p "$RUN_ROOT"
HIGH_SAMPLE="$LIVE_QUEUE_DIR/id:000002,orig:b"
LOW_SAMPLE="$LIVE_QUEUE_DIR/id:000001,orig:a"
PRODUCER_HIGH_SAMPLE="$QUEUE_DIR/id:000002,orig:b"
PRODUCER_LOW_SAMPLE="$QUEUE_DIR/id:000001,orig:a"
HIGH_SAMPLE_REAL="$(cd "$(dirname "$HIGH_SAMPLE")" && pwd -P)/$(basename "$HIGH_SAMPLE")"
LOW_SAMPLE_REAL="$(cd "$(dirname "$LOW_SAMPLE")" && pwd -P)/$(basename "$LOW_SAMPLE")"
RUN_ROOT_REAL="$(cd "$RUN_ROOT" && pwd -P)"
jq -n --arg root "$RUN_ROOT_REAL" --arg low "$LOW_SAMPLE_REAL" --arg high "$HIGH_SAMPLE_REAL" '{
  contract_name: "semantic_frontier_manifest",
  contract_version: 1,
  generated_at: "2026-06-03T00:00:00Z",
  root: $root,
  entries: [
    {
      sample_path: $low,
      sample_id: "low",
      analysis_state: "included",
      semantic_outcome: "no_diff",
      oracle_audit_candidate: false,
      needs_manual_review: false,
      priority_tier: 0
    },
    {
      sample_path: $high,
      sample_id: "high",
      analysis_state: "included",
      semantic_outcome: "oracle_diff",
      oracle_audit_candidate: false,
      needs_manual_review: false,
      priority_tier: 3
    }
  ]
}' >"$RUN_ROOT/semantic_frontier_manifest.json"
printf '%s\n' "$HIGH_SAMPLE_REAL" >"$RUN_ROOT/high_value_samples.txt"
FEEDBACK_OUT="$(
	env \
		PRODUCER_WORK_DIR="$PRODUCER_WORK" \
		SUITE_ROOT="$FEEDBACK_SUITE" \
		STAMP="$FEEDBACK_STAMP" \
		"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" scan-resolver-feedback
)"
printf '%s\n' "$FEEDBACK_OUT" | grep -F "resolver feedback:" >/dev/null || {
	printf 'ASSERT FAIL: scan-resolver-feedback 未输出反馈结果\n' >&2
	exit 1
}
[ -f "$PRODUCER_WORK/high_value_samples.txt" ] || {
	printf 'ASSERT FAIL: scan-resolver-feedback 未写 producer high_value manifest\n' >&2
	exit 1
}
[ -f "$PRODUCER_WORK/semantic_frontier_manifest.json" ] || {
	printf 'ASSERT FAIL: scan-resolver-feedback 未写 producer semantic frontier manifest\n' >&2
	exit 1
}
PRODUCER_HIGH_REAL="$(cd "$(dirname "$PRODUCER_HIGH_SAMPLE")" && pwd -P)/$(basename "$PRODUCER_HIGH_SAMPLE")"
PRODUCER_LOW_REAL="$(cd "$(dirname "$PRODUCER_LOW_SAMPLE")" && pwd -P)/$(basename "$PRODUCER_LOW_SAMPLE")"
[ "$(cat "$PRODUCER_WORK/high_value_samples.txt")" = "$PRODUCER_HIGH_REAL" ] || {
	printf 'ASSERT FAIL: high_value manifest 内容不正确\n' >&2
	cat "$PRODUCER_WORK/high_value_samples.txt" >&2
	exit 1
}
jq -e --arg h "$PRODUCER_HIGH_REAL" --arg pl "$PRODUCER_LOW_REAL" --arg ll "$LOW_SAMPLE_REAL" '
  (.entries | type == "array" and length == 1) and
  .entries[0].sample_path == $h and
  .entries[0].priority_tier == 3 and
  ((tostring | contains($pl)) | not) and
  ((tostring | contains($ll)) | not)
' "$PRODUCER_WORK/semantic_frontier_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: semantic frontier entries 不正确\n' >&2
	cat "$PRODUCER_WORK/semantic_frontier_manifest.json" >&2
	exit 1
}

MAPPED_STAMP=resolver-copy-feedback
MAPPED_FEEDBACK_ROOT="$WORKDIR/live-suite/resolver_long_matrix/$MAPPED_STAMP"
MAPPED_RUN_ROOT="$MAPPED_FEEDBACK_ROOT/dnsmasq/matrix_runs/full_stack/run-01/follow_diff"
MAPPED_RESOLVER_QUEUE="$MAPPED_FEEDBACK_ROOT/dnsmasq/afl_out/master/queue"
mkdir -p "$MAPPED_RUN_ROOT" "$MAPPED_RESOLVER_QUEUE"
MAPPED_RESOLVER_SAMPLE="$MAPPED_RESOLVER_QUEUE/id:000001,orig:$(basename "$HIGH_SAMPLE")"
cp "$HIGH_SAMPLE" "$MAPPED_RESOLVER_SAMPLE"
MAPPED_RESOLVER_REAL="$(cd "$(dirname "$MAPPED_RESOLVER_SAMPLE")" && pwd -P)/$(basename "$MAPPED_RESOLVER_SAMPLE")"
MAPPED_ROOT_REAL="$(cd "$MAPPED_RUN_ROOT" && pwd -P)"
jq -n --arg root "$MAPPED_ROOT_REAL" --arg rs "$MAPPED_RESOLVER_REAL" '{
  contract_name: "semantic_frontier_manifest",
  contract_version: 1,
  generated_at: "2026-06-03T00:00:00Z",
  root: $root,
  entries: [
    {
      sample_path: $rs,
      sample_id: "resolver-copy",
      analysis_state: "included",
      semantic_outcome: "oracle_diff",
      oracle_audit_candidate: false,
      needs_manual_review: false,
      priority_tier: 3
    }
  ]
}' >"$MAPPED_RUN_ROOT/semantic_frontier_manifest.json"
env \
	PRODUCER_WORK_DIR="$PRODUCER_WORK" \
	SUITE_ROOT="$WORKDIR/live-suite" \
	STAMP="$MAPPED_STAMP" \
	"$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" scan-resolver-feedback >/dev/null
[ "$(cat "$PRODUCER_WORK/high_value_samples.txt")" = "$PRODUCER_HIGH_REAL" ] || {
	printf 'ASSERT FAIL: resolver feedback 副本路径应映射回 producer AFL queue 样本:\nactual=%s\nexpected=%s\n' \
		"$(cat "$PRODUCER_WORK/high_value_samples.txt")" "$PRODUCER_HIGH_REAL" >&2
	exit 1
}
jq -e --arg exp "$PRODUCER_HIGH_REAL" --arg copy "$MAPPED_RESOLVER_REAL" '
  (.entries | type == "array" and length == 1) and
  .entries[0].sample_path == $exp and
  ((tostring | contains($copy)) | not)
' "$PRODUCER_WORK/semantic_frontier_manifest.json" >/dev/null || {
	printf 'ASSERT FAIL: resolver-copy semantic frontier 校验失败\n' >&2
	cat "$PRODUCER_WORK/semantic_frontier_manifest.json" >&2
	exit 1
}

RUN_ALL_PROBE="$WORKDIR/run_all_failure_probe.sh"
RUN_ALL_PRODUCER_PID="$WORKDIR/run_all_producer.pid"
RUN_ALL_PRODUCER_TERM="$WORKDIR/run_all_producer.term"
cat >"$RUN_ALL_PROBE" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$1"
PRODUCER_PID_FILE="$2"
PRODUCER_TERM_FILE="$3"

# shellcheck source=/dev/null
source "$ROOT_DIR/scripts/run_bind9_full_long_suite.sh" help >/dev/null

preflight() { :; }
producer_smoke() { :; }
producer_long() {
	echo "$BASHPID" >"$PRODUCER_PID_FILE"
	trap 'echo terminated >"$PRODUCER_TERM_FILE"; exit 0' INT TERM
	while true; do
		sleep 1
	done
}
resolver_long() { return 42; }
scan_resolver_feedback() { :; }

start=$SECONDS
set +e
run_all
status="$?"
set -e
elapsed=$((SECONDS - start))
printf 'status=%s elapsed=%s\n' "$status" "$elapsed"
exit "$status"
SH
chmod +x "$RUN_ALL_PROBE"
set +e
RUN_ALL_OUT="$(timeout 5 "$RUN_ALL_PROBE" "$ROOT_DIR" "$RUN_ALL_PRODUCER_PID" "$RUN_ALL_PRODUCER_TERM" 2>&1)"
RUN_ALL_STATUS="$?"
set -e
if [ "$RUN_ALL_STATUS" -eq 124 ]; then
	printf 'ASSERT FAIL: run_all 在 resolver-long 失败后仍等待后台 producer:\n%s\n' "$RUN_ALL_OUT" >&2
	exit 1
fi
if [ "$RUN_ALL_STATUS" -ne 42 ]; then
	printf 'ASSERT FAIL: run_all 应返回 resolver-long 的失败码 42，实际 rc=%s output=%s\n' "$RUN_ALL_STATUS" "$RUN_ALL_OUT" >&2
	exit 1
fi
printf '%s\n' "$RUN_ALL_OUT" | grep -F "status=42" >/dev/null || {
	printf 'ASSERT FAIL: run_all failure probe 未输出 resolver 失败状态: %s\n' "$RUN_ALL_OUT" >&2
	exit 1
}
if [ -f "$RUN_ALL_PRODUCER_PID" ] && kill -0 "$(cat "$RUN_ALL_PRODUCER_PID")" 2>/dev/null; then
	printf 'ASSERT FAIL: run_all 返回后后台 producer 仍在运行: pid=%s\n' "$(cat "$RUN_ALL_PRODUCER_PID")" >&2
	kill "$(cat "$RUN_ALL_PRODUCER_PID")" 2>/dev/null || true
	exit 1
fi

printf 'PASS: bind9 full long suite dry-run contract holds\n'
