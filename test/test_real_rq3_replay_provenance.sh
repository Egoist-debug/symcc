#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REAL_DNSLABCTL="$ROOT_DIR/build/linux/x86_64/release/dnslabctl"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/symcc-rq3-replay.XXXXXX")"

cleanup() {
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

make_dnslabctl_wrapper() {
	local wrapper="$1"
	cat >"$wrapper" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cmd="${1:-}"
case "$cmd" in
	queue-snapshot-digest|batch-summary-rollup)
		exec "$REAL_DNSLABCTL_BIN" "$@"
		;;
	campaign-close)
		printf '%s\n' "$cmd" >>"$CLI_CALLS"
		out="$WORK_DIR/campaign_reports/fixture/summary.json"
		mkdir -p "$(dirname "$out")"
		printf '{"semantic_counts":{"no_diff":1}}\n' >"$out"
		;;
	campaign-aggregate)
		printf '%s\n' "$cmd" >>"$CLI_CALLS"
		out_dir=""
		shift
		while [ "$#" -gt 0 ]; do
			case "$1" in
				--output-dir) out_dir="$2"; shift 2 ;;
				*) shift ;;
			esac
		done
		out="$out_dir/campaign_aggregates/fixture/summary.json"
		mkdir -p "$(dirname "$out")"
		printf '{"aggregation_key":{"resolver_pair":"bind9_vs_dnsmasq"},"run_count":1,"variance_status":"insufficient_runs","aggregates":{}}\n' >"$out"
		;;
	*)
		printf 'ASSERT FAIL: 不允许未预期 CLI 调用: %s\n' "$cmd" >&2
		exit 1
		;;
esac
SH
	chmod +x "$wrapper"
}

SOURCE_DIR="$WORKDIR/source"
mkdir -p "$SOURCE_DIR"

digests=()
cases=("same payload:1" "same payload:1" "changed payload:1" "payload:0" "payload:-1" "__MISSING__:1")

for idx in "${!cases[@]}"; do
	entry="${cases[$idx]}"
	content="${entry%%:*}"
	limit="${entry#*:}"
	isolated="$WORKDIR/$idx"
	mkdir -p "$isolated/scripts/lib" "$isolated/bin"
	cp "$ROOT_DIR/scripts/run_real_rq3_multi_resolver_ablation.sh" "$isolated/scripts/run_real_rq3_multi_resolver_ablation.sh"
	cp "$ROOT_DIR/scripts/lib/cleanup_run_root.sh" "$isolated/scripts/lib/cleanup_run_root.sh"

	wrapper="$isolated/bin/dnslabctl"
	make_dnslabctl_wrapper "$wrapper"

	if [ "$content" = "__MISSING__" ]; then
		rm -f "$SOURCE_DIR/seed.bin"
	else
		printf '%s' "$content" >"$SOURCE_DIR/seed.bin"
	fi
	jq -n --argjson idx "$idx" '{metadata:$idx}' >"$SOURCE_DIR/0.meta.json"

	before_meta="$(cat "$SOURCE_DIR/0.meta.json")"
	calls="$isolated/cli-calls"
	before_epoch="$(date -u +%s)"

	set +e
	out_err="$(
		cd "$isolated" && env \
			REAL_DNSLABCTL_BIN="$REAL_DNSLABCTL" \
			DNSLABCTL_BIN="$wrapper" \
			TRANSCRIPT_SOURCE_DIR="$SOURCE_DIR" \
			QUEUE_LIMIT="$limit" \
			REPEAT_COUNT=1 \
			BUDGET_SEC=1 \
			RESOLVERS=dnsmasq \
			CLI_CALLS="$calls" \
			bash scripts/run_real_rq3_multi_resolver_ablation.sh 2>&1
	)"
	rc=$?
	set -e

	if [ "$idx" -ge 3 ]; then
		[ "$rc" -ne 0 ] || {
			printf 'ASSERT FAIL: case %s 应失败却成功\n' "$idx" >&2
			exit 1
		}
		if [ "$content" = "__MISSING__" ]; then
			printf '%s\n' "$out_err" | grep -Eq '没有可用 seed 文件|没有 payload' || {
				printf 'ASSERT FAIL: case %s stderr 缺少空 seed 错误: %s\n' "$idx" "$out_err" >&2
				exit 1
			}
		else
			printf '%s\n' "$out_err" | grep -Fq 'QUEUE_LIMIT' || {
				printf 'ASSERT FAIL: case %s stderr 缺少 QUEUE_LIMIT 错误: %s\n' "$idx" "$out_err" >&2
				exit 1
			}
		fi
		[ ! -e "$calls" ] || {
			printf 'ASSERT FAIL: case %s 不应调用 campaign-close/aggregate\n' "$idx" >&2
			exit 1
		}
		continue
	fi

	[ "$rc" -eq 0 ] || {
		printf 'ASSERT FAIL: case %s 失败 rc=%s:\n%s\n' "$idx" "$rc" "$out_err" >&2
		exit 1
	}
	after_epoch="$(date -u +%s)"

	base_count="$(find "$isolated/experiments/results/real_rq3_multi_resolver_ablation" -mindepth 1 -maxdepth 1 -type d | wc -l)"
	[ "$base_count" -eq 1 ] || {
		printf 'ASSERT FAIL: base_count=%s != 1\n' "$base_count" >&2
		exit 1
	}
	base="$(find "$isolated/experiments/results/real_rq3_multi_resolver_ablation" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
	queue="$base/dnsmasq/afl_out/master/queue"
	prov="$base/dnsmasq/producer_seed_provenance.json"
	source_real="$(cd "$SOURCE_DIR" && pwd -P)"
	queue_real="$(cd "$queue" && pwd -P)"

	recorded_iso="$(jq -r '.recorded_at' "$prov")"
	recorded_epoch="$(date -u -d "$recorded_iso" +%s)"
	[ "$recorded_epoch" -ge "$before_epoch" ] && [ "$recorded_epoch" -le "$after_epoch" ] || {
		printf 'ASSERT FAIL: recorded_at %s 不在 [%s, %s]\n' "$recorded_iso" "$before_epoch" "$after_epoch" >&2
		exit 1
	}

	digest_json="$("$REAL_DNSLABCTL" queue-snapshot-digest --queue-dir "$queue")"
	expected_digest="$(printf '%s' "$digest_json" | jq -r '.snapshot_id')"
	expected_alg="$(printf '%s' "$digest_json" | jq -r '.algorithm')"
	expected_size="${#content}"

	printf '%s' "$digest_json" | jq -e --argjson sz "$expected_size" '
	  .file_count == 1 and
	  .size_bytes == $sz and
	  .algorithm == "sha256-relative-path-size-content-v2"
	' >/dev/null || {
		printf 'ASSERT FAIL: queue-snapshot-digest 校验失败: %s\n' "$digest_json" >&2
		exit 1
	}

	jq -e --arg src "$source_real" --arg q "$queue_real" --arg dig "$expected_digest" --arg alg "$expected_alg" '
	  .seed_source_dir == $src and
	  .stable_input_dir == $q and
	  .execution_mode == "shared_queue_replay" and
	  .generation_evidence == false and
	  .seed_snapshot_algorithm == $alg and
	  .seed_snapshot_id == $dig
	' "$prov" >/dev/null || {
		printf 'ASSERT FAIL: producer_seed_provenance.json 校验失败\n' >&2
		cat "$prov" >&2
		exit 1
	}

	[ "$(cat "$queue/id:000001,orig:seed.bin")" = "$content" ] || {
		printf 'ASSERT FAIL: 队列 seed 内容与输入不一致\n' >&2
		exit 1
	}
	digests+=("$expected_digest")

	jq -e --arg q "$queue_real" '
	  .execution_mode == "shared_queue_replay" and
	  .generation_evidence == false and
	  (.rows | length == 3) and
	  ([.rows[] | (
	    .execution_mode == "shared_queue_replay" and
	    .generation_evidence == false and
	    .source_queue_dir == $q and
	    .total_samples_mean == "NA"
	  )] | all)
	' "$base/resolver_variant_summary.json" >/dev/null || {
		printf 'ASSERT FAIL: resolver_variant_summary.json 校验失败\n' >&2
		cat "$base/resolver_variant_summary.json" >&2
		exit 1
	}

	for name in resolver_variant_summary.tsv status.tsv; do
		awk -F'\t' '
		  NR==1 {for(i=1;i<=NF;i++) c[$i]=i; next}
		  {
		    n++
		    if ($c["execution_mode"] != "shared_queue_replay" || $c["generation_evidence"] != "false") exit 2
		  }
		  END { if (n != 3) exit 3 }
		' "$base/$name" || {
			printf 'ASSERT FAIL: %s 字段或行数不为 3\n' "$name" >&2
			cat "$base/$name" >&2
			exit 1
		}
	done

	if find "$base" -name 'producer_execution_manifest.json' | grep -q .; then
		printf 'ASSERT FAIL: shared_queue_replay 不应生成 producer_execution_manifest.json\n' >&2
		exit 1
	fi

	[ "$(grep -cx 'campaign-close' "$calls")" -eq 3 ] || {
		printf 'ASSERT FAIL: campaign-close 调用次数不为 3\n' >&2
		exit 1
	}
	[ "$(grep -cx 'campaign-aggregate' "$calls")" -eq 3 ] || {
		printf 'ASSERT FAIL: campaign-aggregate 调用次数不为 3\n' >&2
		exit 1
	}
	[ "$(cat "$SOURCE_DIR/seed.bin")" = "$content" ] && [ "$(cat "$SOURCE_DIR/0.meta.json")" = "$before_meta" ] || {
		printf 'ASSERT FAIL: source 目录被修改\n' >&2
		exit 1
	}

	snapshot_before="$isolated/snapshot.before"
	(cd "$base" && find . -type f | sort | xargs sha256sum) >"$snapshot_before"

	base_stamp="$(basename "$base")"
	cat >"$isolated/bin/date" <<EOF
#!/bin/sh
printf '%s\n' "$base_stamp"
EOF
	chmod +x "$isolated/bin/date"

	set +e
	(
		cd "$isolated" && env \
			PATH="$isolated/bin:$PATH" \
			REAL_DNSLABCTL_BIN="$REAL_DNSLABCTL" \
			DNSLABCTL_BIN="$wrapper" \
			TRANSCRIPT_SOURCE_DIR="$SOURCE_DIR" \
			RESOLVERS=dnsmasq \
			bash scripts/run_real_rq3_multi_resolver_ablation.sh >/dev/null 2>&1
	)
	coll_rc=$?
	set -e
	[ "$coll_rc" -ne 0 ] || {
		printf 'ASSERT FAIL: 同秒冲突应失败却成功\n' >&2
		exit 1
	}
	snapshot_after="$isolated/snapshot.after"
	(cd "$base" && find . -type f | sort | xargs sha256sum) >"$snapshot_after"
	cmp -s "$snapshot_before" "$snapshot_after" || {
		printf 'ASSERT FAIL: 同秒冲突修改了已有批次文件\n' >&2
		exit 1
	}
done

[ "${digests[0]}" = "${digests[1]}" ] && [ "${digests[1]}" != "${digests[2]}" ] || {
	printf 'ASSERT FAIL: digest 一致性/差异校验失败: %s\n' "${digests[*]}" >&2
	exit 1
}

printf 'PASS: RQ3 replay 来源、内容身份与非生成标签（仅离线 CLI 替身）\n'
