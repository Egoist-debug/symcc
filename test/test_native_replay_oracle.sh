#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DNSLABCTL_BIN="$ROOT/build/linux/x86_64/release/dnslabctl"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/a3-native-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
BIND="$ROOT/experiments/subjects/bind9/v9.20.22-afl"
UB="$ROOT/experiments/subjects/unbound/release-1.24.2-build/unbound-afl"
COMMON=(-std=gnu11 -ffunction-sections -fdata-sections -I"$ROOT" -pthread)
read -r -a EXTRA_FLAGS <<< "${CFLAGS:-}"
COMMON+=("${EXTRA_FLAGS[@]}")
LIBPATH="$BIND/lib/dns/.libs:$BIND/lib/isc/.libs"
run_native() {
    if ! "$@" >"$TMP/oracle.log" 2>&1; then
        cat "$TMP/oracle.log"
        return 1
    fi
    local oracle_line="" checks=0 last_line=""
    while IFS= read -r line; do
        last_line="$line"
        if [[ "$line" == "ORACLE_SUMMARY "* ]]; then
            oracle_line="$line"
        elif [[ "$line" == "ORACLE_EXPECT "* ]]; then
            [ -n "$oracle_line" ] || { printf 'ASSERT FAIL: ORACLE_EXPECT 缺少前置 ORACLE_SUMMARY: %s\n' "$line" >&2; exit 1; }
            printf '%s\n' "$oracle_line" >"$TMP/one.stderr"
            "$DNSLABCTL_BIN" oracle-parse --resolver native --stderr-file "$TMP/one.stderr" >"$TMP/one.json"
            jq -e '
              .["native.stderr_parse_status"] == "ok" and
              (.["native.fake_reply_dispatched"] | type == "boolean") and
              .["native.cache_entry_created"] == .["native.second_query_hit"]
            ' "$TMP/one.json" >/dev/null || {
                printf 'ASSERT FAIL: oracle-parse 基础字段校验失败:\n%s\n' "$line" >&2
                cat "$TMP/one.json" >&2
                exit 1
            }
            for token in ${line#ORACLE_EXPECT }; do
                key="native.${token%%=*}"
                val="${token#*=}"
                [ "$val" = "1" ] && exp=true || exp=false
                jq -e --arg k "$key" --argjson exp "$exp" '.[$k] == $exp' "$TMP/one.json" >/dev/null || {
                    printf 'ASSERT FAIL: %s=%s 与 oracle-parse 结果不符:\n' "$key" "$exp" >&2
                    cat "$TMP/one.json" >&2
                    exit 1
                }
            done
            oracle_line=""
            checks=$((checks + 1))
        fi
    done <"$TMP/oracle.log"
    [ "$checks" -gt 0 ] || { printf 'ASSERT FAIL: checks == 0\n' >&2; exit 1; }
    [ "$last_line" = "PASS: native replay oracle ($checks checks)" ] || {
        printf 'ASSERT FAIL: 末行不匹配: %s\n' "$last_line" >&2
        exit 1
    }
    printf '%s；最终 summary 解析一致\n' "$last_line"
}
for variant in cache fuzz; do
    "${CC:-gcc}" "${COMMON[@]}" -DTEST_BIND \
        "-DNATIVE_SOURCE=\"patch/$variant/bind9/bin/named/resolver_afl_symcc_orchestrator.c\"" \
        -include "$BIND/config.h" -I"$BIND" -I"$BIND/include" \
        -I"$ROOT/patch/$variant/bind9/include" -I"$BIND/bin/named/include" \
        -I"$BIND/lib/isc/include" -I"$BIND/lib/dns/include" -I"$BIND/lib/ns/include" \
        -I"$BIND/lib/isccfg/include" -I"$BIND/lib/isccc/include" \
        "$ROOT/test/test_native_replay_oracle.c" \
        -Wl,--gc-sections -Wl,-rpath,"$BIND/lib/dns/.libs" -Wl,-rpath,"$BIND/lib/isc/.libs" \
        -L"$BIND/lib/dns/.libs" -L"$BIND/lib/isc/.libs" -ldns -lisc \
        /usr/local/lib/afl/afl-compiler-rt.o -lurcu -lurcu-common -luv -lcrypto \
        -o "$TMP/bind-$variant"
    LD_LIBRARY_PATH="$LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" run_native "$TMP/bind-$variant"
done
"${CC:-gcc}" "${COMMON[@]}" -I"$ROOT/patch/cache/unbound" -I"$UB" \
    "$ROOT/test/test_native_replay_oracle.c" -Wl,--gc-sections \
    "$UB/.libs/libunbound.a" -lssl -lcrypto -lexpat -ldl -lm \
    -o "$TMP/unbound"
run_native "$TMP/unbound"
