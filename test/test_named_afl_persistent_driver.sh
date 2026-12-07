#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_FILE="$ROOT_DIR/patch/fuzz/bind9/bin/named/resolver_afl_symcc_orchestrator.c"

if ! grep -Fq "load_persistent_loop_limit" "$SOURCE_FILE"; then
	printf 'ASSERT FAIL: resolver-afl-symcc persistent driver must load a configurable loop limit\n' >&2
	exit 1
fi

if ! grep -Fq "NAMED_RESOLVER_AFL_SYMCC_PERSISTENT_ITERS" "$SOURCE_FILE"; then
	printf 'ASSERT FAIL: resolver-afl-symcc persistent driver must expose persistent iteration tuning\n' >&2
	exit 1
fi

if ! grep -Fq "__AFL_LOOP(persistent_loop_limit)" "$SOURCE_FILE"; then
	printf 'ASSERT FAIL: resolver-afl-symcc persistent driver must pass the configured limit to __AFL_LOOP\n' >&2
	exit 1
fi

if ! awk '
	in_loop {
		if (cnt < 256) {
			after = after $0 "\n"
			cnt += length($0) + 1
		}
		if ($0 ~ /^\t\t\}/) {
			in_loop = 0
			after_started = 1
			after = ""
			cnt = 0
		}
		next
	}
	after_started && cnt < 256 {
		after = after $0 "\n"
		cnt += length($0) + 1
	}
	/for \(int loop = 0; __AFL_LOOP\(persistent_loop_limit\); loop\+\+\) \{/ {
		in_loop = 1
		found_loop = 1
	}
	END {
		exit (found_loop && index(after, "print_stats_and_exit(orchestrator);") > 0) ? 0 : 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc persistent driver must exit cleanly when the AFL loop ends\n' >&2
	exit 1
fi

if ! awk '
	!seen_exec && index($0, "result = execute_input_case(orchestrator, afl_request") > 0 {
		seen_exec = 1
	}
	seen_exec && !found_if && /if \(result == ISC_R_TIMEDOUT\) \{/ {
		found_if = 1
		in_if = 1
		next
	}
	in_if {
		if (/^\t\t\t\}/) {
			in_if = 0
			exit
		}
		body = body $0 "\n"
	}
	END {
		if (!found_if) exit 1
		if (index(body, "shutdown_named()") > 0 || index(body, "return NULL") > 0) exit 1
		if (index(body, "continue;") == 0) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc per-case timeout must continue the AFL loop instead of shutting down named\n' >&2
	exit 1
fi

if ! awk '
	!found_fn && /resolver_afl_symcc_request_connected\(isc_nmhandle_t \*handle,/ {
		found_fn = 1
		in_fn = 1
	}
	in_fn {
		body = body $0 "\n"
		if (/^\}/) {
			in_fn = 0
			exit
		}
	}
	END {
		if (!found_fn) exit 1
		tc = index(body, "timed_out = ctx->timed_out;")
		hd = index(body, "isc_nmhandle_getdata(handle)")
		if (tc == 0 || hd == 0 || tc > hd) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc connect callback must check timeout before attaching ns_client state\n' >&2
	exit 1
fi

if ! awk '
	!found_fn && /resolver_afl_symcc_request_connected\(isc_nmhandle_t \*handle,/ {
		found_fn = 1
		in_fn = 1
	}
	in_fn {
		body = body $0 "\n"
		if (/^\}/) {
			in_fn = 0
			exit
		}
	}
	END {
		if (!found_fn) exit 1
		s = index(body, "ns__client_setup")
		r = index(body, "client->state = NS_CLIENTSTATE_READY;")
		q = index(body, "ns_client_request")
		if (s == 0 || r == 0 || q == 0 || !(s < r && r < q)) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc connect callback must mark ns_client READY before request/cancel paths\n' >&2
	exit 1
fi

if ! awk '
	!found_fn && /resolver_afl_symcc_request_done_notify\(void\) \{/ {
		found_fn = 1
		in_fn = 1
		next
	}
	in_fn {
		if (/^\}/) {
			in_fn = 0
			exit
		}
		body = body $0 "\n"
	}
	END {
		if (!found_fn) exit 1
		if (index(body, "get_request_context") > 0 || index(body, "finish_request_context") > 0) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc done notify must not finish the global request context\n' >&2
	exit 1
fi

if ! awk '
	!found_fn && /resolver_afl_symcc_client_sendcb\(isc_buffer_t \*buffer\) \{/ {
		found_fn = 1
		in_fn = 1
		next
	}
	in_fn {
		if (/^\}/) {
			in_fn = 0
			exit
		}
		body = body $0 "\n"
	}
	END {
		if (!found_fn) exit 1
		rs = index(body, "ctx->reply_sent = true;")
		fn = index(body, "finish_request_context(ctx, ISC_R_SUCCESS);")
		if (rs == 0 || fn == 0 || rs > fn) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc sendcb must complete successful request contexts\n' >&2
	exit 1
fi

if ! awk '
	!found_if && /if \(rc == ETIMEDOUT\) \{/ {
		found_if = 1
		in_if = 1
		next
	}
	in_if {
		if (/^\t\t\}/) {
			in_if = 0
			exit
		}
		body = body $0 "\n"
	}
	END {
		if (!found_if) exit 1
		if (index(body, "ctx->result = ISC_R_TIMEDOUT;") == 0) exit 1
		if (index(body, "if (ctx->result == ISC_R_UNSET)") > 0) exit 1
	}
' "$SOURCE_FILE"
then
	printf 'ASSERT FAIL: resolver-afl-symcc timedwait timeout must force ISC_R_TIMEDOUT\n' >&2
	exit 1
fi

if grep -Fq "raise(SIGSTOP)" "$SOURCE_FILE"; then
	printf 'ASSERT FAIL: resolver-afl-symcc persistent driver must not hand-roll SIGSTOP\n' >&2
	exit 1
fi

printf 'PASS: named AFL persistent driver uses AFL loop handshake\n'
