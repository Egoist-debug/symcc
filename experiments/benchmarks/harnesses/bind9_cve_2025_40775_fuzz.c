#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <isc/buffer.h>
#include <isc/mem.h>
#include <isc/result.h>
#include <isc/util.h>

#include <dns/compress.h>
#include <dns/fixedname.h>
#include <dns/message.h>
#include <dns/name.h>
#include <dns/rcode.h>
#include <dns/rdataclass.h>
#include <dns/tsig.h>
#include <dst/dst.h>

/*
 * Offline, socket-free libdns fuzzing harness for defensive Selective DSE
 * evaluation on BIND 9 message parsing, TSIG verification, and reply rendering
 * (mirroring ns_client_request -> dns_view_checksig/dns_tsig_verify ->
 * dns_message_reply -> dns_message_render* without network sockets or threads).
 *
 * Linked with experiments/benchmarks/harnesses/stdin_driver_main.c for
 * persistent-mode AFL++, CmpLog, SymCC, and sanitizer oracle execution.
 *
 * Selective DSE configuration: SYMCC_SYMBOLIC_RANGES="12:" keeps the 12-byte
 * DNS wire header concrete while symbolizing Question and RR/RDATA sections
 * [12, EOF), matching the locked dnsmasq and c-ares raw_dns_wire benchmarks.
 */

static bool g_initialized = false;
static isc_mem_t *g_mctx = NULL;
static dns_tsigkeyring_t *g_ring = NULL;
static unsigned char g_render_buf[65535];

static void cleanup_bind9_context(void) {
  if (!g_initialized) {
    return;
  }
  if (g_ring != NULL) {
    dns_tsigkeyring_detach(&g_ring);
  }
  dst_lib_destroy();
  if (g_mctx != NULL) {
    isc_mem_detach(&g_mctx);
  }
  g_initialized = false;
}

static void init_bind9_context(void) {
  unsigned char demo_secret[16] = {
      0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
      0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
  };
  isc_result_t result;
  dns_fixedname_t fixed;
  dns_name_t *keyname = dns_fixedname_initname(&fixed);
  dns_tsigkey_t *tkey = NULL;

  isc_mem_create(&g_mctx);

  result = dst_lib_init(g_mctx, NULL);
  if (result != ISC_R_SUCCESS) {
    fprintf(stderr, "dst_lib_init failed: %s\n", isc_result_totext(result));
    abort();
  }

  dns_tsigkeyring_create(g_mctx, &g_ring);

  result = dns_name_fromstring(keyname, "tsig-key.", dns_rootname, 0, NULL);
  if (result == ISC_R_SUCCESS) {
    result = dns_tsigkey_create(keyname, DST_ALG_HMACSHA256, demo_secret,
                                (int)sizeof(demo_secret), g_mctx, &tkey);
    if (result == ISC_R_SUCCESS) {
      (void)dns_tsigkeyring_add(g_ring, tkey);
      dns_tsigkey_detach(&tkey);
    }
  }

  atexit(cleanup_bind9_context);
  g_initialized = true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  isc_buffer_t src_buf;
  isc_buffer_t out_buf;
  isc_result_t result;
  isc_result_t check_res = ISC_R_SUCCESS;
  dns_message_t *msg = NULL;
  dns_compress_t cctx;
  bool cctx_init = false;

  if (size < 12U || size > 65535U) {
    return 0;
  }

  if (!g_initialized) {
    init_bind9_context();
  }

  dns_message_create(g_mctx, NULL, NULL, DNS_MESSAGE_INTENTPARSE, &msg);
  msg->fuzzing = 1;
  msg->fuzztime = 0x622acce1U;

  isc_buffer_constinit(&src_buf, data, (unsigned int)size);
  isc_buffer_add(&src_buf, (unsigned int)size);
  isc_buffer_setactive(&src_buf, (unsigned int)size);

  result = dns_message_parse(msg, &src_buf, 0);
  if (result != ISC_R_SUCCESS) {
    goto cleanup;
  }

  /* Mirror ns_client_request(): ignore incoming DNS responses (QR=1). */
  if ((msg->flags & DNS_MESSAGEFLAG_QR) != 0U) {
    goto cleanup;
  }

  /* Mirror dns_message_checksig() -> dns_view_checksig() -> dns_tsig_verify(). */
  if (msg->tsigkey != NULL || msg->tsig != NULL) {
    isc_buffer_t msgb;
    if (msg->saved.base == NULL) {
      goto cleanup;
    }
    isc_buffer_init(&msgb, msg->saved.base, msg->saved.length);
    isc_buffer_add(&msgb, msg->saved.length);
    check_res = dns_tsig_verify(&msgb, msg, g_ring, NULL);
  }

  /* Mirror ns_client_error() / reply preparation & rendering. */
  msg->flags &= ~(DNS_MESSAGEFLAG_AA | DNS_MESSAGEFLAG_AD);
  result = dns_message_reply(msg, true);
  if (result != ISC_R_SUCCESS) {
    result = dns_message_reply(msg, false);
    if (result != ISC_R_SUCCESS) {
      goto cleanup;
    }
  }

  msg->rcode =
      (check_res == ISC_R_SUCCESS) ? dns_rcode_noerror : dns_rcode_notauth;

  isc_buffer_init(&out_buf, g_render_buf, sizeof(g_render_buf));
  dns_compress_init(&cctx, g_mctx, 0);
  cctx_init = true;

  result = dns_message_renderbegin(msg, &cctx, &out_buf);
  if (result != ISC_R_SUCCESS) {
    goto cleanup;
  }
  result = dns_message_rendersection(msg, DNS_SECTION_QUESTION, 0);
  if (result != ISC_R_SUCCESS) {
    goto cleanup;
  }
  (void)dns_message_renderend(msg);

cleanup:
  if (cctx_init) {
    dns_compress_invalidate(&cctx);
  }
  if (msg != NULL) {
    dns_message_detach(&msg);
  }
  return 0;
}
