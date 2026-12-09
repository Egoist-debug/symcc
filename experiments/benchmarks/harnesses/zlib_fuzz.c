#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zlib.h"

/*
 * Standard OSS-Fuzz zlib uncompress / streaming inflate harness.
 * Serves as the high-throughput, low-structural-constraint counter-example
 * benchmark (RQ3) with SYMCC_SYMBOLIC_RANGES="2:" (skipping 2-byte zlib header).
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static uint8_t out_buf[65536];
  if (size < 2U) {
    return 0;
  }

  /* 1. One-shot uncompress */
  uLongf dest_len = (uLongf)sizeof(out_buf);
  (void)uncompress(out_buf, &dest_len, data, (uLong)size);

  /* 2. Streaming inflate with standard zlib header */
  z_stream strm;
  memset(&strm, 0, sizeof(strm));
  strm.next_in = (Bytef *)data;
  strm.avail_in = (uInt)(size > 0xFFFFFFFFU ? 0xFFFFFFFFU : size);
  if (inflateInit(&strm) == Z_OK) {
    int rounds = 0;
    while (rounds < 8) {
      strm.next_out = out_buf;
      strm.avail_out = (uInt)sizeof(out_buf);
      int ret = inflate(&strm, Z_NO_FLUSH);
      if (ret == Z_STREAM_END || ret != Z_OK) {
        break;
      }
      rounds++;
    }
    inflateEnd(&strm);
  }

  return 0;
}
