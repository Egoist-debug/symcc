#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "png.h"

/*
 * Real historical CVE-2025-66293 target harness for libpng v1.6.45
 * (commit 51f5bd68b9b806d2c92b4318164d28b49357da31).
 *
 * Exercises libpng's standard simplified read API converting PNG inputs to
 * 8-bit RGB/RGBA output. On palette PNGs with partial tRNS transparency and
 * gAMA metadata, libpng <= 1.6.51 performs a deterministic out-of-bounds read
 * past global `png_sRGB_base` inside `png_image_read_composite()`.
 *
 * When compiled with -DCVE_OSSFUZZ_CRC_SKIP and linked with
 * -Wl,--wrap=png_create_info_struct, applies the standard OSS-Fuzz libpng
 * fuzzing configuration (PNG_CRC_QUIET_USE + PNG_IGNORE_ADLER32, matching
 * experiments/benchmarks/harnesses/libpng_fuzz.c) so fuzzers and selective DSE
 * exercise PNG chunk/palette/compositing logic rather than stalling on 32-bit
 * checksum inversion.
 */
#ifdef CVE_OSSFUZZ_CRC_SKIP
extern png_infop __real_png_create_info_struct(png_const_structrp png_ptr);

png_infop __wrap_png_create_info_struct(png_const_structrp png_ptr) {
  if (png_ptr != NULL) {
    png_structp mut_ptr = (png_structp)png_ptr;
    png_set_crc_action(mut_ptr, PNG_CRC_QUIET_USE, PNG_CRC_QUIET_USE);
#ifdef PNG_IGNORE_ADLER32
    png_set_option(mut_ptr, PNG_IGNORE_ADLER32, PNG_OPTION_ON);
#endif
  }
  return __real_png_create_info_struct(png_ptr);
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const png_uint_32 kFormats[2] = {PNG_FORMAT_RGB, PNG_FORMAT_RGBA};
  if (size < 8U || png_sig_cmp(data, 0, 8U) != 0) {
    return 0;
  }

  for (size_t i = 0; i < 2U; ++i) {
    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (png_image_begin_read_from_memory(&image, data, size) != 0) {
      image.format = kFormats[i];
      if (image.width > 0 && image.height > 0 && image.width <= 4096U &&
          image.height <= 4096U) {
        size_t img_size = PNG_IMAGE_SIZE(image);
        if (img_size > 0 && img_size <= 4U * 1024U * 1024U) {
          png_bytep buffer = (png_bytep)malloc(img_size);
          if (buffer != NULL) {
            memset(buffer, 0xbe, img_size);
            (void)png_image_finish_read(&image, NULL, buffer, 0, NULL);
            free(buffer);
          }
        }
      }
      png_image_free(&image);
    }
  }
  return 0;
}
