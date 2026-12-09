#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "png.h"

/*
 * Pure-C counterpart of libpng contrib/oss-fuzz/libpng_read_fuzzer.cc
 * (avoids libstdc++ dependency so SymCC compiles and tracks shadows cleanly).
 *
 * Selective configuration: SYMCC_SYMBOLIC_RANGES="33:" skips the 8-byte PNG
 * magic signature + 25-byte IHDR chunk [0, 33) while symbolizing subsequent
 * chunks (PLTE, tRNS, gAMA, cHRM, sRGB, tEXt, zTXt, IDAT, etc.) [33, EOF).
 */
typedef struct {
  const uint8_t *data;
  size_t bytes_left;
} png_buf_state_t;

static void user_read_data(png_structp png_ptr, png_bytep out, size_t length) {
  png_buf_state_t *state = (png_buf_state_t *)png_get_io_ptr(png_ptr);
  if (!state || length > state->bytes_left) {
    png_error(png_ptr, "read error");
  }
  memcpy(out, state->data, length);
  state->data += length;
  state->bytes_left -= length;
}

static void *limited_malloc(png_structp png_ptr, png_alloc_size_t size) {
  (void)png_ptr;
  if (size > 8000000U) {
    return NULL;
  }
  return malloc((size_t)size);
}

static void default_free(png_structp png_ptr, png_voidp ptr) {
  (void)png_ptr;
  free(ptr);
}

static void silent_warning(png_structp png_ptr, png_const_charp msg) {
  (void)png_ptr;
  (void)msg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const size_t kPngHeaderSize = 8U;
  if (size < kPngHeaderSize) {
    return 0;
  }
  if (png_sig_cmp(data, 0, kPngHeaderSize) != 0) {
    return 0;
  }

  png_structp png_ptr = png_create_read_struct_2(
      PNG_LIBPNG_VER_STRING, NULL, NULL, silent_warning,
      NULL, limited_malloc, default_free);
  if (!png_ptr) {
    return 0;
  }
  png_infop info_ptr = png_create_info_struct(png_ptr);
  png_infop end_info_ptr = info_ptr ? png_create_info_struct(png_ptr) : NULL;
  png_bytep row_ptr = NULL;
  if (!info_ptr || !end_info_ptr) {
    png_destroy_read_struct(&png_ptr, info_ptr ? &info_ptr : NULL,
                            end_info_ptr ? &end_info_ptr : NULL);
    return 0;
  }

  png_set_crc_action(png_ptr, PNG_CRC_QUIET_USE, PNG_CRC_QUIET_USE);
#ifdef PNG_IGNORE_ADLER32
  png_set_option(png_ptr, PNG_IGNORE_ADLER32, PNG_OPTION_ON);
#endif

  png_buf_state_t state;
  state.data = data + kPngHeaderSize;
  state.bytes_left = size - kPngHeaderSize;
  png_set_read_fn(png_ptr, &state, user_read_data);
  png_set_sig_bytes(png_ptr, (int)kPngHeaderSize);

  if (setjmp(png_jmpbuf(png_ptr))) {
    if (row_ptr) {
      png_free(png_ptr, row_ptr);
    }
    png_destroy_read_struct(&png_ptr, &info_ptr, &end_info_ptr);
    goto simplified;
  }

  png_read_info(png_ptr, info_ptr);

  png_uint_32 width = 0, height = 0;
  int bit_depth = 0, color_type = 0, interlace_type = 0;
  int compression_type = 0, filter_type = 0;
  if (!png_get_IHDR(png_ptr, info_ptr, &width, &height, &bit_depth, &color_type,
                    &interlace_type, &compression_type, &filter_type)) {
    png_destroy_read_struct(&png_ptr, &info_ptr, &end_info_ptr);
    goto simplified;
  }
  if (width == 0 || height == 0 || width > 4096 || height > 4096 ||
      height > 1000000U / width) {
    png_destroy_read_struct(&png_ptr, &info_ptr, &end_info_ptr);
    goto simplified;
  }

  png_set_gray_to_rgb(png_ptr);
  png_set_expand(png_ptr);
  png_set_packing(png_ptr);
  png_set_scale_16(png_ptr);
  png_set_tRNS_to_alpha(png_ptr);
  int passes = png_set_interlace_handling(png_ptr);
  png_read_update_info(png_ptr, info_ptr);

  size_t rowbytes = png_get_rowbytes(png_ptr, info_ptr);
  if (rowbytes > 0 && rowbytes <= 1048576U) {
    row_ptr = (png_bytep)png_malloc(png_ptr, rowbytes);
    if (row_ptr) {
      for (int pass = 0; pass < passes; ++pass) {
        for (png_uint_32 y = 0; y < height; ++y) {
          png_read_row(png_ptr, row_ptr, NULL);
        }
      }
      png_read_end(png_ptr, end_info_ptr);
      png_free(png_ptr, row_ptr);
      row_ptr = NULL;
    }
  }
  png_destroy_read_struct(&png_ptr, &info_ptr, &end_info_ptr);

simplified:
#ifdef PNG_SIMPLIFIED_READ_SUPPORTED
  {
    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;
    if (png_image_begin_read_from_memory(&image, data, size) != 0) {
      image.format = PNG_FORMAT_RGBA;
      size_t img_size = PNG_IMAGE_SIZE(image);
      if (img_size > 0 && img_size <= 4U * 1024U * 1024U) {
        png_bytep buffer = (png_bytep)malloc(img_size);
        if (buffer) {
          (void)png_image_finish_read(&image, NULL, buffer, 0, NULL);
          free(buffer);
        }
      }
      png_image_free(&image);
    }
  }
#endif
  return 0;
}
