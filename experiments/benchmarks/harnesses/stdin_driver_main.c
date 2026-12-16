#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define BENCH_MAX_INPUT (256U * 1024U)

#ifdef __AFL_FUZZ_TESTCASE_LEN
__AFL_FUZZ_INIT();
#endif

int main(int argc, char **argv) {
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (argc <= 1 || argv[1][0] == '\0') {
    unsigned char *afl_buf;
    __AFL_INIT();
    afl_buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(10000)) {
      int afl_len = __AFL_FUZZ_TESTCASE_LEN;
      if (afl_len > 0) {
        size_t sz = (size_t)afl_len;
        if (sz > BENCH_MAX_INPUT) {
          sz = BENCH_MAX_INPUT;
        }
        (void)LLVMFuzzerTestOneInput(afl_buf, sz);
      }
    }
    return 0;
  }
#endif
  static uint8_t buf[BENCH_MAX_INPUT];
  size_t total = 0;

  if (argc > 1 && argv[1][0] != '\0') {
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
      return 1;
    }
    total = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
  } else {
    while (total < sizeof(buf)) {
      ssize_t n = read(STDIN_FILENO, buf + total, sizeof(buf) - total);
      if (n <= 0) {
        break;
      }
      total += (size_t)n;
    }
  }

  if (total == 0) {
    return 0;
  }
  (void)LLVMFuzzerTestOneInput(buf, total);
  return 0;
}
