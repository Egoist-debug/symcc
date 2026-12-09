#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define BENCH_MAX_INPUT (256U * 1024U)

int main(int argc, char **argv) {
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
