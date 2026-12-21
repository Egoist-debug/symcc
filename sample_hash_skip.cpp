// Minimal hash/crypto-skip verification demo modeled after sample.cpp.
// Build:
//   SYMCC_REGULAR_LIBCXX=1 SYMCC_AUTO_CONCRETIZE_NONLINEAR=1 \
//   SYMCC_AUTO_CONCRETIZE_REPORT=/tmp/l1_report.tsv \
//     ./build/linux/arm64/release/sym++ -O2 sample_hash_skip.cpp -lcrypto -o /tmp/sample_hash_skip

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <openssl/evp.h>
#include <unistd.h>

#define ROTL32(x, k) (((x) << (k)) | ((x) >> (32U - (k))))
#define ROTR32(x, k) (((x) >> (k)) | ((x) << (32U - (k))))
#define ROTL64(x, k) (((x) << (k)) | ((x) >> (64U - (k))))

namespace {

// 1. Standalone non-linear ARX hash (lookup3-style):
//    Layer 1 (SYMCC_AUTO_CONCRETIZE_NONLINEAR=1) should detect and skip this
//    automatically at compile time with zero manual annotations.
__attribute__((noinline))
uint32_t arx_hash(const uint8_t *data, size_t len) {
  uint32_t a = 0xdeadbeefU + static_cast<uint32_t>(len);
  uint32_t b = a;
  uint32_t c = a;

  while (len >= 12) {
    a += static_cast<uint32_t>(data[0]) |
         (static_cast<uint32_t>(data[1]) << 8) |
         (static_cast<uint32_t>(data[2]) << 16) |
         (static_cast<uint32_t>(data[3]) << 24);
    b += static_cast<uint32_t>(data[4]) |
         (static_cast<uint32_t>(data[5]) << 8) |
         (static_cast<uint32_t>(data[6]) << 16) |
         (static_cast<uint32_t>(data[7]) << 24);
    c += static_cast<uint32_t>(data[8]) |
         (static_cast<uint32_t>(data[9]) << 8) |
         (static_cast<uint32_t>(data[10]) << 16) |
         (static_cast<uint32_t>(data[11]) << 24);
    a -= c; a ^= ROTL32(c, 4);  c += b;
    b -= a; b ^= ROTL32(a, 6);  a += c;
    c -= b; c ^= ROTL32(b, 8);  b += a;
    a -= c; a ^= ROTL32(c, 16); c += b;
    b -= a; b ^= ROTL32(a, 19); a += c;
    c -= b; c ^= ROTL32(b, 4);  b += a;
    data += 12;
    len -= 12;
  }

  c ^= b; c -= ROTL32(b, 14);
  a ^= c; a -= ROTL32(c, 11);
  b ^= a; b -= ROTL32(a, 25);
  c ^= b; c -= ROTL32(b, 16);
  a ^= c; a -= ROTL32(c, 4);
  b ^= a; b -= ROTL32(a, 14);
  c ^= b; c -= ROTL32(b, 24);
  return c;
}

// 2. Inlined SipHash-style mixing (inlined into main, so Layer 1 cannot skip
//    main at function granularity):
//    Layer 2 (SYMCC_MAX_EXPR_MIX_SCORE=24) should auto-concretize only this
//    non-linear expression at runtime.
__attribute__((always_inline)) inline
uint64_t inlined_siphash_mix(const uint8_t *data, size_t len) {
  uint64_t v0 = 0x736f6d6570736575ULL;
  uint64_t v1 = 0x646f72616e646f6dULL;
  uint64_t v2 = 0x6c7967656e657261ULL;
  uint64_t v3 = 0x7465646279746573ULL;

  for (size_t i = 0; i + 8 <= len; i += 8) {
    uint64_t m = 0;
    for (unsigned j = 0; j < 8; ++j) {
      m |= static_cast<uint64_t>(data[i + j]) << (j * 8U);
    }
    v3 ^= m;
    for (int r = 0; r < 2; ++r) {
      v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32);
      v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2;
      v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0;
      v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32);
    }
    v0 ^= m;
  }
  return v0 ^ v1 ^ v2 ^ v3;
}

// 3. Compiled-in FIPS 180-4 SHA-256 compression (same algorithm used inside
//    OpenSSL libcrypto and OpenSSH openbsd-compat/sha2.c when compiled with
//    SymCC): tests Layer 1 detection + output shadow clearing on real SHA-256.
static const uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

} // namespace

// External linkage (like OpenSSL sha256_block_data_order / OpenSSH SHA256Transform)
// so IPSCCP does not fold `rounds` away before SymCC's pass.
extern "C" __attribute__((noinline))
void sha256_compress_block(uint32_t state[8], const uint8_t block[64],
                           int rounds) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
           (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
           (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
           static_cast<uint32_t>(block[i * 4 + 3]);
  }
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (int i = 0; i < rounds; ++i) {
    uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
    uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
  state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

namespace {

__attribute__((noinline))
void sha256_single_block(const uint8_t *data, size_t len, uint8_t out[32]) {
  uint32_t state[8] = {
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  uint8_t block[64] = {};
  std::memcpy(block, data, len);
  block[len] = 0x80U;
  uint64_t bits = static_cast<uint64_t>(len) * 8ULL;
  for (int i = 0; i < 8; ++i) {
    block[63 - i] = static_cast<uint8_t>((bits >> (i * 8)) & 0xffU);
  }
  sha256_compress_block(state, block, 64);
  for (int i = 0; i < 8; ++i) {
    out[i * 4]     = static_cast<uint8_t>((state[i] >> 24) & 0xffU);
    out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xffU);
    out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xffU);
    out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xffU);
  }
}

// 4. External OpenSSL libcrypto calls (SHA-256 + AES-256-CTR):
//    Tests real interoperability with dynamically linked OpenSSL (-lcrypto).
__attribute__((noinline))
bool openssl_sha256_and_aes_ctr(const uint8_t *data, size_t len,
                                uint8_t digest_out[32],
                                uint8_t cipher_out[32]) {
  unsigned int dlen = 0;
  if (EVP_Digest(data, len, digest_out, &dlen, EVP_sha256(), nullptr) != 1 ||
      dlen != 32) {
    return false;
  }

  static const uint8_t kKey[32] = {
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
      0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
  static const uint8_t kIv[16] = {
      0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
      0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return false;
  int out1 = 0, out2 = 0;
  bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, kKey, kIv) == 1) &&
            (EVP_EncryptUpdate(ctx, cipher_out, &out1, data, static_cast<int>(len)) == 1) &&
            (EVP_EncryptFinal_ex(ctx, cipher_out + out1, &out2) == 1);
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

// 5. Normal check mirroring sample.cpp's `name == "root"`:
//    Must NOT be concretized; SymCC should solve it in one run and emit an
//    input that triggers "What is your command?".
__attribute__((noinline))
bool is_root_name(const char *buf, size_t n) {
  if (n < 4)
    return false;
  uint32_t tag = (static_cast<uint32_t>(static_cast<uint8_t>(buf[0])) << 24) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(buf[1])) << 16) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(buf[2])) << 8) |
                 static_cast<uint32_t>(static_cast<uint8_t>(buf[3]));
  // "root" == 0x726f6f74
  bool match = (tag == 0x726f6f74U);
  bool delim = (n == 4) | (buf[4] == '\n') | (buf[4] == '\r') |
               (buf[4] == '\0') | (buf[4] == ' ');
  return match & delim;
}

} // namespace

int main() {
  std::cout << "What's your name?" << std::endl;

  char buf[32] = {};
  ssize_t n = read(STDIN_FILENO, buf, sizeof(buf) - 1);
  if (n <= 0)
    return 0;

  const auto *bytes = reinterpret_cast<const uint8_t *>(buf);
  const size_t ulen = static_cast<size_t>(n);

  // 1) Standalone ARX hash (Layer 1).
  uint32_t h1 = arx_hash(bytes, 24);
  if (h1 == 0x12345678U)
    std::cout << "ARX hash matched!" << std::endl;

  // 2) Inlined SipHash (Layer 2).
  uint64_t h2 = inlined_siphash_mix(bytes, 24);
  if (h2 == 0x123456789abcdef0ULL)
    std::cout << "Inlined SipHash matched!" << std::endl;

  // 3) Compiled-in FIPS 180-4 SHA-256 (Layer 1 + output shadow clearing).
  uint8_t sha_inlined_bin[32] = {};
  sha256_single_block(bytes, ulen, sha_inlined_bin);
  uint32_t sha_head = (static_cast<uint32_t>(sha_inlined_bin[0]) << 24) |
                      (static_cast<uint32_t>(sha_inlined_bin[1]) << 16) |
                      (static_cast<uint32_t>(sha_inlined_bin[2]) << 8) |
                      static_cast<uint32_t>(sha_inlined_bin[3]);
  if (sha_head == 0xdeadbeefU)
    std::cout << "Compiled SHA-256 matched!" << std::endl;

  // 4) External OpenSSL libcrypto (EVP_sha256 + EVP_aes_256_ctr).
  uint8_t ossl_digest[32] = {};
  uint8_t ossl_cipher[32] = {};
  if (!openssl_sha256_and_aes_ctr(bytes, ulen, ossl_digest, ossl_cipher)) {
    std::cerr << "OpenSSL EVP error!" << std::endl;
    return 1;
  }
  // Concrete parity check: compiled SHA-256 must match OpenSSL bit-for-bit.
  if (std::memcmp(sha_inlined_bin, ossl_digest, 32) != 0) {
    std::cerr << "SHA-256 mismatch vs OpenSSL!" << std::endl;
    return 2;
  }
  if (ossl_digest[0] == 0xde && ossl_digest[1] == 0xad &&
      ossl_cipher[0] == 0xbe && ossl_cipher[1] == 0xef) {
    std::cout << "OpenSSL crypto matched!" << std::endl;
  }

  // 5) Normal branch (like sample.cpp): must remain symbolic and be solved.
  if (is_root_name(buf, ulen)) {
    std::cout << "What is your command?" << std::endl;
  } else {
    size_t print_len = ulen;
    while (print_len > 0 &&
           (buf[print_len - 1] == '\n' || buf[print_len - 1] == '\r')) {
      --print_len;
    }
    buf[print_len] = '\0';
    std::cout << "Hello, " << buf << "!" << std::endl;
  }

  return 0;
}
