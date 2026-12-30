#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Deterministic pure-C generator for benign, RFC-valid DNS wire query seeds
 * used as clean initial inputs for offline libdns fuzzing and Selective DSE
 * benchmarks (QR=0, QDCOUNT=1, ARCOUNT=1, zero TSIG records).
 *
 * Seeds generated:
 *   1. seed_01_query_a_edns0.dns          - IN A query + standard EDNS0 OPT
 *   2. seed_02_query_aaaa_edns0_cookie.dns - IN AAAA query + EDNS0 COOKIE
 *   3. seed_03_query_soa_edns0_pad.dns    - IN SOA query + EDNS0 PADDING (RFC 7830)
 *   4. seed_04_query_mx_additional_txt.dns - IN MX query + ordinary Additional TXT RR
 */

static void write_file(const char *path, const uint8_t *data, size_t len) {
  FILE *fp = fopen(path, "wb");
  if (!fp) {
    fprintf(stderr, "ERROR: cannot open %s for write\n", path);
    exit(1);
  }
  if (len > 0 && fwrite(data, 1, len, fp) != len) {
    fclose(fp);
    fprintf(stderr, "ERROR: short write on %s\n", path);
    exit(1);
  }
  fclose(fp);
}

static void put_u16be(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)((v >> 8) & 0xFFU);
  p[1] = (uint8_t)(v & 0xFFU);
}

static void put_u32be(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24) & 0xFFU);
  p[1] = (uint8_t)((v >> 16) & 0xFFU);
  p[2] = (uint8_t)((v >> 8) & 0xFFU);
  p[3] = (uint8_t)(v & 0xFFU);
}

static size_t put_dns_name(uint8_t *out, const char *dotname) {
  size_t pos = 0;
  const char *p = dotname;
  if (dotname[0] == '\0' || (dotname[0] == '.' && dotname[1] == '\0')) {
    out[pos++] = 0;
    return pos;
  }
  while (*p != '\0') {
    const char *dot = strchr(p, '.');
    size_t len = dot ? (size_t)(dot - p) : strlen(p);
    if (len == 0) {
      break;
    }
    out[pos++] = (uint8_t)len;
    memcpy(out + pos, p, len);
    pos += len;
    if (!dot) {
      break;
    }
    p = dot + 1;
  }
  out[pos++] = 0;
  return pos;
}

static size_t init_query_header(uint8_t *buf, uint16_t id, uint16_t arcount) {
  memset(buf, 0, 12);
  put_u16be(buf + 0, id);
  put_u16be(buf + 2, 0x0100U); /* QR=0, Opcode=QUERY, RD=1 */
  put_u16be(buf + 4, 1U);      /* QDCOUNT=1 */
  put_u16be(buf + 6, 0U);      /* ANCOUNT=0 */
  put_u16be(buf + 8, 0U);      /* NSCOUNT=0 */
  put_u16be(buf + 10, arcount);
  return 12;
}

static size_t append_question(uint8_t *buf, size_t pos, const char *qname,
                              uint16_t qtype, uint16_t qclass) {
  pos += put_dns_name(buf + pos, qname);
  put_u16be(buf + pos, qtype);
  pos += 2;
  put_u16be(buf + pos, qclass);
  pos += 2;
  return pos;
}

static size_t append_rr(uint8_t *buf, size_t pos, const char *name,
                        uint16_t type, uint16_t cls, uint32_t ttl,
                        const uint8_t *rdata, uint16_t rdlen) {
  pos += put_dns_name(buf + pos, name);
  put_u16be(buf + pos, type);
  pos += 2;
  put_u16be(buf + pos, cls);
  pos += 2;
  put_u32be(buf + pos, ttl);
  pos += 4;
  put_u16be(buf + pos, rdlen);
  pos += 2;
  if (rdlen > 0) {
    memcpy(buf + pos, rdata, rdlen);
    pos += rdlen;
  }
  return pos;
}

int main(int argc, char **argv) {
  const char *out_dir = (argc > 1 && argv[1][0] != '\0')
                            ? argv[1]
                            : "experiments/benchmarks/seeds/bind9_cve_2025_40775";
  char path[512];
  uint8_t buf[512];
  size_t p;

  (void)mkdir(out_dir, 0755);

  /* 1. Standard IN A query with empty EDNS0 OPT record (RFC 6891) */
  p = init_query_header(buf, 0x1a01U, 1U);
  p = append_question(buf, p, "www.example.test", 1U, 1U);
  p = append_rr(buf, p, ".", 41U, 1232U, 0U, NULL, 0U);
  snprintf(path, sizeof(path), "%s/seed_01_query_a_edns0.dns", out_dir);
  write_file(path, buf, p);

  /* 2. Standard IN AAAA query with EDNS0 DNS COOKIE option (RFC 7873) */
  p = init_query_header(buf, 0x2b02U, 1U);
  p = append_question(buf, p, "api.example.test", 28U, 1U);
  {
    const uint8_t cookie_opt[12] = {
        0x00, 0x0a, /* OPTION-CODE = 10 (COOKIE) */
        0x00, 0x08, /* OPTION-LENGTH = 8 */
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    };
    p = append_rr(buf, p, ".", 41U, 1232U, 0U, cookie_opt,
                  (uint16_t)sizeof(cookie_opt));
  }
  snprintf(path, sizeof(path), "%s/seed_02_query_aaaa_edns0_cookie.dns", out_dir);
  write_file(path, buf, p);

  /* 3. Standard IN SOA query with EDNS0 PADDING option (RFC 7830) */
  p = init_query_header(buf, 0x3c03U, 1U);
  p = append_question(buf, p, "zone.example.test", 6U, 1U);
  {
    uint8_t pad_opt[28];
    memset(pad_opt, 0, sizeof(pad_opt));
    put_u16be(pad_opt + 0, 12U); /* OPTION-CODE = 12 (PADDING) */
    put_u16be(pad_opt + 2, 24U); /* OPTION-LENGTH = 24 */
    p = append_rr(buf, p, ".", 41U, 1232U, 0U, pad_opt,
                  (uint16_t)sizeof(pad_opt));
  }
  snprintf(path, sizeof(path), "%s/seed_03_query_soa_edns0_pad.dns", out_dir);
  write_file(path, buf, p);

  /* 4. Standard IN MX query with ordinary non-root Additional TXT RR */
  p = init_query_header(buf, 0x4d04U, 1U);
  p = append_question(buf, p, "mail.example.test", 15U, 1U);
  {
    const uint8_t txt_rd[] = {
        23,  'v', '=', '1', ';', 'r', 'o', 'l', 'e', '=', 'p', 'r',
        'o', 'b', 'e', ';', 's', 'e', 'q', '=', '0', '0', '0', '1',
    };
    p = append_rr(buf, p, "client.example.test", 16U, 1U, 60U, txt_rd,
                  (uint16_t)sizeof(txt_rd));
  }
  snprintf(path, sizeof(path), "%s/seed_04_query_mx_additional_txt.dns", out_dir);
  write_file(path, buf, p);

  printf("Generated 4 benign DNS query seeds in %s\n", out_dir);
  return 0;
}
