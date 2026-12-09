#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <zlib.h>

/*
 * Deterministic pure-C seed generator for structured protocol/format benchmarks:
 *   - c-ares  (valid DNS wire responses: A, AAAA, CNAME+A, MX+SRV+TXT, SOA+EDNS0)
 *   - dnsmasq (valid DNS wire responses: same 5 structured DNS packets)
 *   - libpcap (valid little-endian PCAP files: Eth+IPv4+UDP/DNS, Eth+IPv4+TCP/TLS, Eth+IPv6+ICMPv6, VLAN+ARP)
 *   - libpng  (valid PNG files: 2x2 RGB, 2x2 Palette+PLTE+tRNS, 2x2 Grayscale+tEXt+gAMA)
 *   - zlib    (valid zlib streams: stored-like short text, repeated compressible text, structured JSON-like payload, binary pattern)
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

static void put_u16le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFFU);
  p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFU);
  p[1] = (uint8_t)((v >> 8) & 0xFFU);
  p[2] = (uint8_t)((v >> 16) & 0xFFU);
  p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static size_t put_dns_name(uint8_t *out, const char *dotname) {
  size_t pos = 0;
  const char *p = dotname;
  while (*p != '\0') {
    const char *dot = strchr(p, '.');
    size_t len = dot ? (size_t)(dot - p) : strlen(p);
    out[pos++] = (uint8_t)len;
    memcpy(out + pos, p, len);
    pos += len;
    if (!dot) break;
    p = dot + 1;
  }
  out[pos++] = 0;
  return pos;
}

static size_t append_rr(uint8_t *out, size_t pos, const char *name,
                        uint16_t type, uint16_t cls, uint32_t ttl,
                        const uint8_t *rdata, uint16_t rdlen) {
  pos += put_dns_name(out + pos, name);
  put_u16be(out + pos, type); pos += 2;
  put_u16be(out + pos, cls); pos += 2;
  put_u32be(out + pos, ttl); pos += 4;
  put_u16be(out + pos, rdlen); pos += 2;
  if (rdlen > 0) {
    memcpy(out + pos, rdata, rdlen);
    pos += rdlen;
  }
  return pos;
}

static void generate_dns_seeds(const char *dir) {
  char path[512];
  uint8_t buf[512];
  size_t p;

  /* 1. A + AAAA answer */
  memset(buf, 0, sizeof(buf));
  put_u16be(buf + 0, 0x1101);
  put_u16be(buf + 2, 0x8580);
  put_u16be(buf + 4, 1);
  put_u16be(buf + 6, 1);
  put_u16be(buf + 10, 1);
  p = 12;
  p += put_dns_name(buf + p, "www.example.test");
  put_u16be(buf + p, 1); p += 2;
  put_u16be(buf + p, 1); p += 2;
  {
    const uint8_t ip4[4] = {192, 0, 2, 10};
    const uint8_t ip6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
    p = append_rr(buf, p, "www.example.test", 1, 1, 300, ip4, 4);
    p = append_rr(buf, p, "ns1.example.test", 28, 1, 300, ip6, 16);
  }
  snprintf(path, sizeof(path), "%s/seed_01_a_aaaa.dns", dir);
  write_file(path, buf, p);

  /* 2. CNAME chain + compressed pointer */
  memset(buf, 0, sizeof(buf));
  put_u16be(buf + 0, 0x2202);
  put_u16be(buf + 2, 0x8580);
  put_u16be(buf + 4, 1);
  put_u16be(buf + 6, 2);
  p = 12;
  p += put_dns_name(buf + p, "alias.example.test");
  put_u16be(buf + p, 1); p += 2;
  put_u16be(buf + p, 1); p += 2;
  {
    uint8_t cname_rd[64];
    size_t clen = put_dns_name(cname_rd, "target.example.test");
    const uint8_t ip4[4] = {198, 51, 100, 42};
    p = append_rr(buf, p, "alias.example.test", 5, 1, 300, cname_rd, (uint16_t)clen);
    p = append_rr(buf, p, "target.example.test", 1, 1, 300, ip4, 4);
  }
  snprintf(path, sizeof(path), "%s/seed_02_cname.dns", dir);
  write_file(path, buf, p);

  /* 3. MX + SRV + TXT */
  memset(buf, 0, sizeof(buf));
  put_u16be(buf + 0, 0x3303);
  put_u16be(buf + 2, 0x8580);
  put_u16be(buf + 4, 1);
  put_u16be(buf + 6, 3);
  p = 12;
  p += put_dns_name(buf + p, "svc.example.test");
  put_u16be(buf + p, 15); p += 2;
  put_u16be(buf + p, 1); p += 2;
  {
    uint8_t mx_rd[64];
    put_u16be(mx_rd, 10);
    size_t mxlen = 2 + put_dns_name(mx_rd + 2, "mail.example.test");
    uint8_t srv_rd[64];
    put_u16be(srv_rd + 0, 10);
    put_u16be(srv_rd + 2, 20);
    put_u16be(srv_rd + 4, 443);
    size_t srvlen = 6 + put_dns_name(srv_rd + 6, "host.example.test");
    const uint8_t txt_rd[] = {11, 'v', '=', 's', 'p', 'f', '1', ' ', '-', 'a', 'l', 'l'};
    p = append_rr(buf, p, "svc.example.test", 15, 1, 300, mx_rd, (uint16_t)mxlen);
    p = append_rr(buf, p, "svc.example.test", 33, 1, 300, srv_rd, (uint16_t)srvlen);
    p = append_rr(buf, p, "svc.example.test", 16, 1, 300, txt_rd, (uint16_t)sizeof(txt_rd));
  }
  snprintf(path, sizeof(path), "%s/seed_03_mx_srv_txt.dns", dir);
  write_file(path, buf, p);

  /* 4. NXDOMAIN + SOA + EDNS0 OPT */
  memset(buf, 0, sizeof(buf));
  put_u16be(buf + 0, 0x4404);
  put_u16be(buf + 2, 0x8583); /* NXDOMAIN */
  put_u16be(buf + 4, 1);
  put_u16be(buf + 8, 1);
  put_u16be(buf + 10, 1);
  p = 12;
  p += put_dns_name(buf + p, "missing.example.test");
  put_u16be(buf + p, 1); p += 2;
  put_u16be(buf + p, 1); p += 2;
  {
    uint8_t soa_rd[128];
    size_t sp = 0;
    sp += put_dns_name(soa_rd + sp, "ns1.example.test");
    sp += put_dns_name(soa_rd + sp, "hostmaster.example.test");
    put_u32be(soa_rd + sp, 2026120801U); sp += 4;
    put_u32be(soa_rd + sp, 3600U); sp += 4;
    put_u32be(soa_rd + sp, 600U); sp += 4;
    put_u32be(soa_rd + sp, 86400U); sp += 4;
    put_u32be(soa_rd + sp, 300U); sp += 4;
    p = append_rr(buf, p, "example.test", 6, 1, 300, soa_rd, (uint16_t)sp);
    /* EDNS0 OPT with cookie option (code 10, len 8) */
    buf[p++] = 0x00;
    put_u16be(buf + p, 41); p += 2;
    put_u16be(buf + p, 4096); p += 2;
    put_u32be(buf + p, 0x00008000U); p += 4;
    put_u16be(buf + p, 12); p += 2;
    put_u16be(buf + p, 10); p += 2;
    put_u16be(buf + p, 8); p += 2;
    for (int i = 0; i < 8; ++i) buf[p++] = (uint8_t)(0xA1U + i);
  }
  snprintf(path, sizeof(path), "%s/seed_04_soa_edns0.dns", dir);
  write_file(path, buf, p);
}

static size_t write_pcap_header(uint8_t *out, uint32_t linktype) {
  put_u32le(out + 0, 0xA1B2C3D4U); /* magic */
  put_u16le(out + 4, 2);           /* v2.4 */
  put_u16le(out + 6, 4);
  put_u32le(out + 8, 0);
  put_u32le(out + 12, 0);
  put_u32le(out + 16, 65535);      /* snaplen */
  put_u32le(out + 20, linktype);   /* 1 = LINKTYPE_ETHERNET */
  return 24;
}

static size_t append_pcap_packet(uint8_t *out, size_t pos, const uint8_t *pkt, size_t len) {
  put_u32le(out + pos + 0, 1700000000U);
  put_u32le(out + pos + 4, 123456U);
  put_u32le(out + pos + 8, (uint32_t)len);
  put_u32le(out + pos + 12, (uint32_t)len);
  pos += 16;
  memcpy(out + pos, pkt, len);
  return pos + len;
}

static void generate_pcap_seeds(const char *dir) {
  char path[512];
  uint8_t buf[512];
  size_t p;

  /* 1. Ethernet + IPv4 + UDP/53 */
  {
    const uint8_t frame[] = {
        /* Eth */ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x08, 0x00,
        /* IPv4 */ 0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
        192, 0, 2, 1, 192, 0, 2, 53,
        /* UDP */ 0xC0, 0x01, 0x00, 0x35, 0x00, 0x14, 0x00, 0x00,
        /* DNS payload 12B */ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    p = write_pcap_header(buf, 1);
    p = append_pcap_packet(buf, p, frame, sizeof(frame));
    snprintf(path, sizeof(path), "%s/seed_01_eth_ipv4_udp_dns.pcap", dir);
    write_file(path, buf, p);
  }

  /* 2. Ethernet + IPv4 + TCP/443 SYN-ACK */
  {
    const uint8_t frame[] = {
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x28, 0x56, 0x78, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
        198, 51, 100, 10, 198, 51, 100, 20,
        0x01, 0xBB, 0xD4, 0x31, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
        0x50, 0x12, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00};
    p = write_pcap_header(buf, 1);
    p = append_pcap_packet(buf, p, frame, sizeof(frame));
    snprintf(path, sizeof(path), "%s/seed_02_eth_ipv4_tcp_tls.pcap", dir);
    write_file(path, buf, p);
  }

  /* 3. Ethernet + VLAN + IPv6 + ICMPv6 */
  {
    const uint8_t frame[] = {
        0x33, 0x33, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x81, 0x00, 0x00, 0x0A, 0x86, 0xDD,
        0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x3A, 0x40,
        0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01};
    p = write_pcap_header(buf, 1);
    p = append_pcap_packet(buf, p, frame, sizeof(frame));
    snprintf(path, sizeof(path), "%s/seed_03_vlan_ipv6_icmpv6.pcap", dir);
    write_file(path, buf, p);
  }
}

static size_t append_png_chunk(uint8_t *out, size_t pos, const char type[4],
                               const uint8_t *data, uint32_t len) {
  put_u32be(out + pos, len); pos += 4;
  memcpy(out + pos, type, 4);
  if (len > 0) {
    memcpy(out + pos + 4, data, len);
  }
  uLong crc = crc32(0L, Z_NULL, 0);
  crc = crc32(crc, out + pos, (uInt)(4U + len));
  pos += 4U + len;
  put_u32be(out + pos, (uint32_t)crc); pos += 4;
  return pos;
}

static void generate_png_seeds(const char *dir) {
  static const uint8_t sig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
  char path[512];
  uint8_t out[1024];
  uint8_t zbuf[256];

  /* 1. 2x2 RGB + gAMA + IDAT + IEND (offset 33 is right after 8B sig + 25B IHDR) */
  {
    const uint8_t ihdr[13] = {0, 0, 0, 2, 0, 0, 0, 2, 8, 2, 0, 0, 0};
    const uint8_t gama[4] = {0x00, 0x00, 0xB1, 0x8F};
    const uint8_t raw[14] = {0, 255, 0, 0, 0, 255, 0, 0, 0, 0, 255, 255, 255, 255};
    uLongf zlen = sizeof(zbuf);
    if (compress(zbuf, &zlen, raw, sizeof(raw)) != Z_OK) exit(1);
    size_t p = 0;
    memcpy(out + p, sig, 8); p += 8;
    p = append_png_chunk(out, p, "IHDR", ihdr, 13);
    p = append_png_chunk(out, p, "gAMA", gama, 4);
    p = append_png_chunk(out, p, "IDAT", zbuf, (uint32_t)zlen);
    p = append_png_chunk(out, p, "IEND", NULL, 0);
    snprintf(path, sizeof(path), "%s/seed_01_rgb_gama.png", dir);
    write_file(path, out, p);
  }

  /* 2. 2x2 Indexed palette (color_type=3) + PLTE + tRNS + IDAT + IEND */
  {
    const uint8_t ihdr[13] = {0, 0, 0, 2, 0, 0, 0, 2, 8, 3, 0, 0, 0};
    const uint8_t plte[6] = {255, 0, 0, 0, 0, 255};
    const uint8_t trns[2] = {128, 255};
    const uint8_t raw[6] = {0, 0, 1, 0, 1, 0};
    uLongf zlen = sizeof(zbuf);
    if (compress(zbuf, &zlen, raw, sizeof(raw)) != Z_OK) exit(1);
    size_t p = 0;
    memcpy(out + p, sig, 8); p += 8;
    p = append_png_chunk(out, p, "IHDR", ihdr, 13);
    p = append_png_chunk(out, p, "PLTE", plte, sizeof(plte));
    p = append_png_chunk(out, p, "tRNS", trns, sizeof(trns));
    p = append_png_chunk(out, p, "IDAT", zbuf, (uint32_t)zlen);
    p = append_png_chunk(out, p, "IEND", NULL, 0);
    snprintf(path, sizeof(path), "%s/seed_02_palette_trns.png", dir);
    write_file(path, out, p);
  }

  /* 3. 2x2 Grayscale+Alpha + tEXt + pHYs + IDAT + IEND */
  {
    const uint8_t ihdr[13] = {0, 0, 0, 2, 0, 0, 0, 2, 8, 4, 0, 0, 0};
    const uint8_t text[] = {'A', 'u', 't', 'h', 'o', 'r', 0, 'S', 'y', 'm', 'C', 'C'};
    const uint8_t phys[9] = {0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1};
    const uint8_t raw[10] = {0, 10, 255, 20, 128, 0, 30, 255, 40, 255};
    uLongf zlen = sizeof(zbuf);
    if (compress(zbuf, &zlen, raw, sizeof(raw)) != Z_OK) exit(1);
    size_t p = 0;
    memcpy(out + p, sig, 8); p += 8;
    p = append_png_chunk(out, p, "IHDR", ihdr, 13);
    p = append_png_chunk(out, p, "tEXt", text, sizeof(text));
    p = append_png_chunk(out, p, "pHYs", phys, sizeof(phys));
    p = append_png_chunk(out, p, "IDAT", zbuf, (uint32_t)zlen);
    p = append_png_chunk(out, p, "IEND", NULL, 0);
    snprintf(path, sizeof(path), "%s/seed_03_gray_text_phys.png", dir);
    write_file(path, out, p);
  }
}

static void generate_zlib_seeds(const char *dir) {
  char path[512];
  uint8_t zbuf[512];
  const char *payloads[3] = {
      "Selective dynamic symbolic execution on structured protocols.",
      "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCC01234567890123456789",
      "{\"header\":\"zlib\",\"level\":6,\"blocks\":[1,2,3,4,5,6,7,8]}"};
  const int levels[3] = {Z_NO_COMPRESSION, Z_BEST_SPEED, Z_BEST_COMPRESSION};

  for (int i = 0; i < 3; ++i) {
    uLongf zlen = sizeof(zbuf);
    if (compress2(zbuf, &zlen, (const Bytef *)payloads[i],
                  (uLong)strlen(payloads[i]), levels[i]) != Z_OK) {
      exit(1);
    }
    snprintf(path, sizeof(path), "%s/seed_%02d_level%d.zlib", dir, i + 1, levels[i]);
    write_file(path, zbuf, (size_t)zlen);
  }
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "Usage: %s <seeds_root_dir>\n", argv[0]);
    return 2;
  }
  const char *root = argv[1];
  const char *subdirs[] = {"c-ares", "dnsmasq", "libpcap", "libpng", "zlib"};
  char dpath[512];
  mkdir(root, 0755);
  for (size_t i = 0; i < 5; ++i) {
    snprintf(dpath, sizeof(dpath), "%s/%s", root, subdirs[i]);
    mkdir(dpath, 0755);
  }

  snprintf(dpath, sizeof(dpath), "%s/c-ares", root);
  generate_dns_seeds(dpath);
  snprintf(dpath, sizeof(dpath), "%s/dnsmasq", root);
  generate_dns_seeds(dpath);
  snprintf(dpath, sizeof(dpath), "%s/libpcap", root);
  generate_pcap_seeds(dpath);
  snprintf(dpath, sizeof(dpath), "%s/libpng", root);
  generate_png_seeds(dpath);
  snprintf(dpath, sizeof(dpath), "%s/zlib", root);
  generate_zlib_seeds(dpath);
  return 0;
}
