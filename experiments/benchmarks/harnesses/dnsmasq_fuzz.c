#include "dnsmasq.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * In-process, socket-free fuzzing harness for dnsmasq v2.92 DNS response
 * parsing and cache insertion (rfc1035.c, edns0.c, cache.c).
 *
 * Selective configuration: SYMCC_SYMBOLIC_RANGES="12:" keeps the 12-byte DNS
 * header concrete while symbolizing questions, RR answers/authority/additional
 * sections, compression pointers, CNAME chains, and RDATA [12, EOF).
 */
int main(int argc, char **argv) {
  static struct daemon daemon_storage;
  static char namebuff_storage[MAXDNAME + 64];
  static char workspacename_storage[MAXDNAME + 64];
  static char addrbuff_storage[ADDRSTRLEN + 64];
  static char addrbuff2_storage[ADDRSTRLEN + 64];
  static unsigned char pkt_buf[65536];

  memset(&daemon_storage, 0, sizeof(daemon_storage));
  daemon = &daemon_storage;
  daemon->cachesize = 256;
  daemon->max_ttl = 3600;
  daemon->min_cache_ttl = 0;
  daemon->max_cache_ttl = 3600;
  daemon->neg_ttl = 60;
  daemon->local_ttl = 60;
  daemon->edns_pktsz = 4096;
  daemon->packet_buff_sz = sizeof(pkt_buf);
  daemon->packet = (char *)pkt_buf;
  daemon->namebuff = namebuff_storage;
  daemon->workspacename = workspacename_storage;
  daemon->addrbuff = addrbuff_storage;
  daemon->addrbuff2 = addrbuff2_storage;
  daemon->pipe_to_parent = -1;
  daemon->port = 53;

  cache_init();
  blockdata_init();

  size_t plen = 0;
  if (argc > 1 && argv[1][0] != '\0') {
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
      return 1;
    }
    plen = fread(pkt_buf, 1, sizeof(pkt_buf) - MAXDNAME - RRFIXEDSZ, fp);
    fclose(fp);
  } else {
    size_t max_in = sizeof(pkt_buf) - MAXDNAME - RRFIXEDSZ;
    while (plen < max_in) {
      ssize_t n = read(STDIN_FILENO, pkt_buf + plen, max_in - plen);
      if (n <= 0) {
        break;
      }
      plen += (size_t)n;
    }
  }

  if (plen < sizeof(struct dns_header)) {
    return 0;
  }

  struct dns_header *header = (struct dns_header *)pkt_buf;
  time_t now = 1700000000;
  unsigned short qtype = 0;
  unsigned short qclass = 0;

  if (extract_request(header, plen, daemon->namebuff, &qtype, &qclass) != 0) {
    size_t optlen = 0;
    unsigned char *pheader = NULL;
    int is_sign = 0;
    int is_last = 0;
    unsigned char *opt = find_pseudoheader(header, plen, &optlen, &pheader,
                                           &is_sign, &is_last);
    (void)opt;

    /* Run real dnsmasq response parser + cache insertion + rebind checks */
    (void)extract_addresses(header, plen, daemon->namebuff, now,
                            NULL, NULL, 1, 0, 0);
    (void)check_for_bogus_wildcard(header, plen, daemon->namebuff, now);

    if (pheader != NULL && optlen > 0) {
      (void)resize_packet(header, plen, pheader, optlen);
    }

    /* Exercise cache lookup & reply synthesis on a follow-up query */
    struct in_addr local_addr;
    struct in_addr local_mask;
    local_addr.s_addr = htonl(0x7F000001U);
    local_mask.s_addr = htonl(0xFF000000U);
    header->hb3 &= (unsigned char)~HB3_QR;
    header->ancount = 0;
    header->nscount = 0;
    header->arcount = 0;
    int stale = 0;
    int filtered = 0;
    (void)answer_request(header, (char *)pkt_buf + sizeof(pkt_buf), plen,
                         local_addr, local_mask, now, 0, 0, 0,
                         &stale, &filtered);
  }

  return 0;
}
