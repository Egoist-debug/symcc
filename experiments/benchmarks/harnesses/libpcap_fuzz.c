#define _GNU_SOURCE
#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Standard libpcap offline parser + BPF filter harness reading directly from
 * stdin (or argv[1] file) via pcap_fopen_offline() so SymCC symbolic shadow
 * expressions propagate intact from fread() into libpcap packet buffers with
 * zero temporary-file boundary or race conditions.
 *
 * AFL/CmpLog builds use shared-memory persistent mode (__AFL_LOOP(10000)) with
 * fmemopen() over __AFL_FUZZ_TESTCASE_BUF; SymCC builds keep single-shot stdin.
 *
 * Selective configuration: SYMCC_SYMBOLIC_RANGES="20:24,40:" keeps pcap magic,
 * version, snaplen [0, 20) and first packet record header [24, 40) concrete
 * while symbolizing linktype [20, 24) and packet payload bytes [40, EOF).
 */
#ifdef __AFL_FUZZ_TESTCASE_LEN
__AFL_FUZZ_INIT();
#endif

static void process_pcap_stream(FILE *fp, int should_close) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_fopen_offline(fp, errbuf);
  if (pkts == NULL) {
    if (should_close) {
      fclose(fp);
    }
    return;
  }

  struct bpf_program prog_ip;
  struct bpf_program prog_dns;
  int has_ip = (pcap_compile(pkts, &prog_ip,
                             "ip or ip6 or arp or vlan", 1,
                             PCAP_NETMASK_UNKNOWN) == 0);
  int has_dns = (pcap_compile(pkts, &prog_dns,
                              "(udp and (port 53 or port 5353)) or (tcp and (port 80 or port 443))",
                              1, PCAP_NETMASK_UNKNOWN) == 0);

  struct pcap_pkthdr *header = NULL;
  const u_char *pkt = NULL;
  volatile uint32_t acc = 0;
  int count = 0;

  while (count < 64 && pcap_next_ex(pkts, &header, &pkt) > 0) {
    count++;
    if (has_ip && pcap_offline_filter(&prog_ip, header, pkt) != 0) {
      acc += header->caplen;
    }
    if (has_dns && pcap_offline_filter(&prog_dns, header, pkt) != 0) {
      acc += (header->len ^ 0x5AU);
    }
    /* Deep L2/L3/L4 payload inspection branches over symbolic packet bytes */
    if (header->caplen >= 14 && pkt != NULL) {
      uint16_t ethertype = ((uint16_t)pkt[12] << 8) | pkt[13];
      size_t l3_off = 14;
      if (ethertype == 0x8100U && header->caplen >= 18) {
        ethertype = ((uint16_t)pkt[16] << 8) | pkt[17];
        l3_off = 18;
      }
      if (ethertype == 0x0800U && header->caplen >= l3_off + 20) {
        uint8_t ver_ihl = pkt[l3_off];
        size_t ihl = (size_t)(ver_ihl & 0x0FU) * 4U;
        uint8_t proto = pkt[l3_off + 9];
        if ((ver_ihl >> 4) == 4U && ihl >= 20 && header->caplen >= l3_off + ihl + 8) {
          size_t l4_off = l3_off + ihl;
          uint16_t sport = ((uint16_t)pkt[l4_off] << 8) | pkt[l4_off + 1];
          uint16_t dport = ((uint16_t)pkt[l4_off + 2] << 8) | pkt[l4_off + 3];
          if (proto == 17U && (sport == 53U || dport == 53U)) {
            acc += 17U;
          } else if (proto == 6U && header->caplen >= l4_off + 20) {
            uint8_t tcp_flags = pkt[l4_off + 13];
            if ((tcp_flags & 0x12U) == 0x12U && (dport == 443U || sport == 443U)) {
              acc += 31U;
            }
          }
        }
      } else if (ethertype == 0x86DDU && header->caplen >= l3_off + 40) {
        uint8_t next_hdr = pkt[l3_off + 6];
        if (next_hdr == 58U || next_hdr == 17U) {
          acc += next_hdr;
        }
      }
    }
  }

  if (has_ip) {
    pcap_freecode(&prog_ip);
  }
  if (has_dns) {
    pcap_freecode(&prog_dns);
  }

  struct pcap_stat stats;
  (void)pcap_stats(pkts, &stats);
  pcap_close(pkts);
  (void)acc;
}

int main(int argc, char **argv) {
#ifdef __AFL_FUZZ_TESTCASE_LEN
  if (argc <= 1 || argv[1][0] == '\0') {
    unsigned char *afl_buf;
    __AFL_INIT();
    afl_buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(10000)) {
      int afl_len = __AFL_FUZZ_TESTCASE_LEN;
      if (afl_len > 0) {
        FILE *memfp = fmemopen(afl_buf, (size_t)afl_len, "rb");
        if (memfp != NULL) {
          process_pcap_stream(memfp, 1);
        }
      }
    }
    return 0;
  }
#endif

  FILE *fp = stdin;
  int should_close = 0;
  if (argc > 1 && argv[1][0] != '\0') {
    fp = fopen(argv[1], "rb");
    if (!fp) {
      return 1;
    }
    should_close = 1;
  }
  process_pcap_stream(fp, should_close);
  return 0;
}
