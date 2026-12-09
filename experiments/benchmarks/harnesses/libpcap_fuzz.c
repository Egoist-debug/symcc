#include <pcap/pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Standard libpcap offline parser + BPF filter harness reading directly from
 * stdin (or argv[1] file) via pcap_fopen_offline() so SymCC symbolic shadow
 * expressions propagate intact from fread() into libpcap packet buffers with
 * zero temporary-file boundary or race conditions.
 *
 * Selective configuration: SYMCC_SYMBOLIC_RANGES="40:" skips the 24-byte PCAP
 * global header + 16-byte first packet record header [0, 40) while symbolizing
 * packet payload bytes [40, EOF).
 */
int main(int argc, char **argv) {
  char errbuf[PCAP_ERRBUF_SIZE];
  FILE *fp = stdin;
  int should_close = 0;

  if (argc > 1 && argv[1][0] != '\0') {
    fp = fopen(argv[1], "rb");
    if (!fp) {
      return 1;
    }
    should_close = 1;
  }

  pcap_t *pkts = pcap_fopen_offline(fp, errbuf);
  if (pkts == NULL) {
    if (should_close) {
      fclose(fp);
    }
    return 0;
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
  return 0;
}
