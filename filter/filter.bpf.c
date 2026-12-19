// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// A #define in the kernel's headers, so it's not part of vmlinux.h (BTF only has types).
#define ETH_P_IP 0x0800
#define DNS_PORT 53
#define DNS_FLAG_QR 0x8000
// The longest a DNS name can be in wire format.
#define MAX_NAME_LEN 256
// The size of the ring buffer (64 KiB)
#define RING_BUFFER_SIZE (1 << 16)
// How many names the denylist can hold
#define MAX_BLOCKED_NAMES 1024

// Dual-licensed: the kernel treats "Dual MIT/GPL" as GPL, so GPL-only helpers stay available.
char __license[] SEC("license") = "Dual MIT/GPL";

struct
{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RING_BUFFER_SIZE);
} events SEC(".maps");

// The denylist: the Go app writes the names, in the same wire format and zero padding as read_name.
struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_BLOCKED_NAMES);
  __type(key, __u8[MAX_NAME_LEN]);
  __type(value, __u8); // Unused, we only check if the name is there
} blocked SEC(".maps");

struct event
{
  __u16 qname_len;          // The dns query name length
  __u8 qname[MAX_NAME_LEN]; // The dns query name
};

// Keeps struct event in the BTF, so bpf2go -type event can generate its Go type.
const struct event *unused_event __attribute__((unused));

struct dns_header
{
  __be16 id;
  __be16 flags;
  __be16 qdcount;
  __be16 ancount;
  __be16 nscount;
  __be16 arcount;
};

// The headers of a DNS query, so the answer can rewrite each of them.
struct dns_packet
{
  struct ethhdr *eth;
  struct iphdr *ip;
  struct udphdr *udp;
  struct dns_header *dns;
};

#define DNS_FLAG_AD 0x0020
#define DNS_FLAG_RA 0x0080
#define DNS_RCODE_NXDOMAIN 3
#define ETH_ALEN 6

static __always_inline void swap_macs(unsigned char *src, unsigned char *dest)
{
  unsigned char tmp_src[ETH_ALEN];
  __builtin_memcpy(tmp_src, src, ETH_ALEN);
  __builtin_memcpy(src, dest, ETH_ALEN);
  __builtin_memcpy(dest, tmp_src, ETH_ALEN);
}

// Turns the query in pkt into a "no such domain" answer from the DNS server, in place.
static __always_inline void answer_nxdomain(struct dns_packet *pkt)
{
  // 1. Ethernet: swap the MAC addresses
  swap_macs(pkt->eth->h_source, pkt->eth->h_dest);
  // 2. IPv4: swap the IP addresses
  __be32 tmp_saddr = pkt->ip->saddr;
  pkt->ip->saddr = pkt->ip->daddr;
  pkt->ip->daddr = tmp_saddr;
  // 3. UDP: swap the ports, clear the checksum
  pkt->udp->check = 0;
  __be16 tmp_udp_src = pkt->udp->source;
  pkt->udp->source = pkt->udp->dest;
  pkt->udp->dest = tmp_udp_src;
  // 4. DNS: turn the flags into a "no such domain" response
  // Bit numbers as in RFC 1035, counting from the left (QR is bit 0).
  pkt->dns->flags |= bpf_htons(DNS_FLAG_QR);        // Set the 0th bit to mark this packet as a response. Without it, the packet looks like another query and is ignored.
  pkt->dns->flags |= bpf_htons(DNS_FLAG_RA);        // Set the 8th bit "recursion available". A real resolver's answers always set it, and without it a client may treat the server as broken.
  pkt->dns->flags |= bpf_htons(DNS_RCODE_NXDOMAIN); // Set the 12-15 bits so the answer is NXDOMAIN ("no such domain").
  pkt->dns->flags &= ~bpf_htons(DNS_FLAG_AD);       // Remove the false "Authentic Data" flag (DNSSEC-validated by resolver)
}

// Fills pkt with the headers and returns 0 if the packet is a DNS query over IPv4 and UDP, or -1 otherwise.
static __always_inline int find_dns_query(void *data, void *data_end, struct dns_packet *pkt)
{
  struct ethhdr *eth = data;
  // Check that there's data
  if ((void *)(eth + 1) > data_end)
  {
    return -1;
  }
  // Check that the protocol is IP (UDP is over IP)
  if (eth->h_proto != bpf_htons(ETH_P_IP))
  {
    return -1;
  }

  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end)
  {
    return -1;
  }
  if (ip->protocol != IPPROTO_UDP)
  {
    return -1;
  }

  // The IPv4 header can carry options, so its real length is ihl 32-bit words.
  struct udphdr *udp = (void *)ip + ip->ihl * 4;
  if ((void *)(udp + 1) > data_end)
  {
    return -1;
  }
  if (udp->dest != bpf_htons(DNS_PORT))
  {
    return -1;
  }

  struct dns_header *dns = (void *)(udp + 1);
  if ((void *)(dns + 1) > data_end)
  {
    return -1;
  }
  // QR is 0 in a query and 1 in a response
  if (dns->flags & bpf_htons(DNS_FLAG_QR))
  {
    return -1;
  }

  pkt->eth = eth;
  pkt->ip = ip;
  pkt->udp = udp;
  pkt->dns = dns;

  return 0;
}

// Copies the query name in wire format (07 b l o c k e d 03 c o m 00) into name, lowercased.
// Returns the length of the name, or -1 if the name doesn't end inside the packet or is too long.
static __always_inline int read_name(void *cursor, void *data_end, __u8 *name)
{
  for (int i = 0; i < MAX_NAME_LEN; i++)
  {
    __u8 *c = cursor + i;
    if ((void *)(c + 1) > data_end)
    {
      return -1;
    }

    // Length bytes are at most 63, below 'A', so only letters change.
    __u8 b = *c;
    if (b >= 'A' && b <= 'Z')
    {
      b += 'a' - 'A';
    }
    name[i] = b;

    if (b == 0)
    {
      return i + 1; // Return the length
    }
  }

  return -1;
}

SEC("tcx/egress")
int dns_filter(struct __sk_buff *skb)
{
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct dns_packet pkt;
  if (find_dns_query(data, data_end, &pkt) < 0)
  {
    return TCX_NEXT;
  }

  struct dns_header *dns = pkt.dns;
  if (dns->qdcount != bpf_htons(1))
  {
    return TCX_NEXT;
  }

  __u8 name[MAX_NAME_LEN] = {};
  int qname_len = read_name(dns + 1, data_end, name);
  if (qname_len <= 0)
  {
    return TCX_NEXT;
  }

  if (!bpf_map_lookup_elem(&blocked, name))
  {
    return TCX_NEXT;
  }

  answer_nxdomain(&pkt);

  // Reserve space directly in the ring buffer
  struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (e)
  {
    // Copy the dns query name
    e->qname_len = qname_len;
    __builtin_memcpy(e->qname, name, sizeof(name));
    bpf_ringbuf_submit(e, 0); // Commit the record so user space can read it
  }

  return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}
