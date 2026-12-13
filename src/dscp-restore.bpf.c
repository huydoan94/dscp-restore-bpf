// SPDX-License-Identifier: GPL-2.0-only
/*
 * dscp-restore: give download packets the DSCP of their connection's upload
 * packets.
 *
 * Both programs attach with tcx to the WAN device, where upload packets are
 * already source-NATed and download packets are not yet de-NATed, so both
 * directions see the same 5-tuple:
 *
 *   upload   -> dscp_learn   (tcx egress)  : remember DSCP per flow
 *   download -> dscp_restore (tcx ingress) : write the remembered DSCP back;
 *                                            0 when nothing is remembered,
 *                                            unless wash_unmatched is off
 *
 * tcx runs before any classic tc filter on the same hook, so SQM's ingress
 * redirect to its IFB sees the restored value. Neither program drops or
 * redirects: both always return TCX_NEXT.
 *
 * The *_l3 variants are for devices without an Ethernet header (PPPoE,
 * WireGuard, tun), where the packet starts at the IP header.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include "bpf_defs.h"
#include "dscp_config.h"

#define IP_FRAG_OFFSET_MASK 0x1fff
/* IPv6 fragment header: offset in the top 13 bits of frag_off. */
#define IP6_FRAG_OFFSET_MASK 0xfff8
/* Ethernet + one VLAN tag + the largest IPv4 header (60 bytes); IPv6 with
 * a fragment header needs 66. */
#define MAX_L4_OFF 78
/* Ethernet + one VLAN tag. */
#define MAX_L3_OFF 18
#define DSCP_SHIFT 2
#define ECN_MASK 0x03
/* IPv6: version (4 bits), traffic class (8), flow label (20); DSCP is the
 * top 6 bits of traffic class, so bits 6-11 of the first 16-bit word. */
#define IP6_DSCP_SHIFT 6
#define IP6_DSCP_MASK (0x3f << IP6_DSCP_SHIFT)

/* Kept the way the upload packet sees the flow. */
struct flow_key {
	__u8 family; /* AF_INET or AF_INET6 */
	__u8 proto; /* IPPROTO_TCP or IPPROTO_UDP */
	__u16 pad;
	__be32 saddr[4]; /* IPv4 in saddr[0], rest zero */
	__be32 daddr[4];
	__be16 sport;
	__be16 dport;
};

/* Not in the uapi headers. */
struct vlan_hdr {
	__be16 tci;
	__be16 encapsulated_proto;
};

struct ip6_frag_hdr {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off; /* offset (13 bits), 2 reserved, more-fragments */
	__be32 identification;
};

#define AF_INET 2
#define AF_INET6 10

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, DSCP_DEFAULT_MAX_FLOWS); /* loader: max_flows */
	__type(key, struct flow_key);
	__type(value, __u8);
} dscp_flows SEC(".maps");

const volatile struct dscp_config config = { .wash_unmatched = 1 };

struct packet {
	struct flow_key key;
	__u32 l3_off; /* offset of the IP header from skb->data */
	__u8 dscp;
	__u8 has_ports; /* TCP or UDP with ports read: key is valid */
	__u8 is_ip6;
};

enum parse_result {
	PARSE_NOT_IP, /* not IPv4/IPv6 or truncated: leave alone */
	PARSE_IP, /* IP packet; pkt->has_ports says whether key is valid */
};

/*
 * With reverse set (download packets) the key is written the other way
 * round, as the upload packets of the flow see it, so it can be looked up
 * as it is.
 */
static __always_inline enum parse_result
parse(struct __sk_buff *skb, int has_eth, int reverse, struct packet *pkt)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u16 l3_proto;
	__u32 off = 0;
	__u8 l4_proto;
	__u32 l4_off;

	if (has_eth) {
		struct ethhdr *eth = data;

		if ((void *)(eth + 1) > data_end)
			return PARSE_NOT_IP;
		l3_proto = eth->h_proto;
		off = sizeof(*eth);
		/* One 802.1Q / 802.1ad tag, when the device carries it inline. */
		if (l3_proto == bpf_htons(ETH_P_8021Q) ||
		    l3_proto == bpf_htons(ETH_P_8021AD)) {
			struct vlan_hdr *vh = data + off;

			if ((void *)(vh + 1) > data_end)
				return PARSE_NOT_IP;
			l3_proto = vh->encapsulated_proto;
			off += sizeof(*vh);
		}
	} else {
		l3_proto = skb->protocol;
	}

	pkt->l3_off = off;
	pkt->has_ports = 0;

	if (l3_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + off;
		__u32 ihl_len;

		if ((void *)(iph + 1) > data_end)
			return PARSE_NOT_IP;
		pkt->is_ip6 = 0;
		pkt->dscp = iph->tos >> DSCP_SHIFT;
		ihl_len = iph->ihl * 4;
		if (ihl_len < sizeof(*iph))
			return PARSE_IP;
		/* Non-first fragments carry no ports. */
		if (iph->frag_off & bpf_htons(IP_FRAG_OFFSET_MASK))
			return PARSE_IP;
		l4_proto = iph->protocol;
		pkt->key.family = AF_INET;
		pkt->key.saddr[0] = reverse ? iph->daddr : iph->saddr;
		pkt->key.daddr[0] = reverse ? iph->saddr : iph->daddr;
		l4_off = off + ihl_len;
	} else if (l3_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6h = data + off;
		__u16 word0;

		if ((void *)(ip6h + 1) > data_end)
			return PARSE_NOT_IP;
		pkt->is_ip6 = 1;
		word0 = bpf_ntohs(*(__be16 *)ip6h);
		pkt->dscp = (word0 & IP6_DSCP_MASK) >> IP6_DSCP_SHIFT;
		l4_proto = ip6h->nexthdr;
		pkt->key.family = AF_INET6;
		__builtin_memcpy(pkt->key.saddr, reverse ? &ip6h->daddr : &ip6h->saddr, 16);
		__builtin_memcpy(pkt->key.daddr, reverse ? &ip6h->saddr : &ip6h->daddr, 16);
		l4_off = off + sizeof(*ip6h);
		/* A fragment header right after the fixed header: the first
		 * fragment carries the ports, later ones do not. Any other
		 * extension header counts as no match. */
		if (l4_proto == IPPROTO_FRAGMENT) {
			struct ip6_frag_hdr *fh = data + l4_off;

			if ((void *)(fh + 1) > data_end)
				return PARSE_IP;
			if (fh->frag_off & bpf_htons(IP6_FRAG_OFFSET_MASK))
				return PARSE_IP;
			l4_proto = fh->nexthdr;
			l4_off += sizeof(*fh);
		}
	} else {
		return PARSE_NOT_IP;
	}

	if (l4_proto != IPPROTO_TCP && l4_proto != IPPROTO_UDP)
		return PARSE_IP;

	/* TCP and UDP both start with source and destination port. */
	if (l4_off > MAX_L4_OFF)
		return PARSE_IP; /* keeps the offset bounded for the verifier */
	__be16 *ports = data + l4_off;

	if ((void *)(ports + 2) > data_end)
		return PARSE_IP;
	pkt->key.proto = l4_proto;
	pkt->key.sport = ports[reverse];
	pkt->key.dport = ports[!reverse];
	pkt->has_ports = 1;
	return PARSE_IP;
}

/*
 * Set the packet's DSCP to @dscp, keeping ECN. Only called when it differs.
 * Rewrites through helpers, not direct packet stores: a direct store makes
 * the verifier add a prologue that un-clones every packet the program sees
 * and drops it (TC_ACT_SHOT) when that fails. The helpers un-clone only
 * when they write, and fail without dropping.
 */
static __always_inline void set_dscp(struct __sk_buff *skb,
				     const struct packet *pkt, __u8 dscp)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 l3_off = pkt->l3_off;

	/* Bounded for the verifier, which may not track it through the stack. */
	if (l3_off > MAX_L3_OFF)
		return;
	if (pkt->is_ip6) {
		__be16 *word0 = data + l3_off;
		__be16 new_word;
		__u16 v;

		if ((void *)(word0 + 1) > data_end)
			return;
		v = bpf_ntohs(*word0);
		v = (v & ~IP6_DSCP_MASK) | ((__u16)dscp << IP6_DSCP_SHIFT);
		new_word = bpf_htons(v);
		/* No header checksum here: skb->csum (CHECKSUM_COMPLETE) is
		 * updated instead, or the stack reports a checksum fault. */
		bpf_skb_store_bytes(skb, l3_off, &new_word, sizeof(new_word),
				    BPF_F_RECOMPUTE_CSUM);
	} else {
		struct iphdr *iph = data + l3_off;
		__be16 old_word, new_word;
		__u8 tos;

		if ((void *)(iph + 1) > data_end)
			return;
		tos = (dscp << DSCP_SHIFT) | (iph->tos & ECN_MASK);
		/* The header checksum covers TOS as part of the first 16-bit
		 * word (version/IHL, TOS). Changing both keeps the header's sum,
		 * so skb->csum stays right. */
		old_word = *(__be16 *)iph;
		new_word = (old_word & ~bpf_htons(0xff)) | bpf_htons(tos);
		if (bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tos), &tos,
					sizeof(tos), 0) != 0)
			return;
		bpf_l3_csum_replace(skb,
				    l3_off + offsetof(struct iphdr, check),
				    old_word, new_word, sizeof(new_word));
	}
}

static __always_inline int learn(struct __sk_buff *skb, int has_eth)
{
	struct packet pkt = {};
	__u8 *stored;

	if (parse(skb, has_eth, 0, &pkt) != PARSE_IP || !pkt.has_ports)
		return TCX_NEXT;

	stored = bpf_map_lookup_elem(&dscp_flows, &pkt.key);
	if (stored) {
		if (*stored != pkt.dscp)
			*stored = pkt.dscp;
	} else if (pkt.dscp) {
		/* Only marked flows are inserted. */
		bpf_map_update_elem(&dscp_flows, &pkt.key, &pkt.dscp, BPF_ANY);
	}
	return TCX_NEXT;
}

static __always_inline int restore(struct __sk_buff *skb, int has_eth)
{
	struct packet pkt = {};
	__u8 target = 0;
	__u8 *stored;

	/* The key comes out as the upload direction of this flow. */
	if (parse(skb, has_eth, 1, &pkt) != PARSE_IP)
		return TCX_NEXT;

	if (pkt.has_ports) {
		stored = bpf_map_lookup_elem(&dscp_flows, &pkt.key);
		if (stored)
			target = *stored;
		else if (!config.wash_unmatched)
			return TCX_NEXT;
	} else if (!config.wash_unmatched) {
		return TCX_NEXT;
	}

	if (pkt.dscp != target)
		set_dscp(skb, &pkt, target);
	return TCX_NEXT;
}

SEC("tcx/egress")
int dscp_learn(struct __sk_buff *skb)
{
	return learn(skb, 1);
}

SEC("tcx/ingress")
int dscp_restore(struct __sk_buff *skb)
{
	return restore(skb, 1);
}

SEC("tcx/egress")
int dscp_learn_l3(struct __sk_buff *skb)
{
	return learn(skb, 0);
}

SEC("tcx/ingress")
int dscp_restore_l3(struct __sk_buff *skb)
{
	return restore(skb, 0);
}

char _license[] SEC("license") = "GPL";
