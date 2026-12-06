//go:build ignore

// The SGW-U kernel dataplane intentionally uses a small self-contained UAPI
// surface. Normal builds embed the generated objects and do not need clang or
// kernel headers on the gateway host.
//
// One object carries two attachment points that share every forwarding
// decision: TCX ingress programs (fast_path.mode: tcx) and XDP programs
// (fast_path.mode: xdp). In XDP mode the TCX programs stay attached behind
// the XDP ones: XDP redirects what it fully owns through the egress_ports
// devmap and passes everything else up (XDP_PASS), where the TCX program
// forwards what it owns and leaves the rest to the portable SGW-U.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct bpf_flow_keys;
struct bpf_sock;
struct bpf_spin_lock { __u32 val; };

#define __bpf_md_ptr(type, name) union { type name; __u64 :64; } __attribute__((aligned(8)))

/* UAPI context layout (include/uapi/linux/bpf.h) up to gso_size. */
struct __sk_buff {
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
	__u32 vlan_present;
	__u32 vlan_tci;
	__u32 vlan_proto;
	__u32 priority;
	__u32 ingress_ifindex;
	__u32 ifindex;
	__u32 tc_index;
	__u32 cb[5];
	__u32 hash;
	__u32 tc_classid;
	__u32 data;
	__u32 data_end;
	__u32 napi_id;
	__u32 family;
	__u32 remote_ip4;
	__u32 local_ip4;
	__u32 remote_ip6[4];
	__u32 local_ip6[4];
	__u32 remote_port;
	__u32 local_port;
	__u32 data_meta;
	__bpf_md_ptr(struct bpf_flow_keys *, flow_keys);
	__u64 tstamp;
	__u32 wire_len;
	__u32 gso_segs;
	__bpf_md_ptr(struct bpf_sock *, sk);
	__u32 gso_size;
};

/* UAPI struct bpf_fib_lookup (64 bytes). */
struct bpf_fib_lookup {
	__u8 family;
	__u8 l4_protocol;
	__u16 sport;
	__u16 dport;
	__u16 tot_len; /* input; mtu_result on output */
	__u32 ifindex;
	__u32 tos;
	__u32 src[4];
	__u32 dst[4];
	__u32 vlan;
	__u8 smac[6];
	__u8 dmac[6];
};

/* UAPI struct xdp_md (include/uapi/linux/bpf.h). */
struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define __always_inline inline __attribute__((always_inline))

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_DEVMAP_HASH 25

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

#define XDP_DROP 1
#define XDP_PASS 2

/* The attachment point a shared function is inlined into. Every caller
 * passes a constant, so each program keeps only its own helpers. */
#define HOOK_TCX 0
#define HOOK_XDP 1

#define ETH_P_IP 0x0800
#define IPPROTO_UDP 17
#define GTPU_PORT 2152
#define GTPU_FLAGS_PLAIN 0x30
#define GTPU_MESSAGE_GPDU 255

#define BPF_F_INVALIDATE_HASH (1ULL << 1)
#define BPF_F_PSEUDO_HDR (1ULL << 4)
#define BPF_F_MARK_MANGLED_0 (1ULL << 5)

#define SIDE_ACCESS 0
#define SIDE_CORE 1
#define SIDE_FLAG_TEST_MODE 1
/* Resolve the egress device and both MACs per packet with the kernel FIB
 * instead of configured neighbours (route_lookup). */
#define SIDE_FLAG_ROUTE_LOOKUP 2
#define AF_INET 2
#define BPF_FIB_LKUP_RET_SUCCESS 0
#define MAX_URRS_PER_RULE 4
/* The rule only admits uplink from the eNB that owns the bearer (the
 * portable path's require_bearer_access_peer). */
#define RULE_FLAG_BIND_ACCESS_PEER 1
#define MAX_QERS_PER_RULE 2
#define NANOSECONDS_PER_SECOND 1000000000ULL

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(value) __builtin_bswap16(value)
#define bpf_ntohs(value) __builtin_bswap16(value)
#define bpf_htonl(value) __builtin_bswap32(value)
#define bpf_ntohl(value) __builtin_bswap32(value)
#else
#define bpf_htons(value) (value)
#define bpf_ntohs(value) (value)
#define bpf_htonl(value) (value)
#define bpf_ntohl(value) (value)
#endif

static void *(*bpf_map_lookup_elem)(const void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset,
	const void *from, __u32 length, __u64 flags) = (void *)9;
static long (*bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset,
	__u64 from, __u64 to, __u64 size) = (void *)10;
static long (*bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 offset,
	__u64 from, __u64 to, __u64 flags) = (void *)11;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)23;
static long (*bpf_skb_load_bytes)(const struct __sk_buff *skb, __u32 offset,
	void *to, __u32 length) = (void *)26;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params,
	int plen, __u32 flags) = (void *)69;
static long (*bpf_redirect_map)(void *map, __u64 key, __u64 flags) = (void *)51;
static long (*bpf_xdp_load_bytes)(struct xdp_md *ctx, __u32 offset, void *buf,
	__u32 length) = (void *)189;
static long (*bpf_xdp_store_bytes)(struct xdp_md *ctx, __u32 offset, void *buf,
	__u32 length) = (void *)190;
static long (*bpf_spin_lock)(struct bpf_spin_lock *lock) = (void *)93;
static long (*bpf_spin_unlock)(struct bpf_spin_lock *lock) = (void *)94;

struct ethernet_header {
	__u8 destination[6];
	__u8 source[6];
	__u16 protocol;
} __attribute__((packed));

struct ipv4_header {
	__u8 version_ihl;
	__u8 tos;
	__u16 total_length;
	__u16 identification;
	__u16 fragment_offset;
	__u8 ttl;
	__u8 protocol;
	__u16 checksum;
	__u32 source;
	__u32 destination;
} __attribute__((packed));

struct udp_header {
	__u16 source;
	__u16 destination;
	__u16 length;
	__u16 checksum;
} __attribute__((packed));

struct gtpu_header {
	__u8 flags;
	__u8 message_type;
	__u16 length;
	__u32 teid;
} __attribute__((packed));

struct side_configuration {
	__u32 local_ip;
	__u32 flags;
};

struct peer_key {
	__u32 source;
	__u32 ip;
};

struct tunnel_key {
	__u32 source;
	__u32 teid;
};

struct rule_key {
	__u64 up_seid;
	__u64 revision;
	__u32 source;
	__u32 teid;
};

struct rule_value {
	__u32 egress_ifindex;
	__u32 source_ip;
	__u32 destination_ip;
	__u32 teid;
	__u8 source_mac[6];
	__u8 destination_mac[6];
	__u32 urr_count;
	__u32 urr_ids[MAX_URRS_PER_RULE];
	__u32 transport_mark; /* zero disables marking; 1..64 encodes DSCP + 1 */
	__u32 access_peer;    /* network-order eNB address bound to this bearer */
	__u32 flags;          /* RULE_FLAG_* */
	/* Up to two QERs with a maximum bit rate in this rule's direction
	 * (TS 29.244 clause 5.4.4); qer_ids[i] == 0 marks an unused slot. */
	__u32 qer_ids[MAX_QERS_PER_RULE];
	__u64 rates[MAX_QERS_PER_RULE];      /* bits per second */
	__u64 burst_bits[MAX_QERS_PER_RULE]; /* rate x qer_burst_duration */
	__u64 burst_ns;                      /* qer_burst_duration */
};

struct usage_key {
	__u64 up_seid;
	__u32 urr_id;
	__u32 reserved;
};

/* A QER token bucket, keyed like the portable SGW-U's (UP-SEID, QER ID,
 * side), so it survives new revisions of the session. */
struct meter_key {
	__u64 up_seid;
	__u32 qer_id;
	__u32 source;
};

struct meter_value {
	struct bpf_spin_lock lock;
	__u32 reserved;
	__u64 rate;
	__u64 capacity;
	__u64 tokens;
	__u64 last_ns;
};

struct usage_value {
	__u64 uplink_packets;
	__u64 downlink_packets;
	__u64 uplink_bytes;
	__u64 downlink_bytes;
};

enum counter_index {
	COUNTER_ACCESS_PACKETS,
	COUNTER_CORE_PACKETS,
	COUNTER_FORWARDED_PACKETS,
	COUNTER_FORWARDED_BYTES,
	COUNTER_UPLINK_BYTES,
	COUNTER_DOWNLINK_BYTES,
	COUNTER_UNAUTHORIZED,
	COUNTER_REWRITE_ERRORS,
	COUNTER_FALLBACK_PACKETS,
	COUNTER_ROUTE_MISSES,
	/* XDP owned the packet but its egress device cannot transmit XDP
	 * frames (not in egress_ports), so it went on to the TCX program. */
	COUNTER_XDP_EGRESS_PASSES,
	/* Packets a QER's maximum bit rate refused (dropped). */
	COUNTER_RATE_DROPS,
	/* A rule named a QER bucket userspace had not staged; must stay 0. */
	COUNTER_MISSING_METERS,
	COUNTER_MAX,
};

enum latency_bucket_index {
	LATENCY_LE_1_US,
	LATENCY_LE_2_US,
	LATENCY_LE_5_US,
	LATENCY_LE_10_US,
	LATENCY_LE_20_US,
	LATENCY_LE_50_US,
	LATENCY_LE_100_US,
	LATENCY_LE_250_US,
	LATENCY_LE_500_US,
	LATENCY_LE_1_MS,
	LATENCY_LE_2_MS,
	LATENCY_LE_5_MS,
	LATENCY_OVER_5_MS,
	LATENCY_BUCKET_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct side_configuration);
} side_configurations SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct peer_key);
	__type(value, __u8);
} allowed_peers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct tunnel_key);
	__type(value, __u64);
} tunnel_sessions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, __u64);
} active_revisions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2);
	__type(key, struct rule_key);
	__type(value, struct rule_value);
} packet_rules SEC(".maps");

// Usage entries are created by userspace before the corresponding revision is
// activated. A normal hash map keeps memory proportional to active URRs rather
// than active URRs multiplied by the host CPU count; atomic additions preserve
// correctness when RSS sends one bearer through several CPUs.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct usage_key);
	__type(value, struct usage_value);
} usage_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, LATENCY_BUCKET_MAX);
	__type(key, __u32);
	__type(value, __u64);
} latency_buckets SEC(".maps");

/* XDP redirect targets, keyed and valued by ifindex. Userspace inserts only
 * devices that can transmit XDP frames: a native redirect to any other
 * device would be dropped after the program returns. */
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} egress_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct meter_key);
	__type(value, struct meter_value);
} rate_states SEC(".maps");

static __always_inline void add_counter(__u32 index, __u64 value)
{
	__u64 *counter = bpf_map_lookup_elem(&counters, &index);
	if (counter)
		*counter += value;
}

static __always_inline int pass_verdict(int hook)
{
	return hook == HOOK_XDP ? XDP_PASS : TC_ACT_OK;
}

static __always_inline int drop_verdict(int hook)
{
	return hook == HOOK_XDP ? XDP_DROP : TC_ACT_SHOT;
}

/* A packet the fast path does not own continues unchanged. The XDP stage
 * leaves the accounting to the TCX stage behind it, which sees the same
 * packet next, so each fallback is counted once. */
static __always_inline int fallback(int hook)
{
	if (hook == HOOK_TCX)
		add_counter(COUNTER_FALLBACK_PACKETS, 1);
	return pass_verdict(hook);
}

static __always_inline long load_bytes(void *ctx, int hook, __u32 offset,
	void *to, __u32 length)
{
	if (hook == HOOK_XDP)
		return bpf_xdp_load_bytes(ctx, offset, to, length);
	return bpf_skb_load_bytes(ctx, offset, to, length);
}

static __always_inline void count_consumed(__u32 source)
{
	if (source == SIDE_ACCESS)
		add_counter(COUNTER_ACCESS_PACKETS, 1);
	else
		add_counter(COUNTER_CORE_PACKETS, 1);
}

static __always_inline __u64 sampled_start_time(void)
{
	__u32 index = COUNTER_FORWARDED_PACKETS;
	__u64 *counter = bpf_map_lookup_elem(&counters, &index);
	if (counter && ((*counter & 1023) == 0))
		return bpf_ktime_get_ns();
	return 0;
}

static __always_inline void record_latency(__u64 started)
{
	__u64 elapsed;
	__u32 bucket;
	__u64 *value;
	if (started == 0)
		return;
	elapsed = bpf_ktime_get_ns() - started;
	if (elapsed <= 1000)
		bucket = LATENCY_LE_1_US;
	else if (elapsed <= 2000)
		bucket = LATENCY_LE_2_US;
	else if (elapsed <= 5000)
		bucket = LATENCY_LE_5_US;
	else if (elapsed <= 10000)
		bucket = LATENCY_LE_10_US;
	else if (elapsed <= 20000)
		bucket = LATENCY_LE_20_US;
	else if (elapsed <= 50000)
		bucket = LATENCY_LE_50_US;
	else if (elapsed <= 100000)
		bucket = LATENCY_LE_100_US;
	else if (elapsed <= 250000)
		bucket = LATENCY_LE_250_US;
	else if (elapsed <= 500000)
		bucket = LATENCY_LE_500_US;
	else if (elapsed <= 1000000)
		bucket = LATENCY_LE_1_MS;
	else if (elapsed <= 2000000)
		bucket = LATENCY_LE_2_MS;
	else if (elapsed <= 5000000)
		bucket = LATENCY_LE_5_MS;
	else
		bucket = LATENCY_OVER_5_MS;
	value = bpf_map_lookup_elem(&latency_buckets, &bucket);
	if (value)
		*value += 1;
}

static __always_inline void record_usage(const struct rule_key *rule_key,
	const struct rule_value *rule, __u32 source, __u64 bytes)
{
	struct usage_key key = {};
	struct usage_value *value;
	__u32 index;

	key.up_seid = rule_key->up_seid;
#pragma unroll
	for (index = 0; index < MAX_URRS_PER_RULE; index++) {
		if (index >= rule->urr_count)
			break;
		key.urr_id = rule->urr_ids[index];
		value = bpf_map_lookup_elem(&usage_counters, &key);
		// Session activation is ordered after usage-map population. A miss
		// therefore indicates an externally corrupted map; forwarding remains
		// available while userspace surfaces a synchronization failure.
		if (!value)
			continue;
		if (source == SIDE_ACCESS) {
			__sync_fetch_and_add(&value->uplink_packets, 1);
			__sync_fetch_and_add(&value->uplink_bytes, bytes);
		} else {
			__sync_fetch_and_add(&value->downlink_packets, 1);
			__sync_fetch_and_add(&value->downlink_bytes, bytes);
		}
	}
}

static __always_inline int rewrite_and_redirect(struct __sk_buff *skb,
	const struct ipv4_header *ip, const struct udp_header *udp,
	const struct gtpu_header *gtp, const struct rule_value *rule,
	const struct rule_key *rule_key, const struct side_configuration *side,
	__u32 source, __u32 egress_ifindex, const __u8 *source_mac,
	const __u8 *destination_mac)
{
	const __u32 ip_checksum_offset = 14 + 10;
	const __u32 ip_source_offset = 14 + 12;
	const __u32 ip_destination_offset = 14 + 16;
	const __u32 udp_source_offset = 14 + 20;
	const __u32 udp_checksum_offset = 14 + 20 + 6;
	const __u32 gtpu_teid_offset = 14 + 20 + 8 + 4;
	const __u16 gtpu_port = bpf_htons(GTPU_PORT);
	const __u32 new_teid = bpf_htonl(rule->teid);
	const __u64 started = sampled_start_time();

	if (bpf_l3_csum_replace(skb, ip_checksum_offset, ip->source,
			rule->source_ip, 4) < 0 ||
		bpf_l3_csum_replace(skb, ip_checksum_offset, ip->destination,
			rule->destination_ip, 4) < 0)
		goto rewrite_error;

	/* Replace only the six DSCP bits in the outer IPv4 header. The first
	 * header word changes by the difference of its low (TOS) octets. */
	if (rule->transport_mark != 0) {
		const __u8 tos = ((__u8)(rule->transport_mark - 1) << 2) | (ip->tos & 3);
		if (tos != ip->tos &&
			(bpf_l3_csum_replace(skb, ip_checksum_offset, bpf_htons((__u16)ip->tos),
				bpf_htons((__u16)tos), 2) < 0 ||
			 bpf_skb_store_bytes(skb, 14 + 1, &tos, 1, 0) < 0))
			goto rewrite_error;
	}

	if (udp->checksum != 0) {
		const __u64 pseudo_flags = 4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0;
		if (bpf_l4_csum_replace(skb, udp_checksum_offset, ip->source,
				rule->source_ip, pseudo_flags) < 0 ||
			bpf_l4_csum_replace(skb, udp_checksum_offset, ip->destination,
				rule->destination_ip, pseudo_flags) < 0 ||
			bpf_l4_csum_replace(skb, udp_checksum_offset, udp->source,
				gtpu_port, 2 | BPF_F_MARK_MANGLED_0) < 0 ||
			bpf_l4_csum_replace(skb, udp_checksum_offset, gtp->teid,
				new_teid, 4 | BPF_F_MARK_MANGLED_0) < 0)
			goto rewrite_error;
	}

	if (bpf_skb_store_bytes(skb, 0, destination_mac, 6, 0) < 0 ||
		bpf_skb_store_bytes(skb, 6, source_mac, 6, 0) < 0 ||
		bpf_skb_store_bytes(skb, ip_source_offset, &rule->source_ip, 4, 0) < 0 ||
		bpf_skb_store_bytes(skb, ip_destination_offset, &rule->destination_ip, 4, 0) < 0 ||
		bpf_skb_store_bytes(skb, udp_source_offset, &gtpu_port, 2, 0) < 0 ||
		bpf_skb_store_bytes(skb, gtpu_teid_offset, &new_teid, 4,
			BPF_F_INVALIDATE_HASH) < 0)
		goto rewrite_error;

	count_consumed(source);
	record_latency(started);
	add_counter(COUNTER_FORWARDED_PACKETS, 1);
	add_counter(COUNTER_FORWARDED_BYTES, bpf_ntohs(gtp->length));
	record_usage(rule_key, rule, source, bpf_ntohs(gtp->length));
	if (source == SIDE_ACCESS)
		add_counter(COUNTER_UPLINK_BYTES, bpf_ntohs(gtp->length));
	else
		add_counter(COUNTER_DOWNLINK_BYTES, bpf_ntohs(gtp->length));
	if (side->flags & SIDE_FLAG_TEST_MODE)
		return TC_ACT_OK;
	return bpf_redirect(egress_ifindex, 0);

rewrite_error:
	count_consumed(source);
	add_counter(COUNTER_REWRITE_ERRORS, 1);
	return TC_ACT_SHOT;
}

/* RFC 1624 eqn. 3 incremental checksum update, HC' = ~(~HC + ~m + m'), on
 * values kept in network byte order (the one's-complement sum does not
 * depend on the byte order it is computed in). */
static __always_inline __u16 csum_fold32(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)sum;
}

static __always_inline __u16 csum_replace2(__u16 check, __u16 from, __u16 to)
{
	return ~csum_fold32((__u32)(__u16)~check + (__u16)~from + to);
}

static __always_inline __u16 csum_replace4(__u16 check, __u32 from, __u32 to)
{
	return ~csum_fold32((__u32)(__u16)~check + (__u16)~(from & 0xffff) +
		(__u16)~(from >> 16) + (to & 0xffff) + (to >> 16));
}

struct gtpu_outer {
	struct ethernet_header ethernet;
	struct ipv4_header ip;
	struct udp_header udp;
	struct gtpu_header gtp;
} __attribute__((packed));

/* The XDP twin of rewrite_and_redirect: the same header rewrite with the
 * same incremental checksum updates (a damaged checksum stays damaged), then
 * a redirect through egress_ports, which the caller has checked. */
static __always_inline int rewrite_and_redirect_xdp(struct xdp_md *ctx,
	const struct ipv4_header *ip, const struct udp_header *udp,
	const struct gtpu_header *gtp, const struct rule_value *rule,
	const struct rule_key *rule_key, __u32 source, __u32 egress_ifindex,
	const __u8 *source_mac, const __u8 *destination_mac)
{
	const __u16 gtpu_port = bpf_htons(GTPU_PORT);
	const __u32 new_teid = bpf_htonl(rule->teid);
	const __u64 started = sampled_start_time();
	struct gtpu_outer outer;

	__builtin_memcpy(outer.ethernet.destination, destination_mac, 6);
	__builtin_memcpy(outer.ethernet.source, source_mac, 6);
	outer.ethernet.protocol = bpf_htons(ETH_P_IP);
	outer.ip = *ip;
	outer.udp = *udp;
	outer.gtp = *gtp;
	outer.ip.checksum = csum_replace4(outer.ip.checksum, ip->source, rule->source_ip);
	outer.ip.checksum = csum_replace4(outer.ip.checksum, ip->destination, rule->destination_ip);
	outer.ip.source = rule->source_ip;
	outer.ip.destination = rule->destination_ip;
	if (rule->transport_mark != 0) {
		const __u8 tos = ((__u8)(rule->transport_mark - 1) << 2) | (ip->tos & 3);
		outer.ip.checksum = csum_replace2(outer.ip.checksum,
			bpf_htons((__u16)ip->tos), bpf_htons((__u16)tos));
		outer.ip.tos = tos;
	}
	/* RFC 768: zero means no checksum and stays zero; a computed zero is
	 * sent as all ones (BPF_F_MARK_MANGLED_0 on the TCX path). */
	if (udp->checksum != 0) {
		__u16 check = csum_replace4(udp->checksum, ip->source, rule->source_ip);
		check = csum_replace4(check, ip->destination, rule->destination_ip);
		check = csum_replace2(check, udp->source, gtpu_port);
		check = csum_replace4(check, gtp->teid, new_teid);
		outer.udp.checksum = check ? check : 0xffff;
	}
	outer.udp.source = gtpu_port;
	outer.gtp.teid = new_teid;
	if (bpf_xdp_store_bytes(ctx, 0, &outer, sizeof(outer)) < 0) {
		count_consumed(source);
		add_counter(COUNTER_REWRITE_ERRORS, 1);
		return XDP_DROP;
	}

	count_consumed(source);
	record_latency(started);
	add_counter(COUNTER_FORWARDED_PACKETS, 1);
	add_counter(COUNTER_FORWARDED_BYTES, bpf_ntohs(gtp->length));
	record_usage(rule_key, rule, source, bpf_ntohs(gtp->length));
	if (source == SIDE_ACCESS)
		add_counter(COUNTER_UPLINK_BYTES, bpf_ntohs(gtp->length));
	else
		add_counter(COUNTER_DOWNLINK_BYTES, bpf_ntohs(gtp->length));
	return bpf_redirect_map(&egress_ports, egress_ifindex, 0);
}

/* rate x elapsed in bits, as the portable rateForDuration computes it for
 * an elapsed time below one second (qer_burst_duration is at most 1 s). */
static __always_inline __u64 rate_for_duration(__u64 rate, __u64 elapsed_ns)
{
	return (rate / NANOSECONDS_PER_SECOND) * elapsed_ns +
		(rate % NANOSECONDS_PER_SECOND) * elapsed_ns / NANOSECONDS_PER_SECOND;
}

/* One QER bucket of the portable SGW-U policer (internal/sgwu/dataplane
 * policy.go allowRate and refill): its capacity is the burst allowance or,
 * if larger, the packet; a bucket whose rate or capacity changed starts
 * full; idle time of at least the burst window refills it completely and
 * shorter idle time adds rate x elapsed. Takes the packet's bits if it can. */
static __always_inline int take_tokens(struct meter_value *meter, __u64 rate,
	__u64 burst_bits, __u64 burst_ns, __u64 bits, __u64 now)
{
	__u64 capacity = burst_bits > bits ? burst_bits : bits;
	int taken = 0;

	bpf_spin_lock(&meter->lock);
	if (meter->rate != rate || meter->capacity != capacity) {
		meter->rate = rate;
		meter->capacity = capacity;
		meter->tokens = capacity;
		meter->last_ns = now;
	} else if (now < meter->last_ns) {
		meter->last_ns = now;
	} else if (now > meter->last_ns) {
		__u64 elapsed = now - meter->last_ns;
		__u64 added;
		if (elapsed >= burst_ns) {
			meter->tokens = capacity;
		} else {
			added = rate_for_duration(rate, elapsed);
			if (added >= capacity - meter->tokens)
				meter->tokens = capacity;
			else
				meter->tokens += added;
		}
		meter->last_ns = now;
	}
	if (meter->tokens >= bits) {
		meter->tokens -= bits;
		taken = 1;
	}
	bpf_spin_unlock(&meter->lock);
	return taken;
}

static __always_inline void refund_tokens(struct meter_value *meter, __u64 bits)
{
	bpf_spin_lock(&meter->lock);
	if (meter->capacity - meter->tokens > bits)
		meter->tokens += bits;
	else
		meter->tokens = meter->capacity;
	bpf_spin_unlock(&meter->lock);
}

/* TS 29.244 clause 5.4.4 maximum bit rate: the packet needs tokens in every
 * QER of the rule, and a rejection leaves all of them as they were. The
 * portable policer checks all buckets under one lock before debiting any;
 * here each bucket has its own lock, so the first is debited and refunded
 * if the second refuses. Returns 1 to forward, 0 to drop, -1 when a bucket
 * is missing (the packet falls back). An empty G-PDU touches no bucket. */
static __always_inline int police(const struct rule_value *rule, __u64 up_seid,
	__u32 source, __u32 payload_bytes)
{
	struct meter_key key = { .up_seid = up_seid, .source = source };
	struct meter_value *first;
	struct meter_value *second = 0;
	__u64 bits = (__u64)payload_bytes * 8;
	__u64 now;

	if (rule->qer_ids[0] == 0 || payload_bytes == 0)
		return 1;
	key.qer_id = rule->qer_ids[0];
	first = bpf_map_lookup_elem(&rate_states, &key);
	if (!first)
		return -1;
	if (rule->qer_ids[1] != 0) {
		key.qer_id = rule->qer_ids[1];
		second = bpf_map_lookup_elem(&rate_states, &key);
		if (!second)
			return -1;
	}
	now = bpf_ktime_get_ns();
	if (!take_tokens(first, rule->rates[0], rule->burst_bits[0], rule->burst_ns, bits, now))
		return 0;
	if (second && !take_tokens(second, rule->rates[1], rule->burst_bits[1], rule->burst_ns, bits, now)) {
		refund_tokens(first, bits);
		return 0;
	}
	return 1;
}

/* Both hooks take the same decisions; hook is a constant at every call. */
static __always_inline int process_packet(void *ctx, int hook, __u32 source,
	__u32 ingress_ifindex)
{
	struct ethernet_header ethernet;
	struct ipv4_header ip;
	struct udp_header udp;
	struct gtpu_header gtp;
	struct peer_key peer;
	struct tunnel_key tunnel;
	struct rule_key key;
	struct side_configuration *side;
	struct rule_value *rule;
	__u64 *up_seid;
	__u64 *revision;
	__u8 *allowed;
	__u8 last_byte;
	__u32 ip_length;
	__u32 udp_length;
	__u32 gtp_length;
	__u32 egress_ifindex;
	const __u8 *source_mac;
	const __u8 *destination_mac;
	struct bpf_fib_lookup fib = {};

	side = bpf_map_lookup_elem(&side_configurations, &source);
	if (!side)
		return pass_verdict(hook);
	if (load_bytes(ctx, hook, 0, &ethernet, sizeof(ethernet)) < 0 ||
		ethernet.protocol != bpf_htons(ETH_P_IP))
		return pass_verdict(hook);
	if (load_bytes(ctx, hook, 14, &ip, sizeof(ip)) < 0 ||
		ip.version_ihl != 0x45 || ip.protocol != IPPROTO_UDP ||
		(ip.fragment_offset & bpf_htons(0x3fff)) != 0 ||
		ip.destination != side->local_ip)
		return pass_verdict(hook);
	if (load_bytes(ctx, hook, 14 + 20, &udp, sizeof(udp)) < 0 ||
		udp.destination != bpf_htons(GTPU_PORT))
		return pass_verdict(hook);
	if (load_bytes(ctx, hook, 14 + 20 + 8, &gtp, sizeof(gtp)) < 0 ||
		gtp.flags != GTPU_FLAGS_PLAIN || gtp.message_type != GTPU_MESSAGE_GPDU)
		return pass_verdict(hook);

	ip_length = bpf_ntohs(ip.total_length);
	udp_length = bpf_ntohs(udp.length);
	gtp_length = bpf_ntohs(gtp.length);
	if (udp_length < 16 || gtp_length + 16 != udp_length ||
		ip_length != 20 + udp_length ||
		load_bytes(ctx, hook, 14 + ip_length - 1,
			&last_byte, sizeof(last_byte)) < 0)
		return fallback(hook);

	peer.source = source;
	peer.ip = ip.source;
	allowed = bpf_map_lookup_elem(&allowed_peers, &peer);
	if (!allowed) {
		count_consumed(source);
		add_counter(COUNTER_UNAUTHORIZED, 1);
		return drop_verdict(hook);
	}

	tunnel.source = source;
	tunnel.teid = bpf_ntohl(gtp.teid);
	up_seid = bpf_map_lookup_elem(&tunnel_sessions, &tunnel);
	if (!up_seid)
		return fallback(hook);
	revision = bpf_map_lookup_elem(&active_revisions, up_seid);
	if (!revision)
		return fallback(hook);
	key.up_seid = *up_seid;
	key.revision = *revision;
	key.source = source;
	key.teid = tunnel.teid;
	rule = bpf_map_lookup_elem(&packet_rules, &key);
	if (!rule)
		return fallback(hook);
	/* An admitted eNB may only use the uplink tunnels of its own bearers. A
	 * bearer without a forwarding eNB tunnel (idle, or mid-change) admits no
	 * uplink, exactly as the portable path does. S1 indirect forwarding rules
	 * never carry the flag: they arrive from the source eNB. */
	if ((rule->flags & RULE_FLAG_BIND_ACCESS_PEER) && ip.source != rule->access_peer) {
		count_consumed(source);
		add_counter(COUNTER_UNAUTHORIZED, 1);
		return drop_verdict(hook);
	}
	egress_ifindex = rule->egress_ifindex;
	source_mac = rule->source_mac;
	destination_mac = rule->destination_mac;
	if (side->flags & SIDE_FLAG_ROUTE_LOOKUP) {
		/* The rewritten outer header is routed like a locally sourced
		 * GTP-U datagram. An unresolved next hop (the portable send
		 * triggers ARP) or a route MTU below the frame falls back with the
		 * packet unchanged. */
		fib.family = AF_INET;
		fib.ifindex = ingress_ifindex;
		fib.src[0] = rule->source_ip;
		fib.dst[0] = rule->destination_ip;
		fib.tot_len = (__u16)ip_length;
		if (bpf_fib_lookup(ctx, &fib, sizeof(fib), 0) != BPF_FIB_LKUP_RET_SUCCESS) {
			if (hook == HOOK_TCX)
				add_counter(COUNTER_ROUTE_MISSES, 1);
			return fallback(hook);
		}
		egress_ifindex = fib.ifindex;
		source_mac = fib.smac;
		destination_mac = fib.dmac;
	}
	/* Nothing has changed yet: a packet XDP cannot transmit goes to the
	 * TCX stage as it arrived and has not been policed. */
	if (hook == HOOK_XDP && !bpf_map_lookup_elem(&egress_ports, &egress_ifindex)) {
		add_counter(COUNTER_XDP_EGRESS_PASSES, 1);
		return XDP_PASS;
	}
	{
		int admitted = police(rule, key.up_seid, source, gtp_length);
		if (admitted < 0) {
			if (hook == HOOK_TCX)
				add_counter(COUNTER_MISSING_METERS, 1);
			return fallback(hook);
		}
		if (!admitted) {
			count_consumed(source);
			add_counter(COUNTER_RATE_DROPS, 1);
			return drop_verdict(hook);
		}
	}
	if (hook == HOOK_XDP)
		return rewrite_and_redirect_xdp(ctx, &ip, &udp, &gtp, rule, &key, source,
			egress_ifindex, source_mac, destination_mac);
	return rewrite_and_redirect(ctx, &ip, &udp, &gtp, rule, &key, side, source,
		egress_ifindex, source_mac, destination_mac);
}

SEC("tcx/ingress")
int sgwu_access_ingress(struct __sk_buff *skb)
{
	return process_packet(skb, HOOK_TCX, SIDE_ACCESS, skb->ingress_ifindex);
}

SEC("tcx/ingress")
int sgwu_core_ingress(struct __sk_buff *skb)
{
	return process_packet(skb, HOOK_TCX, SIDE_CORE, skb->ingress_ifindex);
}

SEC("xdp")
int sgwu_access_xdp(struct xdp_md *ctx)
{
	return process_packet(ctx, HOOK_XDP, SIDE_ACCESS, ctx->ingress_ifindex);
}

SEC("xdp")
int sgwu_core_xdp(struct xdp_md *ctx)
{
	return process_packet(ctx, HOOK_XDP, SIDE_CORE, ctx->ingress_ifindex);
}

char __license[] SEC("license") = "Dual MIT/GPL";
