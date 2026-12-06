//go:build ignore

// PGW-U kernel fast path. It decapsulates uplink G-PDUs and encapsulates
// downlink SGi packets for PDN connections (IPv4 and/or an IPv6 /64 inside
// IPv4 S5-U tunnels) and routes them with a kernel FIB lookup. A PDN with
// dedicated bearers is classified with the PFCP SDF filters exactly as the
// portable path does (internal/pgwu/rules LookupDownlinkPacket and
// LookupUplinkPacket) when dedicated-bearer offload is enabled. It runs
// at TCX ingress (pgwu_ingress) and, with fast_path.mode:
// xdp, also at the XDP hook (pgwu_xdp) in front of it; both take the same
// decisions. XDP redirects through the egress_ports devmap and passes
// (XDP_PASS) everything else to the TCX program. Every packet the TCX
// program does not fully own continues (TCX_NEXT) to the portable PGW-U,
// which stays authoritative for those cases: unknown TEIDs
// (Error Indication), echo and other GTP-U signalling, extension headers,
// fragments, IPv4 options, IPv6 extension headers, neighbour discovery and
// router solicitation, spoofed or unusable inner addresses, closed gates,
// expiring TTLs, oversized packets, GSO packets, RFC 6040 drop decisions and
// unresolved next hops. Normal builds embed the generated objects and need
// neither clang nor kernel headers on a gateway host.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;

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

/* UAPI struct xdp_md (include/uapi/linux/bpf.h). */
struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

/* UAPI struct bpf_fib_lookup (64 bytes). */
struct bpf_fib_lookup {
	__u8 family;
	__u8 l4_protocol;
	__u16 sport;
	__u16 dport;
	__u16 tot_len; /* input; mtu_result on output */
	__u32 ifindex;
	__u32 tos;     /* tos (IPv4), flowinfo (IPv6); rt_metric on output */
	__u32 src[4];
	__u32 dst[4];
	__u32 vlan;    /* h_vlan_proto/h_vlan_TCI on output, tbid on input */
	__u8 smac[6];
	__u8 dmac[6];
};

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name
#define __always_inline inline __attribute__((always_inline))

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_DEVMAP_HASH 25

#define TCX_NEXT -1
#define TCX_PASS 0
#define TCX_DROP 2

#define XDP_DROP 1
#define XDP_PASS 2

/* The attachment point a shared function is inlined into. Every caller
 * passes a constant, so each program keeps only its own helpers. */
#define HOOK_TCX 0
#define HOOK_XDP 1

#define AF_INET 2
#define AF_INET6 10
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_ICMPV6 58
#define IPPROTO_UDP 17
#define GTPU_PORT 2152
#define GTPU_FLAGS_PLAIN 0x30
#define GTPU_MESSAGE_GPDU 255
#define OUTER_LENGTH 36 /* IPv4 + UDP + GTP-U without optional fields */
#define ETH_LENGTH 14

#define BPF_ADJ_ROOM_MAC 1
#define BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 (1ULL << 1)
#define BPF_F_ADJ_ROOM_ENCAP_L4_UDP (1ULL << 4)
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV4 (1ULL << 7)
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV6 (1ULL << 8)
#define BPF_FIB_LKUP_RET_SUCCESS 0

#define CONFIG_FLAG_TEST_MODE 1

#define SESSION_HAS_IPV4 (1U << 0)
#define SESSION_HAS_IPV6 (1U << 1)
#define SESSION_UPLINK_GATE (1U << 2)
#define SESSION_DOWNLINK_GATE (1U << 3)
#define SESSION_ECN_DECAP (1U << 4)
#define SESSION_ECN_COPY (1U << 5)
/* The PDN has dedicated bearers: downlink packets are classified with the
 * classifiers entry of the active revision. */
#define SESSION_HAS_TFT (1U << 6)

#define BEARER_UPLINK_GATE (1U << 0)
#define BEARER_DOWNLINK_GATE (1U << 1)
#define BEARER_ECN_COPY (1U << 2)
/* A non-GBR bearer, policed by the PDN's APN-AMBR too (TS 23.401 4.7.3). */
#define BEARER_APN_AMBR (1U << 3)

/* TS 24.008 clause 10.5.6.12 packet filter components, UE-relative (local is
 * the UE), as gtpv2 IPv4PacketFilter.Matches evaluates them. */
#define FILTER_LOCAL_ADDRESS (1U << 0)
#define FILTER_REMOTE_ADDRESS (1U << 1)
#define FILTER_PROTOCOL (1U << 2)
#define FILTER_LOCAL_PORT (1U << 3)
#define FILTER_REMOTE_PORT (1U << 4)
#define FILTER_TOS (1U << 5)

/* A PDN whose filters do not fit stays on the portable path. */
#define MAX_DOWNLINK_FILTERS 16
#define MAX_UPLINK_FILTERS 8

#define DIRECTION_UPLINK 0
#define DIRECTION_DOWNLINK 1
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
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)23;
static long (*bpf_skb_load_bytes)(const struct __sk_buff *skb, __u32 offset,
	void *to, __u32 length) = (void *)26;
static __s64 (*bpf_csum_diff)(__u32 *from, __u32 from_size, __u32 *to,
	__u32 to_size, __u32 seed) = (void *)28;
static long (*bpf_skb_adjust_room)(struct __sk_buff *skb, __s32 len_diff,
	__u32 mode, __u64 flags) = (void *)50;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params,
	int plen, __u32 flags) = (void *)69;
static long (*bpf_spin_lock)(struct bpf_spin_lock *lock) = (void *)93;
static long (*bpf_spin_unlock)(struct bpf_spin_lock *lock) = (void *)94;
static long (*bpf_xdp_adjust_head)(struct xdp_md *ctx, int delta) = (void *)44;
static long (*bpf_redirect_map)(void *map, __u64 key, __u64 flags) = (void *)51;
static __u64 (*bpf_xdp_get_buff_len)(struct xdp_md *ctx) = (void *)188;
static long (*bpf_xdp_load_bytes)(struct xdp_md *ctx, __u32 offset, void *buf,
	__u32 length) = (void *)189;
static long (*bpf_xdp_store_bytes)(struct xdp_md *ctx, __u32 offset, void *buf,
	__u32 length) = (void *)190;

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

struct ipv6_header {
	__u32 version_class_flow;
	__u16 payload_length;
	__u8 next_header;
	__u8 hop_limit;
	__u32 source[4];
	__u32 destination[4];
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

struct outer_headers {
	struct ipv4_header ip;
	struct udp_header udp;
	struct gtpu_header gtp;
} __attribute__((packed));

struct fastpath_config {
	__u32 local_ip; /* S5-U address, network order */
	__u32 flags;
};

struct session_key {
	__u64 up_seid;
	__u64 revision;
};

/* One single-bearer PDN connection. Rates are bits per second with zero
 * meaning unlimited; index 0 is the bearer QER, index 1 the PDN's shared
 * APN-AMBR QER. Capacities are the burst allowance in bits. */
struct session_value {
	__u64 uplink_rates[2];
	__u64 downlink_rates[2];
	__u64 uplink_capacities[2];
	__u64 downlink_capacities[2];
	__u32 local_teid;
	__u32 ue_ipv4;
	__u32 ue_ipv6_prefix[2];
	__u32 sgw_ip;
	__u32 sgw_teid;
	__u32 urr_id;
	__u32 flags;
	__u32 outer_tos;
	__u32 reserved;
};

/* uplink_tunnels: the PDN and the bearer that own a local S5-U TEID. */
struct tunnel_value {
	__u64 up_seid;
	__u32 slot; /* 0: the default bearer; otherwise a bearers slot */
	__u32 reserved;
};

/* One SDF filter. Addresses and masks are in network byte order; versions
 * are 4 or 6 (a component only matches a packet of its own family). */
struct tft_filter {
	__u32 local_address[4];
	__u32 local_mask[4];
	__u32 remote_address[4];
	__u32 remote_mask[4];
	__u16 local_port_low;
	__u16 local_port_high;
	__u16 remote_port_low;
	__u16 remote_port_high;
	__u8 flags;
	__u8 local_version;
	__u8 remote_version;
	__u8 protocol;
	__u8 tos;
	__u8 tos_mask;
	__u8 slot; /* downlink: the bearer this filter selects */
	__u8 reserved;
};

/* Every dedicated bearer's downlink filters, in the portable path's order:
 * precedence, then PDR ID (rules.indexSession). */
struct classifier {
	__u32 count;
	__u32 reserved;
	struct tft_filter filters[MAX_DOWNLINK_FILTERS];
};

struct bearer_key {
	__u64 up_seid;
	__u64 revision;
	__u32 slot;
	__u32 reserved;
};

/* One dedicated bearer: its tunnels, gates, MBR (index 0 uplink, 1
 * downlink, bits per second, zero for none), URR, the FAR's transport
 * marking and the filters an uplink packet must match. */
struct bearer_value {
	__u64 rates[2];
	__u64 capacities[2];
	__u32 local_teid;
	__u32 sgw_ip;
	__u32 sgw_teid;
	__u32 urr_id;
	__u32 qer_id;
	__u32 flags;
	__u32 outer_tos;
	__u32 filter_count;
	struct tft_filter filters[MAX_UPLINK_FILTERS];
};

struct meter_key {
	__u64 up_seid;
	__u32 qer_id;
	__u32 direction;
};

/* A dedicated bearer's MBR bucket, keyed like the portable policy engine's
 * (UP-SEID, QER ID, direction), so its tokens survive new revisions. */
struct meter_value {
	__u64 rate;
	__u64 capacity;
	__u64 tokens;
	__u64 fraction;
	__u64 last_ns;
};

/* A packet as a TFT sees it: local is the UE side, remote the network. */
struct flow {
	__u32 local[4];
	__u32 remote[4];
	__u16 local_port;
	__u16 remote_port;
	__u8 version;
	__u8 protocol;
	__u8 tos;
	__u8 has_ports;
};

struct rate_key {
	__u64 up_seid;
	__u32 direction;
	__u32 reserved;
};

/* Both buckets of one direction share a lock so a packet is admitted only
 * when both meters have tokens, and a rejection debits neither. Index 0 is
 * the default bearer's MBR, index 1 the APN-AMBR that non-GBR dedicated
 * bearers share; each refills for its own elapsed time. */
struct rate_value {
	struct bpf_spin_lock lock;
	__u32 reserved;
	__u64 rates[2];
	__u64 capacities[2];
	__u64 tokens[2];
	__u64 fractions[2];
	__u64 last_ns[2];
};

struct usage_key {
	__u64 up_seid;
	__u32 urr_id;
	__u32 reserved;
};

struct usage_value {
	__u64 uplink_packets;
	__u64 downlink_packets;
	__u64 uplink_bytes;
	__u64 downlink_bytes;
	__u64 first_ns;
	__u64 last_ns;
};

enum counter_index {
	COUNTER_UPLINK_PACKETS,
	COUNTER_UPLINK_BYTES,
	COUNTER_DOWNLINK_PACKETS,
	COUNTER_DOWNLINK_BYTES,
	COUNTER_RATE_DROPS,
	COUNTER_FALLBACK_PACKETS,
	COUNTER_REWRITE_ERRORS,
	COUNTER_ROUTE_MISSES,
	COUNTER_ECN_DECAP_MARKED,
	COUNTER_ECN_DECAP_UNEXPECTED,
	COUNTER_MISSING_STATE,
	/* XDP owned the packet but its egress device cannot transmit XDP
	 * frames (not in egress_ports), so it went on to the TCX program. */
	COUNTER_XDP_EGRESS_PASSES,
	/* Packets forwarded on dedicated bearers (also in the totals above). */
	COUNTER_DEDICATED_UPLINK_PACKETS,
	COUNTER_DEDICATED_DOWNLINK_PACKETS,
	COUNTER_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fastpath_config);
} configuration SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tunnel_value);
} uplink_tunnels SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ue_ipv4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, __u64);
} ue_ipv6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, __u64);
} active_revisions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct session_key);
	__type(value, struct session_value);
} sessions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct rate_key);
	__type(value, struct rate_value);
} rate_states SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct session_key);
	__type(value, struct classifier);
} classifiers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct bearer_key);
	__type(value, struct bearer_value);
} bearers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct meter_key);
	__type(value, struct meter_value);
} bearer_meters SEC(".maps");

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

/* XDP redirect targets, keyed and valued by ifindex. Userspace inserts only
 * devices that can transmit XDP frames: a native redirect to any other
 * device would be dropped after the program returns. */
struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} egress_ports SEC(".maps");

static __always_inline void add_counter(__u32 index, __u64 value)
{
	__u64 *counter = bpf_map_lookup_elem(&counters, &index);
	if (counter)
		*counter += value;
}

static __always_inline int not_owned(int hook)
{
	return hook == HOOK_XDP ? XDP_PASS : TCX_NEXT;
}

static __always_inline int drop_verdict(int hook)
{
	return hook == HOOK_XDP ? XDP_DROP : TCX_DROP;
}

/* A candidate the fast path leaves to the portable PGW-U. The XDP stage
 * leaves the accounting to the TCX stage behind it, which sees the same
 * packet next, so each fallback is counted once. */
static __always_inline int fallback(int hook)
{
	if (hook == HOOK_TCX)
		add_counter(COUNTER_FALLBACK_PACKETS, 1);
	return not_owned(hook);
}

static __always_inline long load_bytes(void *ctx, int hook, __u32 offset,
	void *to, __u32 length)
{
	if (hook == HOOK_XDP)
		return bpf_xdp_load_bytes(ctx, offset, to, length);
	return bpf_skb_load_bytes(ctx, offset, to, length);
}

static __always_inline long store_bytes(void *ctx, int hook, __u32 offset,
	void *from, __u32 length)
{
	if (hook == HOOK_XDP)
		return bpf_xdp_store_bytes(ctx, offset, from, length);
	return bpf_skb_store_bytes(ctx, offset, from, length, 0);
}

static __always_inline __u32 frame_length(void *ctx, int hook)
{
	if (hook == HOOK_XDP)
		return (__u32)bpf_xdp_get_buff_len(ctx);
	return ((struct __sk_buff *)ctx)->len;
}

/* RFC 1624 eqn. 3 incremental update, HC' = ~(~HC + ~m + m'), on values in
 * network byte order (the XDP twin of bpf_l3_csum_replace). */
static __always_inline __u16 csum_replace2(__u16 check, __u16 from, __u16 to)
{
	__u32 sum = (__u32)(__u16)~check + (__u16)~from + to;
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return ~(__u16)sum;
}

static __always_inline struct session_value *find_session(__u64 up_seid,
	__u64 *active_revision)
{
	struct session_key key = {};
	__u64 *revision;

	revision = bpf_map_lookup_elem(&active_revisions, &up_seid);
	if (!revision)
		return 0;
	key.up_seid = up_seid;
	key.revision = *revision;
	*active_revision = key.revision;
	return bpf_map_lookup_elem(&sessions, &key);
}

static __always_inline struct bearer_value *find_bearer(__u64 up_seid,
	__u64 revision, __u32 slot)
{
	struct bearer_key key = { .up_seid = up_seid, .revision = revision, .slot = slot };
	return bpf_map_lookup_elem(&bearers, &key);
}

/* The portable PGW-U refills with sub-bit carry (internal/pgwu/dataplane
 * policy.go pgwRefill). Elapsed time beyond one second always fills a bucket
 * whose capacity is at most one second of rate, so it is capped there. */
static __always_inline void refill(__u64 rate, __u64 capacity, __u64 *tokens,
	__u64 *fraction, __u64 elapsed)
{
	__u64 room = capacity - *tokens;
	__u64 sub_bit;
	__u64 added;

	if (elapsed >= NANOSECONDS_PER_SECOND) {
		*tokens = capacity;
		*fraction = 0;
		return;
	}
	sub_bit = (rate % NANOSECONDS_PER_SECOND) * elapsed + *fraction;
	added = (rate / NANOSECONDS_PER_SECOND) * elapsed + sub_bit / NANOSECONDS_PER_SECOND;
	*fraction = sub_bit % NANOSECONDS_PER_SECOND;
	if (added >= room) {
		*tokens = capacity;
		*fraction = 0;
	} else {
		*tokens += added;
	}
}

/* Brings one bucket up to now as the portable policy engine's authorize
 * does, under the caller's lock: a larger packet may use idle time to earn
 * tokens but its arrival alone never grants a new burst; a new rate refills
 * at the old one first; a bucket that had no rate starts full. */
static __always_inline void prepare_meter(__u64 *state_rate, __u64 *state_capacity,
	__u64 *tokens, __u64 *fraction, __u64 *last_ns, __u64 rate,
	__u64 configured_capacity, __u64 bits, __u64 now)
{
	__u64 capacity = configured_capacity > bits ? configured_capacity : bits;
	__u64 elapsed = 0;

	if (*last_ns != 0 && now > *last_ns)
		elapsed = now - *last_ns;
	else if (*last_ns == 0)
		elapsed = NANOSECONDS_PER_SECOND;
	*last_ns = now;
	if (*state_rate == rate) {
		if (capacity > *state_capacity)
			*state_capacity = capacity;
		refill(*state_rate, *state_capacity, tokens, fraction, elapsed);
	} else {
		if (*state_rate != 0)
			refill(*state_rate, *state_capacity, tokens, fraction, elapsed);
		else
			*tokens = capacity;
		*state_rate = rate;
		*state_capacity = capacity;
		if (*tokens > capacity)
			*tokens = capacity;
	}
}

/* TS 29.244 clause 5.4.4 (QER MBR) and TS 23.401 clause 4.7.3 (APN-AMBR
 * shared by every non-GBR bearer of the PDN), with the portable policy
 * engine's token-bucket semantics, for the default bearer. Returns 1 to
 * admit, 0 to drop, -1 when userspace has not staged the meter (the packet
 * falls back). */
static __always_inline int police(const struct session_value *session,
	__u64 up_seid, __u32 direction, __u32 packet_bytes)
{
	const __u64 *rates = direction == DIRECTION_UPLINK ? session->uplink_rates : session->downlink_rates;
	const __u64 *capacities = direction == DIRECTION_UPLINK ? session->uplink_capacities : session->downlink_capacities;
	struct rate_key key = { .up_seid = up_seid, .direction = direction };
	struct rate_value *state;
	__u64 bits = (__u64)packet_bytes * 8;
	__u64 now;
	int admit = 1;
	__u32 index;

	if (rates[0] == 0 && rates[1] == 0)
		return 1;
	state = bpf_map_lookup_elem(&rate_states, &key);
	if (!state)
		return -1;
	now = bpf_ktime_get_ns();
	bpf_spin_lock(&state->lock);
#pragma unroll
	for (index = 0; index < 2; index++) {
		if (rates[index] == 0) {
			state->rates[index] = 0;
			continue;
		}
		prepare_meter(&state->rates[index], &state->capacities[index], &state->tokens[index],
			&state->fractions[index], &state->last_ns[index], rates[index], capacities[index],
			bits, now);
		if (state->tokens[index] < bits)
			admit = 0;
	}
	if (admit) {
#pragma unroll
		for (index = 0; index < 2; index++) {
			if (rates[index] != 0)
				state->tokens[index] -= bits;
		}
	}
	bpf_spin_unlock(&state->lock);
	if (!admit)
		add_counter(COUNTER_RATE_DROPS, 1);
	return admit;
}

/* A dedicated bearer's MBR and, for a non-GBR bearer, the APN-AMBR it
 * shares with the default bearer (TS 23.401 clause 4.7.3). As on the
 * portable path both balances are checked under the PDN's directional lock.
 * A rejected packet consumes neither balance, even across concurrent CPUs. */
static __always_inline int police_dedicated(const struct session_value *session,
	const struct bearer_value *bearer, __u64 up_seid, __u32 direction, __u32 packet_bytes)
{
	__u64 bits = (__u64)packet_bytes * 8;
	__u64 rate = bearer->rates[direction == DIRECTION_UPLINK ? 0 : 1];
	__u64 capacity = bearer->capacities[direction == DIRECTION_UPLINK ? 0 : 1];
	__u64 shared_rate = 0;
	__u64 shared_capacity = 0;
	struct meter_value *meter = 0;
	struct rate_key lock_key = { .up_seid = up_seid, .direction = direction };
	struct rate_value *state;
	int admit = 1;
	__u64 now;

	if (bearer->flags & BEARER_APN_AMBR) {
		shared_rate = direction == DIRECTION_UPLINK ? session->uplink_rates[1] : session->downlink_rates[1];
		shared_capacity = direction == DIRECTION_UPLINK ? session->uplink_capacities[1] : session->downlink_capacities[1];
	}
	if (rate == 0 && shared_rate == 0)
		return 1;
	if (rate != 0) {
		struct meter_key key = { .up_seid = up_seid, .qer_id = bearer->qer_id, .direction = direction };
		meter = bpf_map_lookup_elem(&bearer_meters, &key);
		if (!meter)
			return -1;
	}
	state = bpf_map_lookup_elem(&rate_states, &lock_key);
	if (!state)
		return -1;
	now = bpf_ktime_get_ns();
	bpf_spin_lock(&state->lock);
	if (meter) {
		prepare_meter(&meter->rate, &meter->capacity, &meter->tokens, &meter->fraction,
			&meter->last_ns, rate, capacity, bits, now);
		if (meter->tokens < bits)
			admit = 0;
	}
	if (shared_rate) {
		prepare_meter(&state->rates[1], &state->capacities[1], &state->tokens[1],
			&state->fractions[1], &state->last_ns[1], shared_rate, shared_capacity, bits, now);
		if (state->tokens[1] < bits)
			admit = 0;
	}
	if (admit) {
		if (meter)
			meter->tokens -= bits;
		if (shared_rate)
			state->tokens[1] -= bits;
	}
	bpf_spin_unlock(&state->lock);
	if (!admit)
		add_counter(COUNTER_RATE_DROPS, 1);
	return admit;
}

/* Telemetry URR volume (internal/pgwu/dataplane policy.go recordUsage);
 * userspace merges these totals into the portable meters. */
static __always_inline void record_usage(__u32 urr_id, __u64 up_seid,
	__u32 direction, __u32 packet_bytes)
{
	struct usage_key key = { .up_seid = up_seid, .urr_id = urr_id };
	struct usage_value *usage;
	__u64 now;

	if (urr_id == 0)
		return;
	usage = bpf_map_lookup_elem(&usage_counters, &key);
	if (!usage) {
		add_counter(COUNTER_MISSING_STATE, 1);
		return;
	}
	now = bpf_ktime_get_ns();
	if (direction == DIRECTION_UPLINK) {
		__sync_fetch_and_add(&usage->uplink_packets, 1);
		__sync_fetch_and_add(&usage->uplink_bytes, packet_bytes);
	} else {
		__sync_fetch_and_add(&usage->downlink_packets, 1);
		__sync_fetch_and_add(&usage->downlink_bytes, packet_bytes);
	}
	if (usage->first_ns == 0)
		usage->first_ns = now;
	usage->last_ns = now;
}

static __always_inline int address_matches(const __u32 *packet, const __u32 *address,
	const __u32 *mask, __u8 version, __u8 filter_version)
{
	if (version != filter_version || ((packet[0] ^ address[0]) & mask[0]) != 0)
		return 0;
	if (version == 4)
		return 1;
	return ((packet[1] ^ address[1]) & mask[1]) == 0 &&
		((packet[2] ^ address[2]) & mask[2]) == 0 &&
		((packet[3] ^ address[3]) & mask[3]) == 0;
}

/* gtpv2 IPv4PacketFilter.Matches for an unfragmented packet without
 * extension headers: protocol, masked addresses, the ToS / Traffic Class
 * under its mask, then port ranges, which only a TCP, UDP or SCTP packet
 * with room for both ports can satisfy. */
static __always_inline int filter_matches(const struct tft_filter *filter,
	const struct flow *flow)
{
	if ((filter->flags & FILTER_PROTOCOL) && flow->protocol != filter->protocol)
		return 0;
	if ((filter->flags & FILTER_LOCAL_ADDRESS) &&
		!address_matches(flow->local, filter->local_address, filter->local_mask,
			flow->version, filter->local_version))
		return 0;
	if ((filter->flags & FILTER_REMOTE_ADDRESS) &&
		!address_matches(flow->remote, filter->remote_address, filter->remote_mask,
			flow->version, filter->remote_version))
		return 0;
	if ((filter->flags & FILTER_TOS) &&
		(flow->tos & filter->tos_mask) != (filter->tos & filter->tos_mask))
		return 0;
	if (!(filter->flags & (FILTER_LOCAL_PORT | FILTER_REMOTE_PORT)))
		return 1;
	if (!flow->has_ports)
		return 0;
	if ((filter->flags & FILTER_LOCAL_PORT) &&
		(flow->local_port < filter->local_port_low || flow->local_port > filter->local_port_high))
		return 0;
	if ((filter->flags & FILTER_REMOTE_PORT) &&
		(flow->remote_port < filter->remote_port_low || flow->remote_port > filter->remote_port_high))
		return 0;
	return 1;
}

/* The first matching downlink filter selects its bearer; none selects the
 * default bearer (slot 0), as LookupDownlinkPacket does. */
static __always_inline __u32 classify_downlink(const struct classifier *classifier,
	const struct flow *flow)
{
	__u32 index;

	for (index = 0; index < MAX_DOWNLINK_FILTERS; index++) {
		if (index >= classifier->count)
			break;
		if (filter_matches(&classifier->filters[index], flow))
			return classifier->filters[index].slot;
	}
	return 0;
}

/* An uplink packet on a dedicated bearer must match one of its uplink
 * filters (LookupUplinkPacket); otherwise the portable path drops it. */
static __always_inline int uplink_filter_matches(const struct bearer_value *bearer,
	const struct flow *flow)
{
	__u32 index;

	for (index = 0; index < MAX_UPLINK_FILTERS; index++) {
		if (index >= bearer->filter_count)
			break;
		if (filter_matches(&bearer->filters[index], flow))
			return 1;
	}
	return 0;
}

/* Reads the transport ports of a TCP, UDP or SCTP packet with at least four
 * bytes of transport header. Returns -1 if the frame is short. */
static __always_inline int flow_ports(void *ctx, int hook, struct flow *flow,
	__u32 l4_offset, __u32 l4_length, int uplink)
{
	__u16 ports[2];

	if ((flow->protocol != 6 && flow->protocol != 17 && flow->protocol != 132) || l4_length < 4)
		return 0;
	if (load_bytes(ctx, hook, l4_offset, ports, sizeof(ports)) < 0)
		return -1;
	flow->has_ports = 1;
	flow->local_port = bpf_ntohs(uplink ? ports[0] : ports[1]);
	flow->remote_port = bpf_ntohs(uplink ? ports[1] : ports[0]);
	return 0;
}

static __always_inline __u16 fold_checksum(__s64 sum)
{
	__u64 value = (__u64)sum;
	value = (value & 0xffff) + (value >> 16);
	value = (value & 0xffff) + (value >> 16);
	value = (value & 0xffff) + (value >> 16);
	return (__u16)value;
}

struct pseudo_header4 {
	__u32 source;
	__u32 destination;
	__u8 zero;
	__u8 protocol;
	__u16 length;
} __attribute__((packed));

struct pseudo_header6 {
	__u32 source[4];
	__u32 destination[4];
	__u32 length;
	__u8 zero[3];
	__u8 next_header;
} __attribute__((packed));

/* CHECKSUM_PARTIAL: a locally generated (or virtio) TCP/UDP packet whose
 * checksum the device is meant to finish carries only the folded
 * pseudo-header sum (RFC 793/768 pseudo header; Linux tcp_v4_send_check,
 * udp4_hwcsum, tcp_v6_send_check, udp6_hwcsum). Moving such a packet into
 * or out of a tunnel would leave the kernel's checksum offset pointing at
 * the wrong bytes, so it falls back to the portable path, which reads and
 * writes complete packets. A complete checksum matches the pattern with
 * probability 2^-16 and then merely takes the portable path. */
static __always_inline int partial4(__u32 source, __u32 destination, __u8 protocol,
	__u32 length, __u16 check)
{
	struct pseudo_header4 pseudo = {
		.source = source, .destination = destination, .protocol = protocol,
		.length = bpf_htons((__u16)length),
	};
	__s64 sum = bpf_csum_diff(0, 0, (__u32 *)&pseudo, sizeof(pseudo), 0);
	return sum < 0 || fold_checksum(sum) == check;
}

static __always_inline int partial6(const __u32 *source, const __u32 *destination,
	__u8 next_header, __u32 length, __u16 check)
{
	struct pseudo_header6 pseudo = {};
	__s64 sum;
	__builtin_memcpy(pseudo.source, source, 16);
	__builtin_memcpy(pseudo.destination, destination, 16);
	pseudo.length = bpf_htonl(length);
	pseudo.next_header = next_header;
	sum = bpf_csum_diff(0, 0, (__u32 *)&pseudo, sizeof(pseudo), 0);
	return sum < 0 || fold_checksum(sum) == check;
}

/* Downlink transport check for an unfragmented inner packet: SCTP (CRC32c
 * offload) and UDP-Lite (partial coverage) always take the portable path;
 * TCP and UDP do unless their checksum is complete. */
static __always_inline int transport_needs_portable(void *ctx, int hook, __u32 l4_offset,
	__u8 protocol, int version, const __u32 *source, const __u32 *destination, __u32 l4_length)
{
	__u16 check;
	if (protocol == 132 || protocol == 136)
		return 1;
	if (protocol != 6 && protocol != 17)
		return 0;
	if (load_bytes(ctx, hook, l4_offset + (protocol == 6 ? 16 : 6), &check, sizeof(check)) < 0)
		return 1;
	if (protocol == 17 && check == 0 && version == 4)
		return 0;
	if (version == 4)
		return partial4(source[0], destination[0], protocol, l4_length, check);
	return partial6(source, destination, protocol, l4_length, check);
}

static __always_inline int ipv4_header_valid(struct ipv4_header *ip)
{
	__s64 sum = bpf_csum_diff(0, 0, (__u32 *)ip, sizeof(*ip), 0);
	return sum >= 0 && fold_checksum(sum) == 0xffff;
}

static __always_inline int ipv6_global_unicast(const __u32 *address)
{
	__u32 first = bpf_ntohl(address[0]);
	/* Not unspecified, loopback, multicast (ff00::/8), link-local
	 * (fe80::/10) or IPv4-mapped (::ffff:0:0/96), as netip IsGlobalUnicast
	 * and the portable usableInner check require. */
	if ((first >> 24) == 0xff || (first & 0xffc00000) == 0xfe800000)
		return 0;
	if (first == 0 && address[1] == 0) {
		if (address[2] == 0)
			return 0;
		if (address[2] == bpf_htonl(0xffff))
			return 0;
	}
	return 1;
}

static __always_inline int ipv6_skips_fast_path(__u8 next_header)
{
	/* Extension headers (RFC 8200 clause 4) stay on the portable path. */
	switch (next_header) {
	case 0: case 43: case 44: case 50: case 51: case 60: case 135: case 139: case 140: case 253: case 254:
		return 1;
	}
	return 0;
}

/* The frame carries exactly the IP packet, or the packet plus Ethernet
 * minimum-frame padding (60 bytes before the FCS), which receivers trim by
 * the IP length after encapsulation. */
static __always_inline int frame_length_ok(void *ctx, int hook, __u32 inner_length)
{
	__u32 needed = ETH_LENGTH + inner_length;
	__u32 length = frame_length(ctx, hook);
	return length == needed || (needed < 60 && length == 60);
}

static __always_inline int route(void *ctx, int hook, struct bpf_fib_lookup *fib,
	const struct fastpath_config *config, __u32 ingress_ifindex)
{
	if (config->flags & CONFIG_FLAG_TEST_MODE) {
		__builtin_memset(fib->dmac, 0x22, 6);
		__builtin_memset(fib->smac, 0x11, 6);
		/* The loopback device exists in every namespace, so the tests can
		 * put it in egress_ports. */
		fib->ifindex = 1;
		return 0;
	}
	fib->ifindex = ingress_ifindex;
	if (bpf_fib_lookup(ctx, fib, sizeof(*fib), 0) != BPF_FIB_LKUP_RET_SUCCESS) {
		if (hook == HOOK_TCX)
			add_counter(COUNTER_ROUTE_MISSES, 1);
		return -1;
	}
	return 0;
}

/* XDP can redirect only to a device in egress_ports. Checked before the
 * packet or any meter changes, so the TCX stage gets it as it arrived. */
static __always_inline int xdp_egress_ready(const struct bpf_fib_lookup *fib)
{
	__u32 ifindex = fib->ifindex;
	if (bpf_map_lookup_elem(&egress_ports, &ifindex))
		return 1;
	add_counter(COUNTER_XDP_EGRESS_PASSES, 1);
	return 0;
}

static __always_inline int finish(void *ctx, int hook, const struct bpf_fib_lookup *fib,
	const struct fastpath_config *config, __u16 ether_type)
{
	struct ethernet_header ethernet;

	__builtin_memcpy(ethernet.destination, fib->dmac, 6);
	__builtin_memcpy(ethernet.source, fib->smac, 6);
	ethernet.protocol = bpf_htons(ether_type);
	if (store_bytes(ctx, hook, 0, &ethernet, sizeof(ethernet)) < 0) {
		add_counter(COUNTER_REWRITE_ERRORS, 1);
		return drop_verdict(hook);
	}
	if (hook == HOOK_XDP)
		return bpf_redirect_map(&egress_ports, fib->ifindex, 0);
	if (config->flags & CONFIG_FLAG_TEST_MODE)
		return TCX_PASS;
	return bpf_redirect(fib->ifindex, 0);
}

/* Forwarding decrements the inner IPv4 TTL (RFC 791) and, after an RFC 6040
 * decapsulation decision, rewrites its ECN field, with the header checksum
 * kept valid. TCX uses the skb checksum helper, XDP the same update by hand. */
static __always_inline int rewrite_inner_ipv4(void *ctx, int hook, __u8 new_ecn)
{
	struct ipv4_header ip;
	__u16 old_word;
	__u16 new_word;

	if (load_bytes(ctx, hook, ETH_LENGTH, &ip, sizeof(ip)) < 0)
		return -1;
	old_word = *(__u16 *)&ip.ttl;
	ip.ttl -= 1;
	new_word = *(__u16 *)&ip.ttl;
	if (hook == HOOK_TCX) {
		if (bpf_l3_csum_replace(ctx, ETH_LENGTH + 10, old_word, new_word, 2) < 0 ||
			bpf_skb_store_bytes(ctx, ETH_LENGTH + 8, &ip.ttl, 1, 0) < 0)
			return -1;
	} else {
		ip.checksum = csum_replace2(ip.checksum, old_word, new_word);
	}
	if (new_ecn != 0xff) {
		__u16 old_tos = *(__u16 *)&ip;
		__u8 tos = (ip.tos & 0xfc) | new_ecn;
		ip.tos = tos;
		if (hook == HOOK_TCX) {
			if (bpf_l3_csum_replace(ctx, ETH_LENGTH + 10, old_tos, *(__u16 *)&ip, 2) < 0 ||
				bpf_skb_store_bytes(ctx, ETH_LENGTH + 1, &tos, 1, 0) < 0)
				return -1;
		} else {
			ip.checksum = csum_replace2(ip.checksum, old_tos, *(__u16 *)&ip);
		}
		add_counter(COUNTER_ECN_DECAP_MARKED, 1);
	}
	if (hook == HOOK_XDP && store_bytes(ctx, hook, ETH_LENGTH, &ip, sizeof(ip)) < 0)
		return -1;
	return 0;
}

static __always_inline int uplink(void *ctx, int hook, const struct fastpath_config *config,
	struct ipv4_header *outer, __u32 ingress_ifindex)
{
	struct udp_header udp;
	struct gtpu_header gtp;
	struct session_value *session;
	struct bearer_value *bearer = 0;
	struct tunnel_value *tunnel;
	struct bpf_fib_lookup fib = {};
	struct flow flow = {};
	__u64 up_seid;
	__u64 revision;
	__u32 teid;
	__u32 inner_length;
	__u32 inner_offset = ETH_LENGTH + OUTER_LENGTH;
	__u32 sgw_ip;
	__u32 local_teid;
	__u32 urr_id;
	int gate_open;
	__u8 version;
	__u8 inner_ecn;
	__u8 outer_ecn = outer->tos & 3;
	__u8 new_ecn = 0xff;
	__u8 unexpected_ecn = 0;
	int admitted;

	if (load_bytes(ctx, hook, ETH_LENGTH + 20, &udp, sizeof(udp)) < 0 ||
		load_bytes(ctx, hook, ETH_LENGTH + 28, &gtp, sizeof(gtp)) < 0)
		return not_owned(hook);
	/* Only plain G-PDUs: echo, error indication, end marker and any packet
	 * with a sequence number, N-PDU number or extension header (TS 29.281
	 * clause 5.1) stay with the portable PGW-U. */
	if (gtp.flags != GTPU_FLAGS_PLAIN || gtp.message_type != GTPU_MESSAGE_GPDU)
		return fallback(hook);
	inner_length = bpf_ntohs(gtp.length);
	if (udp.checksum != 0 && partial4(outer->source, outer->destination, IPPROTO_UDP,
			bpf_ntohs(udp.length), udp.checksum))
		return fallback(hook);
	if (bpf_ntohs(udp.length) != inner_length + 16 ||
		bpf_ntohs(outer->total_length) != inner_length + OUTER_LENGTH ||
		frame_length(ctx, hook) != ETH_LENGTH + OUTER_LENGTH + inner_length || inner_length < 20)
		return fallback(hook);
	teid = bpf_ntohl(gtp.teid);
	tunnel = bpf_map_lookup_elem(&uplink_tunnels, &teid);
	if (!tunnel)
		return fallback(hook);
	up_seid = tunnel->up_seid;
	session = find_session(up_seid, &revision);
	if (!session)
		return fallback(hook);
	if (tunnel->slot == 0) {
		sgw_ip = session->sgw_ip;
		local_teid = session->local_teid;
		gate_open = (session->flags & SESSION_UPLINK_GATE) != 0;
		urr_id = session->urr_id;
	} else {
		/* A tunnel of a dedicated bearer. A slot the active revision does
		 * not hold belongs to a change in flight: the portable path decides. */
		bearer = find_bearer(up_seid, revision, tunnel->slot);
		if (!bearer)
			return fallback(hook);
		sgw_ip = bearer->sgw_ip;
		local_teid = bearer->local_teid;
		gate_open = (bearer->flags & BEARER_UPLINK_GATE) != 0;
		urr_id = bearer->urr_id;
	}
	/* The SGW-U on this bearer's FAR is the only admitted sender. */
	if (outer->source != sgw_ip || teid != local_teid || !gate_open)
		return fallback(hook);
	if (load_bytes(ctx, hook, inner_offset, &version, 1) < 0)
		return fallback(hook);
	version >>= 4;
	if (version == 4) {
		struct ipv4_header ip;
		if (!(session->flags & SESSION_HAS_IPV4) ||
			load_bytes(ctx, hook, inner_offset, &ip, sizeof(ip)) < 0 ||
			ip.version_ihl != 0x45 || bpf_ntohs(ip.total_length) != inner_length ||
			(ip.fragment_offset & bpf_htons(0x3fff)) != 0 || ip.ttl <= 1 ||
			ip.source != session->ue_ipv4 || ip.destination == 0 ||
			(bpf_ntohl(ip.destination) >> 28) == 0xe || ip.destination == 0xffffffff ||
			!ipv4_header_valid(&ip))
			return fallback(hook);
		inner_ecn = ip.tos & 3;
		fib.family = AF_INET;
		fib.tos = ip.tos;
		fib.src[0] = ip.source;
		fib.dst[0] = ip.destination;
		flow.version = 4;
		flow.protocol = ip.protocol;
		flow.tos = ip.tos;
		flow.local[0] = ip.source;
		flow.remote[0] = ip.destination;
	} else if (version == 6) {
		struct ipv6_header ip;
		__u8 icmp_type;
		if (!(session->flags & SESSION_HAS_IPV6) ||
			load_bytes(ctx, hook, inner_offset, &ip, sizeof(ip)) < 0 ||
			bpf_ntohs(ip.payload_length) + 40 != inner_length || ip.hop_limit <= 1 ||
			ipv6_skips_fast_path(ip.next_header) ||
			ip.source[0] != session->ue_ipv6_prefix[0] || ip.source[1] != session->ue_ipv6_prefix[1] ||
			!ipv6_global_unicast(ip.source) || !ipv6_global_unicast(ip.destination))
			return fallback(hook);
		if (ip.next_header == IPPROTO_ICMPV6) {
			if (load_bytes(ctx, hook, inner_offset + 40, &icmp_type, 1) < 0 ||
				(icmp_type >= 133 && icmp_type <= 137))
				return fallback(hook);
		}
		inner_ecn = (bpf_ntohl(ip.version_class_flow) >> 20) & 3;
		fib.family = AF_INET6;
		fib.tos = ip.version_class_flow & bpf_htonl(0x0fffffff);
		__builtin_memcpy(fib.src, ip.source, 16);
		__builtin_memcpy(fib.dst, ip.destination, 16);
		flow.version = 6;
		flow.protocol = ip.next_header;
		flow.tos = (bpf_ntohl(ip.version_class_flow) >> 20) & 0xff;
		__builtin_memcpy(flow.local, ip.source, 16);
		__builtin_memcpy(flow.remote, ip.destination, 16);
	} else {
		return fallback(hook);
	}
	if (bearer) {
		__u32 header = version == 4 ? 20 : 40;
		if (flow_ports(ctx, hook, &flow, inner_offset + header, inner_length - header, 1) < 0 ||
			!uplink_filter_matches(bearer, &flow))
			return fallback(hook);
	}
	/* RFC 6040 clause 4.2 normal decapsulation, as the portable path's
	 * decapsulateECN: Not-ECT under CE is dropped there, so it falls back. */
	if (session->flags & SESSION_ECN_DECAP) {
		if ((inner_ecn == 0 && outer_ecn != 0) || (inner_ecn == 1 && outer_ecn == 2) ||
			(inner_ecn == 3 && outer_ecn == 1)) {
			/* XDP counts it only for a packet it forwards; a packet it
			 * passes up is counted by the TCX stage. */
			if (hook == HOOK_TCX)
				add_counter(COUNTER_ECN_DECAP_UNEXPECTED, 1);
			else
				unexpected_ecn = 1;
		}
		if (inner_ecn == 0 && outer_ecn == 3)
			return fallback(hook);
		if (inner_ecn != 0 && inner_ecn != 3 &&
			(outer_ecn == 3 || (inner_ecn == 2 && outer_ecn == 1)))
			new_ecn = outer_ecn;
	}
	fib.tot_len = inner_length;
	if (route(ctx, hook, &fib, config, ingress_ifindex) < 0)
		return fallback(hook);
	if (hook == HOOK_XDP && !xdp_egress_ready(&fib))
		return XDP_PASS;
	if (bearer)
		admitted = police_dedicated(session, bearer, up_seid, DIRECTION_UPLINK, inner_length);
	else
		admitted = police(session, up_seid, DIRECTION_UPLINK, inner_length);
	if (admitted < 0) {
		if (hook == HOOK_TCX)
			add_counter(COUNTER_MISSING_STATE, 1);
		return fallback(hook);
	}
	if (!admitted)
		return drop_verdict(hook);
	if (unexpected_ecn)
		add_counter(COUNTER_ECN_DECAP_UNEXPECTED, 1);
	if (hook == HOOK_XDP) {
		if (bpf_xdp_adjust_head(ctx, OUTER_LENGTH) < 0) {
			add_counter(COUNTER_REWRITE_ERRORS, 1);
			return XDP_DROP;
		}
	} else if (bpf_skb_adjust_room(ctx, -OUTER_LENGTH, BPF_ADJ_ROOM_MAC,
			version == 4 ? BPF_F_ADJ_ROOM_DECAP_L3_IPV4 : BPF_F_ADJ_ROOM_DECAP_L3_IPV6) < 0) {
		add_counter(COUNTER_REWRITE_ERRORS, 1);
		return TCX_DROP;
	}
	/* Forwarding decrements the TTL / hop limit (RFC 791, RFC 8200), as the
	 * kernel does for the portable path's TUN writes. */
	if (version == 4) {
		if (rewrite_inner_ipv4(ctx, hook, new_ecn) < 0)
			goto rewrite_error;
	} else {
		__u8 hop_limit;
		if (load_bytes(ctx, hook, ETH_LENGTH + 7, &hop_limit, 1) < 0)
			goto rewrite_error;
		hop_limit -= 1;
		if (store_bytes(ctx, hook, ETH_LENGTH + 7, &hop_limit, 1) < 0)
			goto rewrite_error;
		if (new_ecn != 0xff) {
			__u8 second;
			if (load_bytes(ctx, hook, ETH_LENGTH + 1, &second, 1) < 0)
				goto rewrite_error;
			second = (second & 0xcf) | (new_ecn << 4);
			if (store_bytes(ctx, hook, ETH_LENGTH + 1, &second, 1) < 0)
				goto rewrite_error;
			add_counter(COUNTER_ECN_DECAP_MARKED, 1);
		}
	}
	record_usage(urr_id, up_seid, DIRECTION_UPLINK, inner_length);
	add_counter(COUNTER_UPLINK_PACKETS, 1);
	add_counter(COUNTER_UPLINK_BYTES, inner_length);
	if (bearer)
		add_counter(COUNTER_DEDICATED_UPLINK_PACKETS, 1);
	return finish(ctx, hook, &fib, config, version == 4 ? ETH_P_IP : ETH_P_IPV6);

rewrite_error:
	add_counter(COUNTER_REWRITE_ERRORS, 1);
	return drop_verdict(hook);
}

static __always_inline int downlink(void *ctx, int hook, const struct fastpath_config *config,
	__u16 ether_type, __u32 ingress_ifindex)
{
	struct session_value *session;
	struct bearer_value *bearer = 0;
	struct bpf_fib_lookup fib = {};
	struct outer_headers outer = {};
	struct flow flow = {};
	__u64 *owner;
	__u64 up_seid;
	__u64 revision;
	__u32 inner_length;
	__u32 header_length;
	__u32 sgw_ip;
	__u32 sgw_teid;
	__u32 outer_tos;
	__u32 urr_id;
	int gate_open;
	int ecn_copy;
	__u8 inner_ecn;
	__u8 version;
	__s64 sum;

	if (ether_type == ETH_P_IP) {
		struct ipv4_header ip;
		if (load_bytes(ctx, hook, ETH_LENGTH, &ip, sizeof(ip)) < 0)
			return not_owned(hook);
		owner = bpf_map_lookup_elem(&ue_ipv4, &ip.destination);
		if (!owner)
			return not_owned(hook);
		up_seid = *owner;
		session = find_session(up_seid, &revision);
		inner_length = bpf_ntohs(ip.total_length);
		if (!session || !(session->flags & SESSION_HAS_IPV4) || ip.destination != session->ue_ipv4 ||
			ip.version_ihl != 0x45 || (ip.fragment_offset & bpf_htons(0x3fff)) != 0 || ip.ttl <= 1 ||
			!frame_length_ok(ctx, hook, inner_length) || ip.source == 0 ||
			(bpf_ntohl(ip.source) >> 28) == 0xe || !ipv4_header_valid(&ip))
			return fallback(hook);
		{
			__u32 source[1] = { ip.source };
			__u32 destination[1] = { ip.destination };
			if (transport_needs_portable(ctx, hook, ETH_LENGTH + 20, ip.protocol, 4,
					source, destination, inner_length - 20))
				return fallback(hook);
		}
		inner_ecn = ip.tos & 3;
		version = 4;
		header_length = 20;
		flow.version = 4;
		flow.protocol = ip.protocol;
		flow.tos = ip.tos;
		flow.local[0] = ip.destination;
		flow.remote[0] = ip.source;
	} else {
		struct ipv6_header ip;
		__u64 prefix;
		if (load_bytes(ctx, hook, ETH_LENGTH, &ip, sizeof(ip)) < 0)
			return not_owned(hook);
		__builtin_memcpy(&prefix, ip.destination, 8);
		owner = bpf_map_lookup_elem(&ue_ipv6, &prefix);
		if (!owner)
			return not_owned(hook);
		up_seid = *owner;
		session = find_session(up_seid, &revision);
		inner_length = bpf_ntohs(ip.payload_length) + 40;
		if (!session || !(session->flags & SESSION_HAS_IPV6) ||
			ip.destination[0] != session->ue_ipv6_prefix[0] || ip.destination[1] != session->ue_ipv6_prefix[1] ||
			ip.hop_limit <= 1 || !frame_length_ok(ctx, hook, inner_length) ||
			ipv6_skips_fast_path(ip.next_header) || !ipv6_global_unicast(ip.source) ||
			!ipv6_global_unicast(ip.destination))
			return fallback(hook);
		if (ip.next_header == IPPROTO_ICMPV6) {
			__u8 icmp_type;
			if (load_bytes(ctx, hook, ETH_LENGTH + 40, &icmp_type, 1) < 0 ||
				(icmp_type >= 133 && icmp_type <= 137))
				return fallback(hook);
		}
		if (transport_needs_portable(ctx, hook, ETH_LENGTH + 40, ip.next_header, 6,
				ip.source, ip.destination, inner_length - 40))
			return fallback(hook);
		inner_ecn = (bpf_ntohl(ip.version_class_flow) >> 20) & 3;
		version = 6;
		header_length = 40;
		flow.version = 6;
		flow.protocol = ip.next_header;
		flow.tos = (bpf_ntohl(ip.version_class_flow) >> 20) & 0xff;
		__builtin_memcpy(flow.local, ip.destination, 16);
		__builtin_memcpy(flow.remote, ip.source, 16);
	}
	/* A GRO/GSO aggregate cannot carry one GTP-U length per segment. XDP
	 * frames are never aggregates: the program is not attached with
	 * xdp.frags, and frame_length_ok ties the frame to one IP packet. */
	if (hook == HOOK_TCX && ((struct __sk_buff *)ctx)->gso_segs > 1)
		return fallback(hook);
	/* TS 23.401 clause 4.7.2.2: the downlink packet filters of the PDN's
	 * dedicated bearers, in precedence order, select the bearer; a packet
	 * none of them matches takes the default bearer. */
	if (session->flags & SESSION_HAS_TFT) {
		struct session_key key = { .up_seid = up_seid, .revision = revision };
		struct classifier *classifier = bpf_map_lookup_elem(&classifiers, &key);
		__u32 slot;
		if (!classifier) {
			if (hook == HOOK_TCX)
				add_counter(COUNTER_MISSING_STATE, 1);
			return fallback(hook);
		}
		if (flow_ports(ctx, hook, &flow, ETH_LENGTH + header_length,
				inner_length - header_length, 0) < 0)
			return fallback(hook);
		slot = classify_downlink(classifier, &flow);
		if (slot != 0) {
			bearer = find_bearer(up_seid, revision, slot);
			if (!bearer) {
				if (hook == HOOK_TCX)
					add_counter(COUNTER_MISSING_STATE, 1);
				return fallback(hook);
			}
		}
	}
	if (bearer) {
		sgw_ip = bearer->sgw_ip;
		sgw_teid = bearer->sgw_teid;
		outer_tos = bearer->outer_tos;
		urr_id = bearer->urr_id;
		gate_open = (bearer->flags & BEARER_DOWNLINK_GATE) != 0;
		ecn_copy = (bearer->flags & BEARER_ECN_COPY) != 0;
	} else {
		sgw_ip = session->sgw_ip;
		sgw_teid = session->sgw_teid;
		outer_tos = session->outer_tos;
		urr_id = session->urr_id;
		gate_open = (session->flags & SESSION_DOWNLINK_GATE) != 0;
		ecn_copy = (session->flags & SESSION_ECN_COPY) != 0;
	}
	if (!gate_open)
		return fallback(hook);
	fib.family = AF_INET;
	fib.src[0] = config->local_ip;
	fib.dst[0] = sgw_ip;
	fib.tot_len = inner_length + OUTER_LENGTH;
	if (route(ctx, hook, &fib, config, ingress_ifindex) < 0)
		return fallback(hook);
	if (hook == HOOK_XDP && !xdp_egress_ready(&fib))
		return XDP_PASS;
	{
		int admitted;
		if (bearer)
			admitted = police_dedicated(session, bearer, up_seid, DIRECTION_DOWNLINK, inner_length);
		else
			admitted = police(session, up_seid, DIRECTION_DOWNLINK, inner_length);
		if (admitted < 0) {
			if (hook == HOOK_TCX)
				add_counter(COUNTER_MISSING_STATE, 1);
			return fallback(hook);
		}
		if (!admitted)
			return drop_verdict(hook);
	}
	/* Forwarding into the tunnel decrements the inner TTL / hop limit as
	 * the kernel does before the portable path reads its TUN device. */
	if (version == 4) {
		if (rewrite_inner_ipv4(ctx, hook, 0xff) < 0)
			goto rewrite_error;
	} else {
		__u8 hop_limit;
		if (load_bytes(ctx, hook, ETH_LENGTH + 7, &hop_limit, 1) < 0)
			goto rewrite_error;
		hop_limit -= 1;
		if (store_bytes(ctx, hook, ETH_LENGTH + 7, &hop_limit, 1) < 0)
			goto rewrite_error;
	}
	if (hook == HOOK_XDP) {
		/* Grow the frame at the front; the old Ethernet header ends up
		 * inside the new outer headers and is overwritten below. */
		if (bpf_xdp_adjust_head(ctx, -OUTER_LENGTH) < 0)
			goto rewrite_error;
	} else if (bpf_skb_adjust_room(ctx, OUTER_LENGTH, BPF_ADJ_ROOM_MAC,
			BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP) < 0) {
		goto rewrite_error;
	}
	/* TS 29.281 clause 5.1 G-PDU in UDP/IPv4. The outer DS field carries the
	 * selected bearer's FAR transport level marking (TS 29.244 clause
	 * 5.4.13) and the inner packet keeps its own; RFC 6040 normal-mode peers
	 * also get the inner ECN field, as the portable sender does. The IPv4
	 * UDP checksum is optional (RFC 768) and left zero. */
	outer.ip.version_ihl = 0x45;
	outer.ip.tos = (__u8)outer_tos | (ecn_copy ? inner_ecn : 0);
	outer.ip.total_length = bpf_htons(inner_length + OUTER_LENGTH);
	outer.ip.fragment_offset = bpf_htons(0x4000);
	outer.ip.ttl = 64;
	outer.ip.protocol = IPPROTO_UDP;
	outer.ip.source = config->local_ip;
	outer.ip.destination = sgw_ip;
	sum = bpf_csum_diff(0, 0, (__u32 *)&outer.ip, sizeof(outer.ip), 0);
	if (sum < 0)
		goto rewrite_error;
	outer.ip.checksum = ~fold_checksum(sum);
	outer.udp.source = bpf_htons(GTPU_PORT);
	outer.udp.destination = bpf_htons(GTPU_PORT);
	outer.udp.length = bpf_htons(inner_length + 16);
	outer.gtp.flags = GTPU_FLAGS_PLAIN;
	outer.gtp.message_type = GTPU_MESSAGE_GPDU;
	outer.gtp.length = bpf_htons(inner_length);
	outer.gtp.teid = bpf_htonl(sgw_teid);
	if (store_bytes(ctx, hook, ETH_LENGTH, &outer, sizeof(outer)) < 0)
		goto rewrite_error;
	record_usage(urr_id, up_seid, DIRECTION_DOWNLINK, inner_length);
	add_counter(COUNTER_DOWNLINK_PACKETS, 1);
	add_counter(COUNTER_DOWNLINK_BYTES, inner_length);
	if (bearer)
		add_counter(COUNTER_DEDICATED_DOWNLINK_PACKETS, 1);
	return finish(ctx, hook, &fib, config, ETH_P_IP);

rewrite_error:
	add_counter(COUNTER_REWRITE_ERRORS, 1);
	return drop_verdict(hook);
}

static __always_inline int process(void *ctx, int hook, __u32 ingress_ifindex)
{
	struct ethernet_header ethernet;
	struct ipv4_header ip;
	struct fastpath_config *config;
	__u32 zero = 0;

	config = bpf_map_lookup_elem(&configuration, &zero);
	if (!config || config->local_ip == 0)
		return not_owned(hook);
	if (load_bytes(ctx, hook, 0, &ethernet, sizeof(ethernet)) < 0)
		return not_owned(hook);
	if (ethernet.protocol == bpf_htons(ETH_P_IPV6))
		return downlink(ctx, hook, config, ETH_P_IPV6, ingress_ifindex);
	if (ethernet.protocol != bpf_htons(ETH_P_IP) ||
		load_bytes(ctx, hook, ETH_LENGTH, &ip, sizeof(ip)) < 0)
		return not_owned(hook);
	if (ip.destination == config->local_ip) {
		struct udp_header udp;
		if (ip.version_ihl != 0x45 || ip.protocol != IPPROTO_UDP ||
			(ip.fragment_offset & bpf_htons(0x3fff)) != 0 ||
			load_bytes(ctx, hook, ETH_LENGTH + 20, &udp, sizeof(udp)) < 0 ||
			udp.destination != bpf_htons(GTPU_PORT))
			return not_owned(hook);
		return uplink(ctx, hook, config, &ip, ingress_ifindex);
	}
	return downlink(ctx, hook, config, ETH_P_IP, ingress_ifindex);
}

SEC("tcx/ingress")
int pgwu_ingress(struct __sk_buff *skb)
{
	return process(skb, HOOK_TCX, skb->ingress_ifindex);
}

SEC("xdp")
int pgwu_xdp(struct xdp_md *ctx)
{
	return process(ctx, HOOK_XDP, ctx->ingress_ifindex);
}

char __license[] SEC("license") = "Dual MIT/GPL";
