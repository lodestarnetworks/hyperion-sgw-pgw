// Package charging defines what the Gy, accounting and charging-record
// functions share with the PFCP clients.
package charging

// QuotaURRBase numbers the PFCP URRs that carry online-charging quotas:
// rating group index i uses QuotaURRBase+i, apart from the per-bearer
// telemetry URRs (TS 29.244 clause 5.2.2.2).
const QuotaURRBase uint32 = 0x50000000

// IsQuotaURR reports whether a usage report comes from an online-charging
// URR. Those count the same packets as the bearers' telemetry URRs, so
// volume accounting must not add both.
func IsQuotaURR(id uint32) bool { return id >= QuotaURRBase && id < QuotaURRBase+0x10000 }

// Quota is one rating group's grant as the PGW-U enforces it on a URR (TS
// 29.244 clause 5.2.2.2). With HasVolume and VolumeTotal zero nothing is
// forwarded; Unlimited only measures.
type Quota struct {
	URRID       uint32
	RatingGroup uint32
	Unlimited   bool
	// HasVolume: some volume quota applies; HasTotal, HasUplink and
	// HasDownlink say which. HasVolume alone (zero total) blocks.
	HasVolume              bool
	HasTotal               bool
	VolumeTotal            uint64
	HasUplink, HasDownlink bool
	Uplink, Downlink       uint64
	HasTime                bool
	TimeSeconds            uint32
	VolumeThreshold        uint64
	TimeThreshold          uint32
}
