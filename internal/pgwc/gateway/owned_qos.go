package gateway

import (
	"context"
	"errors"
	"math"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

var ErrAmendmentOwnerRecovering = errors.New("pgwc: conditional QoS amendment awaits recovered worker")

// DedicatedQoSOwner identifies the committed PDN revision at the time a
// TS 29.212 §4.5.2.0 named QoS amendment was admitted. A bearer removal and
// recreation require two different committed revisions, even if the EBI,
// policy name and local tunnel are eventually reused.
type DedicatedQoSOwner struct {
	Session, Revision uint64
	EBI               uint8
	Tunnel            session.FTEID
}

func (o DedicatedQoSOwner) Valid() bool {
	return o.Session != 0 && o.Revision > 0 && o.Revision < math.MaxUint64 && o.EBI >= 5 && o.EBI <= 15 && o.Tunnel.TEID != 0 && o.Tunnel.IP.IsValid() && !o.Tunnel.IP.IsUnspecified()
}

func bearerQoS(b session.Bearer) DedicatedBearerQoS {
	return DedicatedBearerQoS{QCI: b.QCI, ARP: b.ARP, PreemptionCapable: b.PreemptionCapable, PreemptionVulnerable: b.PreemptionVulnerable, UplinkMBR: b.UplinkMBR, DownlinkMBR: b.DownlinkMBR, UplinkGBR: b.UplinkGBR, DownlinkGBR: b.DownlinkGBR}
}

func (o DedicatedQoSOwner) matches(s session.Session, b session.Bearer, desired DedicatedBearerQoS) bool {
	return s.ID == o.Session && b.EBI == o.EBI && b.PGWUser == o.Tunnel &&
		(s.Revision == o.Revision || s.Revision == o.Revision+1 && bearerQoS(b) == desired)
}

func (g *Gateway) AmendOwnedDedicatedQoS(ctx context.Context, gxID, policy string, owner DedicatedQoSOwner, qos DedicatedBearerQoS) (session.Bearer, error) {
	if gxID == "" || !session.ValidPolicyID(policy) || !owner.Valid() {
		return session.Bearer{}, ErrBearerNotFound
	}
	return g.updateDedicatedBearer(ctx, owner.Session, owner.EBI, policy, qos, gxID, &owner)
}
