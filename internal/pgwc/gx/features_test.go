package gx

import (
	"fmt"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.212 clause 5.4.1: a post-Rel-7 PCEF lists its features in the first
// CCR of the session, M bit cleared, and the PCRF answers with the common set.
func TestInitialRequestAdvertisesSupportedFeatures(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			r := newPGWRig(t, rigOptions{gx: func(c *config.GxPeer) {
				c.SupportedFeatures = enabled
				c.RetainSubscribedQoS = true // strict answer checks
			}})
			// The PCRF keeps the subscribed QoS and answers with the common features.
			r.pcrf.SetResponder(initialOnly(func(p *gxtest.PCRF, req gxtest.Request) *diam.Message {
				a := p.Answer(req, diam.Success)
				if gxtest.Single(req.Msg.AVP, avp.SupportedFeatures, gxtest.Vendor) != nil {
					a.NewAVP(avp.SupportedFeatures, avp.Vbit, gxtest.Vendor, &diam.GroupedAVP{AVP: []*diam.AVP{
						diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(gxtest.Vendor)),
						diam.NewAVP(avp.FeatureListID, avp.Vbit, gxtest.Vendor, datatype.Unsigned32(1)),
						diam.NewAVP(avp.FeatureList, avp.Vbit, gxtest.Vendor, datatype.Unsigned32(1)),
					}})
				}
				return a
			}))
			if cause, _ := r.attach("001010000000001"); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("Create Session cause %d", cause)
			}
			initial := r.pcrf.Requests()[0].Msg
			features := gxtest.All(initial.AVP, avp.SupportedFeatures, gxtest.Vendor)
			if !enabled {
				if len(features) != 0 {
					t.Fatal("Supported-Features sent while disabled")
				}
				return
			}
			if len(features) != 1 || features[0].Flags != avp.Vbit {
				t.Fatalf("want one Supported-Features with only the V bit, got %d", len(features))
			}
			group := features[0].Data.(*diam.GroupedAVP).AVP
			if gxtest.Number(group, avp.VendorID, 0) != int64(gxtest.Vendor) || gxtest.Number(group, avp.FeatureListID, gxtest.Vendor) != 1 || gxtest.Number(group, avp.FeatureList, gxtest.Vendor) != 1 {
				t.Fatal("Supported-Features must name 3GPP, Feature-List-ID 1 and the Rel8 bit")
			}
		})
	}
}
