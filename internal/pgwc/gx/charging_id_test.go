package gx

import (
	"bytes"
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

func TestInitialAccessNetworkChargingID(t *testing.T) {
	initial := gateway.PolicyRequest{ChargingID: 0x01020304, APN: "ims"}
	for _, addr := range []string{"10.20.30.40", "fd27::17"} {
		mark := config.GxPeer{ChargingAddress: addr}
		req := initialCredit(mark, "test-session", initial)
		ident := singleAVP(req.AVP, avp.AccessNetworkChargingIdentifierGx, vendor)
		anchor := singleAVP(req.AVP, avp.AccessNetworkChargingAddress, vendor)
		if ident == nil || anchor == nil || ident.Flags != avp.Mbit|avp.Vbit || anchor.Flags != avp.Mbit|avp.Vbit {
			t.Fatal("missing charging correlation or required flags")
		}
		got, ok := ident.Data.(*diam.GroupedAVP)
		if !ok || len(got.AVP) != 1 || !bytes.Equal(singleValue(got.AVP, avp.AccessNetworkChargingIdentifierValue, vendor), []byte{1, 2, 3, 4}) {
			t.Fatal("initial charging ID or rule scope")
		}
		if v, ok := anchor.Data.(datatype.Address); !ok || net.IP(v).String() != addr {
			t.Fatal("incorrect charging anchor")
		}
	}
	for _, req := range []*diam.Message{initialCredit(config.GxPeer{}, "test-session", initial), initialCredit(config.GxPeer{ChargingAddress: "10.20.30.40"}, "test-session", gateway.PolicyRequest{})} {
		if singleAVP(req.AVP, avp.AccessNetworkChargingIdentifierGx, vendor) != nil || singleAVP(req.AVP, avp.AccessNetworkChargingAddress, vendor) != nil {
			t.Fatal("unconfigured or missing identifier was advertised")
		}
	}
}
