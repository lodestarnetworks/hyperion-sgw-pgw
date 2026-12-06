package gateway

import (
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestDeletionDoesNotAllocateBearerRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bearers map[uint8]session.Bearer
	}{
		{"default", nil},
		{"dedicated", map[uint8]session.Bearer{6: {EBI: 6}, 7: {EBI: 7}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := session.Session{PFCPControlSEID: 7, PFCPUserSEID: 11, DedicatedBearers: tc.bearers}
			var result pfcpclient.Session
			allocs := testing.AllocsPerRun(100, func() { result = userPlaneDeletion(&current) })
			if allocs != 0 || result.CPSEID != 7 || result.UPSEID != 11 {
				t.Errorf("preparing deletion took %.1f allocations with SEIDs %d/%d", allocs, result.CPSEID, result.UPSEID)
			}
		})
	}
}
