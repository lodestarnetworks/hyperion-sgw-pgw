package pfcpclient

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/pathreport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// PathReportCounts counts validated peer entries, including repeated reports
// on new PFCP transactions. Retransmissions use the transport response cache.
func (c *Client) PathReportCounts() (failed, recovered uint64) {
	return c.pathFailureReports.Load(), c.pathRecoveryReports.Load()
}

// TS 29.244 5.10A and 7.4.5.2.1. Reports have node scope. A peer path alarm
// does not prove that any individual UE or bearer has been released.
func (c *Client) handlePathReport(request pfcp.Message) *pfcp.Message {
	c.errorGate.RLock()
	defer c.errorGate.RUnlock()
	a, ok := c.Association()
	return pathreport.Receive(request, c.config.Advertise, a.NodeAddress, a.NodeFQDN, ok && c.reconciled, func(report pfcp.NodePathReport) {
		c.pathFailureReports.Add(uint64(len(report.Failed)))
		c.pathRecoveryReports.Add(uint64(len(report.Recovered)))
		if c.config.OnPathReport != nil {
			for _, peer := range report.Failed {
				c.config.OnPathReport(peer, false)
			}
			for _, peer := range report.Recovered {
				c.config.OnPathReport(peer, true)
			}
		}
	})
}
