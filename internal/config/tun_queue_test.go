package config

import (
	"strings"
	"testing"
)

func TestPGWUTUNTransmitQueueLength(t *testing.T) {
	const common = `management_listen: 10.200.70.1:8180
pfcp_listen: 10.200.70.1:8805
pfcp_advertise: 10.200.70.1
allowed_pgwc: [10.200.70.2]
s5_gtpu_listen: 10.200.70.1:2152
allowed_sgwu: [10.200.70.2]
tunnel_name: pgwtest
apn: internet
ue_pool_prefix: 10.100.1.0/24
ue_gateway: 10.100.1.1
state_file: /run/test/pgwu.wal
`
	for _, tc := range []struct {
		backend, raw string
		want         int
	}{
		{"kernel-gtp", "", 0}, {"kernel-gtp", "0", 0}, {"kernel-gtp", "4096", -1},
		{"userspace-development", "", 0}, {"userspace-development", "1", 1},
		{"tun-multiqueue", "4096", 4096}, {"tun-multiqueue", "65535", 65535},
		{"tun-multiqueue", "-1", -1}, {"tun-multiqueue", "65536", -1}, {"tun-multiqueue", "1.5", -1},
	} {
		t.Run(tc.backend+"/"+tc.raw, func(t *testing.T) {
			body := common + "datapath_backend: " + tc.backend + "\n"
			switch tc.backend {
			case "tun-multiqueue":
				body += "gtpu_workers: 2\n"
			case "kernel-gtp":
				body += "kernel_gtp_ownership_file: /run/test/pgwu.owner\n"
			}
			if tc.raw != "" {
				body += "tun_tx_queue_length: " + tc.raw + "\n"
			}
			got, err := LoadPGWU(writeConfig(t, "pgw-u.yaml", body))
			if tc.want < 0 {
				if err == nil || !strings.Contains(err.Error(), "tun_tx_queue_length") {
					t.Fatalf("unexpected result %v", err)
				}
				return
			}
			if err != nil || int(got.TUNTXQueueLength) != tc.want {
				t.Fatalf("queue length %d, error %v, want %d", got.TUNTXQueueLength, err, tc.want)
			}
		})
	}
}
