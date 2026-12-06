package gtpucontrol

import (
	"log/slog"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// ExtensionNotifier is used after peer admission. Bound reports to each
// peer and log only protocol values, never packet contents or identities.
type ExtensionNotifier struct {
	limit PeerLimit
}

func (n *ExtensionNotifier) ForRejected(message, extension uint8, peer netip.Addr) []byte {
	if message != gtpu.MessageGPDU && message != gtpu.MessageEchoRequest {
		return nil
	}
	if !n.limit.Allow(peer.Unmap(), time.Now()) {
		return nil
	}
	slog.Error("required GTP-U extension unsupported", "message_type", message, "extension_type", extension)
	return gtpu.SupportedExtensionsNotification()
}
