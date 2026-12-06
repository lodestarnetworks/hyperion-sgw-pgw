//go:build unix

package recoverystate

import (
	"os"
	"syscall"
	"testing"
)

// Durable state directories must not be group- or world-writable. Run the
// tests with the umask the services use (UMask=0077) so temporary directories
// pass that check whatever the developer's own umask is.
func TestMain(m *testing.M) {
	syscall.Umask(0o077)
	os.Exit(m.Run())
}
