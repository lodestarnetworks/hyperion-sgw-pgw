package controlstate

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// CheckIdentity compares the header of the journal at path with magic and
// identity, so an operator can check a changed configuration against the
// state before restarting with it. It reads the fixed header only, takes no
// lock and changes nothing, so it can run beside the running owner:
// compaction replaces the journal by rename, and the header never changes in
// place. It reports whether the journal has a header; a missing or empty
// journal is initialized under the configuration at the next start.
func CheckIdentity(path, magic string, identity []byte) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open control-state journal %q: %w", path, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect control-state journal %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("control-state journal %q is not a regular file", path)
	}
	header := make([]byte, headerBytes)
	switch n, err := io.ReadFull(file, header); {
	case n == 0 && errors.Is(err, io.EOF):
		return false, nil
	case errors.Is(err, io.ErrUnexpectedEOF):
		return true, fmt.Errorf("%w: truncated file header", ErrCorrupt)
	case err != nil:
		return true, fmt.Errorf("read control-state header %q: %w", path, err)
	}
	if expected := makeHeader(magic, identity); !equalBytes(header, expected) {
		return true, headerMismatch(path, header, expected)
	}
	return true, nil
}
