package controlstate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

// VerifyStoppedDigest binds offline conversion evidence to the actual file
// descriptor protected by the stable writer lock, without reopening its path.
func (j *Journal) VerifyStoppedDigest(expected string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.strictlyRecovered || j.closed || j.started || j.stats.RecoveredTail || j.stats.Starts == 0 || j.stats.ExtendedRecords != 0 || len(expected) != 64 {
		return errors.New("requires a strictly recovered format-1 journal with known provenance")
	}
	digest := sha256.New()
	if n, err := io.Copy(digest, io.NewSectionReader(j.file, 0, j.stats.Bytes)); err != nil || n != j.stats.Bytes || hex.EncodeToString(digest.Sum(nil)) != expected {
		return errors.New("stopped journal differs from the enrolled reference digest")
	}
	return nil
}
