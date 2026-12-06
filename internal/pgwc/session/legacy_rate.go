package session

import "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"

// WithReleaseARateWitness holds the PGW writer lock through the caller's
// final SGW publication. Open never starts a new PGW recovery epoch.
func WithReleaseARateWitness(path string, limit int64, identity []byte, digest string, inspect func([]Session, map[uint64]bool) error) error {
	if err := controlstate.RequireRollbackOwner(path); err != nil {
		return err
	}
	creates := make(map[uint64]bool)
	observe := func(r walRecord) {
		if r.Operation == walOperationUpsert && r.Session.Revision == 1 {
			creates[r.Session.ID] = true
		} else {
			delete(creates, r.Session.ID)
		}
	}
	w, live, err := openObservedWAL(path, limit, identity, 0, true, observe)
	if err != nil {
		return err
	}
	defer w.Close()
	if err = w.journal.VerifyStoppedDigest(digest); err != nil {
		return err
	}
	return inspect(live, creates)
}
