package claims

import "testing"

type sessionKey uint64
type addressKey string

func TestClaimsBlockSharedKeysUntilRelease(t *testing.T) {
	var set Set
	first := set.Take([]any{sessionKey(1), addressKey("10.0.0.1")})
	if set.Holder([]any{sessionKey(2), addressKey("10.0.0.2")}) != nil {
		t.Fatal("an unrelated transition was held back")
	}
	if set.Holder([]any{sessionKey(2), addressKey("10.0.0.1")}) != first {
		t.Fatal("a transition sharing an address was not held back")
	}
	// Distinct key types never collide, even with equal values.
	if set.Holder([]any{uint64(1)}) != nil {
		t.Fatal("a key of another kind collided")
	}
	select {
	case <-first.Done():
		t.Fatal("claim settled before release")
	default:
	}
	set.Release(first)
	<-first.Done()
	if set.Holder([]any{sessionKey(1), addressKey("10.0.0.1")}) != nil || set.Len() != 0 {
		t.Fatal("released keys remain claimed")
	}
}
