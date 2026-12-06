package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

func TestG5KilledOwnerRestoresTriggerBeforeAnyRadioAnswer(t *testing.T) {
	const helperEnv = "SGW_TEST_G5_KILLED_OWNER"
	const marker = "G5_GRANT_COMMITTED"
	const limit = 4 << 20
	owner := []byte("synthetic SGW-C crash fixture")
	if path := os.Getenv(helperEnv); path != "" {
		w, live, err := session.OpenWAL(path+".primary", limit, owner, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if err = w.Start(); err != nil {
			t.Fatal(err)
		}
		st := session.NewStoreWithPersister(10, w)
		if err = st.Restore(live); err != nil {
			t.Fatal(err)
		}
		p := live[0]
		r := g5Receipt{Binding: g5Owner(p, 5), S11Key: commandKey{netip.AddrPortFrom(p.MMEControl.IP, 39001), 0x801010}, S5Key: commandKey{netip.AddrPortFrom(p.PGWControl.IP, 2123), 0x900001}, CommandHash: sha256.Sum256([]byte("synthetic crash command")), UplinkBPS: 32000, DownlinkBPS: 64000}
		l := g5MustOpen(t, path, owner, st)
		if _, _, err = l.claim(r); err != nil {
			t.Fatal(err)
		}
		wire := g5Bytes(t, g5TestMessage(t, r, 97))
		if err = l.trigger(r.S11Key, sha256.Sum256(wire), wire); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(os.Stdout, marker)
		time.Sleep(time.Minute)
		return
	}

	path, _, _, _ := g5Fixture(t)
	w, _, err := session.OpenWAL(path+".primary", limit, owner, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	st := session.NewStoreWithPersister(10, w)
	createDeleteTestSession(t, st, netip.MustParseAddr("127.86.0.8"), "test", 0)
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestG5KilledOwnerRestoresTriggerBeforeAnyRadioAnswer$")
	cmd.Env = append(os.Environ(), helperEnv+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(out)
	ready := false
	for scanner.Scan() {
		if scanner.Text() == marker {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("child did not record the triggered grant")
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err == nil {
		t.Fatal("fixture exited normally")
	}
	if err = CheckG5Rollback(path, owner); err == nil {
		t.Fatal("stopped owner admitted an uncertain radio outcome")
	}

	w, live, err := session.OpenWAL(path+".primary", limit, owner, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if len(live) != 1 {
		t.Fatal("expected one durable seed PDN")
	}
	st = session.NewStoreWithPersister(10, w)
	if err = st.Restore(live); err != nil {
		t.Fatal(err)
	}
	l := g5MustOpen(t, path, owner, st)
	active := l.active()
	if len(active) != 1 {
		t.Fatal("killed owner lost its single outstanding command")
	}
	r := active[0]
	wire := g5Bytes(t, g5TestMessage(t, r, 97))
	if r.Binding != g5Owner(live[0], 5) || r.Phase != g5Triggered || !bytes.Equal(wire, r.Grant) || r.StartedAt <= 0 || len(r.Result) != 0 {
		t.Fatal("crash produced an unbound grant or a radio result")
	}
	if got, ok := l.byS5(r.S5Key); !ok || got.S11Key != r.S11Key || !l.pendingPDN(r.Binding.PDN) {
		t.Fatal("crash lost hop correlation or PDN lock")
	}
	if err = l.finish(r.S11Key, g5Bytes(t, g5TestMessage(t, r, 98))); err != nil {
		t.Fatal(err)
	}
	if err = l.close(); err != nil {
		t.Fatal(err)
	}
	if err = CheckG5Rollback(path, owner); err != nil {
		t.Fatal(err)
	}
}
