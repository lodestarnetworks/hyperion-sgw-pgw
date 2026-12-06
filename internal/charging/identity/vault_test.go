package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testIMSI, testMSISDN, testIMEISV = "001010123456789", "447700900123", "3534490201234567"

func writeKey(t *testing.T, dir string, mode os.FileMode, content string) string {
	t.Helper()
	path := filepath.Join(dir, "identity.key")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func testConfig(t *testing.T, dir, key string) Config {
	return Config{Path: filepath.Join(dir, "pgw-c.identities"), KeyFile: key, Identity: []byte("pgw-c-test"), MaxBytes: 1 << 20}
}

func TestVaultSealsIdentitiesAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	key := writeKey(t, dir, 0o600, strings.Repeat("ab", 32)+"\n")
	vault, err := Open(testConfig(t, dir, key))
	if err != nil {
		t.Fatal(err)
	}
	ids := Identities{IMSI: testIMSI, MSISDN: testMSISDN, IMEISV: testIMEISV}
	if err := vault.Put("acct:1", ids); err != nil {
		t.Fatal(err)
	}
	if err := vault.Put("acct:2", Identities{IMSI: "001010000000002"}); err != nil {
		t.Fatal(err)
	}
	if err := vault.Put("acct:empty", Identities{}); err != nil || vault.Len() != 2 {
		t.Fatalf("empty put stored something: %v len=%d", err, vault.Len())
	}
	if err := vault.Delete("acct:2"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.identities"))
	if err != nil {
		t.Fatal(err)
	}
	for _, clear := range []string{testIMSI, testMSISDN, testIMEISV, "001010000000002"} {
		if bytes.Contains(raw, []byte(clear)) {
			t.Fatalf("vault file holds %s in clear", clear)
		}
	}
	info, err := os.Stat(filepath.Join(dir, "pgw-c.identities"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("vault mode %v %v", info.Mode(), err)
	}

	reopened, err := Open(testConfig(t, dir, key))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, ok, err := reopened.Get("acct:1")
	if err != nil || !ok || got != ids {
		t.Fatalf("reopened identities ok=%v err=%v match=%v", ok, err, got == ids)
	}
	if _, ok, _ := reopened.Get("acct:2"); ok {
		t.Fatal("deleted identities survived a restart")
	}
	if keys := reopened.Keys(); len(keys) != 1 || keys[0] != "acct:1" {
		t.Fatalf("keys %v", keys)
	}
}

func TestVaultRefusesWrongKeyAndLooseKeyFiles(t *testing.T) {
	dir := t.TempDir()
	key := writeKey(t, dir, 0o600, strings.Repeat("01", 32))
	vault, err := Open(testConfig(t, dir, key))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Put("cdr:1", Identities{IMSI: testIMSI}); err != nil {
		t.Fatal(err)
	}
	vault.Close()
	wrong := writeKey(t, t.TempDir(), 0o600, strings.Repeat("02", 32))
	if _, err := Open(testConfig(t, dir, wrong)); err == nil {
		t.Fatal("opened the vault with the wrong key")
	}
	loose := writeKey(t, t.TempDir(), 0o640, strings.Repeat("01", 32))
	if _, err := Open(testConfig(t, t.TempDir(), loose)); err == nil {
		t.Fatal("accepted a group-readable key file")
	}
	short := writeKey(t, t.TempDir(), 0o600, "0123")
	if _, err := Open(testConfig(t, t.TempDir(), short)); err == nil {
		t.Fatal("accepted a short key")
	}
	if _, err := Open(testConfig(t, t.TempDir(), "")); err == nil {
		t.Fatal("opened without a key file")
	}
}

// A sealed record is bound to its key: moving it under another key fails.
func TestVaultBindsCiphertextToItsKey(t *testing.T) {
	dir := t.TempDir()
	vault, err := Open(testConfig(t, dir, writeKey(t, dir, 0o600, strings.Repeat("cd", 32))))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if err := vault.Put("a", Identities{IMSI: testIMSI}); err != nil {
		t.Fatal(err)
	}
	vault.mu.Lock()
	vault.entries["b"] = vault.entries["a"]
	vault.mu.Unlock()
	if _, _, err := vault.Get("b"); err == nil {
		t.Fatal("a record opened under another key")
	}
}

func TestIdentitiesNeverPrintOrMarshal(t *testing.T) {
	ids := Identities{IMSI: testIMSI, MSISDN: testMSISDN, IMEISV: testIMEISV}
	for _, text := range []string{fmt.Sprint(ids), fmt.Sprintf("%v %+v %#v %s", ids, ids, ids, ids), fmt.Sprintf("%v", &ids)} {
		if strings.Contains(text, testIMSI) || strings.Contains(text, testMSISDN) || strings.Contains(text, testIMEISV) {
			t.Fatalf("identities printed: %s", text)
		}
	}
	if raw, err := json.Marshal(struct{ IDs Identities }{ids}); err == nil {
		t.Fatalf("identities marshalled: %s", raw)
	}
}

func TestCDRStateBoundToRecorderAndDistinctFromVaultEntries(t *testing.T) {
	dir := t.TempDir()
	v, err := Open(testConfig(t, dir, writeKey(t, dir, 0o600, strings.Repeat("cd", 32))))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	owner := []byte("pgwc-cdr-fixture")
	plain := []byte("synthetic CDR snapshot")
	frame, err := v.SealCDRState(owner, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.OpenCDRState(owner, frame); err != nil || !bytes.Equal(plain, got) {
		t.Fatal("matching owner could not recover its snapshot", err)
	}
	if _, err := v.OpenCDRState([]byte("sgwc-cdr-fixture"), frame); err == nil {
		t.Fatal("different recorder owner accepted the snapshot")
	}
	if _, err := v.openBytes(frame, aad(string(owner))); err == nil {
		t.Fatal("private CDR frame opened as an identity-vault entry")
	}
	frame[len(frame)-1] ^= 1
	if _, err := v.OpenCDRState(owner, frame); err == nil {
		t.Fatal("altered private snapshot passed authentication")
	}
}
