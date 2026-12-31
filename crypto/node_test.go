package crypto

import (
	"testing"

	"github.com/Contraculto/hadron/api"
)

// mustTestKeyring returns an unlocked keyring for a fresh key locked with
// the passphrase "pass-<email>".
func mustTestKeyring(t *testing.T, email string) *Keyring {
	t.Helper()
	pass := []byte("pass-" + email)
	armored := mustLockedKey(t, email, pass)
	user := api.User{Keys: []api.Key{{ID: "k1", PrivateKey: armored}}}
	set, err := UnlockKeyring(user, nil, string(pass), nil)
	if err != nil {
		t.Fatal(err)
	}
	return set.User
}

func TestNodeKeyRoundTrip(t *testing.T) {
	parent := mustTestKeyring(t, "parent@test.local")
	nodePass := RandomPassphrase(32)
	nodeKR, lockedArmor, err := GenerateNodeKey("node@test.local", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	// The passphrase travels as a PGP message encrypted to the parent.
	passMsg, err := parent.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotPass, err := parent.DecryptArmored(passMsg)
	if err != nil {
		t.Fatal(err)
	}
	unlocked, err := UnlockNodeKey(lockedArmor, gotPass)
	if err != nil {
		t.Fatal(err)
	}
	if unlocked.PublicFingerprint() != nodeKR.PublicFingerprint() {
		t.Fatal("unlocked node key != generated node key")
	}
	// The locked armor must not open with a wrong passphrase.
	if _, err := UnlockNodeKey(lockedArmor, RandomPassphrase(32)); err == nil {
		t.Fatal("expected unlock with wrong passphrase to fail")
	}
}

func TestNameHash(t *testing.T) {
	h := NameHash("report.pdf", []byte("hash-key"))
	if len(h) != 64 {
		t.Fatalf("hash = %q (len %d), want 64 hex chars", h, len(h))
	}
	if h != NameHash("report.pdf", []byte("hash-key")) {
		t.Fatal("not deterministic")
	}
	if h == NameHash("other.pdf", []byte("hash-key")) {
		t.Fatal("collision between different names")
	}
	if h == NameHash("report.pdf", []byte("other-hash-key")) {
		t.Fatal("collision between different hash keys")
	}
}

// TestNodeKeyPacketFitsServerLimit pins the upload draft bug: Proton's
// create-file endpoint rejects ContentKeyPacket values longer than 255 chars.
// RSA-2048 node keys (the old default) produce ~364-char packets; node keys
// must be Curve25519 like official clients (~128 chars).
func TestNodeKeyPacketFitsServerLimit(t *testing.T) {
	nodeKR, _, err := GenerateNodeKey("node@test.local", RandomPassphrase(32))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	packet, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) > 255 {
		t.Fatalf("key packet = %d chars, server limit is 255", len(packet))
	}
}
