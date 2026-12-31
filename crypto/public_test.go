package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/Contraculto/hadron/api"
)

func publicArmorOf(t *testing.T, e *openpgp.Entity) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestDecryptArmoredInlineCheckedWithPublicSigner(t *testing.T) {
	parentPass := []byte("parent-pass")
	parentArmor := mustLockedKey(t, "parent@test.local", parentPass)
	parentKR, err := UnlockNodeKey(parentArmor, parentPass)
	if err != nil {
		t.Fatal(err)
	}
	signer := mustTestKeyring(t, "signer@test.local")

	msg, err := parentKR.EncryptArmoredSigned([]byte("hello-name"), nil, signer)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := parentKR.DecryptArmoredInlineChecked(msg); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("expected ErrUnknownSigner without signer public key, got %v", err)
	}

	// Build a public-only keyring from armored public keys and verify with it.
	signerEntity := signer.entities[0]
	pubKR, err := PublicKeyringFromArmored([]string{publicArmorOf(t, signerEntity)})
	if err != nil {
		t.Fatal(err)
	}
	plain, ok, err := parentKR.DecryptArmoredInlineChecked(msg, pubKR)
	if err != nil || !ok || string(plain) != "hello-name" {
		t.Fatalf("public keyring verify = plain=%q ok=%v err=%v", plain, ok, err)
	}

	unsigned, err := parentKR.EncryptArmored([]byte("legacy"), nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, ok, err = parentKR.DecryptArmoredInlineChecked(unsigned, pubKR)
	if err != nil || ok || string(plain) != "legacy" {
		t.Fatalf("unsigned = %q ok=%v err=%v", plain, ok, err)
	}

	mid := len(msg) / 2
	replacement := byte('A')
	if msg[mid] == 'A' {
		replacement = 'B'
	}
	tampered := msg[:mid] + string(replacement) + msg[mid+1:]
	if _, _, err := parentKR.DecryptArmoredInlineChecked(tampered, pubKR); err == nil {
		t.Fatal("tampered signed message accepted")
	}
}

func TestPublicKeyringFromArmoredRejectsBadInput(t *testing.T) {
	if _, err := PublicKeyringFromArmored(nil); err == nil {
		t.Fatal("nil keys accepted")
	}
	if _, err := PublicKeyringFromArmored([]string{"not a key"}); err == nil {
		t.Fatal("invalid armor accepted")
	}
}

func TestUnlockKeyringSkipsInactiveAndBrokenKeys(t *testing.T) {
	pass := "pw"
	goodArmor := mustLockedKey(t, "good@test.local", []byte(pass))
	badPassArmor := mustLockedKey(t, "bad@test.local", []byte("other-pass"))

	// Mixed Active flags: only Active==1 keys are attempted.
	keys := []api.Key{
		{ID: "active", PrivateKey: goodArmor, Active: 1},
		{ID: "inactive-bad", PrivateKey: badPassArmor, Active: 0},
	}
	kr, err := unlockKeys(keys, pass, nil, nil)
	if err != nil || len(kr.entities) == 0 {
		t.Fatalf("active key unlock = %v", err)
	}

	// Fixtures omitting Active (all zero) still try all keys and tolerate a
	// broken extra key when at least one key unlocks.
	kr, err = unlockKeys([]api.Key{{ID: "k1", PrivateKey: goodArmor}, {ID: "bad", PrivateKey: badPassArmor}}, pass, nil, nil)
	if err != nil || len(kr.entities) == 0 {
		t.Fatalf("tolerant multi-key unlock failed: %v", err)
	}

	if _, err := unlockKeys([]api.Key{{ID: "bad", PrivateKey: badPassArmor}}, pass, nil, nil); err == nil {
		t.Fatal("all-failed keys succeeded")
	}
}

func TestUnlockKeyringSkipsInactiveAddresses(t *testing.T) {
	pass := "pw"
	goodArmor := mustLockedKey(t, "good@test.local", []byte(pass))
	badArmor := mustLockedKey(t, "disabled@test.local", []byte("different"))
	user := api.User{ID: "u1", Keys: []api.Key{{ID: "uk", PrivateKey: goodArmor, Active: 1}}}
	addrs := []api.Address{
		{ID: "active", Email: "good@test.local", Status: 1, Keys: []api.Key{{ID: "a1", PrivateKey: goodArmor, Active: 1}}},
		{ID: "disabled", Email: "disabled@test.local", Status: 2, Keys: []api.Key{{ID: "a2", PrivateKey: badArmor, Active: 1}}},
	}
	set, err := UnlockKeyring(user, addrs, pass, nil)
	if err != nil {
		t.Fatalf("UnlockKeyring: %v", err)
	}
	if set.AddressKeyring("active") == nil || set.AddressKeyring("disabled") != nil {
		t.Fatalf("address selection = %v", set.Addresses)
	}
}
