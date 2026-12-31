package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-srp"
)

// mustLockedKey generates a fresh entity, returns its armored private key
// locked with passphrase.
func mustLockedKey(t *testing.T, email string, passphrase []byte) string {
	t.Helper()
	e, err := openpgp.NewEntity("Test", "", email, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockPrivateKeys(e, passphrase); err != nil {
		t.Fatal(err)
	}
	// SerializePrivateWithoutSigning: the key is already locked, so the
	// self-signatures cannot be re-created (SerializePrivate would re-sign
	// and panic on the encrypted key).
	if err := e.SerializePrivateWithoutSigning(w, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestEncryptArmoredSignedRoundTrip(t *testing.T) {
	// Self-encrypt + sign lets us verify the embedded signature with the same
	// keyring used for decryption.
	signer := mustTestKeyring(t, "signer@test.local")
	msg, err := signer.EncryptArmoredSigned([]byte("signed name"), nil, signer)
	if err != nil {
		t.Fatal(err)
	}
	plain, sig, err := signer.DecryptArmoredWithSignature(msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "signed name" {
		t.Fatalf("plain = %q", plain)
	}
	if sig == nil || sig.PrimaryKey == nil {
		t.Fatal("no signature on message")
	}
}

func TestUnlockKeyringDirect(t *testing.T) {
	pass := []byte("mailbox-password")
	armored := mustLockedKey(t, "rod@test.local", pass)

	user := api.User{ID: "u1", Keys: []api.Key{{ID: "k1", PrivateKey: armored}}}
	kr, err := UnlockKeyring(user, nil, "mailbox-password", map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	// The unlocked keyring must be able to decrypt a message to itself.
	msg, err := kr.User.EncryptArmored([]byte("hello drive"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kr.User.DecryptArmored(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("hello drive")) {
		t.Fatalf("round trip = %q", got)
	}
}

func TestUnlockKeyringWrongPassword(t *testing.T) {
	armored := mustLockedKey(t, "rod@test.local", []byte("right"))
	user := api.User{ID: "u1", Keys: []api.Key{{ID: "k1", PrivateKey: armored}}}
	_, err := UnlockKeyring(user, nil, "wrong", map[string]string{})
	if err == nil {
		t.Fatal("expected unlock failure")
	}
}

func TestUnlockAddressKeyWithToken(t *testing.T) {
	userPass := []byte("user-pass")
	addrPass := []byte("addr-pass")
	userArmored := mustLockedKey(t, "user@test.local", userPass)
	addrArmored := mustLockedKey(t, "addr@test.local", addrPass)

	// Build the token: addrPass encrypted to the user key.
	userKR, err := UnlockKeyring(api.User{Keys: []api.Key{{ID: "k1", PrivateKey: userArmored}}}, nil, "user-pass", nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := userKR.User.EncryptArmored(addrPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The token is signed with the user key, as on migrated Proton accounts.
	sig, err := userKR.User.SignDetached(addrPass)
	if err != nil {
		t.Fatal(err)
	}

	user := api.User{Keys: []api.Key{{ID: "k1", PrivateKey: userArmored}}}
	addresses := []api.Address{{
		ID: "a1", Email: "addr@test.local", Order: 0,
		Keys: []api.Key{{ID: "k2", PrivateKey: addrArmored, Token: token, Signature: sig}},
	}}
	kr, err := UnlockKeyring(user, addresses, "user-pass", nil)
	if err != nil {
		t.Fatal(err)
	}
	addrKR := kr.AddressKeyring("a1")
	if addrKR == nil {
		t.Fatal("no address keyring")
	}
	msg, err := addrKR.EncryptArmored([]byte("via token"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := addrKR.DecryptArmored(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("via token")) {
		t.Fatalf("round trip = %q", got)
	}
}

func TestUnlockAddressKeyBadTokenSignature(t *testing.T) {
	userPass := []byte("user-pass")
	addrPass := []byte("addr-pass")
	userArmored := mustLockedKey(t, "user@test.local", userPass)
	addrArmored := mustLockedKey(t, "addr@test.local", addrPass)

	userKR, err := UnlockKeyring(api.User{Keys: []api.Key{{ID: "k1", PrivateKey: userArmored}}}, nil, "user-pass", nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := userKR.User.EncryptArmored(addrPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A signature made over different plaintext must not validate the token.
	badSig, err := userKR.User.SignDetached([]byte("not-the-token"))
	if err != nil {
		t.Fatal(err)
	}

	user := api.User{Keys: []api.Key{{ID: "k1", PrivateKey: userArmored}}}
	addresses := []api.Address{{
		ID: "a1", Email: "addr@test.local",
		Keys: []api.Key{{ID: "k2", PrivateKey: addrArmored, Token: token, Signature: badSig}},
	}}
	if _, err := UnlockKeyring(user, addresses, "user-pass", nil); err == nil {
		t.Fatal("expected token signature verification failure")
	}
}

func TestSaltedPassphraseGolden(t *testing.T) {
	// Fixed salt ("0123456789abcdef" in base64) makes the derivation deterministic.
	salts := map[string]string{"k1": "MDEyMzQ1Njc4OWFiY2RlZg=="}
	p, err := saltedPassphrase("k1", "pw", salts)
	if err != nil {
		t.Fatal(err)
	}
	// Recompute the expectation independently: bcrypt-based MailboxPassword,
	// last 31 bytes.
	saltBytes, err := base64.StdEncoding.DecodeString(salts["k1"])
	if err != nil {
		t.Fatal(err)
	}
	full, err := srp.MailboxPassword([]byte("pw"), saltBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p, full[len(full)-31:]) {
		t.Fatal("derivation differs from srp.MailboxPassword last-31-bytes")
	}
	// Pin the exact golden value to catch slicing regressions.
	const goldenHex = "31454f4636487a6269554669554d4c75507976584b536d7945516a53497175"
	if got := hex.EncodeToString(p); got != goldenHex {
		t.Fatalf("golden mismatch = %s, want %s", got, goldenHex)
	}
}

func TestUnlockKeyringSalted(t *testing.T) {
	salts := map[string]string{"k1": "MDEyMzQ1Njc4OWFiY2RlZg=="}
	// Lock the key with the salted passphrase the server would have used.
	pass, err := saltedPassphrase("k1", "pw", salts)
	if err != nil {
		t.Fatal(err)
	}
	armored := mustLockedKey(t, "rod@test.local", pass)

	user := api.User{ID: "u1", Keys: []api.Key{{ID: "k1", PrivateKey: armored}}}
	kr, err := UnlockKeyring(user, nil, "pw", salts)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := kr.User.EncryptArmored([]byte("salted round trip"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kr.User.DecryptArmored(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("salted round trip")) {
		t.Fatalf("round trip = %q", got)
	}
	// The raw password must not unlock a salted key.
	if _, err := UnlockKeyring(user, nil, "pw", map[string]string{}); err == nil {
		t.Fatal("expected unlock without salt to fail")
	}
}

func TestSignVerifyDetached(t *testing.T) {
	armored := mustLockedKey(t, "rod@test.local", []byte("pw"))
	user := api.User{Keys: []api.Key{{ID: "k1", PrivateKey: armored}}}
	kr, err := UnlockKeyring(user, nil, "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kr.User.SignDetached([]byte("signed payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.User.VerifyDetached([]byte("signed payload"), sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Tampered plaintext must fail verification.
	if err := kr.User.VerifyDetached([]byte("tampered payload"), sig); err == nil {
		t.Fatal("expected verification failure for tampered plaintext")
	}
}

func TestSaltedPassphraseDerivation(t *testing.T) {
	// Without salt: raw password bytes.
	p, err := saltedPassphrase("k1", "pw", map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != "pw" {
		t.Fatalf("unsalted = %q", p)
	}
	// With an invalid base64 salt: error, not silent fallback.
	if _, err := saltedPassphrase("k1", "pw", map[string]string{"k1": "!!!"}); err == nil {
		t.Fatal("expected salt decode error")
	}
}
