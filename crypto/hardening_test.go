package crypto

import (
	"bytes"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// newTestKeyring builds an unlocked keyring from a fresh entity.
func newTestKeyring(t *testing.T, name string) *Keyring {
	t.Helper()
	pass := []byte("test-passphrase")
	_, locked, err := GenerateNodeKey(name, pass)
	if err != nil {
		t.Fatalf("GenerateNodeKey(%s): %v", name, err)
	}
	kr, err := UnlockNodeKey(locked, pass)
	if err != nil {
		t.Fatalf("UnlockNodeKey(%s): %v", name, err)
	}
	return kr
}

// These tests exist to prove the crypto fails closed: tampered ciphertext,
// wrong keys, and foreign signatures must all be rejected rather than silently
// accepted.

func TestArmorPacketsRoundTrip(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x00, 0xff, 'x'}
	armored, err := ArmorPackets(payload)
	if err != nil {
		t.Fatalf("ArmorPackets: %v", err)
	}
	if !strings.HasPrefix(armored, "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("armored block:\n%s", armored)
	}
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}
	if block.Type != "PGP MESSAGE" {
		t.Fatalf("block type = %q", block.Type)
	}
	body, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("payload = %x, want %x", body, payload)
	}
}

func TestSignDetachedRawRoundTripAndTamper(t *testing.T) {
	kr := newTestKeyring(t, "signer")
	msg := []byte("manifest block hashes")

	sig, err := kr.SignDetachedRaw(msg)
	if err != nil {
		t.Fatalf("SignDetachedRaw: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("empty signature")
	}
	if err := kr.VerifyDetachedRaw(msg, sig); err != nil {
		t.Fatalf("VerifyDetachedRaw: %v", err)
	}
	if err := kr.VerifyDetachedRaw([]byte("tampered"), sig); err == nil {
		t.Fatal("tampered plaintext verified")
	}
	if err := kr.VerifyDetachedRaw(msg, []byte{0x00, 0x01}); err == nil {
		t.Fatal("garbage signature verified")
	}

	other := newTestKeyring(t, "other")
	if err := other.VerifyDetachedRaw(msg, sig); err == nil {
		t.Fatal("signature verified against an unrelated keyring")
	}
}

func TestVerifyDetachedArmoredTamper(t *testing.T) {
	kr := newTestKeyring(t, "signer")
	msg := []byte("name")
	sig, err := kr.SignDetached(msg)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	if err := kr.VerifyDetached(msg, sig); err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	if err := kr.VerifyDetached([]byte("name!"), sig); err == nil {
		t.Fatal("tampered plaintext verified")
	}
	// A keyring with no matching public key must not accept the signature.
	if err := newTestKeyring(t, "stranger").VerifyDetached(msg, sig); err == nil {
		t.Fatal("signature verified by an unrelated keyring")
	}
	if err := kr.VerifyDetached(msg, "not a signature"); err == nil {
		t.Fatal("garbage armor verified")
	}
}

func TestEncryptArmoredIsAddressedToTheTarget(t *testing.T) {
	a := newTestKeyring(t, "a")
	b := newTestKeyring(t, "b")

	// Encrypted for b, produced by a's keyring (the "to" argument).
	msg, err := a.EncryptArmored([]byte("secret"), b)
	if err != nil {
		t.Fatalf("EncryptArmored: %v", err)
	}
	got, err := b.DecryptArmored(msg)
	if err != nil {
		t.Fatalf("target could not decrypt: %v", err)
	}
	if string(got) != "secret" {
		t.Fatalf("plaintext = %q", got)
	}
	if _, err := a.DecryptArmored(msg); err == nil {
		t.Fatal("non-recipient decrypted the message")
	}

	// nil "to" means "to the receiver itself".
	self, err := a.EncryptArmored([]byte("self"), nil)
	if err != nil {
		t.Fatalf("EncryptArmored self: %v", err)
	}
	if got, err := a.DecryptArmored(self); err != nil || string(got) != "self" {
		t.Fatalf("self round trip = %q, %v", got, err)
	}

	// A truncated message must fail, not return partial plaintext.
	if _, err := b.DecryptArmored(msg[:len(msg)-80]); err == nil {
		t.Fatal("truncated armor decrypted")
	}
	// Garbage instead of armor must fail too.
	if _, err := b.DecryptArmored("-----BEGIN PGP MESSAGE-----\n\nnot base64!!\n-----END PGP MESSAGE-----"); err == nil {
		t.Fatal("garbage armor decrypted")
	}
}

func TestDecryptArmoredWithSignature(t *testing.T) {
	recipient := newTestKeyring(t, "recipient")
	signer := newTestKeyring(t, "signer")

	msg, err := recipient.EncryptArmoredSigned([]byte("payload"), nil, signer)
	if err != nil {
		t.Fatalf("EncryptArmoredSigned: %v", err)
	}

	// The signer's public key is not in the recipient's keyring, so the
	// signature cannot be attributed; it must never be reported as verified.
	plain, entity, err := recipient.DecryptArmoredWithSignature(msg)
	if err != nil {
		// Failing closed is acceptable and is what a caller must handle.
		return
	}
	if string(plain) != "payload" {
		t.Fatalf("plaintext = %q", plain)
	}
	if entity != nil {
		t.Fatalf("signer attributed without the public key: %v", entity)
	}

	// An unsigned message decrypts with no signer.
	unsigned, err := recipient.EncryptArmored([]byte("unsigned"), nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, entity, err = recipient.DecryptArmoredWithSignature(unsigned)
	if err != nil || entity != nil || string(plain) != "unsigned" {
		t.Fatalf("unsigned = %q, %v, %v", plain, entity, err)
	}
}

func TestDecryptBlockWrongKeyFails(t *testing.T) {
	sk1, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sk1.EncryptBlock([]byte("block content"))
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}
	if _, err := sk2.DecryptBlock(ct); err == nil {
		t.Fatal("block decrypted with the wrong session key")
	}
	if _, err := sk1.DecryptBlock(ct[:len(ct)/2]); err == nil {
		t.Fatal("truncated block decrypted")
	}
	// The invariant under tampering: a corrupted block either fails, or
	// decrypts to exactly the original plaintext. It must never yield different
	// data. (Bytes past the packet's declared length are framing, not content,
	// so they legitimately have no effect.)
	const plaintext = "block content"
	original, err := sk1.DecryptBlock(ct)
	if err != nil || string(original) != plaintext {
		t.Fatalf("baseline decrypt = %q, %v", original, err)
	}
	rejected := 0
	for pos := 0; pos < len(ct); pos++ {
		flipped := append([]byte(nil), ct...)
		flipped[pos] ^= 0xff
		got, err := sk1.DecryptBlock(flipped)
		if err != nil {
			rejected++
			continue
		}
		if string(got) != plaintext {
			t.Fatalf("tampered block (byte %d) decrypted to different data: %q", pos, got)
		}
	}
	if rejected == 0 {
		t.Fatal("no tampering was rejected: the integrity check is not running")
	}
}

func TestSessionKeyPacketWrongKeyFails(t *testing.T) {
	holder := newTestKeyring(t, "holder")
	other := newTestKeyring(t, "other")
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	packetB64, err := sk.ArmorKeyPacketBase64(holder)
	if err != nil {
		t.Fatalf("ArmorKeyPacketBase64: %v", err)
	}
	got, err := holder.SessionKeyFromPacket(packetB64)
	if err != nil {
		t.Fatalf("holder could not decrypt: %v", err)
	}
	if !bytes.Equal(got.Key, sk.Key) {
		t.Fatal("recovered session key differs")
	}
	if _, err := other.SessionKeyFromPacket(packetB64); err == nil {
		t.Fatal("session key recovered by an unrelated keyring")
	}
	if _, err := holder.SessionKeyFromPacket("!!not base64!!"); err == nil {
		t.Fatal("garbage packet accepted")
	}
	// A well-formed base64 payload that is not a PKESK packet.
	if _, err := holder.SessionKeyFromPacket(base64.StdEncoding.EncodeToString([]byte{0x00})); err == nil {
		t.Fatal("non-PKESK packet accepted")
	}
}

func TestEncryptDetachedSignatureIsSymmetric(t *testing.T) {
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	sig := []byte("raw signature bytes")
	ct, err := sk.EncryptDetachedSignature(sig)
	if err != nil {
		t.Fatalf("EncryptDetachedSignature: %v", err)
	}
	// DecryptBlock peels the same SEIPD+LiteralData shape.
	plain, err := sk.DecryptBlock(ct)
	if err != nil {
		t.Fatalf("DecryptBlock: %v", err)
	}
	if !bytes.Equal(plain, sig) {
		t.Fatalf("plaintext = %q", plain)
	}
}

func TestUnlockNodeKeyWrongPassphraseFails(t *testing.T) {
	pass := []byte("right")
	_, locked, err := GenerateNodeKey("node", pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockNodeKey(locked, []byte("wrong")); err == nil {
		t.Fatal("node key unlocked with the wrong passphrase")
	}
	if _, err := UnlockNodeKey("not a key", pass); err == nil {
		t.Fatal("garbage key accepted")
	}
	kr, err := UnlockNodeKey(locked, pass)
	if err != nil {
		t.Fatalf("UnlockNodeKey: %v", err)
	}
	if fp := kr.PublicFingerprint(); len(fp) != 40 || strings.ToLower(fp) != fp && fp != strings.ToUpper(fp) {
		t.Fatalf("fingerprint = %q", fp)
	}
}

func TestPublicFingerprintEmptyKeyring(t *testing.T) {
	if got := (&Keyring{}).PublicFingerprint(); got != "" {
		t.Fatalf("empty keyring fingerprint = %q", got)
	}
}

func TestSigningEntityRequiresUnlockedKey(t *testing.T) {
	_, locked, err := GenerateNodeKey("locked", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(locked))
	if err != nil {
		t.Fatal(err)
	}
	// Still encrypted: there is no signing entity, and signing must error.
	kr := &Keyring{entities: entities}
	if _, err := kr.SignDetached([]byte("x")); err == nil {
		t.Fatal("locked key signed a message")
	}
	if _, err := kr.SignDetachedRaw([]byte("x")); err == nil {
		t.Fatal("locked key signed a raw message")
	}
	if _, err := kr.EncryptArmoredSigned([]byte("x"), nil, kr); err == nil {
		t.Fatal("locked key signed an encrypted message")
	}
}

func TestAddressKeyringNilSet(t *testing.T) {
	var set *KeyringSet
	if got := set.AddressKeyring("addr"); got != nil {
		t.Fatalf("nil set returned %v", got)
	}
	if got := (&KeyringSet{Addresses: map[string]*Keyring{}}).AddressKeyring("missing"); got != nil {
		t.Fatalf("unknown address returned %v", got)
	}
}

func TestRandomPassphrase(t *testing.T) {
	a := RandomPassphrase(32)
	b := RandomPassphrase(32)
	if len(a) != 32 || len(b) != 32 {
		t.Fatalf("lengths = %d, %d", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("two passphrases are identical")
	}
	if got := RandomPassphrase(0); len(got) != 0 {
		t.Fatalf("zero-length passphrase = %v", got)
	}
}

func TestNameHashKeying(t *testing.T) {
	key1, key2 := []byte("key-one"), []byte("key-two")
	if NameHash("a.txt", key1) == NameHash("a.txt", key2) {
		t.Fatal("name hash does not depend on the key")
	}
	if NameHash("a.txt", key1) == NameHash("b.txt", key1) {
		t.Fatal("name hash does not depend on the name")
	}
	if len(NameHash("a.txt", key1)) != 64 {
		t.Fatalf("hash = %q, want 64 hex chars", NameHash("a.txt", key1))
	}
}
