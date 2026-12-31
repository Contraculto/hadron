package crypto

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

type sliceWriteCloser struct{ bytes.Buffer }

func (sliceWriteCloser) Close() error { return nil }

func serializeLiteralOnly(b []byte) ([]byte, error) {
	buf := &sliceWriteCloser{}
	lw, err := packet.SerializeLiteral(buf, true, "", 0)
	if err != nil {
		return nil, err
	}
	if _, err := lw.Write(b); err != nil {
		return nil, err
	}
	if err := lw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func armorBodyBytes(t *testing.T, s string) []byte {
	t.Helper()
	block, err := armor.Decode(strings.NewReader(s))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}
	b, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatalf("read armor body: %v", err)
	}
	return b
}

func TestFirstNonPKESKOffsetBranches(t *testing.T) {
	nfPacket := func(tag byte, hdr []byte, body []byte) []byte {
		out := append([]byte{0xC0 | tag}, hdr...)
		return append(out, body...)
	}
	pkesk1 := nfPacket(1, []byte{4}, []byte{0xaa, 0xbb, 0xcc, 0xdd})
	pkesk2Body := make([]byte, 192)
	pkesk2 := nfPacket(1, []byte{192, 0}, pkesk2Body) // (192-192)<<8 + 0 + 192 = 192

	pkesk5Body := make([]byte, 300)
	hdr5 := []byte{255, 0, 0, 1, 44} // 300
	pkesk5 := nfPacket(1, hdr5, pkesk5Body)

	lit := nfPacket(11, []byte{3}, []byte{1, 2, 3})

	if off, err := firstNonPKESKOffset(append(append(pkesk1, pkesk2...), lit...)); err != nil || off != len(pkesk1)+len(pkesk2) {
		t.Fatalf("new-format 1+2 octet offset = %d err=%v, want %d", off, err, len(pkesk1)+len(pkesk2))
	}
	if off, err := firstNonPKESKOffset(append(pkesk5, lit...)); err != nil || off != len(pkesk5) {
		t.Fatalf("5-octet offset = %d err=%v, want %d", off, err, len(pkesk5))
	}

	of0 := append([]byte{0x80 | (1 << 2), 4}, []byte{1, 2, 3, 4}...)
	of1Body := make([]byte, 300)
	of1 := append([]byte{0x80 | (1 << 2) | 1, 1, 44}, of1Body...)
	of2Body := make([]byte, 70000)
	of2 := append([]byte{0x80 | (1 << 2) | 2, 0x00, 0x01, 0x11, 0x70}, of2Body...)
	ofData := []byte{0x80 | (18 << 2), 1, 0xff}

	for i, pkt := range [][]byte{of0, of1, of2} {
		combined := append(append([]byte(nil), pkt...), ofData...)
		if off, err := firstNonPKESKOffset(combined); err != nil || off != len(pkt) {
			t.Fatalf("old-format case %d offset = %d err=%v, want %d", i, off, err, len(pkt))
		}
	}
	if off, err := firstNonPKESKOffset([]byte{0x80 | (11 << 2), 1, 0x00}); err != nil || off != 0 {
		t.Fatalf("old-format literal tag offset = %d err=%v", off, err)
	}

	for i, raw := range [][]byte{
		nil,                      // empty stream -> no data packet
		{0x01, 0x00},             // MSB not set
		{0xC1},                   // truncated 1-octet length
		{0xC1, 200},              // truncated 2-octet length
		{0xC1, 255},              // truncated 5-octet length
		{0xC1, 230, 10, 1, 2, 3}, // partial length on PKESK
		{0xC1, 20, 1, 2, 3},      // bodyLen > remaining bytes
	} {
		if _, err := firstNonPKESKOffset(raw); err == nil {
			t.Fatalf("new-format error case %d (%x) expected error", i, raw)
		}
	}
	if off, err := firstNonPKESKOffset([]byte{0xC2, 1, 0}); err != nil || off != 0 {
		t.Fatalf("first tag non-PKESK = %d, %v", off, err)
	}
	if _, err := firstNonPKESKOffset([]byte{0x80 | (1 << 2) | 3}); err == nil {
		t.Fatal("indeterminate old-format PKESK length should error")
	}
	for _, raw := range [][]byte{
		{0x84},                   // old format lenType 0 missing length byte
		{0x85, 1},                // lenType 1 truncated
		{0x86, 0, 0, 0},          // lenType 2 truncated
		{0x84, 50, 1, 2},         // bodyLen > remaining
		{0x84, 5, 1, 2, 3, 4, 5}, // only PKESK in stream -> no data packet
	} {
		if _, err := firstNonPKESKOffset(raw); err == nil {
			t.Fatalf("expected old-format error for %x", raw)
		}
	}
}

func TestRewrapArmoredDataRoundTripAndErrors(t *testing.T) {
	parent := newTestKeyring(t, "parent")
	dest := newTestKeyring(t, "dest")
	msg, err := parent.EncryptArmored([]byte("folder passphrase"), nil)
	if err != nil {
		t.Fatal(err)
	}
	origRaw := armorBodyBytes(t, msg)
	origStart, _ := firstNonPKESKOffset(origRaw)

	rewrapped, err := parent.RewrapArmoredData(msg, dest)
	if err != nil {
		t.Fatalf("RewrapArmoredData: %v", err)
	}
	gotPlain, err := dest.DecryptArmored(rewrapped)
	if err != nil || string(gotPlain) != "folder passphrase" {
		t.Fatalf("dest decrypt rewrapped passphrase = %q err=%v", gotPlain, err)
	}
	rewRaw := armorBodyBytes(t, rewrapped)
	rewStart, err := firstNonPKESKOffset(rewRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rewRaw[rewStart:], origRaw[origStart:]) {
		t.Fatal("rewrapped data packet bytes differ from original")
	}

	// Error paths.
	if _, err := parent.RewrapArmoredData("not armor", dest); err == nil {
		t.Fatal("bad original armor accepted")
	}
	pkOnly, err := ArmorPackets(mustPKESKOnly(t, parent))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parent.RewrapArmoredData(pkOnly, dest); err == nil {
		t.Fatal("PKESK-only message rewrapped without data packet")
	}
	if _, err := parent.RewrapArmoredData(msg, nil); err == nil {
		t.Fatal("nil destination keyring accepted")
	}
	if _, err := parent.RewrapArmoredData(msg, &Keyring{}); err == nil {
		t.Fatal("empty destination keyring accepted")
	}
	noEncEntity := &openpgp.Entity{
		PrimaryKey: &packet.PublicKey{Version: 4, PubKeyAlgo: packet.PubKeyAlgoRSA},
		Identities: map[string]*openpgp.Identity{},
	}
	if _, err := parent.RewrapArmoredData(msg, &Keyring{entities: openpgp.EntityList{noEncEntity}}); err == nil {
		t.Fatal("recipient keyring with no encryption key accepted")
	}
	multi := &Keyring{entities: append(append(openpgp.EntityList{}, dest.entities...), dest.entities...)}
	rewMulti, err := parent.RewrapArmoredData(msg, multi)
	if err != nil {
		t.Fatalf("rewrap to dedup multi keyring: %v", err)
	}
	if p, err := dest.DecryptArmored(rewMulti); err != nil || string(p) != "folder passphrase" {
		t.Fatalf("dedup multi rewrap decrypt = %q err=%v", p, err)
	}
	// Malformed original after leading valid PKESK -> firstNonPKESKOffset header error branch.
	badTail := append(append([]byte(nil), mustPKESKOnly(t, parent)...), 0x01, 0x00)
	armBadTail, _ := ArmorPackets(badTail)
	if _, err := parent.RewrapArmoredData(armBadTail, dest); err == nil {
		t.Fatal("malformed data header after PKESK accepted")
	}
}

func mustPKESKOnly(t *testing.T, kr *Keyring) []byte {
	t.Helper()
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sk.EncryptKeyPacket(kr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEncryptArmoredSignedReuseBranchesAndRoundTrip(t *testing.T) {
	kr := newTestKeyring(t, "reuse-main")
	other := newTestKeyring(t, "reuse-other")
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := sk.EncryptArmoredSignedReuse([]byte("moved name"), kr, kr)
	if err != nil {
		t.Fatal(err)
	}
	plain, hasSig, err := kr.DecryptArmoredInlineChecked(msg)
	if err != nil || !hasSig || string(plain) != "moved name" {
		t.Fatalf("reuse round trip = %q hasSig=%v err=%v", plain, hasSig, err)
	}

	if _, err := sk.EncryptArmoredSignedReuse([]byte("x"), nil, kr); err == nil {
		t.Fatal("nil recipient accepted")
	}
	if _, err := sk.EncryptArmoredSignedReuse([]byte("x"), kr, &Keyring{}); err == nil {
		t.Fatal("empty signer keyring accepted")
	}
	badSK := &SessionKey{Key: []byte("short"), Algo: packet.CipherAES256}
	if _, err := badSK.EncryptArmoredSignedReuse([]byte("x"), kr, kr); err == nil {
		t.Fatal("bad session key accepted")
	}
	// Signer whose key is not encryption key? Use multi-recipient keyring for serializeKeyPackets loop.
	destTwo := &Keyring{entities: append(append(openpgp.EntityList{}, kr.entities...), other.entities...)}
	multiMsg, err := sk.EncryptArmoredSignedReuse([]byte("for two"), destTwo, kr)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.DecryptArmored(multiMsg); err != nil || string(got) != "for two" {
		t.Fatalf("second recipient of multi PKESK could not decrypt: %q %v", got, err)
	}
}

func TestDecryptArmoredInlineCheckedBranches(t *testing.T) {
	recipient := newTestKeyring(t, "inline-rec")
	signer := newTestKeyring(t, "inline-signer")

	if _, _, err := (*Keyring)(nil).DecryptArmoredInlineChecked("x"); err == nil {
		t.Fatal("nil keyring accepted")
	}
	if _, _, err := recipient.DecryptArmoredInlineChecked("garbage"); err == nil {
		t.Fatal("non-armor accepted")
	}

	unsignedMsg, err := recipient.EncryptArmored([]byte("plain unsigned"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, hasSig, err := recipient.DecryptArmoredInlineChecked(unsignedMsg)
	if err != nil || hasSig || string(got) != "plain unsigned" {
		t.Fatalf("unsigned inline = %q %v %v", got, hasSig, err)
	}

	signedBySigner, err := signer.EncryptArmoredSigned([]byte("signed by B"), recipient, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := recipient.DecryptArmoredInlineChecked(signedBySigner); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("expected ErrUnknownSigner without extra keyring, got %v", err)
	}
	signerPub, err := PublicKeyringFromArmored([]string{mustPublicArmor(t, signer)})
	if err != nil {
		t.Fatal(err)
	}
	plain, hasSig, err := recipient.DecryptArmoredInlineChecked(signedBySigner, nil, recipient, signerPub)
	if err != nil || !hasSig || string(plain) != "signed by B" {
		t.Fatalf("inline with extra keyring = %q hasSig=%v err=%v", plain, hasSig, err)
	}

}

func mustPublicArmor(t *testing.T, kr *Keyring) string {
	t.Helper()
	s, err := kr.PublicArmored()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPublicArmoredAndSignatureErrorBranches(t *testing.T) {
	kr := newTestKeyring(t, "pub-armor")
	if _, err := (&Keyring{}).PublicArmored(); err == nil {
		t.Fatal("empty keyring PublicArmored succeeded")
	}
	if _, err := (*Keyring)(nil).PublicArmored(); err == nil {
		t.Fatal("nil keyring PublicArmored succeeded")
	}
	arm := mustPublicArmor(t, kr)
	pubKR, err := PublicKeyringFromArmored([]string{arm, "   "})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kr.SignDetached([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pubKR.VerifyDetached([]byte("hello"), sig); err != nil {
		t.Fatalf("public keyring failed to verify detached signature: %v", err)
	}
	if _, err := PublicKeyringFromArmored([]string{"not a key"}); err == nil {
		t.Fatal("invalid public key armor accepted")
	}
	if _, err := PublicKeyringFromArmored(nil); err == nil {
		t.Fatal("empty public key list accepted")
	}

	if _, err := kr.EncryptArmored([]byte("x"), &Keyring{}); err == nil {
		t.Fatal("EncryptArmored to empty keyring succeeded")
	}
	if _, err := kr.EncryptArmoredSigned([]byte("x"), &Keyring{}, kr); err == nil {
		t.Fatal("EncryptArmoredSigned to empty keyring succeeded")
	}
	if _, err := kr.EncryptArmoredSigned([]byte("x"), nil, nil); err == nil {
		t.Fatal("EncryptArmoredSigned with nil signer succeeded")
	}

	selfMsg, err := kr.EncryptArmoredSigned([]byte("self signed inline"), nil, kr)
	if err != nil {
		t.Fatal(err)
	}
	plain, entity, err := kr.DecryptArmoredWithSignature(selfMsg)
	if err != nil || string(plain) != "self signed inline" || entity == nil {
		t.Fatalf("self inline with sig = %q entity=%v err=%v", plain, entity != nil, err)
	}
	if _, _, err := kr.DecryptArmoredWithSignature("bad"); err == nil {
		t.Fatal("bad armor accepted")
	}
	other := newTestKeyring(t, "other-key")
	otherMsg, err := other.EncryptArmored([]byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := kr.DecryptArmoredWithSignature(otherMsg); err == nil {
		t.Fatal("foreign encrypted message decrypted")
	}
	// Unsigned foreign key message to kr (signature not present) -> nil entity.
	unsignedSelf, err := kr.EncryptArmored([]byte("plain"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, e, err := kr.DecryptArmoredWithSignature(unsignedSelf); err != nil || e != nil || string(p) != "plain" {
		t.Fatalf("unsigned self decrypt = %q e=%v err=%v", p, e, err)
	}

	// DecryptBlock with non-SEIPD packets and non-literal inner packet.
	key := krSessionKeyBytes()
	if _, err := (&SessionKey{Key: key, Algo: packet.CipherAES256}).DecryptBlock([]byte{0xcb, 0x00}); err == nil {
		t.Fatal("literal-only stream accepted as block without SEIPD")
	}
	var buf bytes.Buffer
	w, err := packet.SerializeSymmetricallyEncrypted(&buf, packet.CipherAES256, false, packet.CipherSuite{}, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Tag 10 (User ID) packet of length 2 inside SEIPD instead of LiteralData.
	if _, err := w.Write([]byte{0xca, 0x02, 'h', 'i'}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := (&SessionKey{Key: key, Algo: packet.CipherAES256}).DecryptBlock(buf.Bytes()); err == nil {
		t.Fatal("SEIPD containing non-literal packet accepted as block")
	}
}

func krSessionKeyBytes() []byte { return bytes.Repeat([]byte{1}, 32) }

func TestSessionKeyFromArmoredErrorBranches(t *testing.T) {
	kr := newTestKeyring(t, "sk-arm")
	if _, err := (*Keyring)(nil).SessionKeyFromArmored("x"); err == nil {
		t.Fatal("nil keyring accepted")
	}
	if _, err := kr.SessionKeyFromArmored("bad armor"); err == nil {
		t.Fatal("bad armor accepted")
	}
	rawLit, err := serializeLiteralOnly([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	armLit, err := ArmorPackets(rawLit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.SessionKeyFromArmored(armLit); err == nil {
		t.Fatal("message without PKESK accepted")
	}
	armBad, err := ArmorPackets([]byte{0xc1, 0xff, 0x01})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.SessionKeyFromArmored(armBad); err == nil {
		t.Fatal("truncated packet stream accepted")
	}
	stranger := newTestKeyring(t, "stranger-sk")
	msg, err := stranger.EncryptArmored([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.SessionKeyFromArmored(msg); err == nil {
		t.Fatal("foreign PKESK decrypted")
	}
	skOrig, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	pkForeign, err := skOrig.EncryptKeyPacket(stranger)
	if err != nil {
		t.Fatal(err)
	}
	pkOurs, err := skOrig.EncryptKeyPacket(kr)
	if err != nil {
		t.Fatal(err)
	}
	multiArm, err := ArmorPackets(append(append([]byte(nil), pkForeign...), pkOurs...))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := kr.SessionKeyFromArmored(multiArm)
	if err != nil || !bytes.Equal(sk.Key, skOrig.Key) {
		t.Fatalf("multi-PKESK session key extraction failed: %v", err)
	}
}
