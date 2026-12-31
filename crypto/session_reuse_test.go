package crypto

import (
	"bytes"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"io"
	"strings"
)

func TestSessionKeyReuseRoundTrip(t *testing.T) {
	parentPass := RandomPassphrase(32)
	parent, parentArmor, err := GenerateNodeKey("parent", parentPass)
	if err != nil {
		t.Fatal(err)
	}
	_ = parent
	unlockedParent, err := UnlockNodeKey(parentArmor, parentPass)
	if err != nil {
		t.Fatal(err)
	}
	addrPass := RandomPassphrase(32)
	_, addrArmor, err := GenerateNodeKey("addr", addrPass)
	if err != nil {
		t.Fatal(err)
	}
	addrKR, err := UnlockNodeKey(addrArmor, addrPass)
	if err != nil {
		t.Fatal(err)
	}

	orig, err := encryptTestPair(unlockedParent, addrKR)
	if err != nil {
		t.Fatal(err)
	}
	msg := "new file name.pdf"
	var reusedName, reusedPass string

	passSk, err := unlockedParent.SessionKeyFromArmored(orig.pass)
	if err != nil {
		t.Fatalf("SessionKeyFromArmored(pass): %v", err)
	}
	reusedPass, err = unlockedParent.RewrapArmoredData(orig.pass, unlockedParent)
	if err != nil {
		t.Fatal(err)
	}
	gotPassSk, err := unlockedParent.SessionKeyFromArmored(reusedPass)
	if err != nil || !bytes.Equal(gotPassSk.Key, passSk.Key) {
		t.Fatalf("pass session key not reused: %v", err)
	}
	gotPassPlain, err := unlockedParent.DecryptArmored(reusedPass)
	if err != nil || string(gotPassPlain) != "pass-bytes" {
		t.Fatalf("reuse pass decrypt = %q %v", gotPassPlain, err)
	}

	nameSk, err := unlockedParent.SessionKeyFromArmored(orig.name)
	if err != nil {
		t.Fatal(err)
	}
	reusedName, err = nameSk.EncryptArmoredSignedReuse([]byte(msg), unlockedParent, addrKR)
	if err != nil {
		t.Fatalf("EncryptArmoredSignedReuse: %v", err)
	}
	gotNameSk, err := unlockedParent.SessionKeyFromArmored(reusedName)
	if err != nil || !bytes.Equal(gotNameSk.Key, nameSk.Key) {
		t.Fatalf("name session key not reused: %v", err)
	}
	combined := &Keyring{entities: append(append(openpgp.EntityList{}, unlockedParent.entities...), addrKR.entities...)}
	gotName, sigEntity, err := combined.DecryptArmoredWithSignature(reusedName)
	if err != nil {
		t.Fatalf("decrypt reused name: %v", err)
	}
	if string(gotName) != msg || sigEntity == nil {
		t.Fatalf("reused name = %q sig=%v", gotName, sigEntity != nil)
	}
}

type testPair struct{ name, pass string }

func encryptTestPair(kr, addr *Keyring) (testPair, error) {
	name, err := kr.EncryptArmoredSigned([]byte("old name"), nil, addr)
	if err != nil {
		return testPair{}, err
	}
	pass, err := kr.EncryptArmored([]byte("pass-bytes"), nil)
	return testPair{name: name, pass: pass}, err
}

func TestSessionKeyReuseV6RoundTrip(t *testing.T) {
	cfg := &packet.Config{
		Algorithm:  packet.PubKeyAlgoEd25519,
		V6Keys:     true,
		AEADConfig: &packet.AEADConfig{DefaultMode: packet.AEADModeGCM},
	}
	e, err := openpgp.NewEntity("node6", "", "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	pass := RandomPassphrase(32)
	if err := lockPrivateKeys(e, pass); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	aw, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SerializePrivateWithoutSigning(aw, nil); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	kr, err := UnlockNodeKey(buf.String(), pass)
	if err != nil {
		t.Fatal(err)
	}
	orig, err := kr.EncryptArmoredSigned([]byte("old-name.txt"), nil, kr)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := kr.SessionKeyFromArmored(orig)
	if err != nil {
		t.Fatal(err)
	}
	reused, err := sk.EncryptArmoredSignedReuse([]byte("new-name.txt"), kr, kr)
	if err != nil {
		t.Fatalf("v6 reuse encrypt: %v", err)
	}
	sk2, err := kr.SessionKeyFromArmored(reused)
	if err != nil || !bytes.Equal(sk.Key, sk2.Key) {
		t.Fatalf("v6 session key changed: %v", err)
	}
	plain, signer, err := kr.DecryptArmoredWithSignature(reused)
	if err != nil || string(plain) != "new-name.txt" || signer == nil {
		t.Fatalf("v6 reused decrypt: plain=%q signer=%v err=%v", plain, signer != nil, err)
	}
}

func TestRewrapArmoredDataKeepsDataPacketBytes(t *testing.T) {
	parentPass := RandomPassphrase(32)
	_, parentArmor, err := GenerateNodeKey("parent", parentPass)
	if err != nil {
		t.Fatal(err)
	}
	parentKR, err := UnlockNodeKey(parentArmor, parentPass)
	if err != nil {
		t.Fatal(err)
	}
	orig, err := parentKR.EncryptArmored([]byte("same-passphrase"), nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := parentKR.RewrapArmoredData(orig, parentKR)
	if err != nil {
		t.Fatal(err)
	}
	origBlock, err := armor.Decode(strings.NewReader(orig))
	if err != nil {
		t.Fatal(err)
	}
	origRaw, err := io.ReadAll(origBlock.Body)
	if err != nil {
		t.Fatal(err)
	}
	wrapBlock, err := armor.Decode(strings.NewReader(wrapped))
	if err != nil {
		t.Fatal(err)
	}
	wrapRaw, err := io.ReadAll(wrapBlock.Body)
	if err != nil {
		t.Fatal(err)
	}
	oStart, oerr := firstNonPKESKOffset(origRaw)
	wStart, werr := firstNonPKESKOffset(wrapRaw)
	if oerr != nil || werr != nil {
		t.Fatalf("packet offsets: %v / %v", oerr, werr)
	}
	if !bytes.Equal(origRaw[oStart:], wrapRaw[wStart:]) {
		t.Fatal("encrypted data packet bytes changed during rewrap")
	}
	skOrig, err := parentKR.SessionKeyFromArmored(orig)
	if err != nil {
		t.Fatal(err)
	}
	skWrap, err := parentKR.SessionKeyFromArmored(wrapped)
	if err != nil || !bytes.Equal(skOrig.Key, skWrap.Key) {
		t.Fatalf("session key changed: %v", err)
	}
	plain, err := parentKR.DecryptArmored(wrapped)
	if err != nil || string(plain) != "same-passphrase" {
		t.Fatalf("rewrapped decrypt = %q %v", plain, err)
	}
}

func TestFirstNonPKESKOffsetRejectsTruncatedInputs(t *testing.T) {
	inputs := [][]byte{
		{},
		{0x01},
		{0xC1},
		{0xC1, 0xC0},
		{0xC1, 192},
		{0xC1, 255, 0, 0},
		{0x84, 4, 0x10, 0x20},
	}
	for i, raw := range inputs {
		if _, err := firstNonPKESKOffset(raw); err == nil {
			t.Fatalf("case %d: malformed packet bytes accepted", i)
		}
	}
}
