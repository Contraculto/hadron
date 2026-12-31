package crypto

import (
	"errors"
	"testing"
)

func TestDecryptArmoredInlineVerifyWithSeparatesSignersFromDecrypters(t *testing.T) {
	pass := []byte("pw")
	_, parentArm, err := GenerateNodeKey("parent", pass)
	if err != nil {
		t.Fatal(err)
	}
	parentKR, err := UnlockNodeKey(parentArm, pass)
	if err != nil {
		t.Fatal(err)
	}
	_, aArm, err := GenerateNodeKey("a", pass)
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := UnlockNodeKey(aArm, pass)
	if err != nil {
		t.Fatal(err)
	}
	_, bArm, err := GenerateNodeKey("b", pass)
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := UnlockNodeKey(bArm, pass)
	if err != nil {
		t.Fatal(err)
	}

	// Signed by external key A, encrypted to parent key. Passing only A's public
	// keyring as verifier must succeed even though A cannot decrypt.
	msg, err := parentKR.EncryptArmoredSigned([]byte("external name"), nil, keyA)
	if err != nil {
		t.Fatal(err)
	}
	plain, hasSig, err := parentKR.DecryptArmoredInlineVerifyWith(msg, keyA)
	if err != nil || !hasSig || string(plain) != "external name" {
		t.Fatalf("verify with signer A = %q hasSig=%v err=%v", plain, hasSig, err)
	}

	// Passing only parentKR or unrelated key B must NOT verify A's signature.
	if _, _, err := parentKR.DecryptArmoredInlineVerifyWith(msg, parentKR); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("verify with decryptor parentKR = %v, want ErrUnknownSigner", err)
	}
	if _, _, err := parentKR.DecryptArmoredInlineVerifyWith(msg, keyB); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("verify with unrelated key B = %v, want ErrUnknownSigner", err)
	}

	// Signed by parentKR, verified via parentKR fallback.
	selfMsg, err := parentKR.EncryptArmoredSigned([]byte("parent signed"), nil, parentKR)
	if err != nil {
		t.Fatal(err)
	}
	if plain, hasSig, err := parentKR.DecryptArmoredInlineVerifyWith(selfMsg, parentKR); err != nil || !hasSig || string(plain) != "parent signed" {
		t.Fatalf("parent fallback verify: %q %v %v", plain, hasSig, err)
	}

	// Unsigned message returns hasSignature=false.
	unsigned, err := parentKR.EncryptArmored([]byte("plain name"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain, hasSig, err := parentKR.DecryptArmoredInlineVerifyWith(unsigned, keyA); err != nil || hasSig || string(plain) != "plain name" {
		t.Fatalf("unsigned: %q %v %v", plain, hasSig, err)
	}

	var nilKR *Keyring
	if _, _, err := nilKR.DecryptArmoredInlineVerifyWith(msg, keyA); err == nil {
		t.Fatal("nil receiver must error")
	}
}
