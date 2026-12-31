package crypto

import (
	"bytes"
	"testing"
)

func TestSessionKeyBlockRoundTrip(t *testing.T) {
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("block-data-"), 1000)
	enc, err := sk.EncryptBlock(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("block-data-")) {
		t.Fatal("ciphertext contains plaintext")
	}
	dec, err := sk.DecryptBlock(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatal("round trip mismatch")
	}
	// A different session key must not decrypt the block.
	other, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.DecryptBlock(enc); err == nil {
		t.Fatal("expected decrypt with wrong session key to fail")
	}
}

func TestKeyPacketRoundTrip(t *testing.T) {
	nodeKR := mustTestKeyring(t, "node@test.local")
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	b64packet, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	got, err := nodeKR.SessionKeyFromPacket(b64packet)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Key, sk.Key) || got.Algo != sk.Algo {
		t.Fatal("session key mismatch after packet round trip")
	}
	// A keyring the packet was not encrypted to must not recover the key.
	stranger := mustTestKeyring(t, "stranger@test.local")
	if _, err := stranger.SessionKeyFromPacket(b64packet); err == nil {
		t.Fatal("expected packet decrypt with wrong keyring to fail")
	}
}
