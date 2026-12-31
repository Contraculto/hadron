package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func compressBombBlock(t *testing.T, sk *SessionKey, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	c, err := sk.cipher()
	if err != nil {
		t.Fatal(err)
	}
	w, err := packet.SerializeSymmetricallyEncrypted(&buf, c, false, packet.CipherSuite{}, sk.Key, nil)
	if err != nil {
		t.Fatal(err)
	}
	cw, err := packet.SerializeCompressed(onlyWriter{w}, packet.CompressionZLIB, nil)
	if err != nil {
		t.Fatal(err)
	}
	lw, err := packet.SerializeLiteral(onlyWriter{cw}, true, "bomb.bin", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := lw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecryptBlockLimitNormalAndAEAD(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), (4<<20)/16)
	for _, aead := range []bool{false, true} {
		sk := &SessionKey{Key: make([]byte, 32), Algo: packet.CipherAES256, AEAD: aead}
		if _, err := rand.Read(sk.Key); err != nil {
			t.Fatal(err)
		}
		enc, err := sk.EncryptBlock(big)
		if err != nil {
			t.Fatal(err)
		}
		got, err := sk.DecryptBlockLimit(enc, 4<<20)
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("aead=%v 4MiB block decrypt: len=%d err=%v", aead, len(got), err)
		}
		if _, err := sk.DecryptBlockLimit(enc, 1024); err == nil {
			t.Fatalf("aead=%v expected oversize plaintext error", aead)
		}
		if _, err := sk.DecryptBlockLimit(enc, 0); err == nil {
			t.Fatal("maxPlain <= 0 must error")
		}
	}
}

func TestDecryptBlockLimitRejectsCompressedBombAndTamper(t *testing.T) {
	sk, err := GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	bomb := compressBombBlock(t, sk, bytes.Repeat([]byte("A"), 8<<20))
	if full, err := sk.DecryptBlockLimit(bomb, 16<<20); err != nil || len(full) != 8<<20 {
		t.Fatalf("fixture bomb sanity check failed: len=%d err=%v", len(full), err)
	}
	if _, err := sk.DecryptBlockLimit(bomb, 4<<20); err == nil {
		t.Fatal("compressed bomb exceeding cap must be rejected")
	}

	normal, err := sk.EncryptBlock([]byte("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	normal[len(normal)-1] ^= 0xff
	if _, err := sk.DecryptBlockLimit(normal, 1024); err == nil {
		t.Fatal("tampered AEAD tag must fail integrity check")
	}
}
