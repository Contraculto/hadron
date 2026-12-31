package crypto

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func encryptCompressedArmored(t *testing.T, to *Keyring, plain []byte) string {
	t.Helper()
	var raw bytes.Buffer
	// Find an encryption public key for recipient.
	encKey, ok := to.entities[0].EncryptionKey(time.Now())
	if !ok {
		t.Fatal("no encryption key in recipient keyring")
	}
	symKey := RandomPassphrase(32)
	if err := packet.SerializeEncryptedKey(&raw, encKey.PublicKey, packet.CipherAES256, symKey, nil); err != nil {
		t.Fatalf("SerializeEncryptedKey: %v", err)
	}
	var armored bytes.Buffer
	aw, err := armorEncodeWriter(&armored)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	seW, err := packet.SerializeSymmetricallyEncrypted(aw, packet.CipherAES256, false, packet.CipherSuite{}, symKey, nil)
	if err != nil {
		t.Fatalf("SerializeSymmetricallyEncrypted: %v", err)
	}
	compW, err := packet.SerializeCompressed(onlyWriter{seW}, packet.CompressionZLIB, nil)
	if err != nil {
		t.Fatalf("SerializeCompressed: %v", err)
	}
	lw, err := packet.SerializeLiteral(onlyWriter{compW}, true, "", 0)
	if err != nil {
		t.Fatalf("SerializeLiteral: %v", err)
	}
	if _, err := lw.Write(plain); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if err := lw.Close(); err != nil {
		t.Fatalf("close literal: %v", err)
	}
	if err := compW.Close(); err != nil {
		t.Fatalf("close compressed: %v", err)
	}
	if err := seW.Close(); err != nil {
		t.Fatalf("close se: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("close armor: %v", err)
	}
	return armored.String()
}

func TestDecryptArmoredRejectsCompressedPlaintextBombs(t *testing.T) {
	kr := newTestKeyring(t, "bomb-recipient")
	bombPlain := make([]byte, 8<<20) // 8 MiB of zeros compresses to a few KB.

	msg := encryptCompressedArmored(t, kr, bombPlain)
	if len(msg) > 256*1024 {
		t.Fatalf("compressed bomb armor is %d bytes, expected tiny compressed envelope", len(msg))
	}
	start := time.Now()
	if got, err := kr.DecryptArmored(msg); err == nil || got != nil {
		t.Fatalf("DecryptArmored accepted 8 MiB bomb: len=%d err=%v", len(got), err)
	}
	if got, _, err := kr.DecryptArmoredWithSignature(msg); err == nil || got != nil {
		t.Fatalf("DecryptArmoredWithSignature accepted 8 MiB bomb")
	}
	if got, _, err := kr.DecryptArmoredInlineChecked(msg); err == nil || got != nil {
		t.Fatalf("DecryptArmoredInlineChecked accepted 8 MiB bomb")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("bomb rejection took too long: %v", elapsed)
	}
}

func TestBoundedPlaintextAllowsExactLimitAndRejectsOverLimit(t *testing.T) {
	kr := newTestKeyring(t, "limit-recipient")

	exactMeta := bytes.Repeat([]byte{0}, MaxMetadataPlaintext)
	overMeta := bytes.Repeat([]byte{0}, MaxMetadataPlaintext+1)
	okMsg := encryptCompressedArmored(t, kr, exactMeta)
	if got, err := kr.DecryptArmored(okMsg); err != nil || len(got) != MaxMetadataPlaintext {
		t.Fatalf("exact 1 MiB metadata rejected: len=%d err=%v", len(got), err)
	}
	overMsg := encryptCompressedArmored(t, kr, overMeta)
	if _, err := kr.DecryptArmored(overMsg); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("1 MiB + 1 byte metadata not rejected cleanly: %v", err)
	}
	if _, _, err := kr.DecryptArmoredWithSignature(overMsg); err == nil {
		t.Fatal("1 MiB + 1 byte metadata accepted by DecryptArmoredWithSignature")
	}

	exactInline := bytes.Repeat([]byte{0}, MaxInlineNamePlaintext)
	overInline := bytes.Repeat([]byte{0}, MaxInlineNamePlaintext+1)
	okInline := encryptCompressedArmored(t, kr, exactInline)
	if got, _, err := kr.DecryptArmoredInlineChecked(okInline); err != nil || len(got) != MaxInlineNamePlaintext {
		t.Fatalf("exact 1 MiB inline name rejected: len=%d err=%v", len(got), err)
	}
	overInlineMsg := encryptCompressedArmored(t, kr, overInline)
	if _, _, err := kr.DecryptArmoredInlineChecked(overInlineMsg); err == nil {
		t.Fatal("1 MiB + 1 byte inline plaintext accepted")
	}

	// Typical sizes succeed (4 KiB passphrase, ~1-2 KiB key-like payload).
	for _, size := range []int{16, 4096, 2048} {
		payload := RandomPassphrase(size)
		msg, err := kr.EncryptArmored(payload, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := kr.DecryptArmored(msg)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("normal %d-byte payload failed: err=%v", size, err)
		}
	}
}
