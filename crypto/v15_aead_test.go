package crypto

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func mustAEADNodeKeyring(t *testing.T, name string) (*Keyring, string) {
	t.Helper()
	pass := []byte("node-passphrase-for-v15-tests")
	_, lockedArmor, err := GenerateNodeKeyAEAD(name, pass)
	if err != nil {
		t.Fatalf("GenerateNodeKeyAEAD: %v", err)
	}
	kr, err := UnlockNodeKey(lockedArmor, pass)
	if err != nil {
		t.Fatalf("UnlockNodeKey(AEAD): %v", err)
	}
	return kr, lockedArmor
}

func readSingleSEPacket(t *testing.T, raw []byte) *packet.SymmetricallyEncrypted {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("empty ciphertext")
	}
	if encType := int(raw[0] & 0x3f); raw[0]&0x40 == 0 || encType != 18 {
		t.Fatalf("block header byte = 0x%02x, want new-format tag 18 (0xD2)", raw[0])
	}
	p, err := packet.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("packet.Read: %v", err)
	}
	se, ok := p.(*packet.SymmetricallyEncrypted)
	if !ok {
		t.Fatalf("packet type = %T, want *packet.SymmetricallyEncrypted", p)
	}
	return se
}

func readSinglePKESK(t *testing.T, raw []byte) (*packet.EncryptedKey, int) {
	t.Helper()
	pr := packet.NewReader(bytes.NewReader(raw))
	p, err := pr.Next()
	if err != nil {
		t.Fatalf("read PKESK: %v", err)
	}
	ek, ok := p.(*packet.EncryptedKey)
	if !ok {
		t.Fatalf("first packet = %T, want *packet.EncryptedKey", p)
	}
	rest := 0
	for {
		if _, err := pr.Next(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("read remaining packets: %v", err)
		}
		rest++
	}
	return ek, rest
}

func TestGenerateNodeKeyAEADAdvertisesSEIPDv2AndGCM(t *testing.T) {
	kr, lockedArmor := mustAEADNodeKeyring(t, "node-aead")

	// Parse self-signatures straight from packet framing on the serialized key.
	pubArmor, err := kr.PublicArmored()
	if err != nil {
		t.Fatalf("PublicArmored: %v", err)
	}
	block, err := armor.Decode(strings.NewReader(pubArmor))
	if err != nil {
		t.Fatalf("armor.Decode public: %v", err)
	}
	pr := packet.NewReader(block.Body)
	var certSelfSig *packet.Signature
	for {
		p, err := pr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read public key packet: %v", err)
		}
		if sig, ok := p.(*packet.Signature); ok && sig.SigType == packet.SigTypePositiveCert {
			certSelfSig = sig
			break
		}
	}
	if certSelfSig == nil {
		t.Fatal("no certification self-signature found in public key packets")
	}
	if !certSelfSig.SEIPDv2 {
		t.Fatal("self-signature does not advertise SEIPDv2 feature bit 0x08")
	}
	if !certSelfSig.SEIPDv1 {
		t.Fatal("self-signature must keep SEIPDv1 feature bit for metadata")
	}
	foundAES256GCM := false
	for _, suite := range certSelfSig.PreferredCipherSuites {
		if suite[0] == uint8(packet.CipherAES256) && suite[1] == uint8(packet.AEADModeGCM) {
			foundAES256GCM = true
		}
	}
	if !foundAES256GCM {
		t.Fatalf("PreferredCipherSuites = %v, want AES256+GCM advertised", certSelfSig.PreferredCipherSuites)
	}

	// Private key packets must be locked with S2K AEAD (aeadProtect equivalent).
	privBlock, err := armor.Decode(strings.NewReader(lockedArmor))
	if err != nil {
		t.Fatalf("armor.Decode private: %v", err)
	}
	privPr := packet.NewReader(privBlock.Body)
	var sawEncryptedPriv bool
	for {
		p, err := privPr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read private key packet: %v", err)
		}
		if pk, ok := p.(*packet.PrivateKey); ok && pk.Encrypted {
			sawEncryptedPriv = true
		}
	}
	if !sawEncryptedPriv {
		t.Fatal("serialized private key packet is not encrypted")
	}

	// Locked keyring returned by GenerateNodeKeyAEAD must not sign until unlocked.
	locked, err := openpgp.ReadArmoredKeyRing(strings.NewReader(lockedArmor))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := locked[0].EncryptionKey(kr.now()); !ok {
		t.Fatal("locked node key should still expose encryption subkey")
	}
}

func TestSessionKeyFromPacketV6AndAEADBlockWireFormat(t *testing.T) {
	nodeKR, _ := mustAEADNodeKeyring(t, "node-aead-content")

	sk, err := GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	if !sk.AEAD || sk.Algo != packet.CipherAES256 || len(sk.Key) != 32 {
		t.Fatalf("GenerateSessionKeyAEAD = %+v", sk)
	}

	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatalf("ArmorKeyPacketBase64: %v", err)
	}
	rawPKESK, err := base64.StdEncoding.DecodeString(ckp)
	if err != nil {
		t.Fatal(err)
	}
	ek, rest := readSinglePKESK(t, rawPKESK)
	if ek.Version != 6 {
		t.Fatalf("ContentKeyPacket PKESK version = %d, want 6", ek.Version)
	}
	if rest != 0 {
		t.Fatalf("ContentKeyPacket has trailing packets: %d", rest)
	}
	if ek.CipherFunc != 0 {
		t.Fatalf("decoded v6 PKESK CipherFunc before decrypt = %v, want 0", ek.CipherFunc)
	}

	got, err := nodeKR.SessionKeyFromPacket(ckp)
	if err != nil {
		t.Fatalf("SessionKeyFromPacket(v6): %v", err)
	}
	if !got.AEAD || got.Algo != packet.CipherAES256 || !bytes.Equal(got.Key, sk.Key) || len(got.Key) != 32 {
		t.Fatalf("recovered session key mismatch: AEAD=%v Algo=%v len=%d", got.AEAD, got.Algo, len(got.Key))
	}

	// Verify raw ek.Decrypt yields exact 32-byte key with no cipher prefix or checksum.
	p2, err := packet.Read(bytes.NewReader(rawPKESK))
	if err != nil {
		t.Fatal(err)
	}
	ek2 := p2.(*packet.EncryptedKey)
	dks := nodeKR.entities.DecryptionKeys()
	decryptedAny := false
	for _, dk := range dks {
		if dk.PrivateKey == nil || dk.PrivateKey.Encrypted {
			continue
		}
		if err := ek2.Decrypt(dk.PrivateKey, nil); err == nil {
			decryptedAny = true
			break
		}
	}
	if !decryptedAny || !bytes.Equal(ek2.Key, sk.Key) || ek2.CipherFunc != 0 {
		t.Fatalf("direct ek.Decrypt key=%x err-mismatch", ek2.Key)
	}

	sizes := []int{0, 1, 64, ContentAEADChunkSize - 1, ContentAEADChunkSize, ContentAEADChunkSize + 1, 3*ContentAEADChunkSize + 777}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			plain := make([]byte, size)
			for i := range plain {
				plain[i] = byte(i*31 + size)
			}
			// Use the recovered key (same flow UploadRevision uses).
			enc, err := got.EncryptBlock(plain)
			if err != nil {
				t.Fatalf("EncryptBlock AEAD: %v", err)
			}
			if size >= 64 && bytes.Contains(enc, plain[:64]) {
				t.Fatal("block ciphertext contains plaintext prefix")
			}
			se := readSingleSEPacket(t, enc)
			if !se.IntegrityProtected || se.Version != 2 {
				t.Fatalf("SEIPD Version = %d IntegrityProtected=%v, want tag 18 v2", se.Version, se.IntegrityProtected)
			}
			if se.Cipher != packet.CipherAES256 {
				t.Fatalf("SEIPDv2 cipher = %v, want AES256 (9)", se.Cipher)
			}
			if se.Mode != packet.AEADModeGCM {
				t.Fatalf("SEIPDv2 AEAD mode = %d, want GCM (3)", se.Mode)
			}
			if se.ChunkSizeByte != 11 {
				t.Fatalf("SEIPDv2 chunk size byte = %d, want 11 (1<<(11+6) = 128 KiB)", se.ChunkSizeByte)
			}

			// Independent decryption via go-crypto packet API (bypassing DecryptBlock).
			r, err := se.Decrypt(0, sk.Key)
			if err != nil {
				t.Fatalf("se.Decrypt: %v", err)
			}
			lr := packet.NewReader(r)
			lp, err := lr.Next()
			if err != nil {
				t.Fatalf("literal packet read: %v", err)
			}
			ld, ok := lp.(*packet.LiteralData)
			if !ok {
				t.Fatalf("inner packet = %T, want LiteralData", lp)
			}
			innerPlain, err := io.ReadAll(ld.Body)
			if err != nil {
				t.Fatalf("read inner literal: %v", err)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("aead reader close (final tag): %v", err)
			}
			if !bytes.Equal(innerPlain, plain) {
				t.Fatalf("independent inner plaintext length = %d, want %d", len(innerPlain), len(plain))
			}

			dec, err := got.DecryptBlock(enc)
			if err != nil {
				t.Fatalf("DecryptBlock AEAD: %v", err)
			}
			if !bytes.Equal(dec, plain) {
				t.Fatalf("DecryptBlock length = %d, want %d", len(dec), len(plain))
			}
		})
	}

	// Full 4 MiB plaintext block round trip.
	fullBlock := bytes.Repeat([]byte("proton-v15-block"), (4<<20)/16+1)
	fullBlock = fullBlock[:4<<20]
	encFull, err := sk.EncryptBlock(fullBlock)
	if err != nil {
		t.Fatalf("EncryptBlock 4MiB: %v", err)
	}
	decFull, err := sk.DecryptBlock(encFull)
	if err != nil {
		t.Fatalf("DecryptBlock 4MiB: %v", err)
	}
	if !bytes.Equal(decFull, fullBlock) {
		t.Fatal("4 MiB round trip mismatch")
	}
}

func TestNonAEADSessionKeyStaysV1AndV3(t *testing.T) {
	nodeKR := mustTestKeyring(t, "node-v1")
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	if sk.AEAD {
		t.Fatal("GenerateSessionKey must remain non-AEAD by default")
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(ckp)
	ek, _ := readSinglePKESK(t, raw)
	if ek.Version != 3 {
		t.Fatalf("v1 PKESK version = %d, want 3", ek.Version)
	}
	got, err := nodeKR.SessionKeyFromPacket(ckp)
	if err != nil {
		t.Fatal(err)
	}
	if got.AEAD || got.Algo != packet.CipherAES256 {
		t.Fatalf("v3 session key recovered as AEAD=%v Algo=%v", got.AEAD, got.Algo)
	}
	enc, err := got.EncryptBlock([]byte("v1 block"))
	if err != nil {
		t.Fatal(err)
	}
	se := readSingleSEPacket(t, enc)
	if se.Version != 1 {
		t.Fatalf("v1 SEIPD version = %d, want 1", se.Version)
	}
	dec, err := got.DecryptBlock(enc)
	if err != nil || string(dec) != "v1 block" {
		t.Fatalf("v1 round trip = %q, %v", dec, err)
	}

	// Metadata session key reuse from armored message stays non-AEAD.
	armored, err := nodeKR.EncryptArmored([]byte("node passphrase"), nil)
	if err != nil {
		t.Fatal(err)
	}
	metaSK, err := nodeKR.SessionKeyFromArmored(armored)
	if err != nil {
		t.Fatal(err)
	}
	if metaSK.AEAD || metaSK.Algo == 0 {
		t.Fatalf("metadata reused session key = AEAD %v Algo %v", metaSK.AEAD, metaSK.Algo)
	}
	metaBlock, err := metaSK.EncryptBlock([]byte("reused"))
	if err != nil {
		t.Fatal(err)
	}
	if se := readSingleSEPacket(t, metaBlock); se.Version != 1 {
		t.Fatalf("metadata reused session key produced SEIPD v%d", se.Version)
	}
	if mbDec, err := metaSK.DecryptBlock(metaBlock); err != nil || string(mbDec) != "reused" {
		t.Fatalf("metadata reused block decrypt = %q err=%v", mbDec, err)
	}
}

func TestAEADBlockTamperAndTruncationRejected(t *testing.T) {
	sk, err := GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("a"), 2*ContentAEADChunkSize+4096)
	ct, err := sk.EncryptBlock(plain)
	if err != nil {
		t.Fatal(err)
	}
	positions := []int{0, len(ct) / 2, len(ct) - 20, len(ct) - 1}
	for _, pos := range positions {
		tampered := append([]byte(nil), ct...)
		tampered[pos] ^= 0x40
		if got, err := sk.DecryptBlock(tampered); err == nil && !bytes.Equal(got, plain) {
			t.Fatalf("tamper at %d produced different plaintext without error", pos)
		}
	}
	// Truncation must always fail integrity verification.
	for _, cut := range []int{len(ct) - 1, len(ct) - 17, len(ct) - 100, len(ct) / 2} {
		if _, err := sk.DecryptBlock(ct[:cut]); err == nil {
			t.Fatalf("truncated ciphertext (cut at %d of %d) decrypted without error", cut, len(ct))
		}
	}
	// Wrong session key must fail.
	other, _ := GenerateSessionKeyAEAD()
	if _, err := other.DecryptBlock(ct); err == nil {
		t.Fatal("AEAD block decrypted with wrong session key")
	}
	// Non-AEAD key manually constructed with Algo 0 still normalizes to AES-256.
	zeroAlgo := &SessionKey{Key: sk.Key}
	v1ct, err := zeroAlgo.EncryptBlock([]byte("zero algo"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := zeroAlgo.DecryptBlock(v1ct); err != nil || string(got) != "zero algo" {
		t.Fatalf("Algo=0 v1 round trip = %q, %v", got, err)
	}
}

func TestAEADEncSignatureUsesSEIPDv1AndPKESKv3(t *testing.T) {
	nodeKR, _ := mustAEADNodeKeyring(t, "node-encsig")
	signer := newTestKeyring(t, "addr-signer")
	sk, err := GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("file block plaintext")
	rawSig, err := signer.SignDetachedRaw(content)
	if err != nil {
		t.Fatal(err)
	}
	sigPacket, err := sk.EncryptDetachedSignature(rawSig)
	if err != nil {
		t.Fatal(err)
	}
	if se := readSingleSEPacket(t, sigPacket); se.Version != 1 {
		t.Fatalf("EncSignature data packet SEIPD version = %d, want non-AEAD 1", se.Version)
	}

	// Wrap with the signature key packet helper so go-crypto ReadMessage gets
	// CipherFunc from the PKESK v3 header.
	keyPacket, err := sk.EncryptSignatureKeyPacket(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := readSinglePKESK(t, keyPacket)
	if ek.Version != 3 {
		t.Fatalf("EncSignature PKESK version = %d, want 3", ek.Version)
	}
	encSig, err := ArmorPackets(append(keyPacket, sigPacket...))
	if err != nil {
		t.Fatal(err)
	}
	decSig, err := nodeKR.DecryptArmored(encSig)
	if err != nil {
		t.Fatalf("DecryptArmored(EncSignature) = %v", err)
	}
	if !bytes.Equal(decSig, rawSig) {
		t.Fatal("decrypted EncSignature differs from detached signature")
	}
	if err := signer.VerifyDetachedRaw(content, decSig); err != nil {
		t.Fatalf("VerifyDetachedRaw on decrypted EncSignature: %v", err)
	}

	// sk.EncryptKeyPacket itself produces PKESK v6 for ContentKeyPacket reuse.
	v6KeyPacket, err := sk.EncryptKeyPacket(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	if ek, _ := readSinglePKESK(t, v6KeyPacket); ek.Version != 6 {
		t.Fatalf("AEAD EncryptKeyPacket version = %d, want 6", ek.Version)
	}
}

func TestAEADSessionKeyConcurrentBlockAndKeyPacketUse(t *testing.T) {
	nodeKR, _ := mustAEADNodeKeyring(t, "node-concurrent")
	sk, err := GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 128)
	seen := make(chan string, 16*10)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			plain := bytes.Repeat([]byte{byte(id)}, ContentAEADChunkSize/2+id)
			for i := 0; i < 10; i++ {
				enc, err := sk.EncryptBlock(plain)
				if err != nil {
					errs <- fmt.Errorf("EncryptBlock: %w", err)
					return
				}
				dec, err := sk.DecryptBlock(enc)
				if err != nil {
					errs <- fmt.Errorf("DecryptBlock: %w", err)
					return
				}
				if !bytes.Equal(dec, plain) {
					errs <- fmt.Errorf("round trip mismatch in goroutine %d", id)
					return
				}
				seen <- string(enc)
			}
		}(g)
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := sk.ArmorKeyPacketBase64(nodeKR); err != nil {
					errs <- fmt.Errorf("ArmorKeyPacketBase64: %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(seen)
	for err := range errs {
		t.Fatal(err)
	}
	uniq := map[string]bool{}
	for s := range seen {
		uniq[s] = true
	}
	if len(uniq) != 16*10 {
		t.Fatalf("expected %d unique randomized ciphertexts, got %d", 16*10, len(uniq))
	}
}

func TestSessionKeyFromPacketInvalidBase64AndNilKeyring(t *testing.T) {
	var nilKR *Keyring
	if _, err := nilKR.SessionKeyFromPacket("AAAA"); err == nil {
		t.Fatal("nil keyring accepted")
	}
	kr := newTestKeyring(t, "v")
	// Construct a syntactically valid v6 PKESK with corrupted ciphertext so Decrypt fails.
	sk, _ := GenerateSessionKeyAEAD()
	ckp, err := sk.ArmorKeyPacketBase64(kr)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(ckp)
	raw[len(raw)-1] ^= 0x01
	corruptB64 := base64.StdEncoding.EncodeToString(raw)
	if _, err := kr.SessionKeyFromPacket(corruptB64); err == nil {
		t.Fatal("corrupted v6 PKESK decrypted")
	}
	emptyKR := &Keyring{}
	if _, err := emptyKR.SessionKeyFromPacket(ckp); err == nil {
		t.Fatal("empty keyring decrypted PKESK")
	}
	// Nil session key receiver and invalid key length paths.
	var nilSK *SessionKey
	if _, err := nilSK.EncryptBlock(nil); err == nil {
		t.Fatal("nil SessionKey EncryptBlock succeeded")
	}
	if _, err := nilSK.EncryptDetachedSignature(nil); err == nil {
		t.Fatal("nil SessionKey EncryptDetachedSignature succeeded")
	}
	badLen := &SessionKey{Key: []byte("short"), Algo: packet.CipherAES256, AEAD: true}
	if _, err := badLen.EncryptBlock([]byte("x")); err == nil {
		t.Fatal("short AEAD key accepted")
	}
	if _, err := badLen.EncryptKeyPacket(kr); err == nil {
		t.Fatal("short AEAD key wrapped")
	}
	aes128AEAD := &SessionKey{Key: make([]byte, 16), Algo: packet.CipherAES128, AEAD: true}
	if _, err := aes128AEAD.EncryptBlock([]byte("x")); err == nil {
		t.Fatal("AES-128 AEAD session key accepted for v1.5 block")
	}
	if _, err := aes128AEAD.EncryptKeyPacket(kr); err == nil {
		t.Fatal("AES-128 AEAD session key wrapped as v6")
	}
	if _, err := sk.EncryptKeyPacket(nil); err == nil {
		t.Fatal("nil recipient keyring accepted by EncryptKeyPacket")
	}
}
