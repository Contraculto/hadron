package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// ContentAEADChunkSize is the AEAD streaming chunk size Proton Drive uses for
// v1.5 content blocks: 128 KiB (1 << (11 + 6) = 131072 bytes, chunk size byte 11).
const ContentAEADChunkSize = 1 << 17

// SessionKey is a symmetric content key for file blocks.
// When AEAD is true, EncryptBlock writes Proton v1.5 blocks (SEIPDv2 with
// AES-256-GCM and 128 KiB chunks) and EncryptKeyPacket wraps the key as a
// PKESK v6 packet; when false, it writes v1 SEIPDv1 blocks and v3 PKESK packets.
type SessionKey struct {
	Key  []byte
	Algo packet.CipherFunction
	AEAD bool
}

// GenerateSessionKey returns a fresh non-AEAD (v1) AES-256 session key.
func GenerateSessionKey() (*SessionKey, error) {
	return generateSessionKey(false)
}

// GenerateSessionKeyAEAD returns a fresh AES-256-GCM (v1.5 AEAD) session key.
func GenerateSessionKeyAEAD() (*SessionKey, error) {
	return generateSessionKey(true)
}

func generateSessionKey(aead bool) (*SessionKey, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate session key: %w", err)
	}
	return &SessionKey{Key: key, Algo: packet.CipherAES256, AEAD: aead}, nil
}

func contentAEADConfig(clock func() time.Time) *packet.Config {
	return &packet.Config{
		Time:          clock,
		DefaultCipher: packet.CipherAES256,
		AEADConfig: &packet.AEADConfig{
			DefaultMode: packet.AEADModeGCM,
			ChunkSize:   ContentAEADChunkSize,
		},
	}
}

// EncryptKeyPacket encrypts the session key to kr's public key as a raw
// Public-Key Encrypted Session Key (PKESK) packet: v6 when sk.AEAD is true
// (ContentKeyPacket for v1.5 files), v3 otherwise.
func (sk *SessionKey) EncryptKeyPacket(kr *Keyring) ([]byte, error) {
	return sk.encryptKeyPacket(kr, sk.AEAD)
}

// EncryptSignatureKeyPacket wraps sk as a PKESK v3 packet for use alongside
// EncryptDetachedSignature's non-AEAD SEIPDv1 packet (per-block EncSignature).
// PKESK v3 is required here because SEIPDv1 reads the cipher from the PKESK,
// whereas PKESK v6 omits the cipher octet.
func (sk *SessionKey) EncryptSignatureKeyPacket(kr *Keyring) ([]byte, error) {
	return sk.encryptKeyPacket(kr, false)
}

func (sk *SessionKey) encryptKeyPacket(kr *Keyring, v6 bool) ([]byte, error) {
	if kr == nil {
		return nil, errors.New("no recipient keyring")
	}
	c, err := sk.cipher()
	if err != nil {
		return nil, err
	}
	if v6 && (c != packet.CipherAES256 || len(sk.Key) != c.KeySize()) {
		return nil, fmt.Errorf("AEAD session key must be a 32-byte AES-256 key, got %d bytes", len(sk.Key))
	}
	var cfg *packet.Config
	if v6 {
		cfg = contentAEADConfig(kr.clockFn())
	} else {
		cfg = kr.packetConfig()
	}
	for _, e := range kr.entities {
		if e == nil {
			continue
		}
		// Entity has no EncryptionKeys() in go-crypto v1.4.1;
		// EncryptionKey picks the best encrypt-capable key or subkey.
		ek, ok := e.EncryptionKey(kr.now())
		if !ok {
			continue
		}
		var buf bytes.Buffer
		if err := packet.SerializeEncryptedKeyAEAD(&buf, ek.PublicKey, c, v6, sk.Key, cfg); err != nil {
			return nil, fmt.Errorf("encrypt session key: %w", err)
		}
		return buf.Bytes(), nil
	}
	return nil, errors.New("no encryption key in keyring")
}

// ArmorKeyPacketBase64 encrypts the session key to kr's public key as a
// PKESK packet (v6 for AEAD session keys, v3 otherwise) and returns it
// base64-encoded (the ContentKeyPacket field).
func (sk *SessionKey) ArmorKeyPacketBase64(kr *Keyring) (string, error) {
	raw, err := sk.EncryptKeyPacket(kr)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// SessionKeyFromPacket decrypts a base64 PKESK packet with this keyring.
func (kr *Keyring) SessionKeyFromPacket(b64packet string) (*SessionKey, error) {
	if kr == nil {
		return nil, errors.New("no keyring to decrypt session key")
	}
	raw, err := base64.StdEncoding.DecodeString(b64packet)
	if err != nil {
		return nil, fmt.Errorf("decode key packet: %w", err)
	}
	pr := packet.NewReader(bytes.NewReader(raw))
	for {
		p, err := pr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read key packet: %w", err)
		}
		ek, ok := p.(*packet.EncryptedKey)
		if !ok {
			continue
		}
		// Entity has no DecryptionKeys() in go-crypto v1.4.1; the method
		// exists on EntityList (and returns encrypt-capable subkeys).
		for _, dk := range kr.entities.DecryptionKeys() {
			if dk.PrivateKey == nil || dk.PrivateKey.Encrypted {
				continue
			}
			if err := ek.Decrypt(dk.PrivateKey, nil); err == nil && len(ek.Key) > 0 {
				// PKESK v6 omits the cipher octet, so ek.CipherFunc is 0; v1.5
				// session keys are AES-256-GCM (SecretsExporter.cs imports v6 as AES256).
				algo := ek.CipherFunc
				if algo == 0 {
					algo = packet.CipherAES256
				}
				if !algo.IsSupported() || algo.KeySize() != len(ek.Key) {
					return nil, fmt.Errorf("session key length %d does not match cipher %v", len(ek.Key), algo)
				}
				return &SessionKey{Key: ek.Key, Algo: algo, AEAD: ek.Version == 6}, nil
			}
		}
	}
	return nil, errors.New("no decryptable session key in packet")
}

// EncryptBlock encrypts one file block as an OpenPGP symmetric data packet:
// SEIPDv2 (AES-256-GCM, 128 KiB chunks) when sk.AEAD is true, SEIPDv1 otherwise.
// Each call generates fresh random salt/nonce material and is safe for
// concurrent use by multiple goroutines.
func (sk *SessionKey) EncryptBlock(plaintext []byte) ([]byte, error) {
	c, err := sk.cipher()
	if err != nil {
		return nil, err
	}
	if sk.AEAD {
		if c != packet.CipherAES256 {
			return nil, errors.New("AEAD session key must use AES-256")
		}
		return encryptSymmetricLiteral(plaintext, packet.CipherAES256, true, sk.Key, contentAEADConfig(nil))
	}
	return encryptSymmetricLiteral(plaintext, c, false, sk.Key, nil)
}

// EncryptDetachedSignature returns a non-AEAD SEIPDv1+LiteralData symmetrically
// encrypted PGP packet containing the raw detached signature bytes. Proton keeps
// per-block EncSignature on SEIPDv1 even for v1.5 AEAD content blocks
// (enableAeadWithEncryptionKeys: false); wrap it with EncryptSignatureKeyPacket.
func (sk *SessionKey) EncryptDetachedSignature(sig []byte) ([]byte, error) {
	c, err := sk.cipher()
	if err != nil {
		return nil, err
	}
	return encryptSymmetricLiteral(sig, c, false, sk.Key, nil)
}

func encryptSymmetricLiteral(plaintext []byte, c packet.CipherFunction, aead bool, key []byte, cfg *packet.Config) ([]byte, error) {
	var buf bytes.Buffer
	cipherSuite := packet.CipherSuite{}
	if aead {
		cipherSuite = packet.CipherSuite{Cipher: packet.CipherAES256, Mode: packet.AEADModeGCM}
	}
	w, err := packet.SerializeSymmetricallyEncrypted(&buf, c, aead, cipherSuite, key, cfg)
	if err != nil {
		return nil, fmt.Errorf("encrypt block: %w", err)
	}
	// onlyWriter prevents lw.Close from closing the SEIPD stream underneath us;
	// closing w once writes the MDC/final AEAD tag and the packet end exactly once.
	lw, err := packet.SerializeLiteral(onlyWriter{w}, true, "", 0)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("literal packet: %w", err)
	}
	if _, err := lw.Write(plaintext); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("write block data: %w", err)
	}
	if err := lw.Close(); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("close literal packet: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("close symmetric packet: %w", err)
	}
	return buf.Bytes(), nil
}

// DecryptBlock decrypts one block produced by EncryptBlock (both SEIPDv1 and
// SEIPDv2/AEAD blocks are detected from the packet header).
func (sk *SessionKey) DecryptBlock(ciphertext []byte) ([]byte, error) {
	c, err := sk.cipher()
	if err != nil {
		return nil, err
	}
	pr := packet.NewReader(bytes.NewReader(ciphertext))
	for {
		p, err := pr.Next()
		if err != nil {
			return nil, fmt.Errorf("read block packet: %w", err)
		}
		se, ok := p.(*packet.SymmetricallyEncrypted)
		if !ok {
			continue
		}
		r, err := se.Decrypt(c, sk.Key)
		if err != nil {
			return nil, fmt.Errorf("decrypt block: %w", err)
		}
		lr := packet.NewReader(r)
		p, err = lr.Next()
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("read literal packet: %w", err)
		}
		ld, ok := p.(*packet.LiteralData)
		if !ok {
			_ = r.Close()
			return nil, fmt.Errorf("expected literal data packet, got %T", p)
		}
		plain, err := io.ReadAll(ld.Body)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("read literal data: %w", err)
		}
		// For SEIPDv1 the modification-detection code and for SEIPDv2 the
		// final AEAD authentication tag are verified by Close (after reading
		// to the end of the literal body). Skipping this check would accept
		// corrupted or truncated ciphertext, so the error must be fatal.
		if err := r.Close(); err != nil {
			return nil, fmt.Errorf("decrypt block (integrity check): %w", err)
		}
		return plain, nil
	}
}
