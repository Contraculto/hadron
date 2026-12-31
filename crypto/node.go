package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// RandomPassphrase returns n cryptographically random bytes.
func RandomPassphrase(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return b
}

// GenerateNodeKey creates a fresh non-AEAD v1 entity for a Drive node and
// returns its locked keyring plus the armored private key locked with passphrase.
func GenerateNodeKey(name string, passphrase []byte) (kr *Keyring, lockedArmor string, err error) {
	return GenerateNodeKeyWithConfig(name, passphrase, false, nil)
}

// GenerateNodeKeyAEAD creates a fresh ECC Ed25519/Curve25519 node key for Proton
// Drive v1.5 content. Its self-signature advertises SEIPDv2 (feature bit 0x08)
// and AES-256-GCM preferred cipher suites, and its private keys are protected
// with S2K AEAD (equivalent to OpenPGP.js aeadProtect: true).
func GenerateNodeKeyAEAD(name string, passphrase []byte) (kr *Keyring, lockedArmor string, err error) {
	return GenerateNodeKeyWithConfig(name, passphrase, true, nil)
}

// GenerateNodeKeyWithConfig generates a node key like GenerateNodeKey, with an
// optional AEAD feature advertisement/key protection flag and an optional clock
// for key and self-signature timestamps (nil clock uses time.Now). The returned
// keyring still holds locked private keys; unlock it with UnlockNodeKey.
func GenerateNodeKeyWithConfig(name string, passphrase []byte, aead bool, clock func() time.Time) (kr *Keyring, lockedArmor string, err error) {
	// EdDSA/Curve25519: official Proton clients use ed25519Legacy node keys
	// (EdDSA primary with Curve25519 ECDH encryption subkey in go-crypto).
	// RSA-2048 produces ContentKeyPacket values >255 chars, which the
	// create-file endpoint rejects.
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Time: clock}
	if aead {
		cfg.DefaultCipher = packet.CipherAES256
		cfg.AEADConfig = &packet.AEADConfig{
			DefaultMode: packet.AEADModeGCM,
			ChunkSize:   ContentAEADChunkSize,
		}
	}
	e, err := openpgp.NewEntity(name, "", "", cfg)
	if err != nil {
		return nil, "", fmt.Errorf("generate node key: %w", err)
	}
	if aead {
		if err := e.EncryptPrivateKeys(passphrase, cfg); err != nil {
			return nil, "", fmt.Errorf("lock node key (AEAD): %w", err)
		}
	} else if err := lockPrivateKeys(e, passphrase); err != nil {
		return nil, "", fmt.Errorf("lock node key: %w", err)
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, "", fmt.Errorf("armor node key: %w", err)
	}
	// SerializePrivateWithoutSigning: the key is already locked, so the
	// self-signatures cannot be re-created (SerializePrivate would re-sign
	// and panic on the encrypted key).
	if err := e.SerializePrivateWithoutSigning(w, nil); err != nil {
		return nil, "", fmt.Errorf("serialize node key: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, "", fmt.Errorf("close armor encoder: %w", err)
	}
	return &Keyring{entities: openpgp.EntityList{e}, Clock: clock}, buf.String(), nil
}

// UnlockNodeKey parses an armored locked node key and unlocks it.
func UnlockNodeKey(lockedArmor string, passphrase []byte) (*Keyring, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(lockedArmor))
	if err != nil {
		return nil, fmt.Errorf("parse node key: %w", err)
	}
	if err := decryptPrivateKeys(entities, passphrase); err != nil {
		return nil, fmt.Errorf("unlock node key: %w", err)
	}
	return &Keyring{entities: entities}, nil
}

// PublicFingerprint returns the uppercase hex fingerprint of the first entity.
func (kr *Keyring) PublicFingerprint() string {
	if len(kr.entities) == 0 {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(kr.entities[0].PrimaryKey.Fingerprint[:]))
}

// NameHash computes the Drive filename lookup hash: hex HMAC-SHA256 of name
// keyed by the parent folder's NodeHashKey.
func NameHash(name string, hashKey []byte) string {
	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte(name))
	return hex.EncodeToString(mac.Sum(nil))
}
