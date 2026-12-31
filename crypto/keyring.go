// Package crypto owns the Proton Drive key model: keyring unlock, node keys,
// session keys, and signatures. It is the only package that knows OpenPGP
// wire details.
package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-srp"
)

// Keyring is an unlocked set of OpenPGP entities (user keys, one address's
// keys, a share key, or a node key).
type Keyring struct {
	entities openpgp.EntityList
	// Clock optionally supplies current server-synchronized time for key and
	// signature timestamps (and expiry checks). Nil uses time.Now.
	Clock func() time.Time
}

func (kr *Keyring) clockFn() func() time.Time {
	if kr != nil && kr.Clock != nil {
		return kr.Clock
	}
	return time.Now
}

func (kr *Keyring) now() time.Time {
	return kr.clockFn()()
}

func (kr *Keyring) packetConfig() *packet.Config {
	return &packet.Config{Time: kr.clockFn()}
}

// KeyringSet is the fully unlocked account: user keyring plus one keyring per
// address ID.
type KeyringSet struct {
	User      *Keyring
	Addresses map[string]*Keyring // address ID -> keyring
}

// AddressKeyring returns the keyring for an address ID, or nil.
func (s *KeyringSet) AddressKeyring(addressID string) *Keyring {
	if s == nil {
		return nil
	}
	return s.Addresses[addressID]
}

// UnlockKeyring unlocks user keys and all address keys.
// mailboxPass is the mailbox password (== login password for one-password accounts).
// salts maps key ID -> base64 KeySalt (from GET /core/v4/keys/salts); may be nil.
func UnlockKeyring(user api.User, addresses []api.Address, mailboxPass string, salts map[string]string) (*KeyringSet, error) {
	userKR, err := unlockKeys(user.Keys, mailboxPass, salts, nil)
	if err != nil {
		return nil, fmt.Errorf("unlock user keys: %w", err)
	}
	set := &KeyringSet{User: userKR, Addresses: map[string]*Keyring{}}
	activeAddrs := make([]api.Address, 0, len(addresses))
	for _, addr := range addresses {
		if addr.Status == 1 {
			activeAddrs = append(activeAddrs, addr)
		}
	}
	if len(activeAddrs) == 0 {
		activeAddrs = addresses
	}
	var addrErrs []error
	for _, addr := range activeAddrs {
		kr, err := unlockKeys(addr.Keys, mailboxPass, salts, userKR)
		if err != nil {
			addrErrs = append(addrErrs, fmt.Errorf("unlock address %s: %w", addr.Email, err))
			continue
		}
		set.Addresses[addr.ID] = kr
	}
	if len(activeAddrs) > 0 && len(set.Addresses) == 0 {
		return nil, errors.Join(addrErrs...)
	}
	return set, nil
}

// unlockKeys unlocks one key list. If userKR is non-nil, keys with a Token
// have the token decrypted with userKR to obtain their passphrase; when the
// key also carries a Signature, it is verified against userKR before use.
func unlockKeys(keys []api.Key, mailboxPass string, salts map[string]string, userKR *Keyring) (*Keyring, error) {
	hasActive := false
	for _, k := range keys {
		if k.Active == 1 {
			hasActive = true
			break
		}
	}
	if hasActive {
		activeKeys := make([]api.Key, 0, len(keys))
		for _, k := range keys {
			if k.Active == 1 {
				activeKeys = append(activeKeys, k)
			}
		}
		keys = activeKeys
	}

	var all openpgp.EntityList
	var errs []error
	for _, k := range keys {
		var pass []byte
		if k.Token != "" {
			if userKR == nil {
				errs = append(errs, fmt.Errorf("key %s has a token but no user keyring", k.ID))
				continue
			}
			token, err := userKR.DecryptArmored(k.Token)
			if err != nil {
				errs = append(errs, fmt.Errorf("decrypt token for key %s: %w", k.ID, err))
				continue
			}
			if k.Signature != "" {
				if err := userKR.VerifyDetached(token, k.Signature); err != nil {
					errs = append(errs, fmt.Errorf("verify token signature for key %s: %w", k.ID, err))
					continue
				}
			}
			pass = token
		} else {
			var err error
			pass, err = saltedPassphrase(k.ID, mailboxPass, salts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(k.PrivateKey))
		if err != nil {
			errs = append(errs, fmt.Errorf("parse key %s: %w", k.ID, err))
			continue
		}
		if err := decryptPrivateKeys(entities, pass); err != nil {
			errs = append(errs, fmt.Errorf("unlock key %s: %w", k.ID, err))
			continue
		}
		all = append(all, entities...)
	}
	if len(all) == 0 {
		if len(errs) > 0 {
			return nil, errors.Join(errs...)
		}
		return nil, errors.New("no keys")
	}
	return &Keyring{entities: all}, nil
}

// decryptPrivateKeys decrypts every encrypted private key in the list.
// Keys already unlocked are skipped; if any key fails, the passphrase is wrong.
func decryptPrivateKeys(entities openpgp.EntityList, pass []byte) error {
	for _, e := range entities {
		if err := e.DecryptPrivateKeys(pass); err != nil {
			return err
		}
	}
	return nil
}

// lockPrivateKeys re-encrypts all private keys with a new passphrase
// (used when generating node keys).
func lockPrivateKeys(e *openpgp.Entity, pass []byte) error {
	return e.EncryptPrivateKeys(pass, nil)
}

func saltedPassphrase(keyID, password string, salts map[string]string) ([]byte, error) {
	s, ok := salts[keyID]
	if !ok || s == "" {
		return []byte(password), nil
	}
	saltBytes, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode salt for key %s: %w", keyID, err)
	}
	salted, err := srp.MailboxPassword([]byte(password), saltBytes)
	if err != nil {
		return nil, fmt.Errorf("derive salted passphrase for key %s: %w", keyID, err)
	}
	return salted[len(salted)-31:], nil
}

// DecryptArmored decrypts an armored PGP message addressed to this keyring.
func (kr *Keyring) DecryptArmored(armored string) ([]byte, error) {
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		return nil, fmt.Errorf("decode armor: %w", err)
	}
	md, err := openpgp.ReadMessage(block.Body, kr.entities, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}
	plain, err := readBoundedPlaintext(md.UnverifiedBody, MaxMetadataPlaintext)
	if err != nil {
		return nil, fmt.Errorf("read plaintext: %w", err)
	}
	return plain, nil
}

// EncryptArmoredSigned encrypts plaintext to this keyring (or to when non-nil)
// and signs it with signer, returning the armored message.
func (kr *Keyring) EncryptArmoredSigned(plaintext []byte, to, signer *Keyring) (string, error) {
	target := kr
	if to != nil {
		target = to
	}
	se := signer.signingEntity()
	if se == nil {
		return "", errors.New("no signing key in signer keyring")
	}
	var buf bytes.Buffer
	w, err := armorEncodeWriter(&buf)
	if err != nil {
		return "", fmt.Errorf("armor encode: %w", err)
	}
	ew, err := openpgp.Encrypt(w, target.entities, se, nil, kr.packetConfig())
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}
	if _, err := ew.Write(plaintext); err != nil {
		return "", fmt.Errorf("write plaintext: %w", err)
	}
	if err := ew.Close(); err != nil {
		return "", fmt.Errorf("close encrypted writer: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("close armor: %w", err)
	}
	return buf.String(), nil
}

// DecryptArmoredWithSignature decrypts an armored message and returns the
// plaintext plus signature details (nil if the message was unsigned or the
// signing key is not in this keyring).
func (kr *Keyring) DecryptArmoredWithSignature(armored string) ([]byte, *openpgp.Entity, error) {
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		return nil, nil, fmt.Errorf("armor decode: %w", err)
	}
	md, err := openpgp.ReadMessage(block.Body, kr.entities, nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("read message: %w", err)
	}
	plain, err := readBoundedPlaintext(md.UnverifiedBody, MaxMetadataPlaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("read plaintext: %w", err)
	}
	if md.SignatureError != nil {
		return nil, nil, fmt.Errorf("signature error: %w", md.SignatureError)
	}
	if md.Signature != nil && md.SignedBy != nil {
		return plain, md.SignedBy.Entity, nil
	}
	return plain, nil, nil
}

// EncryptArmored encrypts plaintext to this keyring (or to `to` when non-nil)
// and returns the armored message. The message is not signed; callers that
// need signatures (names, passphrases) use SignDetached separately.
func (kr *Keyring) EncryptArmored(plaintext []byte, to *Keyring) (string, error) {
	target := kr
	if to != nil {
		target = to
	}
	var buf bytes.Buffer
	w, err := armorEncodeWriter(&buf)
	if err != nil {
		return "", fmt.Errorf("armor encoder: %w", err)
	}
	ew, err := openpgp.Encrypt(w, target.entities, nil, nil, kr.packetConfig())
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}
	if _, err := ew.Write(plaintext); err != nil {
		return "", fmt.Errorf("write plaintext: %w", err)
	}
	if err := ew.Close(); err != nil {
		return "", fmt.Errorf("close encrypt writer: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("close armor encoder: %w", err)
	}
	return buf.String(), nil
}

// SignDetached returns an armored detached signature of plaintext, made with
// the first signing-capable key in the keyring.
func (kr *Keyring) SignDetached(plaintext []byte) (string, error) {
	signer := kr.signingEntity()
	if signer == nil {
		return "", errors.New("no signing key in keyring")
	}
	var buf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&buf, signer, bytes.NewReader(plaintext), kr.packetConfig()); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// VerifyDetached verifies an armored detached signature of plaintext against
// this keyring.
func (kr *Keyring) VerifyDetached(plaintext []byte, armoredSig string) error {
	signer, err := openpgp.CheckArmoredDetachedSignature(kr.entities, bytes.NewReader(plaintext), strings.NewReader(armoredSig), kr.packetConfig())
	if err != nil {
		return err
	}
	if signer == nil {
		return errors.New("no matching signing key")
	}
	return nil
}

// SignDetachedRaw returns a binary detached signature packet stream of
// plaintext, made with the first signing-capable key in the keyring.
func (kr *Keyring) SignDetachedRaw(plaintext []byte) ([]byte, error) {
	signer := kr.signingEntity()
	if signer == nil {
		return nil, errors.New("no signing key in keyring")
	}
	var buf bytes.Buffer
	if err := openpgp.DetachSign(&buf, signer, bytes.NewReader(plaintext), kr.packetConfig()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// VerifyDetachedRaw verifies a binary detached signature of plaintext against
// this keyring.
func (kr *Keyring) VerifyDetachedRaw(plaintext, sig []byte) error {
	signer, err := openpgp.CheckDetachedSignature(kr.entities, bytes.NewReader(plaintext), bytes.NewReader(sig), kr.packetConfig())
	if err != nil {
		return err
	}
	if signer == nil {
		return errors.New("no matching signing key")
	}
	return nil
}

func (kr *Keyring) signingEntity() *openpgp.Entity {
	if kr == nil {
		return nil
	}
	for _, e := range kr.entities {
		if e != nil && e.PrivateKey != nil && !e.PrivateKey.Encrypted {
			return e
		}
	}
	return nil
}
