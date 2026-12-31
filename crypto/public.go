package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// ErrUnknownSigner reports that an inline OpenPGP signature was present but
// none of the supplied verification keys could identify the signing key.
var ErrUnknownSigner = errors.New("crypto: inline signature signer key not found")

// PublicKeyringFromArmored parses armored OpenPGP public keys into a keyring
// usable for signature verification (not decryption).
func PublicKeyringFromArmored(armoredKeys []string) (*Keyring, error) {
	var entities openpgp.EntityList
	for _, raw := range armoredKeys {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		list, err := openpgp.ReadArmoredKeyRing(strings.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}
		entities = append(entities, list...)
	}
	if len(entities) == 0 {
		return nil, errors.New("no public keys")
	}
	return &Keyring{entities: entities}, nil
}

// DecryptArmoredInlineChecked decrypts an armored OpenPGP message using kr's
// private keys and verifies any inline signature against entities in kr and
// extra. It returns hasSignature=true when an inline signature was present and
// verified. Unsigned messages return hasSignature=false with a nil error.
// Signed messages whose signer is not in the supplied keys fail with
// ErrUnknownSigner; signatures that fail cryptographic verification return a
// non-ErrUnknownSigner error.
func (kr *Keyring) DecryptArmoredInlineChecked(armoredText string, extra ...*Keyring) ([]byte, bool, error) {
	if kr == nil {
		return nil, false, errors.New("nil decryption keyring")
	}
	entities := mergeEntityLists(append([]openpgp.EntityList{kr.entities}, keyringEntities(extra)...)...)
	block, err := armor.Decode(strings.NewReader(armoredText))
	if err != nil {
		return nil, false, fmt.Errorf("decode armor: %w", err)
	}
	md, err := openpgp.ReadMessage(block.Body, entities, nil, nil)
	if err != nil {
		return nil, false, fmt.Errorf("read message: %w", err)
	}
	plain, err := readBoundedPlaintext(md.UnverifiedBody, MaxInlineNamePlaintext)
	if err != nil {
		return nil, false, fmt.Errorf("read plaintext: %w", err)
	}
	if md.SignatureError != nil {
		return nil, false, fmt.Errorf("signature verification failed: %w", md.SignatureError)
	}
	if md.IsSigned || md.Signature != nil || len(md.UnverifiedSignatures) > 0 {
		if md.Signature == nil || md.SignedBy == nil {
			return nil, false, ErrUnknownSigner
		}
		return plain, true, nil
	}
	return plain, false, nil
}

func keyringEntities(krs []*Keyring) []openpgp.EntityList {
	out := make([]openpgp.EntityList, 0, len(krs))
	for _, kr := range krs {
		if kr != nil {
			out = append(out, kr.entities)
		}
	}
	return out
}

func mergeEntityLists(lists ...openpgp.EntityList) openpgp.EntityList {
	seen := map[uint64]bool{}
	var out openpgp.EntityList
	for _, list := range lists {
		for _, e := range list {
			if e == nil || e.PrimaryKey == nil {
				continue
			}
			id := e.PrimaryKey.KeyId
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, e)
		}
	}
	return out
}

// PublicArmored serializes the public keys of this keyring as an armored
// PGP PUBLIC KEY BLOCK suitable for sharing or public-key directory responses.
func (kr *Keyring) PublicArmored() (string, error) {
	if kr == nil || len(kr.entities) == 0 {
		return "", errors.New("empty keyring")
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	for _, e := range kr.entities {
		if e == nil {
			continue
		}
		if err := e.Serialize(w); err != nil {
			_ = w.Close()
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}
