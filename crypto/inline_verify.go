package crypto

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

type inlineSplitKeyRing struct {
	decrypt openpgp.EntityList
	verify  openpgp.EntityList
}

// KeysById serves PKESK recipient lookup (ReadMessage uses KeysById only for
// decryption and KeysByIdUsage for signature verification).
func (r inlineSplitKeyRing) KeysById(id uint64) []openpgp.Key {
	return r.decrypt.KeysById(id)
}

func (r inlineSplitKeyRing) KeysByIdUsage(id uint64, usage byte) []openpgp.Key {
	return r.verify.KeysByIdUsage(id, usage)
}

func (r inlineSplitKeyRing) DecryptionKeys() []openpgp.Key {
	return r.decrypt.DecryptionKeys()
}

// DecryptArmoredInlineVerifyWith decrypts an armored OpenPGP message with kr's
// private keys while verifying any inline signature ONLY against verify's
// public keys. kr's own keys are never implicitly trusted as signers. Bounded
// to MaxInlineNamePlaintext of plaintext. Unsigned messages return
// hasSignature=false and a nil error; signed messages with no matching verifier
// key fail with ErrUnknownSigner.
func (kr *Keyring) DecryptArmoredInlineVerifyWith(armoredText string, verify ...*Keyring) ([]byte, bool, error) {
	if kr == nil {
		return nil, false, errors.New("nil decryption keyring")
	}
	ring := inlineSplitKeyRing{
		decrypt: kr.entities,
		verify:  mergeEntityLists(keyringEntities(verify)...),
	}
	block, err := armor.Decode(strings.NewReader(armoredText))
	if err != nil {
		return nil, false, fmt.Errorf("decode armor: %w", err)
	}
	md, err := openpgp.ReadMessage(block.Body, ring, nil, nil)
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
