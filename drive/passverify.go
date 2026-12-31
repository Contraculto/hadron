package drive

import (
	"context"
	"strings"

	"github.com/Contraculto/hadron/crypto"
)

func (c *Client) ownAddressKeyringForEmail(email string) *crypto.Keyring {
	if email == "" || c == nil || c.keys == nil {
		return nil
	}
	for id, own := range c.addressEmails {
		if strings.EqualFold(own, email) {
			if kr := c.keys.AddressKeyring(id); kr != nil {
				return kr
			}
		}
	}
	if strings.EqualFold(c.addrEmail, email) && c.addrID != "" {
		return c.keys.AddressKeyring(c.addrID)
	}
	return nil
}

// verifyPassphraseSig verifies a detached node passphrase signature using the
// keys selected by SignatureEmail: only that address's public keys for an
// external signer, the local address key for one of our own addresses, and the
// parent key for anonymous links with no SignatureEmail.
func (c *Client) verifyPassphraseSig(ctx context.Context, payload, sig []byte, email string, parentKR *crypto.Keyring) bool {
	if len(sig) == 0 {
		return false
	}
	verifyWith := func(kr *crypto.Keyring) bool {
		if kr == nil {
			return false
		}
		if err := kr.VerifyDetached(payload, string(sig)); err == nil {
			return true
		}
		return kr.VerifyDetachedRaw(payload, sig) == nil
	}

	email = strings.TrimSpace(email)
	if email != "" {
		if ownKR := c.ownAddressKeyringForEmail(email); ownKR != nil {
			return verifyWith(ownKR)
		}
		if c.isOwnEmail(email) {
			return false
		}
		extKR, ok := c.externalPublicKeyring(ctx, email)
		if !ok || extKR == nil {
			return false
		}
		return verifyWith(extKR)
	}
	return verifyWith(parentKR)
}
