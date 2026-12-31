package drive

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

const (
	publicKeyTTL         = 15 * time.Minute
	publicKeyNegativeTTL = 2 * time.Minute
	maxPublicKeyEntries  = 2048
)

type pubKeyCacheEntry struct {
	kr      *crypto.Keyring
	ok      bool
	expires time.Time
}

func (c *Client) isOwnEmail(email string) bool {
	if email == "" {
		return false
	}
	matched := false
	for id, own := range c.addressEmails {
		if strings.EqualFold(own, email) {
			matched = true
			if c.keys != nil && c.keys.AddressKeyring(id) != nil {
				return true
			}
		}
	}
	if matched {
		return false
	}
	return strings.EqualFold(c.addrEmail, email)
}

// xferOwnKeyringForEmail returns the unlocked address keyring belonging to
// exactly email (matched case-insensitively), or nil. Never returns other
// own address keyrings as a fallback.
func (c *Client) xferOwnKeyringForEmail(email string) *crypto.Keyring {
	if email == "" || c.keys == nil {
		return nil
	}
	for _, id := range c.keysAddressIDs() {
		if strings.EqualFold(c.addressEmails[id], email) {
			if kr := c.keys.AddressKeyring(id); kr != nil {
				return kr
			}
		}
	}
	if strings.EqualFold(c.addrEmail, email) {
		return c.signingKeyring()
	}
	return nil
}

// xferPublicKeyringForEmail resolves verification keys for one exact email:
// own unlocked address keyring when it is an account email (never fetched over
// HTTP), otherwise the cached external public key lookup.
func (c *Client) xferPublicKeyringForEmail(ctx context.Context, email string) (*crypto.Keyring, bool) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, false
	}
	if own := c.xferOwnKeyringForEmail(email); own != nil {
		return own, true
	}
	if c.isOwnEmail(email) {
		return nil, false
	}
	return c.externalPublicKeyring(ctx, email)
}

// externalPublicKeyring fetches and caches public keys for a non-account signer
// email from GET /core/v4/keys. Positive results live 15 minutes; misses and
// lookup errors live 2 minutes so a bad signer on many blocks never fans out
// into one HTTP request per block. Cache size is bounded.
func (c *Client) externalPublicKeyring(ctx context.Context, email string) (*crypto.Keyring, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > 320 || !strings.Contains(email, "@") || c.isOwnEmail(email) || c.api == nil {
		return nil, false
	}
	if kr, ok, hit := c.cachedPublicKey(email); hit {
		return kr, ok
	}

	c.pubKeyFetchMu.Lock()
	defer c.pubKeyFetchMu.Unlock()
	if kr, ok, hit := c.cachedPublicKey(email); hit {
		return kr, ok
	}

	var resp struct {
		Keys []struct {
			PublicKey string `json:"PublicKey"`
			Flags     int    `json:"Flags"`
		} `json:"Keys"`
	}
	err := c.api.Get(ctx, "/core/v4/keys?Email="+url.QueryEscape(email), &resp)
	now := time.Now()
	if err != nil {
		c.storePublicKey(email, pubKeyCacheEntry{expires: now.Add(publicKeyNegativeTTL)})
		return nil, false
	}

	var armors []string
	for _, k := range resp.Keys {
		if strings.TrimSpace(k.PublicKey) == "" {
			continue
		}
		// KeyStateTrusted is bit 1; Flags==0 appears on older responses that
		// predate flags and is kept for compatibility.
		if k.Flags != 0 && k.Flags&1 == 0 {
			continue
		}
		armors = append(armors, k.PublicKey)
	}

	var kr *crypto.Keyring
	ok := false
	if len(armors) > 0 {
		if parsed, parseErr := crypto.PublicKeyringFromArmored(armors); parseErr == nil {
			kr, ok = parsed, true
		}
	}
	ttl := publicKeyNegativeTTL
	if ok {
		ttl = publicKeyTTL
	}
	c.storePublicKey(email, pubKeyCacheEntry{kr: kr, ok: ok, expires: now.Add(ttl)})
	return kr, ok
}

func (c *Client) cachedPublicKey(email string) (*crypto.Keyring, bool, bool) {
	c.pubKeyMu.Lock()
	defer c.pubKeyMu.Unlock()
	if c.pubKeyCache == nil {
		return nil, false, false
	}
	e, ok := c.pubKeyCache[email]
	if !ok {
		return nil, false, false
	}
	if !time.Now().Before(e.expires) {
		delete(c.pubKeyCache, email)
		return nil, false, false
	}
	return e.kr, e.ok, true
}

func (c *Client) storePublicKey(email string, entry pubKeyCacheEntry) {
	c.pubKeyMu.Lock()
	defer c.pubKeyMu.Unlock()
	if c.pubKeyCache == nil {
		c.pubKeyCache = make(map[string]pubKeyCacheEntry)
	}
	if len(c.pubKeyCache) >= maxPublicKeyEntries {
		now := time.Now()
		for k, v := range c.pubKeyCache {
			if !now.Before(v.expires) {
				delete(c.pubKeyCache, k)
			}
		}
		if len(c.pubKeyCache) >= maxPublicKeyEntries {
			c.pubKeyCache = make(map[string]pubKeyCacheEntry, 16)
		}
	}
	c.pubKeyCache[email] = entry
}

// decryptLinkNameChecked decrypts a link name with parentKR and verifies its
// inline OpenPGP signature ONLY against Proton's nameVerificationKeys set:
//   - NameSignatureEmail == SignatureEmail: public keys of that email when
//     non-empty, else the parent node key;
//   - otherwise NameSignatureEmail public keys when NameSignatureEmail is set;
//   - otherwise (NameSignatureEmail empty, SignatureEmail set) the parent key.
//
// Unsigned names are allowed unless the client was built with WithStrictSignatures.
func (c *Client) decryptLinkNameChecked(ctx context.Context, parentKR *crypto.Keyring, link *api.Link) (string, error) {
	if parentKR == nil || link == nil || link.Name == "" {
		return "", fmt.Errorf("%w: link name missing", ErrCryptoVerification)
	}
	nameEmail := link.NameSignatureEmail
	sigEmail := link.SignatureEmail

	var verifiers []*crypto.Keyring
	switch {
	case nameEmail == sigEmail:
		if nameEmail == "" {
			verifiers = []*crypto.Keyring{parentKR}
		} else {
			kr, ok := c.xferPublicKeyringForEmail(ctx, nameEmail)
			if !ok {
				return "", fmt.Errorf("%w: public keys for name signer %s of link %s unavailable", ErrCryptoVerification, nameEmail, link.LinkID)
			}
			verifiers = []*crypto.Keyring{kr}
		}
	case nameEmail != "":
		kr, ok := c.xferPublicKeyringForEmail(ctx, nameEmail)
		if !ok {
			return "", fmt.Errorf("%w: public keys for name signer %s of link %s unavailable", ErrCryptoVerification, nameEmail, link.LinkID)
		}
		verifiers = []*crypto.Keyring{kr}
	default:
		verifiers = []*crypto.Keyring{parentKR}
	}

	plain, hasSig, err := parentKR.DecryptArmoredInlineVerifyWith(link.Name, verifiers...)
	if err != nil {
		return "", fmt.Errorf("%w: inline name signature of %s: %w", ErrCryptoVerification, link.LinkID, err)
	}
	if !hasSig && c.strictSignatures {
		return "", fmt.Errorf("%w: unsigned link name of %s", ErrCryptoVerification, link.LinkID)
	}
	return string(plain), nil
}
