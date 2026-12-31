// Package drive is the high-level Proton Drive client: shares, nodes,
// listing, download, upload.
package drive

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/crypto"
)

// Node types.
const (
	NodeTypeFolder = 1
	NodeTypeFile   = 2
)

// Node is a file or folder in Drive with its key material unlocked.
type Node struct {
	ShareID      string
	LinkID       string
	ParentLinkID string
	VolumeID     string
	Name         string // decrypted
	Type         int    // NodeTypeFolder / NodeTypeFile
	Size         int64  // server byte count for the stored (encrypted) content
	MIMEType     string
	RevisionID   string // files: active revision ID (changes when content changes)
	RevisionTime int64  // files: creation time of the active revision

	kr            *crypto.Keyring // this node's unlocked key
	hashKey       []byte          // folders: decrypted NodeHashKey
	passphrase    []byte          // plaintext node passphrase, needed to move
	parentKR      *crypto.Keyring // parent's keyring, needed to rename
	parentHashKey []byte          // parent's NodeHashKey, needed to rename
	link          *api.Link       // raw API record (files: FileProperties etc.)
}

// Client is a Drive client for one authenticated account.
type Client struct {
	api              *api.Client
	keys             *crypto.KeyringSet
	addrID           string // primary address, used for signatures
	addrEmail        string
	userID           string
	cache            *cache.Cache
	entityTTL        time.Duration
	addressEmails    map[string]string // address ID -> email
	strictSignatures bool

	pubKeyMu      sync.Mutex
	pubKeyFetchMu sync.Mutex
	pubKeyCache   map[string]pubKeyCacheEntry

	clientUIDMu sync.Mutex
	clientUID   string

	closeOnce sync.Once
	closeErr  error

	// nodeKeys caches unlocked node keyrings by link ID, tagged with the
	// armored key they were unlocked from so a changed key never reuses a
	// stale unlock. Listing unlocks folder keys (needed to walk the tree) but
	// files unlock lazily on first download/revision; caching keeps that true
	// across listings and reruns.
	nodeKeysMu sync.Mutex
	nodeKeys   map[string]nodeKeyCache

	// blockSem limits total concurrent block transfers across all files on this
	// Client (buffered channel initialized in New).
	blockSem chan struct{}

	restoreTimeout time.Duration

	// eventMemCursors stores volume event cursors for cacheless Clients that
	// use Sync without an entity cache (guarded by eventMemMu).
	eventMemMu      sync.Mutex
	eventMemCursors map[string]string
}

type nodeKeyCache struct {
	armored string
	kr      *crypto.Keyring
}

// cachedNodeKey returns the unlocked keyring for a node link, caching it by
// link ID. Node keys never change for a live link, and every listing decrypts
// the same folders again: a 3 000-folder tree paid 3 000 OpenPGP key unlocks
// per run without this cache.
func (c *Client) cachedNodeKey(linkID, armored string, pass []byte) (*crypto.Keyring, error) {
	c.nodeKeysMu.Lock()
	if entry, ok := c.nodeKeys[linkID]; ok && entry.armored == armored {
		c.nodeKeysMu.Unlock()
		return entry.kr, nil
	}
	c.nodeKeysMu.Unlock()
	kr, err := crypto.UnlockNodeKey(armored, pass)
	if err != nil {
		return nil, err
	}
	kr.Clock = c.api.Now
	c.nodeKeysMu.Lock()
	defer c.nodeKeysMu.Unlock()
	if c.nodeKeys == nil {
		c.nodeKeys = map[string]nodeKeyCache{}
	}
	if entry, ok := c.nodeKeys[linkID]; ok && entry.armored == armored {
		return entry.kr, nil
	}
	c.nodeKeys[linkID] = nodeKeyCache{armored: armored, kr: kr}
	return kr, nil
}

// fileKey returns the unlocked keyring of a file node, unlocking it on first
// use and caching the result. Search results and listings leave file keys
// locked: a backup run only needs folder keys unless it actually transfers.
func (c *Client) fileKey(n *Node) (*crypto.Keyring, error) {
	if n.kr != nil {
		return n.kr, nil
	}
	if n.link == nil {
		return nil, fmt.Errorf("%w: file %s (Resolve a Search result first)", ErrUnresolvedNode, n.LinkID)
	}
	kr, err := c.cachedNodeKey(n.LinkID, n.link.NodeKey, n.passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: unlock key of %s: %w", ErrCryptoVerification, n.LinkID, err)
	}
	n.kr = kr
	return kr, nil
}

// New fetches the account's keys and unlocks the keyring with the mailbox
// password (== login password on one-password accounts).
func New(ctx context.Context, apiClient *api.Client, mailboxPass string, opts ...ClientOption) (*Client, error) {
	o := &clientOptions{cryptoTTL: time.Hour, entityTTL: time.Hour}
	for _, opt := range opts {
		opt(o)
	}

	// Always fetch the minimal user record so we have a stable user ID for the
	// cache key. On a cache hit we avoid the heavier address/salt fetches.
	var userResp struct {
		User api.User
	}
	if err := apiClient.Get(ctx, "/core/v4/users", &userResp); err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}
	user := userResp.User
	userID := user.ID

	var addresses []api.Address
	var keySalts []api.KeySalt

	if o.cache != nil {
		cc, ok, err := o.cache.GetCrypto(userID, time.Now())
		if err != nil {
			return nil, fmt.Errorf("crypto cache: %w", err)
		}
		if ok {
			addresses = cc.Addresses
			keySalts = cc.Salts
		}
	}

	if addresses == nil {
		var addrResp struct {
			Addresses []api.Address
		}
		if err := apiClient.Get(ctx, "/core/v4/addresses", &addrResp); err != nil {
			return nil, fmt.Errorf("fetch addresses: %w", err)
		}
		var saltResp struct {
			KeySalts []api.KeySalt
		}
		if err := apiClient.Get(ctx, "/core/v4/keys/salts", &saltResp); err != nil {
			// Proton stops granting the locked scope to access tokens minted by
			// a refresh, so a long-lived session can fetch addresses but not
			// key salts. Salts never change for a given key, so an expired
			// cached copy is still correct; without one, the caller must sign
			// in again to get a token that carries the locked scope.
			if o.cache == nil {
				return nil, fmt.Errorf("fetch key salts: %w", err)
			}
			stale, ok, cerr := o.cache.GetStaleCrypto(userID)
			if cerr != nil || !ok || len(stale.Salts) == 0 {
				return nil, fmt.Errorf("fetch key salts: %w", err)
			}
			saltResp.KeySalts = stale.Salts
		}

		addresses = addrResp.Addresses
		keySalts = saltResp.KeySalts

		if o.cache != nil {
			cc := &cache.CachedCrypto{
				User:      user,
				Addresses: addresses,
				Salts:     keySalts,
			}
			if err := o.cache.SetCrypto(userID, cc, o.cryptoTTL); err != nil {
				return nil, fmt.Errorf("cache crypto: %w", err)
			}
		}
	}

	if len(addresses) == 0 {
		return nil, fmt.Errorf("account has no addresses")
	}

	salts := map[string]string{}
	for _, s := range keySalts {
		salts[s.ID] = s.KeySalt
	}

	keys, err := crypto.UnlockKeyring(user, addresses, mailboxPass, salts)
	if err != nil {
		return nil, fmt.Errorf("unlock keyring: %w", err)
	}

	// Primary address = lowest Order among addresses that actually unlocked.
	primaryIdx := -1
	for i, a := range addresses {
		if keys.AddressKeyring(a.ID) == nil {
			continue
		}
		if primaryIdx == -1 || a.Order < addresses[primaryIdx].Order {
			primaryIdx = i
		}
	}
	if primaryIdx == -1 {
		return nil, fmt.Errorf("no address keys could be unlocked")
	}
	primary := addresses[primaryIdx]
	emails := make(map[string]string, len(addresses))
	for _, a := range addresses {
		emails[a.ID] = a.Email
	}
	bc := o.blockConcurrency
	if bc <= 0 {
		bc = DefaultBlockConcurrency
	}
	restoreTimeout := o.restoreTimeout
	if restoreTimeout == 0 {
		restoreTimeout = DefaultRestoreTimeout
	}
	for _, kr := range keys.Addresses {
		if kr != nil {
			kr.Clock = apiClient.Now
		}
	}
	if keys.User != nil {
		keys.User.Clock = apiClient.Now
	}
	c := &Client{
		blockSem:         make(chan struct{}, bc),
		api:              apiClient,
		keys:             keys,
		addrID:           primary.ID,
		addrEmail:        primary.Email,
		userID:           userID,
		cache:            o.cache,
		entityTTL:        o.entityTTL,
		restoreTimeout:   o.restoreTimeout,
		addressEmails:    emails,
		strictSignatures: o.strictSignatures,
	}
	c.initClientUID(o.clientUID)
	return c, nil
}

const clientUIDCacheTTL = 10 * 365 * 24 * time.Hour

// initClientUID resolves the client UID from an explicit option, the entity
// cache, or a fresh UUIDv4, persisting newly generated values for future runs.
func (c *Client) initClientUID(explicit string) {
	if explicit != "" {
		c.clientUID = explicit
		c.persistClientUID(explicit)
		return
	}
	if c.cache != nil && c.userID != "" {
		if data, ok, err := c.cache.GetEntity(c.userID, "meta", "client_uid", time.Now()); err == nil && ok {
			var id string
			if json.Unmarshal(data, &id) == nil && id != "" {
				c.clientUID = id
				return
			}
		}
	}
	id, err := newClientUID()
	if err != nil {
		return
	}
	c.clientUID = id
	c.persistClientUID(id)
}

func (c *Client) persistClientUID(id string) {
	if c.cache == nil || c.userID == "" || id == "" {
		return
	}
	data, err := json.Marshal(id)
	if err != nil {
		return
	}
	_ = c.cache.SetEntity(c.userID, "meta", "client_uid", data, clientUIDCacheTTL)
}

func (c *Client) getClientUID() string {
	c.clientUIDMu.Lock()
	defer c.clientUIDMu.Unlock()
	if c.clientUID == "" {
		id, err := newClientUID()
		if err != nil {
			return ""
		}
		c.clientUID = id
		c.persistClientUID(id)
	}
	return c.clientUID
}

func newClientUID() (string, error) {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// Root resolves the account's main ("My Files") share via the v2 my-files
// endpoint and returns its root node with the root node key unlocked. Cached
// share/root-link entities are reused for the entity TTL without an HTTP call.
func (c *Client) Root(ctx context.Context) (*Node, error) {
	share, link, err := c.coreRootFromCache()
	if err != nil {
		return nil, err
	}
	if share == nil {
		share, link, err = c.coreFetchMyFiles(ctx)
		if err != nil {
			return nil, err
		}
	}
	// Main shares created before some account migrations may omit AddressID;
	// fall back to the primary address keyring that unlocked the account.
	addrID := share.AddressID
	if addrID == "" {
		addrID = c.addrID
	}
	addrKR := c.keys.AddressKeyring(addrID)
	if addrKR == nil {
		return nil, fmt.Errorf("no keyring for share address %q (fallback %q)", share.AddressID, addrID)
	}
	pass, err := addrKR.DecryptArmored(share.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("decrypt share passphrase: %w", err)
	}
	// Share.Passphrase is encrypted to the address key and its detached
	// signature is verified against that same address keyring.
	if share.PassphraseSignature != "" {
		if err := addrKR.VerifyDetached(pass, share.PassphraseSignature); err != nil {
			return nil, fmt.Errorf("verify share passphrase signature: %w", err)
		}
	} else if c.strictSignatures {
		return nil, fmt.Errorf("%w: share passphrase has no signature", ErrCryptoVerification)
	}
	shareKR, err := crypto.UnlockNodeKey(share.Key, pass)
	if err != nil {
		return nil, fmt.Errorf("unlock share key: %w", err)
	}
	shareKR.Clock = c.api.Now

	// The root folder has its own node key; the share keyring only decrypts
	// the passphrase that unlocks it.
	rootPass, err := shareKR.DecryptArmored(link.NodePassphrase)
	if err != nil {
		return nil, fmt.Errorf("decrypt root passphrase: %w", err)
	}
	if link.NodePassphraseSignature != "" {
		if !c.verifyPassphraseSig(ctx, rootPass, []byte(link.NodePassphraseSignature), link.SignatureEmail, shareKR) {
			return nil, fmt.Errorf("%w: root node passphrase signature of %s", ErrCryptoVerification, link.LinkID)
		}
	} else if c.strictSignatures {
		return nil, fmt.Errorf("%w: root node passphrase has no signature", ErrCryptoVerification)
	}
	rootKR, err := crypto.UnlockNodeKey(link.NodeKey, rootPass)
	if err != nil {
		return nil, fmt.Errorf("unlock root node key: %w", err)
	}
	rootKR.Clock = c.api.Now

	root := &Node{
		ShareID:    share.ShareID,
		LinkID:     link.LinkID,
		VolumeID:   share.VolumeID,
		Name:       "",
		Type:       NodeTypeFolder,
		kr:         rootKR,
		passphrase: rootPass,
		parentKR:   shareKR,
		link:       link,
	}
	if link.FolderProperties != nil && link.FolderProperties.NodeHashKey != "" {
		hashKey, err := rootKR.DecryptArmored(link.FolderProperties.NodeHashKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt root hash key: %w", err)
		}
		root.hashKey = hashKey
	}
	return root, nil
}

func (c *Client) coreRootFromCache() (*api.Share, *api.Link, error) {
	if c.cache == nil || c.userID == "" {
		return nil, nil, nil
	}
	data, ok, err := c.cache.GetEntity(c.userID, "shares", "list", time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("shares cache: %w", err)
	}
	if !ok {
		return nil, nil, nil
	}
	var shares []api.ShareMetadata
	if err := json.Unmarshal(data, &shares); err != nil {
		return nil, nil, fmt.Errorf("decode cached shares: %w", err)
	}
	mainIdx := -1
	for i, s := range shares {
		if s.Type == 1 && s.State == 1 {
			mainIdx = i
			break
		}
	}
	if mainIdx == -1 {
		return nil, nil, nil
	}
	meta := shares[mainIdx]

	shareData, ok, err := c.cache.GetEntity(c.userID, "share", meta.ShareID, time.Now())
	if err != nil || !ok {
		return nil, nil, err
	}
	var share api.Share
	if err := json.Unmarshal(shareData, &share); err != nil {
		return nil, nil, fmt.Errorf("decode cached share: %w", err)
	}
	rootData, ok, err := c.cache.GetEntity(c.userID, "root_link", meta.LinkID, time.Now())
	if err != nil || !ok {
		return nil, nil, err
	}
	var link api.Link
	if err := json.Unmarshal(rootData, &link); err != nil {
		return nil, nil, fmt.Errorf("decode cached root link: %w", err)
	}
	if share.ShareID == "" || link.LinkID == "" {
		return nil, nil, nil
	}
	return &share, &link, nil
}

func (c *Client) coreFetchMyFiles(ctx context.Context) (*api.Share, *api.Link, error) {
	var resp struct {
		Volume struct {
			VolumeID string `json:"VolumeID"`
		} `json:"Volume"`
		Share api.Share       `json:"Share"`
		Link  json.RawMessage `json:"Link"`
	}
	if err := c.api.Get(ctx, "/drive/v2/shares/my-files", &resp); err != nil {
		return nil, nil, fmt.Errorf("get my-files root: %w", err)
	}
	link := decodeBatchLink(resp.Link)
	if link == nil || link.LinkID == "" || resp.Share.ShareID == "" || resp.Volume.VolumeID == "" {
		return nil, nil, fmt.Errorf("%w: incomplete my-files response", ErrNotFound)
	}
	share := resp.Share
	share.ShareMetadata = api.ShareMetadata{
		ShareID:  share.ShareID,
		LinkID:   link.LinkID,
		VolumeID: resp.Volume.VolumeID,
		Type:     1,
		State:    1,
	}

	if c.cache != nil && c.userID != "" {
		sharesData, err := json.Marshal([]api.ShareMetadata{share.ShareMetadata})
		if err != nil {
			return nil, nil, fmt.Errorf("encode shares: %w", err)
		}
		if err := c.cache.SetEntity(c.userID, "shares", "list", sharesData, c.entityTTL); err != nil {
			return nil, nil, fmt.Errorf("cache shares: %w", err)
		}
		shareData, err := json.Marshal(share)
		if err != nil {
			return nil, nil, fmt.Errorf("encode share: %w", err)
		}
		if err := c.cache.SetEntity(c.userID, "share", share.ShareID, shareData, c.entityTTL); err != nil {
			return nil, nil, fmt.Errorf("cache share: %w", err)
		}
		linkData, err := json.Marshal(link)
		if err != nil {
			return nil, nil, fmt.Errorf("encode root link: %w", err)
		}
		if err := c.cache.SetEntity(c.userID, "root_link", link.LinkID, linkData, c.entityTTL); err != nil {
			return nil, nil, fmt.Errorf("cache root link: %w", err)
		}
	}
	return &share, link, nil
}

// signingKeyring returns the primary address keyring (used for all
// signatures this client creates).
func (c *Client) signingKeyring() *crypto.Keyring {
	if c.keys == nil {
		return nil
	}
	return c.keys.AddressKeyring(c.addrID)
}

// Close releases resources owned by the client: it closes the SQLite cache
// attached with WithCache and closes idle HTTP connections on the API client.
// It is safe to call Close more than once. Close any clients using a cache
// before calling session.Store.Logout.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		if c.cache != nil {
			c.closeErr = c.cache.Close()
		}
		if c.api != nil {
			c.api.CloseIdleConnections()
		}
	})
	return c.closeErr
}
