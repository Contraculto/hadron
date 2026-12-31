package drive

import (
	"time"

	"github.com/Contraculto/hadron/cache"
)

type clientOptions struct {
	cache            *cache.Cache
	cryptoTTL        time.Duration
	entityTTL        time.Duration
	clientUID        string
	strictSignatures bool
	blockConcurrency int
	restoreTimeout   time.Duration
}

// DefaultBlockConcurrency caps total concurrent in-flight block transfers per
// drive.Client across all files.
const DefaultBlockConcurrency = 6

// DefaultRestoreTimeout bounds how long RestoreRevision waits for Proton's
// asynchronous restore to report the requested revision as active.
const DefaultRestoreTimeout = 30 * time.Second

// ClientOption configures a drive Client.
type ClientOption func(*clientOptions)

// WithClientUID sets a fixed client UID identifying drafts created by this
// client instance, overriding the cached or generated value.
func WithClientUID(id string) ClientOption {
	return func(o *clientOptions) { o.clientUID = id }
}

// WithCache enables the SQLite cache for crypto and entity data. Client.Close
// closes the cache passed here; callers sharing one cache across clients
// should only call Close once or manage the cache lifetime themselves.
func WithCache(c *cache.Cache) ClientOption {
	return func(o *clientOptions) { o.cache = c }
}

// WithCryptoTTL sets the TTL for cached crypto material.
func WithCryptoTTL(d time.Duration) ClientOption {
	return func(o *clientOptions) { o.cryptoTTL = d }
}

// WithEntityTTL sets the TTL for cached entity metadata.
func WithEntityTTL(d time.Duration) ClientOption {
	return func(o *clientOptions) { o.entityTTL = d }
}

// WithStrictSignatures requires link names to carry a verified inline
// signature and link node passphrases to carry a valid detached signature
// when nodes are loaded from List, Resolve, or Root. By default, missing
// signatures are tolerated for legacy nodes while present signatures must
// always verify.
func WithStrictSignatures() ClientOption {
	return func(o *clientOptions) { o.strictSignatures = true }
}

// WithBlockConcurrency caps total concurrent block transfers across all files
// on one Client (default 6). Values <= 0 keep the default.
func WithBlockConcurrency(n int) ClientOption {
	return func(o *clientOptions) {
		if n > 0 {
			o.blockConcurrency = n
		}
	}
}

// WithRestoreTimeout sets how long RestoreRevision polls link metadata for the
// requested revision to become active (default DefaultRestoreTimeout, 30s).
// Values < 0 do a single metadata check without waiting.
func WithRestoreTimeout(d time.Duration) ClientOption {
	return func(o *clientOptions) {
		o.restoreTimeout = d
	}
}
