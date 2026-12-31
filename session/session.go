// Package session persists one application's Proton auth session in the OS
// keyring and bootstraps the Drive client stack.
//
// Each consuming application gets its own Store: a keyring service name, a
// cache directory and an honest x-pm-appversion identity. Separate stores keep
// refresh-token rotations from invalidating another application's session.
package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/drive"
	"github.com/zalando/go-keyring"
)

const (
	sessionAccount  = "session"
	cacheKeyAccount = "cache-key"
	mailboxAccount  = "mailbox-pass"
	emailAccount    = "email"
)

// ErrNotFound means the requested secret is not stored in the keyring.
var ErrNotFound = errors.New("session: no stored session")

// Store is one application's Proton session and cache namespace.
type Store struct {
	// Service is the OS keyring service name, e.g. "subatomic" or "backup-proton".
	Service string
	// CacheDir holds the encrypted crypto/entity cache.
	CacheDir string
	// AppVersion is the honest x-pm-appversion value sent to Proton.
	AppVersion string
	// BaseURL overrides the Proton API base URL. Test hook only; empty means
	// the library default.
	BaseURL string
	// OnPersistError, when non-nil, is called with the Save error when a
	// successful token refresh cannot be persisted to the keyring. Refresh
	// itself still succeeds in memory.
	OnPersistError func(err error)
	// OnRequirements, when non-nil, is called once per Proton API response
	// carrying x-pm-drive-requirements or x-pm-drive-platform-requirements.
	// Both Login and Bootstrap wire it into the underlying api.Client.
	OnRequirements func(api.Requirements)
}

func (s Store) requireService() error {
	if s.Service == "" {
		return errors.New("session: store has no keyring service")
	}
	return nil
}

func (s Store) requireCache() error {
	if s.Service == "" {
		return errors.New("session: store has no keyring service")
	}
	if s.CacheDir == "" {
		return errors.New("session: store has no cache directory")
	}
	return nil
}

func (s Store) requireAppVersion() error {
	if err := api.ValidateAppVersion(s.AppVersion); err != nil {
		return fmt.Errorf("session: appversion %q must follow %s (lowercase/underscore name, major.minor.patch, stable/beta/alpha channel): %w", s.AppVersion, api.AppVersionShape, err)
	}
	return nil
}

// Save stores the session JSON in the keyring.
func (s Store) Save(sess *auth.Session) error {
	if err := s.requireService(); err != nil {
		return err
	}
	data, err := sess.MarshalJSON()
	if err != nil {
		return err
	}
	return keyring.Set(s.Service, sessionAccount, string(data))
}

// Load restores the stored session, or returns ErrNotFound.
func (s Store) Load() (*auth.Session, error) {
	data, err := s.getSecret(sessionAccount)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return auth.SessionFromJSON([]byte(data))
}

// Delete removes only the stored session tokens. Absence is not an error.
// It leaves the mailbox password, email and cache key in place for callers
// that manage secrets separately; use Logout to clean up everything.
func (s Store) Delete() error {
	return s.deleteSecret(sessionAccount)
}

// Logout revokes the stored Proton session server-side (best effort, when a
// session and a valid AppVersion are present) and then removes all local
// secrets for this store: session tokens, mailbox password, email and cache
// key. If the first DELETE /auth/v4 gets HTTP 401, Logout attempts one token
// refresh through the locked session path and retries DELETE once. An empty
// AppVersion skips revocation without error; a non-empty invalid AppVersion
// skips HTTP revocation and reports an error. It also deletes the cache
// SQLite files (and their -wal/-shm/-journal sidecars) in CacheDir so
// orphaned ciphertext is not left behind; other files are kept.
//
// Local cleanup always runs even if revocation fails. The returned error is
// the errors.Join of any revocation and cleanup failures (nil on full success).
func (s Store) Logout(ctx context.Context) error {
	if err := s.requireService(); err != nil {
		return err
	}
	var errs []error
	sess, err := s.Load()
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			errs = append(errs, err)
		}
		sess = nil
	}
	if sess != nil && s.AppVersion != "" {
		if verr := api.ValidateAppVersion(s.AppVersion); verr != nil {
			errs = append(errs, fmt.Errorf("skip Proton session revocation: %w", verr))
		} else {
			ac := api.New(api.Config{BaseURL: s.BaseURL, AppVersion: s.AppVersion, MaxConcurrency: 4})
			uid, at, _ := sess.Tokens()
			ac.SetAuth(uid, at)
			revErr := ac.Delete(api.WithoutRefresh(ctx), "/auth/v4")
			if errors.Is(revErr, api.ErrUnauthorized) {
				if rerr := sess.Refresh(ctx, ac); rerr != nil {
					revErr = errors.Join(revErr, fmt.Errorf("refresh before revoke: %w", rerr))
				} else {
					uid, at, _ = sess.Tokens()
					ac.SetAuth(uid, at)
					revErr = ac.Delete(api.WithoutRefresh(ctx), "/auth/v4")
				}
			}
			ac.CloseIdleConnections()
			if revErr != nil {
				errs = append(errs, fmt.Errorf("revoke Proton session: %w", revErr))
			}
		}
	}
	for _, account := range []string{sessionAccount, mailboxAccount, emailAccount} {
		if err := s.deleteSecret(account); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.DeleteCacheKey(); err != nil {
		errs = append(errs, err)
	}
	if s.CacheDir != "" {
		if info, statErr := os.Stat(s.CacheDir); statErr == nil && info.IsDir() {
			for _, base := range []string{"crypto.sqlite", "entities.sqlite"} {
				for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
					if err := os.Remove(filepath.Join(s.CacheDir, base+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
						errs = append(errs, err)
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

// CacheKey returns the stable random 32-byte key that encrypts the on-disk
// cache, generating and storing it on first use.
func (s Store) CacheKey() ([]byte, error) {
	if err := s.requireService(); err != nil {
		return nil, err
	}
	v, err := keyring.Get(s.Service, cacheKeyAccount)
	if err == nil {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("session: decode cache key: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("session: cache key has %d bytes, want 32", len(key))
		}
		return key, nil
	}
	if !errors.Is(err, keyring.ErrNotFound) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := keyring.Set(s.Service, cacheKeyAccount, base64.StdEncoding.EncodeToString(key)); err != nil {
		return nil, err
	}
	return key, nil
}

// DeleteCacheKey removes the stored cache key; absence is not an error.
func (s Store) DeleteCacheKey() error { return s.deleteSecret(cacheKeyAccount) }

// SaveMailboxPass saves the mailbox password so later starts can unlock
// unattended.
func (s Store) SaveMailboxPass(pass string) error {
	if err := s.requireService(); err != nil {
		return err
	}
	return keyring.Set(s.Service, mailboxAccount, pass)
}

// LoadMailboxPass returns the stored mailbox password, or ErrNotFound.
func (s Store) LoadMailboxPass() (string, error) { return s.getSecret(mailboxAccount) }

// DeleteMailboxPass removes the stored mailbox password; absence is not an error.
func (s Store) DeleteMailboxPass() error { return s.deleteSecret(mailboxAccount) }

// SaveEmail saves the account email for display or re-login.
func (s Store) SaveEmail(email string) error {
	if err := s.requireService(); err != nil {
		return err
	}
	return keyring.Set(s.Service, emailAccount, email)
}

// LoadEmail returns the stored account email, or ErrNotFound.
func (s Store) LoadEmail() (string, error) { return s.getSecret(emailAccount) }

// DeleteEmail removes the stored email; absence is not an error.
func (s Store) DeleteEmail() error { return s.deleteSecret(emailAccount) }

func (s Store) getSecret(account string) (string, error) {
	if err := s.requireService(); err != nil {
		return "", err
	}
	v, err := keyring.Get(s.Service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

func (s Store) deleteSecret(account string) error {
	if err := s.requireService(); err != nil {
		return err
	}
	if err := keyring.Delete(s.Service, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

// persistLocks serializes Refresh + keyring Save per keyring service.
// Store uses value receivers, so copies of a Store share these locks by
// service name rather than copying a mutex field.
var (
	persistLocksMu sync.Mutex
	persistLocks   = map[string]*sync.Mutex{}
)

func persistMutex(service string) *sync.Mutex {
	persistLocksMu.Lock()
	defer persistLocksMu.Unlock()
	mu := persistLocks[service]
	if mu == nil {
		mu = &sync.Mutex{}
		persistLocks[service] = mu
	}
	return mu
}

// persistOnRefresh stores the session after every successful token rotation.
// Access tokens last about a day and the API client refreshes them on its
// own; without this the keyring keeps the pre-refresh pair, so a restart
// after the first rotation cannot authenticate. The shared per-service lock
// covers both the rotation and its keyring write, so a slower earlier save
// cannot overwrite a newer rotated pair.
type persistOnRefresh struct {
	store       Store
	sess        *auth.Session
	saveSession func(*auth.Session) error
}

func (p persistOnRefresh) Refresh(ctx context.Context, c *api.Client) error {
	mu := persistMutex(p.store.Service)
	mu.Lock()
	defer mu.Unlock()
	if err := p.sess.Refresh(ctx, c); err != nil {
		return err
	}
	save := p.saveSession
	if save == nil {
		save = p.store.Save
	}
	if err := save(p.sess); err != nil && p.store.OnPersistError != nil {
		p.store.OnPersistError(err)
	}
	return nil
}

// Login authenticates with email/password (and TOTP when required) using this
// store's appversion identity. It does not save the session; call Save after
// deciding the login succeeded.
func (s Store) Login(ctx context.Context, creds auth.Credentials) (*auth.Session, error) {
	if err := s.requireAppVersion(); err != nil {
		return nil, err
	}
	ac := api.New(api.Config{
		BaseURL:        s.BaseURL,
		AppVersion:     s.AppVersion,
		MaxConcurrency: 8,
		OnRequirements: s.OnRequirements,
	})
	defer ac.CloseIdleConnections()
	return auth.Login(ctx, ac, creds)
}

// Bootstrap builds an authenticated drive.Client: API client with bounded
// concurrency, encrypted on-disk cache, and keys unlocked with the mailbox
// password. The returned client owns the cache; callers must call Close on
// it before Store.Logout so open SQLite handles are released first.
func (s Store) Bootstrap(ctx context.Context, sess *auth.Session, mailboxPass string) (*drive.Client, error) {
	if err := s.requireCache(); err != nil {
		return nil, err
	}
	if err := s.requireAppVersion(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.CacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	key, err := s.CacheKey()
	if err != nil {
		return nil, err
	}
	c, err := cache.OpenWithKey(filepath.Join(s.CacheDir, "crypto.sqlite"), filepath.Join(s.CacheDir, "entities.sqlite"), key)
	if err != nil {
		return nil, fmt.Errorf("open cache: %w", err)
	}
	ac := api.New(api.Config{
		BaseURL:        s.BaseURL,
		AppVersion:     s.AppVersion,
		MaxConcurrency: 15,
		OnRequirements: s.OnRequirements,
	})
	uid, at, _ := sess.Tokens()
	ac.SetAuth(uid, at)
	// Enable auto-refresh: stored/fresh tokens may need a refresh cycle. The
	// wrapper persists every rotation, during bootstrap and for the lifetime
	// of the daemon.
	ac.SetSession(persistOnRefresh{store: s, sess: sess, saveSession: s.Save})
	cli, err := drive.New(ctx, ac, mailboxPass, drive.WithCache(c))
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("create drive client: %w", err)
	}
	return cli, nil
}

// Open loads this store's session and mailbox password and returns an
// authenticated Drive client without showing any UI.
func (s Store) Open(ctx context.Context) (*drive.Client, error) {
	sess, err := s.Load()
	if err != nil {
		return nil, fmt.Errorf("no stored Proton session: %w", err)
	}
	mailboxPass, err := s.LoadMailboxPass()
	if err != nil {
		return nil, fmt.Errorf("no stored mailbox password: %w", err)
	}
	return s.Bootstrap(ctx, sess, mailboxPass)
}
