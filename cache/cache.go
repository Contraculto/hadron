// Package cache provides a persistent, TTL-bearing SQLite cache for Proton
// account key material (crypto) and Drive metadata (entities).
package cache

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Contraculto/hadron/api"
	_ "modernc.org/sqlite"
)

const encryptedPrefix = "gcm1:"

var errEncryptedValue = errors.New("cache: value is encrypted; open with OpenWithKey")

// Cache stores two separate SQLite databases: one for crypto material and one
// for Drive entity metadata. Both are opened and migrated by Open.
type Cache struct {
	crypto   *sql.DB
	entities *sql.DB
	key      []byte // nil means no encryption
}

// Open opens (and creates if necessary) the crypto and entity SQLite databases.
// Each path may be the same file, although separate files are recommended.
func Open(cryptoPath, entityPath string) (*Cache, error) {
	return open(cryptoPath, entityPath, nil)
}

// OpenWithKey opens the cache and encrypts sensitive blobs at rest using
// AES-256-GCM. The key must be exactly 32 bytes; no stretching is applied.
// Event cursors are not encrypted.
func OpenWithKey(cryptoPath, entityPath string, key []byte) (*Cache, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("cache: encryption key must be exactly 32 bytes, got %d", len(key))
	}
	keyCopy := make([]byte, 32)
	copy(keyCopy, key)
	return open(cryptoPath, entityPath, keyCopy)
}

func open(cryptoPath, entityPath string, key []byte) (*Cache, error) {
	for _, path := range []string{cryptoPath, entityPath} {
		if err := precreateDatabaseFile(path); err != nil {
			return nil, err
		}
	}
	cryptoDB, err := sql.Open("sqlite", cryptoPath)
	if err != nil {
		return nil, fmt.Errorf("open crypto cache: %w", err)
	}
	entityDB, err := sql.Open("sqlite", entityPath)
	if err != nil {
		_ = cryptoDB.Close()
		return nil, fmt.Errorf("open entity cache: %w", err)
	}
	c := &Cache{crypto: cryptoDB, entities: entityDB, key: key}
	if err := c.migrate(); err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := c.checkMode(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// precreateDatabaseFile creates an empty database file at 0600 (tightening any
// pre-existing wider mode) before SQLite writes its first page, so neither the
// database nor rollback journals are ever exposed at 0644. Non-file DSNs such
// as :memory: or file: URIs are left to sql.Open.
func precreateDatabaseFile(path string) error {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file:") {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("create cache database %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod cache database %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close cache database %s: %w", path, err)
	}
	return nil
}

func (c *Cache) encrypt(plaintext []byte) (string, error) {
	if c.key == nil {
		return base64.StdEncoding.EncodeToString(plaintext), nil
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return encryptedPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, nil)), nil
}

func (c *Cache) decrypt(ciphertext string) ([]byte, error) {
	if c.key == nil {
		if strings.HasPrefix(ciphertext, encryptedPrefix) {
			return nil, errEncryptedValue
		}
		raw, err := base64.StdEncoding.DecodeString(ciphertext)
		if err != nil {
			// Backward compatibility: plaintext caches stored before encryption
			// support was added are returned as-is.
			return []byte(ciphertext), nil
		}
		return raw, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, encryptedPrefix))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

func (c *Cache) migrate() error {
	if _, err := c.crypto.Exec(`
		CREATE TABLE IF NOT EXISTS crypto_cache (
			user_id TEXT PRIMARY KEY,
			user_json BLOB NOT NULL,
			addresses_json BLOB NOT NULL,
			salts_json BLOB NOT NULL,
			expires_at INTEGER NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("migrate crypto cache: %w", err)
	}
	if _, err := c.entities.Exec(`
		CREATE TABLE IF NOT EXISTS entity_cache (
			user_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			key TEXT NOT NULL,
			data BLOB NOT NULL,
			expires_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, kind, key)
		)
	`); err != nil {
		return fmt.Errorf("migrate entity cache: %w", err)
	}
	if _, err := c.entities.Exec(`
		CREATE TABLE IF NOT EXISTS event_cursor (
			user_id TEXT NOT NULL,
			volume_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, volume_id)
		)
	`); err != nil {
		return fmt.Errorf("migrate event cursor: %w", err)
	}
	if _, err := c.crypto.Exec(`
		CREATE TABLE IF NOT EXISTS cache_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("migrate cache metadata: %w", err)
	}
	return nil
}

// checkMode refuses opening an encrypted database without a key or a plain
// database with OpenWithKey. Mixing modes on one database previously caused
// unencrypted reads to fail decoding and silently delete valid encrypted rows.
func (c *Cache) checkMode() error {
	want := "0"
	wantHow := "Open"
	if c.key != nil {
		want = "1"
		wantHow = "OpenWithKey"
	}
	var got string
	err := c.crypto.QueryRow(`SELECT value FROM cache_meta WHERE key = 'encryption'`).Scan(&got)
	if err == nil {
		if got != want {
			return fmt.Errorf("cache: database is in %s mode; use %s to open it", modeLabel(got), openFuncName(want))
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("read cache mode: %w", err)
	}

	mode := want
	var stored string
	rowErr := c.crypto.QueryRow(`SELECT user_json FROM crypto_cache LIMIT 1`).Scan(&stored)
	switch rowErr {
	case nil:
		if strings.HasPrefix(stored, encryptedPrefix) {
			mode = "1"
		} else if raw, decErr := base64.StdEncoding.DecodeString(stored); decErr == nil && !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			mode = "1"
		} else {
			mode = "0"
		}
	case sql.ErrNoRows:
		var encRows int
		if err := c.entities.QueryRow(`SELECT COUNT(*) FROM entity_cache WHERE data LIKE ?`, encryptedPrefix+"%").Scan(&encRows); err == nil && encRows > 0 {
			mode = "1"
		}
	default:
		return fmt.Errorf("inspect cache mode: %w", rowErr)
	}
	if mode != want {
		return fmt.Errorf("cache: database is in %s mode; use %s to open it", modeLabel(mode), wantHow)
	}
	if _, err := c.crypto.Exec(`INSERT OR IGNORE INTO cache_meta (key, value) VALUES ('encryption', ?)`, mode); err != nil {
		return fmt.Errorf("record cache mode: %w", err)
	}
	return nil
}

func modeLabel(mode string) string {
	if mode == "1" {
		return "encrypted"
	}
	return "unencrypted"
}

func openFuncName(want string) string {
	if want == "1" {
		return "OpenWithKey"
	}
	return "Open"
}

// Close closes both underlying SQLite databases.
func (c *Cache) Close() error {
	var err1, err2 error
	if c.crypto != nil {
		err1 = c.crypto.Close()
	}
	if c.entities != nil {
		err2 = c.entities.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

// CachedCrypto holds the account material needed to unlock the keyring.
type CachedCrypto struct {
	User      api.User
	Addresses []api.Address
	Salts     []api.KeySalt
}

// GetCrypto returns cached crypto data for userID.
func (c *Cache) GetCrypto(userID string, now time.Time) (*CachedCrypto, bool, error) {
	cc, expiresAt, ok, err := c.readCrypto(userID)
	if err != nil || !ok {
		return nil, false, err
	}
	if now.After(time.Unix(expiresAt, 0)) {
		// Expired entries are kept, not dropped: key salts never change, and
		// drive.New falls back to the stale copy when the server refuses
		// /core/v4/keys/salts (a locked-scope token). There is at most one
		// crypto row per user, so the cache cannot grow unboundedly. Rows that
		// cannot be decrypted with the current key are dropped in readCrypto, and SetCrypto replaces
		// the row on the next successful fetch.
		return nil, false, nil
	}
	return cc, true, nil
}

// GetStaleCrypto returns cached crypto data for userID even when its TTL has
// passed. Callers use it to stay usable when an endpoint refuses the current
// access token: key salts never change, so an expired copy is still correct.
func (c *Cache) GetStaleCrypto(userID string) (*CachedCrypto, bool, error) {
	cc, _, ok, err := c.readCrypto(userID)
	if err != nil || !ok {
		return nil, false, err
	}
	return cc, true, nil
}

// readCrypto loads and decrypts the crypto row, returning its expiry too.
func (c *Cache) readCrypto(userID string) (*CachedCrypto, int64, bool, error) {
	var userEnc, addrEnc, saltsEnc string
	var expiresAt int64
	err := c.crypto.QueryRow(
		`SELECT user_json, addresses_json, salts_json, expires_at FROM crypto_cache WHERE user_id = ?`,
		userID,
	).Scan(&userEnc, &addrEnc, &saltsEnc, &expiresAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, 0, false, nil
		}
		return nil, 0, false, fmt.Errorf("get crypto: %w", err)
	}
	userJSON, err := c.decrypt(userEnc)
	if err != nil {
		if errors.Is(err, errEncryptedValue) {
			return nil, 0, false, fmt.Errorf("get crypto: %w", err)
		}
		c.discardCrypto(userID) // undecryptable (e.g. rotated key): refetch
		return nil, 0, false, nil
	}
	addrJSON, err := c.decrypt(addrEnc)
	if err != nil {
		if errors.Is(err, errEncryptedValue) {
			return nil, 0, false, fmt.Errorf("get crypto: %w", err)
		}
		c.discardCrypto(userID)
		return nil, 0, false, nil
	}
	saltsJSON, err := c.decrypt(saltsEnc)
	if err != nil {
		if errors.Is(err, errEncryptedValue) {
			return nil, 0, false, fmt.Errorf("get crypto: %w", err)
		}
		c.discardCrypto(userID)
		return nil, 0, false, nil
	}
	cc := &CachedCrypto{}
	if err := json.Unmarshal(userJSON, &cc.User); err != nil {
		c.discardCrypto(userID)
		return nil, 0, false, nil
	}
	if err := json.Unmarshal(addrJSON, &cc.Addresses); err != nil {
		c.discardCrypto(userID)
		return nil, 0, false, nil
	}
	if err := json.Unmarshal(saltsJSON, &cc.Salts); err != nil {
		c.discardCrypto(userID)
		return nil, 0, false, nil
	}
	return cc, expiresAt, true, nil
}

// SetCrypto stores crypto data for userID with the given TTL.
func (c *Cache) SetCrypto(userID string, cc *CachedCrypto, ttl time.Duration) error {
	userJSON, err := json.Marshal(cc.User)
	if err != nil {
		return fmt.Errorf("encode user: %w", err)
	}
	addrJSON, err := json.Marshal(cc.Addresses)
	if err != nil {
		return fmt.Errorf("encode addresses: %w", err)
	}
	saltsJSON, err := json.Marshal(cc.Salts)
	if err != nil {
		return fmt.Errorf("encode salts: %w", err)
	}
	userEnc, err := c.encrypt(userJSON)
	if err != nil {
		return fmt.Errorf("encrypt user: %w", err)
	}
	addrEnc, err := c.encrypt(addrJSON)
	if err != nil {
		return fmt.Errorf("encrypt addresses: %w", err)
	}
	saltsEnc, err := c.encrypt(saltsJSON)
	if err != nil {
		return fmt.Errorf("encrypt salts: %w", err)
	}
	expiresAt := time.Now().Add(ttl).Unix()
	_, err = c.crypto.Exec(
		`INSERT OR REPLACE INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at) VALUES (?, ?, ?, ?, ?)`,
		userID, userEnc, addrEnc, saltsEnc, expiresAt,
	)
	if err != nil {
		return fmt.Errorf("set crypto: %w", err)
	}
	return nil
}

// GetEntity returns cached entity data for the given user, kind, and key.
func (c *Cache) GetEntity(userID, kind, key string, now time.Time) ([]byte, bool, error) {
	var dataEnc string
	var expiresAt int64
	err := c.entities.QueryRow(
		`SELECT data, expires_at FROM entity_cache WHERE user_id = ? AND kind = ? AND key = ?`,
		userID, kind, key,
	).Scan(&dataEnc, &expiresAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("get entity: %w", err)
	}
	if now.After(time.Unix(expiresAt, 0)) {
		c.discardEntity(userID, kind, key)
		return nil, false, nil
	}
	data, err := c.decrypt(dataEnc)
	if err != nil {
		if errors.Is(err, errEncryptedValue) {
			return nil, false, fmt.Errorf("get entity: %w", err)
		}
		c.discardEntity(userID, kind, key)
		return nil, false, nil
	}
	return data, true, nil
}

// SetEntity stores entity data for the given user, kind, and key with the
// given TTL.
func (c *Cache) SetEntity(userID, kind, key string, data []byte, ttl time.Duration) error {
	dataEnc, err := c.encrypt(data)
	if err != nil {
		return fmt.Errorf("encrypt entity: %w", err)
	}
	expiresAt := time.Now().Add(ttl).Unix()
	_, err = c.entities.Exec(
		`INSERT OR REPLACE INTO entity_cache (user_id, kind, key, data, expires_at) VALUES (?, ?, ?, ?, ?)`,
		userID, kind, key, dataEnc, expiresAt,
	)
	if err != nil {
		return fmt.Errorf("set entity: %w", err)
	}
	return nil
}

// discardCrypto deletes one unusable crypto row. Best-effort: the caller is
// about to treat the entry as a miss anyway.
func (c *Cache) discardCrypto(userID string) {
	_, _ = c.crypto.Exec(`DELETE FROM crypto_cache WHERE user_id = ?`, userID)
}

// discardEntity deletes one unusable entity row.
func (c *Cache) discardEntity(userID, kind, key string) {
	_, _ = c.entities.Exec(`DELETE FROM entity_cache WHERE user_id = ? AND kind = ? AND key = ?`,
		userID, kind, key)
}

// PurgeEntities removes all cached entities for a user.
func (c *Cache) PurgeEntities(userID string) error {
	_, err := c.entities.Exec(`DELETE FROM entity_cache WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("purge entities: %w", err)
	}
	return nil
}

// PurgeEntitiesExceptKinds removes cached entities for userID except rows whose
// kind is listed in excludeKinds. With no excludeKinds it behaves like
// PurgeEntities. Kinds are matched literally via bound parameters.
func (c *Cache) PurgeEntitiesExceptKinds(userID string, excludeKinds ...string) error {
	if len(excludeKinds) == 0 {
		return c.PurgeEntities(userID)
	}
	args := make([]any, 0, len(excludeKinds)+1)
	args = append(args, userID)
	for _, kind := range excludeKinds {
		args = append(args, kind)
	}
	query := `DELETE FROM entity_cache WHERE user_id = ? AND kind NOT IN (` + placeholders(len(excludeKinds)) + `)`
	if _, err := c.entities.Exec(query, args...); err != nil {
		return fmt.Errorf("purge entities except kinds: %w", err)
	}
	return nil
}

// PurgeEntitiesByKind removes cached entities for userID whose kind is listed in
// kinds. With no kinds it is a no-op. Kinds are matched literally via bound
// parameters.
func (c *Cache) PurgeEntitiesByKind(userID string, kinds ...string) error {
	if len(kinds) == 0 {
		return nil
	}
	args := make([]any, 0, len(kinds)+1)
	args = append(args, userID)
	for _, kind := range kinds {
		args = append(args, kind)
	}
	query := `DELETE FROM entity_cache WHERE user_id = ? AND kind IN (` + placeholders(len(kinds)) + `)`
	if _, err := c.entities.Exec(query, args...); err != nil {
		return fmt.Errorf("purge entities by kind: %w", err)
	}
	return nil
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// GetEventCursor returns the last-seen event ID for a user and volume, if any.
func (c *Cache) GetEventCursor(userID, volumeID string) (string, bool, error) {
	var eventID string
	var updatedAt int64
	err := c.entities.QueryRow(
		`SELECT event_id, updated_at FROM event_cursor WHERE user_id = ? AND volume_id = ?`,
		userID, volumeID,
	).Scan(&eventID, &updatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", false, nil
		}
		return "", false, fmt.Errorf("get event cursor: %w", err)
	}
	return eventID, true, nil
}

// SetEventCursor stores the last-seen event ID for a user and volume.
func (c *Cache) SetEventCursor(userID, volumeID, eventID string) error {
	_, err := c.entities.Exec(
		`INSERT OR REPLACE INTO event_cursor (user_id, volume_id, event_id, updated_at) VALUES (?, ?, ?, ?)`,
		userID, volumeID, eventID, time.Now().Unix(),
	)
	if err != nil {
		return fmt.Errorf("set event cursor: %w", err)
	}
	return nil
}
