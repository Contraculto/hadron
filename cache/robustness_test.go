package cache

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

// openTest opens a cache pair in a temp dir and closes it when the test ends.
func openTest(t *testing.T, key []byte) (*Cache, string, string) {
	t.Helper()
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")
	var (
		c   *Cache
		err error
	)
	if key == nil {
		c, err = Open(cryptoPath, entityPath)
	} else {
		c, err = OpenWithKey(cryptoPath, entityPath, key)
	}
	if err != nil {
		t.Fatalf("open cache: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, cryptoPath, entityPath
}

func sampleCrypto() *CachedCrypto {
	return &CachedCrypto{
		User:      api.User{ID: "u1", Email: "secret-marker@example.com"},
		Addresses: []api.Address{{ID: "a1", Email: "secret-marker@example.com"}},
		Salts:     []api.KeySalt{{ID: "k1", KeySalt: "c2FsdA=="}},
	}
}

func testKey(b byte) []byte {
	return bytes.Repeat([]byte{b}, 32)
}

func TestEncryptedCacheHidesPlaintext(t *testing.T) {
	c, cryptoPath, entityPath := openTest(t, testKey('a'))
	if err := c.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "share", "s1", []byte(`{"name":"entity-secret"}`), time.Hour); err != nil {
		t.Fatal(err)
	}

	// The plaintext must not be recoverable from the database files.
	for _, path := range []string{cryptoPath, entityPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"secret-marker@example.com", "entity-secret"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatalf("%s contains plaintext %q", filepath.Base(path), marker)
			}
		}
	}

	// ... but the cache still works.
	cc, ok, err := c.GetCrypto("u1", time.Now())
	if err != nil || !ok {
		t.Fatalf("GetCrypto = %v, %v", ok, err)
	}
	if cc.User.Email != "secret-marker@example.com" {
		t.Fatalf("user = %+v", cc.User)
	}
	data, ok, err := c.GetEntity("u1", "share", "s1", time.Now())
	if err != nil || !ok || string(data) != `{"name":"entity-secret"}` {
		t.Fatalf("GetEntity = %q, %v, %v", data, ok, err)
	}
}

func TestWrongKeyIsAMissNotAnError(t *testing.T) {
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")

	c1, err := OpenWithKey(cryptoPath, entityPath, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c1.SetEntity("u1", "share", "s1", []byte("data"), time.Hour); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// A different key (e.g. after a keychain reset) must not brick the caller:
	// the entries are unusable, so they are misses.
	c2, err := OpenWithKey(cryptoPath, entityPath, testKey(2))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if _, ok, err := c2.GetCrypto("u1", time.Now()); err != nil || ok {
		t.Fatalf("wrong-key crypto = hit=%v err=%v, want a clean miss", ok, err)
	}
	if _, ok, err := c2.GetEntity("u1", "share", "s1", time.Now()); err != nil || ok {
		t.Fatalf("wrong-key entity = hit=%v err=%v, want a clean miss", ok, err)
	}
	// The unusable rows are gone.
	if n := countRows(t, c2.crypto, "crypto_cache"); n != 0 {
		t.Fatalf("crypto rows left behind: %d", n)
	}
	if n := countRows(t, c2.entities, "entity_cache"); n != 0 {
		t.Fatalf("entity rows left behind: %d", n)
	}
}

func TestOpenWithKeyRejectsInvalidKeyLength(t *testing.T) {
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"31 bytes", bytes.Repeat([]byte{1}, 31)},
		{"33 bytes", bytes.Repeat([]byte{1}, 33)},
		{"64 bytes", bytes.Repeat([]byte{1}, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := OpenWithKey(cryptoPath, entityPath, tc.key)
			if err == nil {
				_ = c.Close()
				t.Fatalf("OpenWithKey accepted a %d-byte key", len(tc.key))
			}
		})
	}

	key := testKey(9)
	orig := append([]byte(nil), key...)
	c, err := OpenWithKey(cryptoPath, entityPath, key)
	if err != nil {
		t.Fatalf("32-byte key rejected: %v", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetEntity("u1", "k", "v", []byte("x"), time.Hour); err != nil {
		t.Fatal(err)
	}
	for i := range key {
		key[i] = 0 // mutating the caller's slice must not change the cache key
	}
	got, ok, err := c.GetEntity("u1", "k", "v", time.Now())
	if err != nil || !ok || string(got) != "x" {
		t.Fatalf("after caller key mutation: got=%q ok=%v err=%v", got, ok, err)
	}
	if string(c.key) != string(orig) {
		t.Fatalf("stored key was mutated: %x", c.key)
	}
}

func TestPlainOpenPreservesEncryptedRows(t *testing.T) {
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")
	key := testKey(7)

	enc, err := OpenWithKey(cryptoPath, entityPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := enc.SetEntity("u1", "share", "s1", []byte("encrypted-payload"), time.Hour); err != nil {
		t.Fatal(err)
	}
	var encUser string
	if err := enc.crypto.QueryRow(`SELECT user_json FROM crypto_cache WHERE user_id = 'u1'`).Scan(&encUser); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encUser, encryptedPrefix) {
		t.Fatalf("encrypted user_json missing %q prefix: %q", encryptedPrefix, encUser)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(cryptoPath, entityPath); err == nil {
		t.Fatal("plain Open succeeded on an encrypted database")
	}

	enc2, err := OpenWithKey(cryptoPath, entityPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = enc2.Close() }()
	cc, ok, err := enc2.GetCrypto("u1", time.Now())
	if err != nil || !ok || cc.User.Email != "secret-marker@example.com" {
		t.Fatalf("reopened encrypted crypto = %+v ok=%v err=%v", cc, ok, err)
	}
	data, ok, err := enc2.GetEntity("u1", "share", "s1", time.Now())
	if err != nil || !ok || string(data) != "encrypted-payload" {
		t.Fatalf("reopened encrypted entity = %q ok=%v err=%v", data, ok, err)
	}
}

func TestLegacyBareBase64EncryptedRowsStillDecrypt(t *testing.T) {
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")
	key := testKey(5)
	c, err := OpenWithKey(cryptoPath, entityPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	if err := c.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "share", "s1", []byte("legacy-enc"), time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`UPDATE crypto_cache SET user_json = substr(user_json, 6), addresses_json = substr(addresses_json, 6), salts_json = substr(salts_json, 6)`,
	} {
		if _, err := c.crypto.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.entities.Exec(`UPDATE entity_cache SET data = substr(data, 6)`); err != nil {
		t.Fatal(err)
	}
	cc, ok, err := c.GetCrypto("u1", time.Now())
	if err != nil || !ok || cc.User.ID != "u1" {
		t.Fatalf("legacy bare-base64 crypto = %+v ok=%v err=%v", cc, ok, err)
	}
	data, ok, err := c.GetEntity("u1", "share", "s1", time.Now())
	if err != nil || !ok || string(data) != "legacy-enc" {
		t.Fatalf("legacy bare-base64 entity = %q ok=%v err=%v", data, ok, err)
	}
}

func TestDatabaseFilesAreMode0600(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)

	for _, tc := range []struct {
		name string
		open func(cp, ep string) (*Cache, error)
	}{
		{"Open", func(cp, ep string) (*Cache, error) { return Open(cp, ep) }},
		{"OpenWithKey", func(cp, ep string) (*Cache, error) {
			return OpenWithKey(cp, ep, testKey(3))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cryptoPath := filepath.Join(dir, "crypto.sqlite")
			entityPath := filepath.Join(dir, "entities.sqlite")
			c, err := tc.open(cryptoPath, entityPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			for _, p := range []string{cryptoPath, entityPath} {
				fi, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if perm := fi.Mode().Perm(); perm != 0o600 {
					t.Fatalf("%s mode = %o, want 600", filepath.Base(p), perm)
				}
			}
			if err := os.Chmod(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			di, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if perm := di.Mode().Perm(); perm != 0o750 {
				t.Fatalf("caller dir mode changed: %o", perm)
			}
		})
	}

	// Same path for both databases remains supported.
	same := filepath.Join(t.TempDir(), "shared.sqlite")
	c, err := OpenWithKey(same, same, testKey(4))
	if err != nil {
		t.Fatalf("OpenWithKey with shared path: %v", err)
	}
	defer func() { _ = c.Close() }()
	if fi, err := os.Stat(same); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("shared path stat = %v, %v", fi, err)
	}
}

func TestPlaintextCacheIsReadableAndEncryptedCacheFailsClosed(t *testing.T) {
	// A cache written before encryption support: raw JSON, not base64.
	c, _, _ := openTest(t, nil)
	now := time.Now()
	if _, err := c.crypto.Exec(
		`INSERT OR REPLACE INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		"legacy", []byte(`{"ID":"u1"}`), []byte(`[]`), []byte(`[]`), now.Add(time.Hour).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	cc, ok, err := c.GetCrypto("legacy", now)
	if err != nil || !ok || cc.User.ID != "u1" {
		t.Fatalf("legacy plaintext row = %+v, %v, %v", cc, ok, err)
	}

	// Reading legacy plaintext with a key set must be a miss, not garbage.
	enc, _, _ := openTest(t, testKey(6))
	if _, err := enc.crypto.Exec(
		`INSERT OR REPLACE INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		"legacy", []byte(`{"ID":"u1"}`), []byte(`[]`), []byte(`[]`), now.Add(time.Hour).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := enc.GetCrypto("legacy", now); err != nil || ok {
		t.Fatalf("plaintext row under an encrypted cache = hit=%v err=%v, want a miss", ok, err)
	}
}

func TestCorruptJSONIsAMiss(t *testing.T) {
	c, _, _ := openTest(t, nil)
	// Valid base64, invalid JSON inside.
	c.encryptJSONRow(t, "u1", `not json`)
	if _, ok, err := c.GetCrypto("u1", time.Now()); err != nil || ok {
		t.Fatalf("corrupt row = hit=%v err=%v, want a miss", ok, err)
	}
}

// encryptJSONRow stores a raw plaintext JSON payload for userID.
func (c *Cache) encryptJSONRow(t *testing.T, userID, payload string) {
	t.Helper()
	if _, err := c.crypto.Exec(
		`INSERT OR REPLACE INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		userID, []byte(payload), []byte("[]"), []byte("[]"), time.Now().Add(time.Hour).Unix(),
	); err != nil {
		t.Fatal(err)
	}
}

func TestExpiryBoundaryAndCleanup(t *testing.T) {
	c, _, _ := openTest(t, nil)
	if err := c.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	var expiresAt int64
	if err := c.crypto.QueryRow(`SELECT expires_at FROM crypto_cache WHERE user_id = 'u1'`).Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	// Exactly at expiry the entry is still valid (the check is strictly after).
	if _, ok, err := c.GetCrypto("u1", time.Unix(expiresAt, 0)); err != nil || !ok {
		t.Fatalf("boundary = hit=%v err=%v", ok, err)
	}
	// One second later it is expired and a miss, but the row is kept so the
	// stale fallback can still unlock the keyring.
	if _, ok, err := c.GetCrypto("u1", time.Unix(expiresAt+1, 0)); err != nil || ok {
		t.Fatalf("expired = hit=%v err=%v", ok, err)
	}
	if _, ok, err := c.GetStaleCrypto("u1"); err != nil || !ok {
		t.Fatalf("stale read after expiry = hit=%v err=%v, want a hit", ok, err)
	}
	if n := countRows(t, c.crypto, "crypto_cache"); n != 1 {
		t.Fatalf("expired row count = %d, want the row kept for the stale fallback", n)
	}
}

func TestGetStaleCryptoIgnoresExpiry(t *testing.T) {
	c, _, _ := openTest(t, nil)
	if err := c.SetCrypto("u1", sampleCrypto(), -time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.GetCrypto("u1", time.Now()); err != nil || ok {
		t.Fatalf("expired = hit=%v err=%v", ok, err)
	}
	cc, ok, err := c.GetStaleCrypto("u1")
	if err != nil || !ok {
		t.Fatalf("stale = hit=%v err=%v", ok, err)
	}
	if len(cc.Salts) == 0 {
		t.Fatal("stale copy lost its salts")
	}
	if _, ok, err := c.GetStaleCrypto("nobody"); err != nil || ok {
		t.Fatalf("unknown user stale = hit=%v err=%v", ok, err)
	}
}

func TestEntityExpiryAndCleanup(t *testing.T) {
	c, _, _ := openTest(t, nil)
	if err := c.SetEntity("u1", "share", "s1", []byte("data"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.GetEntity("u1", "share", "s1", time.Now().Add(2*time.Minute)); err != nil || ok {
		t.Fatalf("expired entity = hit=%v err=%v", ok, err)
	}
	if n := countRows(t, c.entities, "entity_cache"); n != 0 {
		t.Fatalf("expired entity row not deleted: %d", n)
	}
}

func TestPurgeEntitiesScopesToOneUser(t *testing.T) {
	c, _, _ := openTest(t, nil)
	for _, u := range []string{"u1", "u2"} {
		if err := c.SetEntity(u, "share", "s1", []byte("data"), time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := c.SetCrypto(u, sampleCrypto(), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetEventCursor("u1", "vol1", "ev1"); err != nil {
		t.Fatal(err)
	}
	if err := c.PurgeEntities("u1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.GetEntity("u1", "share", "s1", time.Now()); ok {
		t.Fatal("purged entry still readable")
	}
	if _, ok, _ := c.GetEntity("u2", "share", "s1", time.Now()); !ok {
		t.Fatal("purge leaked into another user")
	}
	if _, ok, _ := c.GetCrypto("u1", time.Now()); !ok {
		t.Fatal("purge removed crypto material")
	}
	if _, ok, _ := c.GetEventCursor("u1", "vol1"); !ok {
		t.Fatal("purge removed the event cursor")
	}
}

func TestEventCursor(t *testing.T) {
	c, _, _ := openTest(t, nil)
	if _, ok, err := c.GetEventCursor("u1", "vol1"); err != nil || ok {
		t.Fatalf("empty cursor = %v, %v", ok, err)
	}
	if err := c.SetEventCursor("u1", "vol1", "ev1"); err != nil {
		t.Fatal(err)
	}
	if id, ok, _ := c.GetEventCursor("u1", "vol1"); !ok || id != "ev1" {
		t.Fatalf("cursor = %q, %v", id, ok)
	}
	// Overwrite, and per-volume isolation.
	if err := c.SetEventCursor("u1", "vol1", "ev2"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEventCursor("u1", "vol2", "other"); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := c.GetEventCursor("u1", "vol1"); id != "ev2" {
		t.Fatalf("cursor = %q, want ev2", id)
	}
	if id, _, _ := c.GetEventCursor("u1", "vol2"); id != "other" {
		t.Fatalf("second volume cursor = %q", id)
	}
}

func TestPersistenceAcrossReopenAndMigrateIdempotent(t *testing.T) {
	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")

	c1, err := Open(cryptoPath, entityPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.SetEntity("u1", "share", "s1", []byte("persisted"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}

	c2, err := Open(cryptoPath, entityPath) // migrate() runs again
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = c2.Close() }()
	data, ok, err := c2.GetEntity("u1", "share", "s1", time.Now())
	if err != nil || !ok || string(data) != "persisted" {
		t.Fatalf("reopened entity = %q, %v, %v", data, ok, err)
	}
}

func TestOpenRejectsUnusablePaths(t *testing.T) {
	dir := t.TempDir()
	// A directory where a database file should be.
	bad := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bad, filepath.Join(dir, "ok.sqlite")); err == nil {
		t.Fatal("opening a directory as a database succeeded")
	}
	if _, err := Open(filepath.Join(dir, "ok.sqlite"), bad); err == nil {
		t.Fatal("opening a directory as the entity database succeeded")
	}
	// A path in a directory that does not exist.
	missing := filepath.Join(dir, "nope", "cache.sqlite")
	if _, err := Open(missing, filepath.Join(dir, "ok2.sqlite")); err == nil {
		t.Fatal("opening a database in a missing directory succeeded")
	}
}

func TestNoKeyStoresBase64(t *testing.T) {
	c, _, _ := openTest(t, nil)
	if err := c.SetEntity("u1", "k", "v", []byte("plain"), time.Hour); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := c.entities.QueryRow(
		`SELECT data FROM entity_cache WHERE user_id = 'u1' AND kind = 'k' AND key = 'v'`,
	).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "cGxhaW4=" { // base64("plain")
		t.Fatalf("stored = %q, want base64 of the plaintext", stored)
	}
	if strings.Contains(stored, "plain") {
		t.Fatalf("stored value leaks the plaintext: %q", stored)
	}
}

// countRows counts rows in table (test helper).
func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestClosedDBErrorsAndCorruptColumns(t *testing.T) {
	c, _, _ := openTest(t, nil)
	now := time.Now()
	if _, err := c.crypto.Exec(
		`INSERT INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at) VALUES (?, ?, ?, ?, ?)`,
		"badaddr", []byte(`{"ID":"u1"}`), []byte(`{`), []byte(`[]`), now.Add(time.Hour).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := c.crypto.Exec(
		`INSERT INTO crypto_cache (user_id, user_json, addresses_json, salts_json, expires_at) VALUES (?, ?, ?, ?, ?)`,
		"badsalts", []byte(`{"ID":"u1"}`), []byte(`[]`), []byte(`{`), now.Add(time.Hour).Unix(),
	); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"badaddr", "badsalts"} {
		if _, ok, err := c.GetCrypto(id, now); err != nil || ok {
			t.Fatalf("corrupt row %s = ok=%v err=%v, want clean miss", id, ok, err)
		}
	}
	if n := countRows(t, c.crypto, "crypto_cache"); n != 0 {
		t.Fatalf("corrupt rows not discarded: %d", n)
	}

	closed, err := Open(filepath.Join(t.TempDir(), "c.sqlite"), filepath.Join(t.TempDir(), "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closed.SetCrypto("u1", sampleCrypto(), time.Hour); err == nil {
		t.Fatal("SetCrypto on closed DB succeeded")
	}
	if err := closed.SetEntity("u1", "k", "v", []byte("d"), time.Hour); err == nil {
		t.Fatal("SetEntity on closed DB succeeded")
	}
	if err := closed.SetEventCursor("u1", "v1", "e1"); err == nil {
		t.Fatal("SetEventCursor on closed DB succeeded")
	}
	if err := closed.PurgeEntities("u1"); err == nil {
		t.Fatal("PurgeEntities on closed DB succeeded")
	}
	if _, _, err := closed.GetCrypto("u1", time.Now()); err == nil {
		t.Fatal("GetCrypto on closed DB succeeded")
	}
	if _, _, err := closed.GetEntity("u1", "k", "v", time.Now()); err == nil {
		t.Fatal("GetEntity on closed DB succeeded")
	}
	if _, _, err := closed.GetEventCursor("u1", "v1"); err == nil {
		t.Fatal("GetEventCursor on closed DB succeeded")
	}
}

func TestLegacyBareBase64EncryptedRowSurvivesPlainOpen(t *testing.T) {
	dir := t.TempDir()
	cp, ep := filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(100 + i)
	}
	enc, err := OpenWithKey(cp, ep, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := enc.crypto.Exec(`UPDATE crypto_cache SET user_json = substr(user_json, 6), addresses_json = substr(addresses_json, 6), salts_json = substr(salts_json, 6)`); err != nil {
		t.Fatal(err)
	}
	_ = enc.Close()

	if plain, err := Open(cp, ep); err == nil {
		_ = plain.Close()
		t.Fatal("plain Open succeeded on legacy bare-base64 encrypted rows")
	}

	enc2, err := OpenWithKey(cp, ep, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := enc2.GetCrypto("u1", time.Now()); err != nil || !ok {
		_ = enc2.Close()
		t.Fatalf("row was lost after plain Open: ok=%v err=%v", ok, err)
	}
	// Simulate a pre-mode-record legacy DB by removing cache_meta and closing.
	if _, err := enc2.crypto.Exec(`DELETE FROM cache_meta`); err != nil {
		_ = enc2.Close()
		t.Fatal(err)
	}
	if err := enc2.Close(); err != nil {
		t.Fatal(err)
	}
	if plain, err := Open(cp, ep); err == nil {
		_ = plain.Close()
		t.Fatal("plain Open succeeded on legacy encrypted DB without cache_meta")
	}
	enc3, err := OpenWithKey(cp, ep, key)
	if err != nil {
		t.Fatalf("reopen legacy DB with key: %v", err)
	}
	defer func() { _ = enc3.Close() }()
	if _, ok, err := enc3.GetCrypto("u1", time.Now()); err != nil || !ok {
		t.Fatalf("legacy row lost: ok=%v err=%v", ok, err)
	}
}

func TestOpenWithKeyRefusesPlainDatabase(t *testing.T) {
	dir := t.TempDir()
	cp, ep := filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite")
	plain, err := Open(cp, ep)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.SetCrypto("u1", sampleCrypto(), time.Hour); err != nil {
		t.Fatal(err)
	}
	_ = plain.Close()

	if _, err := OpenWithKey(cp, ep, testKey(4)); err == nil {
		t.Fatal("OpenWithKey succeeded on an unencrypted database")
	}
	again, err := Open(cp, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if _, ok, err := again.GetCrypto("u1", time.Now()); err != nil || !ok {
		t.Fatalf("plain row lost: ok=%v err=%v", ok, err)
	}
}
