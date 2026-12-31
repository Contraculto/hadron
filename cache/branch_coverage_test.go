package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrecreateAndOpenFailurePaths(t *testing.T) {
	// Non-file DSNs are skipped by pre-creation helper.
	for _, s := range []string{"", ":memory:", "file:test?mode=memory"} {
		if err := precreateDatabaseFile(s); err != nil {
			t.Fatalf("precreateDatabaseFile(%q): %v", s, err)
		}
	}

	dir := t.TempDir()
	// cryptoPath is an existing directory -> OpenFile O_RDWR fails.
	if _, err := Open(dir, filepath.Join(dir, "e.sqlite")); err == nil {
		t.Fatal("Open with directory as DB path succeeded")
	}
	// entityPath is an existing directory -> second precreate fails after first succeeds.
	if _, err := Open(filepath.Join(dir, "ok-c.sqlite"), dir); err == nil {
		t.Fatal("Open with directory as entity DB path succeeded")
	}

	// Corrupt crypto DB file -> sql.Open lazy succeeds, migrate fails -> Close cleanup path.
	badC := filepath.Join(dir, "bad-c.sqlite")
	badE := filepath.Join(dir, "bad-e.sqlite")
	if err := os.WriteFile(badC, []byte("definitely not a sqlite database file, padding bytes here to fill page"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badC, badE); err == nil {
		t.Fatal("Open with garbage crypto DB succeeded")
	}

	// Valid crypto DB, corrupt entity DB -> entity migrate branch fails.
	goodC := filepath.Join(dir, "good-c.sqlite")
	c0, err := Open(goodC, filepath.Join(dir, "tmp-e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_ = c0.Close()
	corruptE := filepath.Join(dir, "corrupt-e.sqlite")
	if err := os.WriteFile(corruptE, []byte("not a sqlite database either, with enough bytes to fill page 0 nicely"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(goodC, corruptE); err == nil {
		t.Fatal("Open with corrupt entity DB succeeded")
	}

	// Non-file memory DSNs in Open work when shared-cache URI is used.
	mc, err := Open("file:hadron-cov-mem-c?mode=memory&cache=shared", "file:hadron-cov-mem-e?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("Open on memory DSNs: %v", err)
	}
	_ = mc.Close()
}

func TestClosedDBAndBadKeyErrors(t *testing.T) {
	dir := t.TempDir()
	c, err := OpenWithKey(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"), testKey(5))
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt key length triggers encrypt() AES error branch.
	c.key = []byte("too-short")
	if err := c.SetCrypto("u1", &CachedCrypto{}, time.Hour); err == nil {
		t.Fatal("SetCrypto with invalid AES key succeeded")
	}
	if err := c.SetEntity("u1", "meta", "k", []byte("v"), time.Hour); err == nil {
		t.Fatal("SetEntity with invalid AES key succeeded")
	}
	c.key = testKey(5)

	// Close and exercise closed-DB errors on write/read paths.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetCrypto("u1", &CachedCrypto{}, time.Hour); err == nil {
		t.Fatal("SetCrypto on closed DB succeeded")
	}
	if err := c.SetEntity("u1", "meta", "k", []byte("v"), time.Hour); err == nil {
		t.Fatal("SetEntity on closed DB succeeded")
	}
	if _, _, err := c.GetCrypto("u1", time.Now()); err == nil {
		t.Fatal("GetCrypto on closed DB succeeded")
	}
	if _, _, err := c.GetEntity("u1", "meta", "k", time.Now()); err == nil {
		t.Fatal("GetEntity on closed DB succeeded")
	}
	if _, _, err := c.GetEventCursor("u1", "v1"); err == nil {
		t.Fatal("GetEventCursor on closed DB succeeded")
	}
	if err := c.SetEventCursor("u1", "v1", "e1"); err == nil {
		t.Fatal("SetEventCursor on closed DB succeeded")
	}
}
