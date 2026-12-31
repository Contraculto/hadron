package cache

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDBFiles0600Preexisting0644AndPermissiveUmask(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)

	dir := t.TempDir()
	cryptoPath := filepath.Join(dir, "crypto.sqlite")
	entityPath := filepath.Join(dir, "entities.sqlite")
	for _, p := range []string{cryptoPath, entityPath} {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Chmod(0o644); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}

	// With umask 0000 and pre-existing 0644 files, mode must already be 0600
	// the moment Open returns (before caller writes).
	c, err := Open(cryptoPath, entityPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	checkAll0600 := func() {
		for _, p := range []string{cryptoPath, entityPath} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s perm = %o, want 600", p, perm)
			}
		}
		sidecars, _ := filepath.Glob(cryptoPath + "-*")
		sidecars2, _ := filepath.Glob(entityPath + "-*")
		for _, sc := range append(sidecars, sidecars2...) {
			fi, err := os.Stat(sc)
			if err != nil {
				continue
			}
			if perm := fi.Mode().Perm(); perm&0o077 != 0 {
				t.Fatalf("sidecar %s perm = %o, exposes bits to group/other", sc, perm)
			}
		}
	}
	checkAll0600()
	if err := c.SetCrypto("u1", &CachedCrypto{}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "meta", "client_uid", []byte("uid"), time.Hour); err != nil {
		t.Fatal(err)
	}
	// Force a write transaction on entity DB to materialize journals/WAL.
	if err := c.SetEventCursor("u1", "vol1", "ev1"); err != nil {
		t.Fatal(err)
	}
	checkAll0600()

	// OpenWithKey over brand-new paths under umask 0000 is also 0600 immediately.
	c2, err := OpenWithKey(filepath.Join(dir, "enc-c.sqlite"), filepath.Join(dir, "enc-e.sqlite"), testKey(9))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	for _, p := range []string{filepath.Join(dir, "enc-c.sqlite"), filepath.Join(dir, "enc-e.sqlite")} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("OpenWithKey new DB perm: fi=%v err=%v", fi, err)
		}
	}
}

func entityPresent(t *testing.T, c *Cache, userID, kind, key string) bool {
	t.Helper()
	got, ok, err := c.GetEntity(userID, kind, key, time.Now())
	if err != nil {
		t.Fatalf("GetEntity(%s,%s,%s): %v", userID, kind, key, err)
	}
	if !ok {
		return false
	}
	_ = got
	return true
}

func TestPurgeEntitiesExceptKindsPreservesMetaAndOtherUsers(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	seed := func(userID string) {
		rows := [][2]string{
			{"meta", "client_uid"},
			{"meta", "other_meta"},
			{"share", "share1"},
			{"root_link", "root1"},
			{"x') OR 1=1 --", "evil"},
		}
		for _, r := range rows {
			if err := c.SetEntity(userID, r[0], r[1], []byte(r[0]+":"+r[1]), time.Hour); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed("u1")
	seed("u2")

	// 1. Single exclude kind: preserves all kind="meta" rows (including client_uid).
	if err := c.PurgeEntitiesExceptKinds("u1", "meta"); err != nil {
		t.Fatal(err)
	}
	if !entityPresent(t, c, "u1", "meta", "client_uid") || !entityPresent(t, c, "u1", "meta", "other_meta") {
		t.Fatal("PurgeEntitiesExceptKinds deleted preserved meta rows")
	}
	for _, gone := range [][2]string{{"share", "share1"}, {"root_link", "root1"}, {"x') OR 1=1 --", "evil"}} {
		if entityPresent(t, c, "u1", gone[0], gone[1]) {
			t.Fatalf("row %v should have been purged", gone)
		}
	}
	if !entityPresent(t, c, "u2", "share", "share1") || !entityPresent(t, c, "u2", "meta", "client_uid") {
		t.Fatal("other user rows were touched")
	}

	// 2. Multiple exclude kinds.
	seed("u1")
	if err := c.PurgeEntitiesExceptKinds("u1", "meta", "share"); err != nil {
		t.Fatal(err)
	}
	if !entityPresent(t, c, "u1", "meta", "client_uid") || !entityPresent(t, c, "u1", "share", "share1") {
		t.Fatal("multiple exclude kinds not preserved")
	}
	if entityPresent(t, c, "u1", "root_link", "root1") {
		t.Fatal("non-excluded kind root_link survived")
	}

	// 3. Injection-shaped kind argument only affects literal match.
	seed("u1")
	if err := c.PurgeEntitiesExceptKinds("u1", "meta", "x') OR 1=1 --"); err != nil {
		t.Fatal(err)
	}
	if !entityPresent(t, c, "u1", "meta", "client_uid") || !entityPresent(t, c, "u1", "x') OR 1=1 --", "evil") {
		t.Fatal("literal injection-shaped kind was not preserved as literal")
	}
	if entityPresent(t, c, "u1", "share", "share1") {
		t.Fatal("share survived literal purge")
	}
	// Also injection string inside exclude list cannot broaden deletion.
	if err := c.PurgeEntitiesByKind("u1", "x') OR 1=1 --"); err != nil {
		t.Fatal(err)
	}
	if entityPresent(t, c, "u1", "x') OR 1=1 --", "evil") {
		t.Fatal("literal injection-shaped kind row should be deleted by exact match")
	}
	if !entityPresent(t, c, "u1", "meta", "client_uid") || !entityPresent(t, c, "u2", "meta", "client_uid") {
		t.Fatal("injection-shaped kind deleted unrelated rows")
	}

	// 4. Empty excludeKinds behaves like full per-user purge.
	if err := c.PurgeEntitiesExceptKinds("u1"); err != nil {
		t.Fatal(err)
	}
	if entityPresent(t, c, "u1", "meta", "client_uid") {
		t.Fatal("empty excludeKinds did not purge user entities")
	}
	if !entityPresent(t, c, "u2", "meta", "client_uid") {
		t.Fatal("empty excludeKinds purged other user")
	}

	// 5. Empty userID follows existing exact-match convention.
	seed("")
	seed("u2")
	if err := c.PurgeEntitiesExceptKinds("", "meta"); err != nil {
		t.Fatal(err)
	}
	if !entityPresent(t, c, "", "meta", "client_uid") {
		t.Fatal("empty userID preserved kind row missing")
	}
	if entityPresent(t, c, "", "share", "share1") {
		t.Fatal("empty userID non-preserved kind survived")
	}
}

func TestPurgeEntitiesByKindAndClosedDBErrors(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"share", "root_link", "meta"} {
		if err := c.SetEntity("u1", kind, "k1", []byte("v"), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.PurgeEntitiesByKind("u1"); err != nil {
		t.Fatal(err)
	}
	if !entityPresent(t, c, "u1", "share", "k1") {
		t.Fatal("PurgeEntitiesByKind() with no kinds deleted rows")
	}
	if err := c.PurgeEntitiesByKind("u1", "share", "root_link"); err != nil {
		t.Fatal(err)
	}
	if entityPresent(t, c, "u1", "share", "k1") || entityPresent(t, c, "u1", "root_link", "k1") {
		t.Fatal("PurgeEntitiesByKind left requested kinds behind")
	}
	if !entityPresent(t, c, "u1", "meta", "k1") {
		t.Fatal("PurgeEntitiesByKind deleted unrequested kind")
	}

	_ = c.Close()
	if err := c.PurgeEntitiesExceptKinds("u1", "meta"); err == nil {
		t.Fatal("PurgeEntitiesExceptKinds on closed DB succeeded")
	}
	if err := c.PurgeEntitiesByKind("u1", "share"); err == nil {
		t.Fatal("PurgeEntitiesByKind on closed DB succeeded")
	}
}
