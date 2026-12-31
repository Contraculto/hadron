package cache

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

func TestCryptoCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	user := api.User{ID: "u1", Email: "u@example.com"}
	addresses := []api.Address{{ID: "a1", Email: "u@example.com"}}
	salts := []api.KeySalt{{ID: "k1", KeySalt: "salt"}}

	cc := &CachedCrypto{
		User:      user,
		Addresses: addresses,
		Salts:     salts,
	}
	if err := c.SetCrypto("u1", cc, time.Hour); err != nil {
		t.Fatal(err)
	}

	got, ok, err := c.GetCrypto("u1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected cache hit")
	}
	if got.User.ID != "u1" || len(got.Addresses) != 1 || len(got.Salts) != 1 {
		t.Fatalf("got = %+v", got)
	}

	_, ok, err = c.GetCrypto("u1", time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected expiry")
	}
}

func TestEntityCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	if err := c.SetEntity("u1", "share", "share1", []byte("payload"), time.Hour); err != nil {
		t.Fatal(err)
	}
	got, ok, err := c.GetEntity("u1", "share", "share1", time.Now())
	if err != nil || !ok || string(got) != "payload" {
		t.Fatalf("got=%q ok=%v err=%v", got, ok, err)
	}
	_, ok, err = c.GetEntity("u1", "share", "share1", time.Now().Add(2*time.Hour))
	if err != nil || ok {
		t.Fatalf("expected expiry, ok=%v err=%v", ok, err)
	}
}

func TestEncryptedCacheRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	c, err := OpenWithKey(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	cc := &CachedCrypto{
		User:      api.User{ID: "u1", Email: "u@example.com"},
		Addresses: []api.Address{{ID: "a1", Email: "u@example.com"}},
		Salts:     []api.KeySalt{{ID: "k1", KeySalt: "salt"}},
	}
	if err := c.SetCrypto("u1", cc, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, ok, err := c.GetCrypto("u1", time.Now())
	if err != nil || !ok || got.User.ID != "u1" {
		t.Fatalf("got=%+v ok=%v err=%v", got, ok, err)
	}

	if err := c.SetEntity("u1", "share", "s1", []byte("payload"), time.Hour); err != nil {
		t.Fatal(err)
	}
	data, ok, err := c.GetEntity("u1", "share", "s1", time.Now())
	if err != nil || !ok || string(data) != "payload" {
		t.Fatalf("data=%q ok=%v err=%v", data, ok, err)
	}
}

func TestEventCursorRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	got, ok, err := c.GetEventCursor("u1", "vol1")
	if err != nil || ok {
		t.Fatalf("expected miss, got=%q ok=%v err=%v", got, ok, err)
	}

	if err := c.SetEventCursor("u1", "vol1", "evt3"); err != nil {
		t.Fatal(err)
	}
	got, ok, err = c.GetEventCursor("u1", "vol1")
	if err != nil || !ok || got != "evt3" {
		t.Fatalf("got=%q ok=%v err=%v", got, ok, err)
	}
}
