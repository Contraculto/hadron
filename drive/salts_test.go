package drive

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/crypto"
	"github.com/ProtonMail/go-srp"
)

// lockedServer serves a salted account whose /core/v4/keys/salts answers 403
// with a missing "locked" scope — what a long-lived session gets from Proton
// once its access token has been minted by a refresh.
func lockedServer(t *testing.T, userArmor string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(map[string]any{"Code": 1000, "User": map[string]any{
			"ID": "u1", "Name": "rod", "Email": "rod@test.local",
			"Keys": []map[string]any{{"ID": "k1", "PrivateKey": userArmor, "Primary": 1, "Active": 1}},
		}})
		_, _ = rw.Write(b)
	})
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(map[string]any{"Code": 1000, "Addresses": []map[string]any{{
			"ID": "addr1", "Email": "rod@test.local", "Order": 0, "Status": 1,
			"Keys": []map[string]any{{"ID": "k2", "PrivateKey": userArmor, "Primary": 1, "Active": 1}},
		}}})
		_, _ = rw.Write(b)
	})
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"Code":9101,"Error":"Access token does not have sufficient scope","Details":{"MissingScopes":["locked"]}}`))
	})
	return httptest.NewServer(mux)
}

// saltedAccount builds a key whose passphrase is the salted mailbox password,
// the way real Proton keys are protected, plus the base64 salt that unlocks it.
func saltedAccount(t *testing.T) (armor, saltB64 string) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	salted, err := srp.MailboxPassword([]byte("mailbox-pw"), salt)
	if err != nil {
		t.Fatal(err)
	}
	_, armor, err = crypto.GenerateNodeKey("rod", salted[len(salted)-31:])
	if err != nil {
		t.Fatal(err)
	}
	return armor, base64.StdEncoding.EncodeToString(salt)
}

// TestNewFallsBackToStaleSalts pins the startup failure where a session that
// can no longer call /core/v4/keys/salts made New fail with "fetch key salts:
// Access token does not have sufficient scope". Key salts never change, so an
// expired cached copy must still unlock the keyring.
func TestNewFallsBackToStaleSalts(t *testing.T) {
	armor, salt := saltedAccount(t)
	srv := lockedServer(t, armor)
	defer srv.Close()

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	stale := &cache.CachedCrypto{Salts: []api.KeySalt{
		{ID: "k1", KeySalt: salt}, {ID: "k2", KeySalt: salt},
	}}
	if err := c.SetCrypto("u1", stale, -time.Minute); err != nil { // already expired
		t.Fatal(err)
	}

	if _, err := New(context.Background(), apiNew(srv), "mailbox-pw", WithCache(c)); err != nil {
		t.Fatalf("New with stale salts: %v", err)
	}
}

// TestNewReportsInsufficientScopeWithoutStaleSalts keeps the failure honest:
// no cached salts means the user must sign in again, and the error must be
// recognisable so the daemon can say so instead of showing a raw API error.
func TestNewReportsInsufficientScopeWithoutStaleSalts(t *testing.T) {
	armor, _ := saltedAccount(t)
	srv := lockedServer(t, armor)
	defer srv.Close()

	if _, err := New(context.Background(), apiNew(srv), "mailbox-pw"); !api.Is(err, api.ErrInsufficientScope) {
		t.Fatalf("err = %v, want api.ErrInsufficientScope", err)
	}

	// An empty salts list in the cache is as useless as no cache at all.
	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetCrypto("u1", &cache.CachedCrypto{}, -time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), apiNew(srv), "mailbox-pw", WithCache(c)); !api.Is(err, api.ErrInsufficientScope) {
		t.Fatalf("err = %v, want api.ErrInsufficientScope", err)
	}
}
