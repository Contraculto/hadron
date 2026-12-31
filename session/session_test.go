package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/zalando/go-keyring"
)

func TestMain(m *testing.M) {
	keyring.MockInit()
	os.Exit(m.Run())
}

func testStore(t *testing.T) Store {
	t.Helper()
	return Store{
		Service:    "test-" + t.Name(),
		CacheDir:   t.TempDir(),
		AppVersion: "external-drive-test@0.1.0-alpha",
	}
}

func TestStoresAreIsolated(t *testing.T) {
	a := testStore(t)
	a.Service = "app-a"
	b := testStore(t)
	b.Service = "app-b"
	sa := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", Scope: "full", PasswordMode: 1}
	if err := a.Save(sa); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second store saw another store's session: %v", err)
	}
	if err := a.SaveEmail("a@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.LoadEmail(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second store saw another store's email: %v", err)
	}
}

func TestStoreLoadDelete(t *testing.T) {
	s := testStore(t)
	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", Scope: "full", PasswordMode: 1}
	if err := s.Save(sess); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.UID != "u1" || got.AccessToken != "at" || got.RefreshToken != "rt" {
		t.Fatalf("got = %+v", got)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after delete err = %v, want ErrNotFound", err)
	}
}

func TestBootstrapRefreshesOn401(t *testing.T) {
	s := testStore(t)
	var usersCalls, refreshCalls atomic.Int32
	var secondAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/core/v4/users":
			if usersCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401001, "Error": "access token has no sufficient scope"})
				return
			}
			secondAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401001, "Error": "still failing"})
		case "/auth/v4/refresh":
			refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1",
				"AccessToken": "at2", "RefreshToken": "rt2",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 404, "Error": "unexpected path"})
		}
	}))
	defer srv.Close()
	s.BaseURL = srv.URL

	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", PasswordMode: 1}
	_, err := s.Bootstrap(context.Background(), sess, "pass")
	if err == nil {
		t.Fatal("expected bootstrap to fail (server keeps 401ing)")
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("refresh calls = %d, want 1 (session must be registered for auto-refresh)", got)
	}
	if got, _ := secondAuth.Load().(string); got != "Bearer at2" {
		t.Fatalf("retried request auth = %q, want Bearer at2", got)
	}
	if sess.AccessToken != "at2" || sess.RefreshToken != "rt2" {
		t.Fatalf("session tokens = %q/%q, want at2/rt2", sess.AccessToken, sess.RefreshToken)
	}
	stored, err := s.Load()
	if err != nil {
		t.Fatalf("refreshed session not persisted: %v", err)
	}
	if stored.AccessToken != "at2" || stored.RefreshToken != "rt2" {
		t.Fatalf("stored tokens = %q/%q, want at2/rt2", stored.AccessToken, stored.RefreshToken)
	}
}

func TestPersistOnRefreshStoresSession(t *testing.T) {
	s := testStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v4/refresh" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 404, "Error": "unexpected path"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000, "UID": "u2",
			"AccessToken": "new-at", "RefreshToken": "new-rt",
			"Scope": "full",
		})
	}))
	defer srv.Close()

	ac := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	sess := &auth.Session{UID: "u2", AccessToken: "old-at", RefreshToken: "old-rt", PasswordMode: 1}
	ac.SetAuth(sess.UID, sess.AccessToken)
	if err := (persistOnRefresh{store: s, sess: sess}).Refresh(context.Background(), ac); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if sess.AccessToken != "new-at" {
		t.Fatalf("in-memory access token = %q", sess.AccessToken)
	}
	stored, err := s.Load()
	if err != nil {
		t.Fatalf("rotated session not persisted: %v", err)
	}
	if stored.AccessToken != "new-at" || stored.RefreshToken != "new-rt" {
		t.Fatalf("stored tokens = %q/%q, want new-at/new-rt", stored.AccessToken, stored.RefreshToken)
	}
}

func TestBootstrapFailsAgainstDeadServer(t *testing.T) {
	s := testStore(t)
	s.BaseURL = "http://127.0.0.1:1"
	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", PasswordMode: 1}
	if _, err := s.Bootstrap(context.Background(), sess, "pass"); err == nil {
		t.Fatal("expected bootstrap error")
	}
}

func TestCacheKeyStable(t *testing.T) {
	s := testStore(t)
	k1, err := s.CacheKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := s.CacheKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != 32 || string(k1) != string(k2) {
		t.Fatalf("cache key len %d, stable=%v", len(k1), string(k1) == string(k2))
	}
}

func TestMailboxPassRoundTrip(t *testing.T) {
	s := testStore(t)
	if _, err := s.LoadMailboxPass(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: err = %v", err)
	}
	if err := s.SaveMailboxPass("secret"); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadMailboxPass()
	if err != nil {
		t.Fatal(err)
	}
	if got != "secret" {
		t.Fatalf("got %q", got)
	}
	if err := s.DeleteMailboxPass(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadMailboxPass(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: err = %v", err)
	}
	if err := s.DeleteMailboxPass(); err != nil {
		t.Fatal(err)
	}
}

func TestEmailRoundTrip(t *testing.T) {
	s := testStore(t)
	if _, err := s.LoadEmail(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: err = %v", err)
	}
	if err := s.SaveEmail("user@proton.me"); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadEmail()
	if err != nil {
		t.Fatal(err)
	}
	if got != "user@proton.me" {
		t.Fatalf("got %q", got)
	}
	if err := s.DeleteEmail(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteCacheKey(t *testing.T) {
	s := testStore(t)
	if _, err := s.CacheKey(); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCacheKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(s.Service, cacheKeyAccount); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("cache key still stored: %v", err)
	}
	if err := s.DeleteCacheKey(); err != nil {
		t.Fatal(err)
	}
}

func TestAppVersionMustBeExternalDrive(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	for _, av := range []string{
		"", "foo", "windows-drive@1.0", "windows-drive@1.0.0", "External-drive-upper@1",
		"external-drive-@1.0.0-alpha", "external-drive-my-app@1.0.0-alpha",
		"external-drive-app1@1.0.0-alpha", "external-drive-test@0.1",
		"external-drive-test@1.0.0-rc1", "external-drive-test@01.0.0-alpha",
		"external-drive-Test@1.0.0-alpha",
	} {
		s := testStore(t)
		s.AppVersion = av
		s.BaseURL = srv.URL
		if _, err := s.Login(context.Background(), auth.Credentials{Username: "u@example.com", Password: "pw"}); err == nil {
			t.Fatalf("Login accepted AppVersion %q", av)
		}
		sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}
		if _, err := s.Bootstrap(context.Background(), sess, "pass"); err == nil {
			t.Fatalf("Bootstrap accepted AppVersion %q", av)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("network calls made before AppVersion rejection: %d", got)
	}
}

func TestDeleteKeepsOtherSecrets(t *testing.T) {
	s := testStore(t)
	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}
	if err := s.Save(sess); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMailboxPass("mb-pass"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session still present after Delete: %v", err)
	}
	if got, err := s.LoadMailboxPass(); err != nil || got != "mb-pass" {
		t.Fatalf("Delete removed mailbox password: %q, %v", got, err)
	}
}

func TestPersistOnRefreshSaveFailureReportsCallback(t *testing.T) {
	s := testStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v4/refresh" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000, "UID": "u1",
			"AccessToken": "rotated-at", "RefreshToken": "rotated-rt",
		})
	}))
	defer srv.Close()

	saveErr := errors.New("keyring unavailable")
	errCh := make(chan error, 1)
	s.OnPersistError = func(err error) { errCh <- err }

	ac := api.New(api.Config{BaseURL: srv.URL, AppVersion: s.AppVersion})
	sess := &auth.Session{UID: "u1", AccessToken: "old-at", RefreshToken: "old-rt"}
	ac.SetAuth(sess.UID, sess.AccessToken)
	p := persistOnRefresh{
		store: s,
		sess:  sess,
		saveSession: func(*auth.Session) error {
			return saveErr
		},
	}
	if err := p.Refresh(context.Background(), ac); err != nil {
		t.Fatalf("Refresh returned save error: %v", err)
	}
	if sess.AccessToken != "rotated-at" || sess.RefreshToken != "rotated-rt" {
		t.Fatalf("in-memory tokens not updated: %q/%q", sess.AccessToken, sess.RefreshToken)
	}
	select {
	case got := <-errCh:
		if !errors.Is(got, saveErr) {
			t.Fatalf("OnPersistError got %v, want %v", got, saveErr)
		}
	default:
		t.Fatal("OnPersistError was not called")
	}

	// Without a callback configured, a failing save still keeps refresh successful.
	s.OnPersistError = nil
	p2 := persistOnRefresh{store: s, sess: sess, saveSession: func(*auth.Session) error { return saveErr }}
	if err := p2.Refresh(context.Background(), ac); err != nil {
		t.Fatalf("Refresh without callback returned error: %v", err)
	}
}

func seedCacheFiles(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	for _, base := range []string{"crypto.sqlite", "entities.sqlite"} {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			p := filepath.Join(dir, base+suffix)
			if err := os.WriteFile(p, []byte("sqlite-data"), 0o600); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, p)
		}
	}
	return paths
}

func TestLogoutRevokesAndCleansLocalState(t *testing.T) {
	s := testStore(t)
	sess := &auth.Session{UID: "uid-123", AccessToken: "access-xyz", RefreshToken: "refresh-xyz"}
	if err := s.Save(sess); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMailboxPass("mailbox-secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEmail("user@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CacheKey(); err != nil {
		t.Fatal(err)
	}
	cacheFiles := seedCacheFiles(t, s.CacheDir)
	keepFile := filepath.Join(s.CacheDir, "notes.txt")
	if err := os.WriteFile(keepFile, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "crypto.sqlite")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/auth/v4" {
			deletes.Add(1)
			if r.Header.Get("x-pm-uid") != "uid-123" || r.Header.Get("Authorization") != "Bearer access-xyz" {
				t.Errorf("revoke headers: uid=%q auth=%q", r.Header.Get("x-pm-uid"), r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	s.BaseURL = srv.URL

	if err := s.Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("DELETE /auth/v4 calls = %d, want 1", got)
	}
	for _, account := range []string{sessionAccount, mailboxAccount, emailAccount, cacheKeyAccount} {
		if _, err := keyring.Get(s.Service, account); !errors.Is(err, keyring.ErrNotFound) {
			t.Fatalf("keyring entry %q still present: err=%v", account, err)
		}
	}
	for _, p := range cacheFiles {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cache file %s still exists: err=%v", p, err)
		}
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("unrelated file in CacheDir removed: %v", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("file outside CacheDir removed: %v", err)
	}
}

func TestLogoutRevokeFailureStillCleansLocal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		sent   error
	}{
		{"401", http.StatusUnauthorized, api.ErrUnauthorized},
		{"500", http.StatusInternalServerError, api.ErrServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}
			if err := s.Save(sess); err != nil {
				t.Fatal(err)
			}
			if err := s.SaveMailboxPass("pw"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CacheKey(); err != nil {
				t.Fatal(err)
			}
			cacheFiles := seedCacheFiles(t, s.CacheDir)

			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": tc.status, "Error": "revoke failed"})
			}))
			defer srv.Close()
			s.BaseURL = srv.URL

			err := s.Logout(context.Background())
			if err == nil {
				t.Fatal("Logout returned nil despite failed revocation")
			}
			if !errors.Is(err, tc.sent) {
				t.Fatalf("Logout error = %v, want errors.Is match for %v", err, tc.sent)
			}
			if got := calls.Load(); got == 0 {
				t.Fatal("revocation endpoint never called")
			}
			for _, account := range []string{sessionAccount, mailboxAccount, cacheKeyAccount} {
				if _, err := keyring.Get(s.Service, account); !errors.Is(err, keyring.ErrNotFound) {
					t.Fatalf("keyring entry %q not deleted: %v", account, err)
				}
			}
			for _, p := range cacheFiles {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("cache file %s still exists: err=%v", p, err)
				}
			}
		})
	}
}

func TestLogoutWithoutStoredSessionOrAppVersionStillCleans(t *testing.T) {
	s := testStore(t)
	if err := s.SaveMailboxPass("pw"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEmail("u@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.Logout(context.Background()); err != nil {
		t.Fatalf("Logout with no session: %v", err)
	}
	if _, err := s.LoadMailboxPass(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mailbox password left: %v", err)
	}
	if _, err := s.LoadEmail(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("email left: %v", err)
	}

	// Present session but empty AppVersion: local cleanup only, no HTTP required.
	s2 := testStore(t)
	s2.AppVersion = ""
	s2.BaseURL = "http://127.0.0.1:1"
	if err := s2.Save(&auth.Session{UID: "u", AccessToken: "a", RefreshToken: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := s2.Logout(context.Background()); err != nil {
		t.Fatalf("Logout with empty AppVersion: %v", err)
	}

	if err := (Store{}).Logout(context.Background()); err == nil {
		t.Fatal("Logout without Service succeeded")
	}
}

func TestStoreErrorBranchesAndOpen(t *testing.T) {
	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}
	empty := Store{}
	if err := empty.Save(sess); err == nil {
		t.Fatal("Save without Service succeeded")
	}
	if err := (Store{Service: "s-incomplete"}).Save(&auth.Session{UID: "u1"}); err == nil {
		t.Fatal("Save with incomplete session succeeded")
	}
	if _, err := empty.CacheKey(); err == nil {
		t.Fatal("CacheKey without Service succeeded")
	}
	if err := empty.Delete(); err == nil {
		t.Fatal("Delete without Service succeeded")
	}
	if err := empty.DeleteMailboxPass(); err == nil {
		t.Fatal("DeleteMailboxPass without Service succeeded")
	}
	if err := empty.DeleteEmail(); err == nil {
		t.Fatal("DeleteEmail without Service succeeded")
	}
	if err := empty.SaveMailboxPass("x"); err == nil {
		t.Fatal("SaveMailboxPass without Service succeeded")
	}
	if err := empty.SaveEmail("x"); err == nil {
		t.Fatal("SaveEmail without Service succeeded")
	}

	s := testStore(t)
	if err := keyring.Set(s.Service, cacheKeyAccount, "not-base64!!"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CacheKey(); err == nil {
		t.Fatal("CacheKey accepted non-base64 keyring value")
	}
	if err := keyring.Set(s.Service, cacheKeyAccount, "YWJjZA=="); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CacheKey(); err == nil {
		t.Fatal("CacheKey accepted 4-byte decoded key")
	}

	if _, err := s.Open(context.Background()); err == nil {
		t.Fatal("Open without stored session succeeded")
	}
	if err := s.Save(sess); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(context.Background()); err == nil {
		t.Fatal("Open without mailbox password succeeded")
	}

	ctx := context.Background()
	if _, err := (Store{AppVersion: s.AppVersion, CacheDir: t.TempDir()}).Bootstrap(ctx, sess, "pw"); err == nil {
		t.Fatal("Bootstrap without Service succeeded")
	}
	if _, err := (Store{Service: s.Service, AppVersion: s.AppVersion}).Bootstrap(ctx, sess, "pw"); err == nil {
		t.Fatal("Bootstrap without CacheDir succeeded")
	}
	fileDir := filepath.Join(t.TempDir(), "regular-file")
	if err := os.WriteFile(fileDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileStore := s
	fileStore.CacheDir = fileDir
	if _, err := fileStore.Bootstrap(ctx, sess, "pw"); err == nil {
		t.Fatal("Bootstrap with file as CacheDir succeeded")
	}

	dead := s
	dead.BaseURL = "http://127.0.0.1:1"
	if _, err := dead.Login(ctx, auth.Credentials{Username: "u@example.com", Password: "pw"}); err == nil {
		t.Fatal("Login against dead server succeeded")
	}
}

func TestStoreForwardsRequirementHeaders(t *testing.T) {
	s := testStore(t)
	var got []api.Requirements
	s.OnRequirements = func(r api.Requirements) { got = append(got, r) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-pm-drive-platform-requirements", "required=2.0.0 suggested=9.9.9")
		w.Header().Set("x-pm-drive-requirements", "drive=1 docs=2")
		switch r.URL.Path {
		case "/core/v4/users":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000,
				"User": map[string]any{"ID": "u1", "Name": "rod", "Email": "rod@example.com"},
			})
		case "/auth/v4/info":
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 8002, "Error": "Invalid credentials"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Addresses": []any{}})
		}
	}))
	defer srv.Close()
	s.BaseURL = srv.URL

	sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", PasswordMode: 1}
	if _, err := s.Bootstrap(context.Background(), sess, "pass"); err == nil {
		t.Fatal("Bootstrap unexpectedly succeeded with no addresses")
	}
	if len(got) == 0 {
		t.Fatal("Bootstrap did not forward requirement headers")
	}
	if got[0].RequiredVersion != "2.0.0" || got[0].SuggestedVersion != "9.9.9" || got[0].FeatureMasks["docs"] != 2 {
		t.Fatalf("Bootstrap requirements = %+v", got[0])
	}

	got = nil
	if _, err := s.Login(context.Background(), auth.Credentials{Username: "u", Password: "p"}); err == nil {
		t.Fatal("Login unexpectedly succeeded")
	}
	if len(got) == 0 || got[0].RequiredVersion != "2.0.0" {
		t.Fatalf("Login requirements = %+v", got)
	}
}
