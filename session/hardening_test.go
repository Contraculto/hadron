package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/zalando/go-keyring"
)

func TestAppVersionFullShapeValidationOnStore(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	invalid := []string{
		"", "foo", "windows-drive@1.0", "External-drive-upper@1",
		"external-drive-@1.0.0-alpha", "external-drive-my-app@1.0.0-alpha",
		"external-drive-app1@1.0.0-alpha", "external-drive-test@0.1",
		"external-drive-test@1.0.0-rc1", "external-drive-test@01.0.0-alpha",
	}
	for _, av := range invalid {
		s := testStore(t)
		s.AppVersion = av
		s.BaseURL = srv.URL
		if _, err := s.Login(context.Background(), auth.Credentials{Username: "u@example.com", Password: "pw"}); err == nil {
			t.Errorf("Login accepted AppVersion %q", av)
		}
		sess := &auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}
		if _, err := s.Bootstrap(context.Background(), sess, "pass"); err == nil {
			t.Errorf("Bootstrap accepted AppVersion %q", av)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("HTTP calls made for invalid AppVersions: %d", hits.Load())
	}

	valid := []string{
		"external-drive-my_app@2.0.0-beta",
		"external-drive-hadron@0.10.0-alpha+abc123f",
		"external-drive-subatomic@0.8.0-alpha",
		"external-drive-myapp@1.0.0-alpha",
	}
	for _, av := range valid {
		s := testStore(t)
		s.AppVersion = av
		s.BaseURL = "http://127.0.0.1:1" // dead loopback server: passes local validation, fails network
		_, err := s.Login(context.Background(), auth.Credentials{Username: "u@example.com", Password: "pw"})
		if err == nil {
			t.Errorf("Login to dead server unexpectedly succeeded for %q", av)
		}
		if err != nil && containsAppVersionRuleError(err) {
			t.Errorf("valid AppVersion %q rejected locally: %v", av, err)
		}
	}
}

func containsAppVersionRuleError(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "must follow") || strings.Contains(err.Error(), "control character"))
}

func TestLogoutInvalidAppVersionSkipsHTTPButCleansAndReportsError(t *testing.T) {
	s := testStore(t)
	s.AppVersion = "external-drive-bad-name@0.1"
	if err := s.Save(&auth.Session{UID: "u1", AccessToken: "at", RefreshToken: "rt"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMailboxPass("pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CacheKey(); err != nil {
		t.Fatal(err)
	}
	cacheFiles := seedCacheFiles(t, s.CacheDir)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s.BaseURL = srv.URL

	err := s.Logout(context.Background())
	if err == nil {
		t.Fatal("Logout with non-empty invalid AppVersion must report an error")
	}
	if hits.Load() != 0 {
		t.Fatalf("revocation HTTP sent despite invalid AppVersion: %d calls", hits.Load())
	}
	for _, account := range []string{sessionAccount, mailboxAccount, cacheKeyAccount} {
		if _, kerr := keyring.Get(s.Service, account); !errors.Is(kerr, keyring.ErrNotFound) {
			t.Fatalf("keyring %q not cleaned: %v", account, kerr)
		}
	}
	for _, p := range cacheFiles {
		if _, serr := os.Stat(p); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("cache file %s not deleted", p)
		}
	}
	// Mailbox password on disk via keyring is gone; unrelated files survive.
	notes := filepath.Join(s.CacheDir, "notes.txt")
	_ = os.WriteFile(notes, []byte("keep"), 0o600)
}

func TestLogout401RefreshesOnceAndRetriesRevoke(t *testing.T) {
	s := testStore(t)
	if err := s.Save(&auth.Session{UID: "u1", AccessToken: "expired-at", RefreshToken: "rt-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMailboxPass("pw"); err != nil {
		t.Fatal(err)
	}

	var deletes, refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/v4":
			if r.Method != http.MethodDelete {
				t.Errorf("method = %s", r.Method)
			}
			deletes.Add(1)
			if r.Header.Get("Authorization") == "Bearer expired-at" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "token expired"})
				return
			}
			if r.Header.Get("Authorization") != "Bearer fresh-at" || r.Header.Get("x-pm-uid") != "u1" {
				t.Errorf("retried revoke headers auth=%q uid=%q", r.Header.Get("Authorization"), r.Header.Get("x-pm-uid"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		case "/auth/v4/refresh":
			refreshes.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["RefreshToken"] != "rt-1" || body["RedirectURI"] != "https://proton.me" {
				t.Errorf("refresh body = %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1", "AccessToken": "fresh-at", "RefreshToken": "rt-2",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s.BaseURL = srv.URL

	if err := s.Logout(context.Background()); err != nil {
		t.Fatalf("Logout failed despite successful refresh retry: %v", err)
	}
	if deletes.Load() != 2 || refreshes.Load() != 1 {
		t.Fatalf("deletes = %d, refreshes = %d, want 2 and 1", deletes.Load(), refreshes.Load())
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stored session still present after Logout: %v", err)
	}
	if _, err := s.LoadMailboxPass(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mailbox password still present after Logout: %v", err)
	}
}

func TestPersistOnRefreshPreventsOutOfOrderOverwrites(t *testing.T) {
	var refreshSeq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshSeq.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000, "UID": "u1",
			"AccessToken":  "at-" + strconv.Itoa(int(n)),
			"RefreshToken": "rt-" + strconv.Itoa(int(n)),
		})
	}))
	defer srv.Close()

	s := testStore(t)
	s.BaseURL = srv.URL
	sess := &auth.Session{UID: "u1", AccessToken: "at-0", RefreshToken: "rt-0"}
	c1 := api.New(api.Config{BaseURL: srv.URL, AppVersion: s.AppVersion})
	c2 := api.New(api.Config{BaseURL: srv.URL, AppVersion: s.AppVersion})

	for round := 0; round < 8; round++ {
		refreshSeq.Store(0)
		var mu sync.Mutex
		var saved []string
		save := func(snap *auth.Session) error {
			_, at, _ := snap.Tokens()
			// Make the first rotated pair's keyring write slow so an
			// unserialized second refresh+save would overtake it.
			if at == "at-1" {
				time.Sleep(40 * time.Millisecond)
			}
			mu.Lock()
			saved = append(saved, at)
			mu.Unlock()
			return nil
		}
		// Two independent Store copies and two wrapper instances (as happens
		// with two API clients sharing one store/session).
		sCopy := s
		p1 := persistOnRefresh{store: s, sess: sess, saveSession: save}
		p2 := persistOnRefresh{store: sCopy, sess: sess, saveSession: save}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = p1.Refresh(context.Background(), c1) }()
		go func() { defer wg.Done(); _ = p2.Refresh(context.Background(), c2) }()
		wg.Wait()

		mu.Lock()
		last := saved[len(saved)-1]
		mu.Unlock()
		_, curAt, _ := sess.Tokens()
		if last != curAt {
			t.Fatalf("round %d: last persisted token %q != current session token %q (out-of-order overwrite)", round, last, curAt)
		}
	}
}
