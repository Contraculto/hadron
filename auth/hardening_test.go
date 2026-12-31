package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

func TestRefreshBodyShapeAndTokenFallbacks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v4/refresh" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		if body["RedirectURI"] != "https://proton.me" {
			t.Errorf("RedirectURI = %v, want https://proton.me", body["RedirectURI"])
		}
		if body["ResponseType"] != "token" || body["GrantType"] != "refresh_token" || body["RefreshToken"] != "r1" {
			t.Errorf("unexpected refresh body: %v", body)
		}
		if _, hasUID := body["UID"]; hasUID {
			t.Errorf("UID present in JSON body, C# client omits it: %v", body)
		}
		if r.Header.Get("x-pm-uid") != "u1" || r.Header.Get("Authorization") != "Bearer a1" {
			t.Errorf("refresh headers uid=%q auth=%q", r.Header.Get("x-pm-uid"), r.Header.Get("Authorization"))
		}
		// RefreshToken and UID intentionally omitted: prior values must be kept.
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "AccessToken": "a2"})
	}))
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1", Scope: "full", PasswordMode: 1}
	if err := s.Refresh(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	uid, at, rt := s.Tokens()
	if uid != "u1" || at != "a2" || rt != "r1" {
		t.Fatalf("Tokens() = (%q, %q, %q), want (u1, a2, r1)", uid, at, rt)
	}
}

func TestRefreshEmptyAccessTokenLeavesSessionUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "RefreshToken": "should-not-apply"})
	}))
	defer srv.Close()
	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1"}
	if err := s.Refresh(context.Background(), c); err == nil {
		t.Fatal("expected error for missing AccessToken")
	}
	if uid, at, rt := s.Tokens(); uid != "u1" || at != "a1" || rt != "r1" {
		t.Fatalf("session changed on failed refresh: %s/%s/%s", uid, at, rt)
	}
}

func TestSnapshotIsDetachedAndConsistent(t *testing.T) {
	s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1", Scope: "full", PasswordMode: 1}
	snap := s.Snapshot()
	if snap.mu != nil {
		t.Fatal("Snapshot must not copy or share an initialized lock pointer")
	}
	snap.AccessToken = "mutated"
	snap.Scope = "other"
	if _, at, _ := s.Tokens(); at != "a1" {
		t.Fatalf("mutating Snapshot changed original access token: %s", at)
	}
	if snap.PasswordMode != 1 || snap.UID != "u1" {
		t.Fatalf("snapshot lost fields: %+v", snap)
	}
}

func TestLoginMaps8002ToInvalidCredentials(t *testing.T) {
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral, "Salt": testSalt, "SRPSession": "sess1",
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 8002, "Error": "Incorrect login credentials. Please try again."})
		}, nil)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	_, err := Login(context.Background(), c, Credentials{Username: "u@example.com", Password: "wrong"})
	if !api.Is(err, api.ErrInvalidCredentials) {
		t.Fatalf("Login err = %v, want api.ErrInvalidCredentials", err)
	}
	if api.Is(err, api.ErrInvalidValue) {
		t.Fatalf("wrong-password error matched ErrInvalidValue: %v", err)
	}
}

func TestSessionRefreshConcurrentAcrossTwoClientsAndReaders(t *testing.T) {
	var (
		mu              sync.Mutex
		issued          int
		refreshInFlight atomic.Int32
		maxConcurrent   atomic.Int32
		tornReports     atomic.Int32
	)
	refreshGauge := func(delta int32) {
		n := refreshInFlight.Add(delta)
		if delta > 0 {
			for {
				prev := maxConcurrent.Load()
				if n <= prev || maxConcurrent.CompareAndSwap(prev, n) {
					break
				}
			}
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/v4/refresh":
			refreshGauge(1)
			defer refreshGauge(-1)
			time.Sleep(12 * time.Millisecond) // widen overlap window at server

			mu.Lock()
			issued++
			n := issued
			mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1",
				"AccessToken":  fmt.Sprintf("at-%d", n),
				"RefreshToken": fmt.Sprintf("rt-%d", n),
			})
		case "/data":
			uid := r.Header.Get("x-pm-uid")
			authz := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			// Reject the initial token so requests must rotate first.
			if uid != "u1" || !strings.HasPrefix(authz, "at-") || authz == "at-0" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 401, "Error": "expired"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sess := &Session{UID: "u1", AccessToken: "at-0", RefreshToken: "rt-0", Scope: "full", PasswordMode: 1}
	newClient := func() *api.Client {
		c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
		c.SetAuth("u1", "at-0")
		c.SetSession(sess)
		return c
	}
	c1, c2 := newClient(), newClient()

	checkPair := func(where string, uid, at, rt string) {
		if uid != "u1" || !strings.HasPrefix(at, "at-") || !strings.HasPrefix(rt, "rt-") {
			tornReports.Add(1)
			return
		}
		if strings.TrimPrefix(at, "at-") != strings.TrimPrefix(rt, "rt-") {
			tornReports.Add(1)
		}
	}

	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		readerWG.Add(1)
		go func(i int) {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
				}
				uid, at, rt := sess.Tokens()
				checkPair("Tokens", uid, at, rt)
				snap := sess.Snapshot()
				checkPair("Snapshot", snap.UID, snap.AccessToken, snap.RefreshToken)
				b, err := sess.MarshalJSON()
				if err != nil {
					tornReports.Add(1)
					continue
				}
				var j sessionJSON
				if err := json.Unmarshal(b, &j); err != nil {
					tornReports.Add(1)
					continue
				}
				checkPair("MarshalJSON", j.UID, j.AccessToken, j.RefreshToken)
			}
		}(i)
	}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		c := c1
		if i%2 == 1 {
			c = c2
		}
		wg.Add(1)
		go func(c *api.Client) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if err := c.Get(context.Background(), "/data", nil); err != nil && !api.Is(err, api.ErrUnauthorized) {
					t.Errorf("Get failed unexpectedly: %v", err)
					return
				}
			}
		}(c)
	}
	// Also run direct concurrent Session.Refresh calls while readers hammer.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newClient()
			for j := 0; j < 4; j++ {
				if err := sess.Refresh(context.Background(), c); err != nil {
					t.Errorf("direct Refresh: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stopReaders)
	readerWG.Wait()

	if maxConcurrent.Load() != 1 {
		t.Fatalf("concurrent /auth/v4/refresh calls reached server at once: max=%d, want 1", maxConcurrent.Load())
	}
	if tornReports.Load() != 0 {
		t.Fatalf("torn token triples observed %d times", tornReports.Load())
	}
	if _, at, rt := sess.Tokens(); at == "at-0" || rt == "rt-0" {
		t.Fatalf("tokens never rotated: %s/%s", at, rt)
	}
}

func TestSessionMutexSelfInitConcurrent(t *testing.T) {
	s := &Session{UID: "u", AccessToken: "a", RefreshToken: "r"}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_, _, _ = s.Tokens()
			} else if _, err := s.MarshalJSON(); err != nil {
				t.Errorf("MarshalJSON during first mutex init: %v", err)
			}
		}(i)
	}
	wg.Wait()
}
