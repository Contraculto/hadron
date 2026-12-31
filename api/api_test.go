package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientSetsHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-pm-appversion"); got != "external-drive-hadron@0.1.0-alpha" {
			t.Errorf("appversion = %q", got)
		}
		if got := r.Header.Get("x-pm-uid"); got != "uid123" {
			t.Errorf("uid = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok123" {
			t.Errorf("auth = %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "Name": "rod"})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "external-drive-hadron@0.1.0-alpha"})
	c.SetAuth("uid123", "tok123")

	var out struct {
		Name string
	}
	if err := c.Get(context.Background(), "/core/v4/users", &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != "rod" {
		t.Fatalf("Name = %q", out.Name)
	}
}

// TestSetAuthConcurrentWithRequests hammers SetAuth while requests are built
// and sent. A token refresh calls SetAuth while other requests are in flight,
// so credential reads and writes must be synchronized. Run with -race.
func TestSetAuthConcurrentWithRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// uid and token are stored as a pair; a torn read would mix values
		// from different SetAuth calls.
		uid := r.Header.Get("x-pm-uid")
		if want := "Bearer tok-" + strings.TrimPrefix(uid, "uid-"); r.Header.Get("Authorization") != want {
			t.Errorf("uid %q sent with Authorization %q", uid, r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	c.SetAuth("uid-0", "tok-0")

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.SetAuth(fmt.Sprintf("uid-%d", i), fmt.Sprintf("tok-%d", i))
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := c.Get(context.Background(), "/x", nil); err != nil {
					t.Errorf("get: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestClientPostSendsJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["Username"] != "rod" {
			t.Errorf("body = %v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	if err := c.Post(context.Background(), "/auth/v4/info", map[string]string{"Username": "rod"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClientPreservesQueryString(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("Page"); got != "3" {
			t.Errorf("Page = %q, want 3 (raw query: %s)", got, r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	if err := c.Get(context.Background(), "/x?Page=3&PageSize=150", nil); err != nil {
		t.Fatal(err)
	}
}

func TestPostMultipart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("pm-storage-token"); got != "utok" {
			t.Errorf("storage token = %q", got)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
		}
		f, hdr, err := r.FormFile("Block")
		if err != nil {
			t.Errorf("form file: %v", err)
			return
		}
		defer func() { _ = f.Close() }()
		if hdr.Filename != "blob" {
			t.Errorf("filename = %q", hdr.Filename)
		}
		data, _ := io.ReadAll(f)
		if string(data) != "encrypted-block" {
			t.Errorf("block = %q", data)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	err := c.PostMultipart(context.Background(), srv.URL+"/up",
		map[string]string{"pm-storage-token": "utok"}, "Block", "blob", []byte("encrypted-block"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestGetRaw(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("pm-storage-token"); got != "btok" {
			t.Errorf("storage token = %q", got)
		}
		_, _ = w.Write([]byte("raw-bytes-not-json"))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	got, err := c.GetRaw(context.Background(), srv.URL+"/block", map[string]string{"pm-storage-token": "btok"})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "raw-bytes-not-json" {
		t.Fatalf("got = %q", got)
	}
}

func TestClientAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 2001, "Error": "Invalid login credentials"})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	err := c.Get(context.Background(), "/x", nil)
	if err == nil {
		t.Fatal("expected error")
	}
	apiErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("err type = %T", err)
	}
	if apiErr.Code != 2001 || apiErr.Message != "Invalid login credentials" {
		t.Fatalf("apiErr = %+v", apiErr)
	}
	if !Is(err, ErrInvalidValue) {
		t.Fatal("expected ErrInvalidValue match")
	}
	if Is(err, ErrInvalidCredentials) {
		t.Fatal("code 2001 must not match ErrInvalidCredentials")
	}
}

func TestClientHonorsRetryAfter(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 429, "Error": "Too Many Requests"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	// Use a small base backoff so that without Retry-After the retry would happen
	// well before 900ms. If Retry-After is honored, the delay is ~1s.
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: 50 * time.Millisecond})
	start := time.Now()
	err := c.Get(context.Background(), "/x", nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("elapsed = %v, want >= 900ms (Retry-After honored)", elapsed)
	}
}

func TestConcurrencyLimiterBoundsInFlightRequests(t *testing.T) {
	var maxInFlight int32
	var current int32
	var wg sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&current, 1)
		m := atomic.LoadInt32(&current)
		if m > atomic.LoadInt32(&maxInFlight) {
			atomic.StoreInt32(&maxInFlight, m)
		}
		if atomic.LoadInt32(&maxInFlight) > 2 {
			t.Errorf("maxInFlight = %d, want <= 2", atomic.LoadInt32(&maxInFlight))
			return
		}
		runtime.Gosched()
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&current, -1)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", MaxConcurrency: 2})
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Get(context.Background(), "/x", nil); err != nil {
				t.Errorf("get: %v", err)
			}
		}()
	}
	wg.Wait()
	if maxInFlight > 2 {
		t.Fatalf("maxInFlight = %d, want <= 2", maxInFlight)
	}
}
