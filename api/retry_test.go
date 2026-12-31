package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryOn429(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 429, "Error": "slow down"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	if err := c.Get(context.Background(), "/x", nil); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

func TestNoRetryOnClientError(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 2001, "Error": "nope"})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	if err := c.Get(context.Background(), "/x", nil); err == nil {
		t.Fatal("expected error")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
}

// roundTripFunc stubs the transport so tests can fail requests without a
// server.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A transport error means no response arrived, so the request may or may not
// have been processed: replaying a POST could duplicate it server-side.
// Transport errors are retried only for idempotent methods, while API errors
// (the server answered) stay retryable for any method.
func TestTransportErrorRetriedOnlyForIdempotentMethods(t *testing.T) {
	failTransport := func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection reset")
	}
	rateLimited := func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(`{"Code":429,"Error":"slow down"}`)),
		}, nil
	}

	tests := []struct {
		name      string
		call      func(c *Client) error
		rt        roundTripFunc
		wantCalls int32
	}{
		{"GET transport error retried", func(c *Client) error { return c.Get(context.Background(), "/x", nil) }, failTransport, 1 + maxRetries},
		{"PUT transport error retried", func(c *Client) error { return c.Put(context.Background(), "/x", map[string]string{}, nil) }, failTransport, 1 + maxRetries},
		{"DELETE transport error retried", func(c *Client) error { return c.Delete(context.Background(), "/x") }, failTransport, 1 + maxRetries},
		{"POST transport error not retried", func(c *Client) error { return c.Post(context.Background(), "/x", map[string]string{}, nil) }, failTransport, 1},
		{"POST 429 retried", func(c *Client) error { return c.Post(context.Background(), "/x", map[string]string{}, nil) }, rateLimited, 1 + maxRetries},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int32
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				atomic.AddInt32(&calls, 1)
				return tt.rt(r)
			})
			c := New(Config{
				BaseURL: "http://127.0.0.1", AppVersion: "test", Backoff: time.Millisecond,
				HTTPClient: &http.Client{Transport: rt},
			})
			if err := tt.call(c); err == nil {
				t.Fatal("expected error")
			}
			if got := atomic.LoadInt32(&calls); got != tt.wantCalls {
				t.Fatalf("attempts = %d, want %d", got, tt.wantCalls)
			}
		})
	}
}

func TestWithoutRefreshContextFlag(t *testing.T) {
	if skipsRefresh(context.Background()) {
		t.Fatal("background context must not skip refresh")
	}
	if !skipsRefresh(WithoutRefresh(context.Background())) {
		t.Fatal("WithoutRefresh context must skip refresh")
	}
}

func TestIdempotentMethods(t *testing.T) {
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
		if !idempotent(m) {
			t.Errorf("idempotent(%s) = false, want true", m)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPatch} {
		if idempotent(m) {
			t.Errorf("idempotent(%s) = true, want false", m)
		}
	}
}

// fakeSession records refresh calls and updates the client's auth.
type fakeSession struct {
	refreshCalls int32
	err          error
	onRefresh    func()
}

func (f *fakeSession) Refresh(ctx context.Context, c *Client) error {
	atomic.AddInt32(&f.refreshCalls, 1)
	if f.err != nil {
		return f.err
	}
	if f.onRefresh != nil {
		f.onRefresh()
	}
	c.SetAuth("uid2", "tok2")
	return nil
}

func Test401RefreshesAndRetries(t *testing.T) {
	var firstToken string
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			firstToken = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "unauthorized"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok2" {
			t.Errorf("second request token = %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	fs := &fakeSession{}
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	c.SetAuth("uid1", "tok1")
	c.SetSession(fs)

	if err := c.Get(context.Background(), "/x", nil); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls = %d, want 2", atomic.LoadInt32(&calls))
	}
	if atomic.LoadInt32(&fs.refreshCalls) != 1 {
		t.Fatalf("refresh calls = %d, want 1", atomic.LoadInt32(&fs.refreshCalls))
	}
	if firstToken != "Bearer tok1" {
		t.Fatalf("first token = %q", firstToken)
	}
}

func Test401RefreshFailureReturnsOriginalError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "unauthorized"})
	}))
	defer srv.Close()

	fs := &fakeSession{err: context.Canceled}
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	c.SetAuth("uid1", "tok1")
	c.SetSession(fs)

	err := c.Get(context.Background(), "/x", nil)
	if err == nil {
		t.Fatal("expected error")
	}
	apiErr, ok := err.(*Error)
	if !ok || apiErr.HTTPStatus != 401 {
		t.Fatalf("err = %v", err)
	}
	if atomic.LoadInt32(&fs.refreshCalls) != 1 {
		t.Fatalf("refresh calls = %d, want 1", atomic.LoadInt32(&fs.refreshCalls))
	}
}

func Test401RefreshCoalescesConcurrentRequests(t *testing.T) {
	var calls int32
	refreshStarted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "unauthorized"})
	}))
	defer srv.Close()

	fs := &fakeSession{
		onRefresh: func() {
			close(refreshStarted)
			time.Sleep(50 * time.Millisecond)
		},
	}
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	c.SetAuth("uid1", "tok1")
	c.SetSession(fs)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Get(context.Background(), "/x", nil)
		}()
	}
	<-refreshStarted // wait until refresh is in progress
	wg.Wait()

	if atomic.LoadInt32(&fs.refreshCalls) != 1 {
		t.Fatalf("refresh calls = %d, want 1 (coalesced)", atomic.LoadInt32(&fs.refreshCalls))
	}
	if atomic.LoadInt32(&calls) < 4 {
		t.Fatalf("server calls = %d, expected at least 4 (3 initial 401s + retries)", atomic.LoadInt32(&calls))
	}
}
