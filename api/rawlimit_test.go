package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetRawLimitBoundsAndHeaders(t *testing.T) {
	want := bytes.Repeat([]byte("x"), 4096)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/ok":
			if r.Header.Get("pm-storage-token") != "tok123" || r.Header.Get("x-pm-appversion") != "test-app" {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = rw.Write(want)
		case "/big":
			_, _ = rw.Write(make([]byte, 5000))
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test-app", HTTPClient: srv.Client(), StorageTimeout: 5 * time.Second})
	ctx := context.Background()

	got, err := c.GetRawLimit(ctx, srv.URL+"/ok", map[string]string{"pm-storage-token": "tok123"}, 4096)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("exact-limit fetch: len=%d err=%v", len(got), err)
	}

	before := calls.Load()
	got, err = c.GetRawLimit(ctx, srv.URL+"/big", map[string]string{"pm-storage-token": "tok123"}, 4096)
	if err == nil || got != nil {
		t.Fatalf("oversize fetch = %d bytes, err=%v; want error and nil body", len(got), err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("oversize response retried: calls delta = %d, want 1", calls.Load()-before)
	}

	_, err = c.GetRawLimit(ctx, srv.URL+"/missing", nil, 1024)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusNotFound || !errors.Is(err, ErrNotFound) {
		t.Fatalf("404 error = %v (%T)", err, err)
	}
}

func TestGetRawLimitDefaultsAndRejectsBadURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("abc"))
	}))
	defer srv.Close()
	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	got, err := c.GetRawLimit(context.Background(), srv.URL, nil, 0)
	if err != nil || string(got) != "abc" {
		t.Fatalf("default limit: %q, %v", got, err)
	}
	if _, err := c.GetRawLimit(context.Background(), "http://example.com/block", nil, 10); err == nil {
		t.Fatal("expected non-https non-loopback raw URL to be rejected")
	}
}
