package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHugeRetryAfterReturnsImmediatelyWithDelayMetadata(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("too many requests"))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	start := time.Now()
	err := c.Get(context.Background(), "/x", nil)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("huge Retry-After blocked caller for %v", elapsed)
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %T %v, want *api.Error", err, err)
	}
	if apiErr.RetryAfter != time.Hour {
		t.Fatalf("RetryAfter = %v, want 1h", apiErr.RetryAfter)
	}
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("errors.Is(%v, ErrRateLimited) = false", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("server calls = %d, want 1 (no retry before cooldown)", got)
	}
}

func TestConfiguredMaxRetryAfterCapsSleepAndNegativeDisables(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", MaxRetryAfter: 2 * time.Second})
	start := time.Now()
	err := c.Get(context.Background(), "/x", nil)
	if time.Since(start) > time.Second {
		t.Fatalf("configured cap ignored: elapsed %v", time.Since(start))
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 120*time.Second || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("err = %#v, want 503 RetryAfter 120s", err)
	}

	cNoCap := New(Config{BaseURL: srv.URL, AppVersion: "test", MaxRetryAfter: -1})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start = time.Now()
	err = cNoCap.Get(ctx, "/x", nil)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("negative cap opt-out did not sleep interruptibly: err=%v elapsed=%v", err, time.Since(start))
	}
}
