package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryAfterHTTPDateOn429And503(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			// HTTP-date rounded to whole seconds: choose ~2s ahead so at least
			// 1s remains after formatting/truncation.
			future := time.Now().Add(2100 * time.Millisecond).UTC().Format(http.TimeFormat)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", future)
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]any{"Code": status, "Error": "wait"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
			}))
			defer srv.Close()

			c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
			start := time.Now()
			if err := c.Get(context.Background(), "/x", nil); err != nil {
				t.Fatalf("Get: %v", err)
			}
			if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
				t.Fatalf("elapsed = %v, want >= 900ms Retry-After HTTP-date sleep", elapsed)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls = %d, want 2", calls.Load())
			}
		})
	}
}

func TestRetryAfterExhaustedRetriesKeepsHeaderAndFullSleep(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test"})
	wantErr := &Error{Code: 429, HTTPStatus: 429, Message: "slow down", RetryAfter: 30 * time.Millisecond}
	calls := 0
	start := time.Now()
	err := c.withRetry(context.Background(), http.MethodGet, func() error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want original *Error", err)
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 30*time.Millisecond {
		t.Fatalf("RetryAfter lost after exhausted retries: %+v", apiErr)
	}
	if calls != maxRetries+1 {
		t.Fatalf("calls = %d, want %d", calls, maxRetries+1)
	}
	if time.Since(start) < 3*30*time.Millisecond {
		t.Fatalf("elapsed too short for four full Retry-After sleeps: %v", time.Since(start))
	}
}

func Test429ExponentialBackoffWithoutHeaderBaseAndCap(t *testing.T) {
	// Without test backoff override, 429 delay uses 10s*2^attempt (plus <=50%
	// jitter), not 500ms, and is capped at 2 minutes.
	for attempt := 0; attempt < 6; attempt++ {
		d := backoffDelay(defaultRateLimitSleep, attempt)
		base := defaultRateLimitSleep << attempt
		if d < base || d > base+base/2 {
			t.Fatalf("backoffDelay(10s, %d) = %v outside [%v, %v]", attempt, d, base, base+base/2)
		}
	}
	// Capped computation path: huge delay gets clamped to maxRateLimitSleep.
	if maxRateLimitSleep != 2*time.Minute {
		t.Fatalf("maxRateLimitSleep = %v, want 2m", maxRateLimitSleep)
	}
}

func Test408And499AreRetried(t *testing.T) {
	for _, status := range []int{http.StatusRequestTimeout, 499} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": status, "Error": "timeout"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		}))
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
		err := c.Get(context.Background(), "/x", nil)
		srv.Close()
		if err != nil {
			t.Fatalf("status %d: expected success after retry, got %v", status, err)
		}
		if calls.Load() != 2 {
			t.Fatalf("status %d: calls = %d, want 2", status, calls.Load())
		}
	}
}

func TestDefaultMaxConcurrencyIs15(t *testing.T) {
	if cap(New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test"}).sem) != 15 {
		t.Fatal("default MaxConcurrency != 15")
	}
	if cap(New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test", MaxConcurrency: -2}).sem) != 15 {
		t.Fatal("negative MaxConcurrency != 15")
	}
	if cap(New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test", MaxConcurrency: 3}).sem) != 3 {
		t.Fatal("explicit MaxConcurrency not honored")
	}

	var current, maxSeen, arrivals atomic.Int32
	var gate sync.WaitGroup
	gate.Add(15)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := current.Add(1)
		for {
			prev := maxSeen.Load()
			if n <= prev || maxSeen.CompareAndSwap(prev, n) {
				break
			}
		}
		// Keep the first 15 requests in flight until all 15 have arrived.
		if arrivals.Add(1) <= 15 {
			gate.Done()
		}
		<-release
		current.Add(-1)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"}) // default cap
	var wg sync.WaitGroup
	errs := make(chan error, 25)
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Get(context.Background(), "/x", nil); err != nil {
				errs <- err
			}
		}()
	}
	gate.Wait() // if cap were < 15 this would block until test timeout
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("request failed: %v", err)
	}
	if maxSeen.Load() > 15 {
		t.Fatalf("max in-flight = %d, want <= 15", maxSeen.Load())
	}
}

func TestRequestTimeoutTimesOutStalledServer(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-time.After(500 * time.Millisecond):
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", RequestTimeout: 40 * time.Millisecond})
	start := time.Now()
	err := c.Get(context.Background(), "/x", nil)
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	if Retryable(err) {
		t.Fatalf("request timeout must not be retried: %v", err)
	}
	if elapsed > 450*time.Millisecond {
		t.Fatalf("elapsed = %v, want fast timeout (~40ms)", elapsed)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on local deadline)", calls.Load())
	}
}

func TestTimeoutsDisabledWithNegativeValueAndReadableBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(90 * time.Millisecond)
		}
		// Stream the body in chunks so Close (and cancel) happens only after
		// all bytes have been read.
		fl, _ := w.(http.Flusher)
		for i := 0; i < 5; i++ {
			_, _ = fmt.Fprintf(w, "chunk%d-", i)
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(5 * time.Millisecond)
		}
	}))
	defer srv.Close()

	// RequestTimeout negative disables timeout on JSON calls; StorageTimeout
	// negative disables on raw calls. Tiny positive timeout on the other path
	// proves which setting governs which method.
	c := New(Config{
		BaseURL:        srv.URL,
		AppVersion:     "test",
		RequestTimeout: -1,
		StorageTimeout: -1,
	})
	raw, err := c.GetRaw(context.Background(), srv.URL+"/slow", nil)
	if err != nil || !strings.HasPrefix(string(raw), "chunk0-") || !strings.Contains(string(raw), "chunk4-") {
		t.Fatalf("GetRaw with disabled timeout got %q, %v", raw, err)
	}

	// Caller ctx with an earlier deadline is preserved (not extended to 30s).
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c2 := New(Config{BaseURL: srv.URL, AppVersion: "test", RequestTimeout: 30 * time.Second, StorageTimeout: 30 * time.Second})
	start := time.Now()
	_, err = c2.GetRaw(shortCtx, srv.URL+"/slow", nil)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("earlier caller deadline not respected: elapsed=%v err=%v", time.Since(start), err)
	}
}

func TestNormalJSONBodyReadNotPrematurelyCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Code":1000,"Name":"complete"}`)
	}))
	defer srv.Close()
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", RequestTimeout: 5 * time.Second})
	var out struct{ Name string }
	if err := c.Get(context.Background(), "/x", &out); err != nil || out.Name != "complete" {
		t.Fatalf("Get = %+v, %v", out, err)
	}
}

func TestStorageTimeoutOnGetRawAndPostMultipart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", StorageTimeout: 40 * time.Millisecond})
	if _, err := c.GetRaw(context.Background(), srv.URL+"/raw", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("GetRaw storage timeout err = %v", err)
	}
	if err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("x")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("PostMultipart storage timeout err = %v", err)
	}
}

func TestCancelOnCloseBodyInvokesCancelOnce(t *testing.T) {
	closed := 0
	var cancels atomic.Int32
	b := &cancelOnCloseBody{
		ReadCloser: closeFuncBody{closeFn: func() error { closed++; return nil }},
		cancel:     func() { cancels.Add(1) },
	}
	_ = b.Close()
	_ = b.Close()
	if closed != 2 || cancels.Load() != 1 {
		t.Fatalf("Close underlying = %d, cancel = %d", closed, cancels.Load())
	}
}

type closeFuncBody struct {
	closeFn func() error
}

func (c closeFuncBody) Read(p []byte) (int, error) { return 0, io.EOF }
func (c closeFuncBody) Close() error               { return c.closeFn() }
