package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPErrorWithNonJSONBodyReturnsAPIError(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		headers    map[string]string
		wantCode   int
		wantMsg    string
		wantDetail string
		wantSent   error
		notSent    error
	}{
		{
			name: "502 HTML body", status: http.StatusBadGateway,
			body:     "<html><body>Bad Gateway</body></html>",
			wantCode: 502, wantMsg: "Bad Gateway", wantSent: ErrServer,
		},
		{
			name: "400 zero code and empty message fall back to HTTP status", status: http.StatusBadRequest,
			body:     `{"Code":0,"Error":""}`,
			wantCode: 400, wantMsg: http.StatusText(400), notSent: ErrInvalidCredentials,
		},
		{
			name: "422 JSON envelope keeps code message details", status: http.StatusUnprocessableEntity,
			body:     `{"Code":2001,"Error":"Invalid login","Details":{"Field":"Password"}}`,
			wantCode: 2001, wantMsg: "Invalid login", wantDetail: `{"Field":"Password"}`, wantSent: ErrInvalidValue, notSent: ErrInvalidCredentials,
		},
		{
			name: "404 empty body", status: http.StatusNotFound,
			body: "", wantCode: 404, wantMsg: http.StatusText(404),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tt.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
			err := c.Get(context.Background(), "/x", nil)
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v (%T), want *Error", err, err)
			}
			if err != apiErr {
				t.Fatalf("expected direct *Error, got wrapped %T", err)
			}
			if apiErr.HTTPStatus != tt.status || apiErr.Code != tt.wantCode || apiErr.Message != tt.wantMsg {
				t.Fatalf("apiErr = %+v", apiErr)
			}
			if tt.wantDetail != "" && string(apiErr.Details) != tt.wantDetail {
				t.Fatalf("Details = %s, want %s", apiErr.Details, tt.wantDetail)
			}
			if tt.wantSent != nil && !errors.Is(err, tt.wantSent) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tt.wantSent)
			}
			if tt.notSent != nil && errors.Is(err, tt.notSent) {
				t.Fatalf("errors.Is(%v, %v) = true, want false", err, tt.notSent)
			}
		})
	}
}

func Test429LargeRetryAfterSleepsFullDurationInterruptibly(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("too many requests, plain text"))
	}))
	defer srv.Close()

	// A full Retry-After > 60s is now slept rather than rejected; interrupt
	// the sleep after 150ms via ctx to prove it actually started sleeping.
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := c.Get(ctx, "/x", nil)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded from interrupted Retry-After sleep", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d, want 1 (slept on first 429 instead of immediate retry)", calls)
	}
	if elapsed < 100*time.Millisecond {
		t.Fatalf("elapsed = %v, want ~150ms sleep before interruption", elapsed)
	}
}

func Test429PlainBodyWithRetryAfterHeaderRetriesAfterDelay(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("plain text rate limit"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: 5 * time.Millisecond})
	start := time.Now()
	err := c.Get(context.Background(), "/x", nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("err = %v, want success after Retry-After", err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("elapsed = %v, want >= 900ms (unshortened Retry-After)", elapsed)
	}
}

func TestOKEnvelopeCodesAndNonOKEmptyMessage(t *testing.T) {
	for _, code := range []int{1000, 1001, 1002} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": code, "Name": "ok"})
		}))
		var out struct{ Name string }
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		err := c.Get(context.Background(), "/x", &out)
		srv.Close()
		if err != nil || out.Name != "ok" {
			t.Fatalf("code %d: err=%v out=%+v", code, err, out)
		}
	}

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 5003, "Error": "", "Details": map[string]any{"k": "v"}})
	}))
	defer srv.Close()
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	err := c.Get(context.Background(), "/x", nil)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != 5003 || apiErr.HTTPStatus != 200 {
		t.Fatalf("err = %#v, want *Error Code 5003 HTTP 200", err)
	}
	if apiErr.Error() != "api error 5003" {
		t.Fatalf("Error() = %q", apiErr.Error())
	}
	if string(apiErr.Details) != `{"k":"v"}` {
		t.Fatalf("Details = %s", apiErr.Details)
	}
	if Retryable(err) {
		t.Fatal("envelope error on HTTP 200 must not be retryable")
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}

	if got := (&Error{Code: -42}).Error(); got != "api error -42" {
		t.Fatalf("negative code Error() = %q", got)
	}
}

func TestEmptyAndInvalidJSONResponses(t *testing.T) {
	t.Run("204 with out set returns nil", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		var out map[string]any
		if err := c.Get(context.Background(), "/x", &out); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("200 empty body with out nil returns nil", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		if err := c.Delete(context.Background(), "/x"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("2xx invalid JSON is non-retryable decode error", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			_, _ = w.Write([]byte("<html>not json</html>"))
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
		var out map[string]any
		err := c.Get(context.Background(), "/x", &out)
		if err == nil || Retryable(err) {
			t.Fatalf("err = %v, Retryable = false expected", err)
		}
		if atomic.LoadInt32(&calls) != 1 {
			t.Fatalf("calls = %d, want 1 (decode error not retried)", calls)
		}
	})
	t.Run("2xx invalid JSON with out nil is non-retryable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("garbage"))
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
		err := c.Get(context.Background(), "/x", nil)
		if err == nil || Retryable(err) {
			t.Fatalf("err = %v, want non-retryable decode error", err)
		}
	})
	t.Run("200 empty body with out set is non-retryable EOF", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
		var out map[string]any
		err := c.Get(context.Background(), "/x", &out)
		if err == nil || Retryable(err) {
			t.Fatalf("err = %v, want non-retryable error", err)
		}
	})
}

func TestRetryablePermanentAndContextErrors(t *testing.T) {
	for _, err := range []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		fmt.Errorf("wrapped: %w", context.Canceled),
		&permanentError{err: errors.New("decode failed")},
		fmt.Errorf("wrapped: %w", &permanentError{err: errors.New("marshal failed")}),
	} {
		if Retryable(err) {
			t.Errorf("Retryable(%v) = true, want false", err)
		}
	}
}

func TestMarshalAndRequestBuildErrorsNotRetried(t *testing.T) {
	var calls int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("network")
	})
	c := New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test", Backoff: time.Millisecond, HTTPClient: &http.Client{Transport: rt}})

	err := c.Get(context.Background(), "/x", nil) // sanity: transport works and retries
	if err == nil {
		t.Fatal("expected transport error")
	}
	before := atomic.LoadInt32(&calls)

	body := map[string]any{"ch": make(chan int)}
	// PUT is idempotent, so only the permanent marshal classification stops retries.
	err = c.Put(context.Background(), "/x", body, nil)
	if err == nil || Retryable(err) {
		t.Fatalf("PUT marshal err = %v, want non-retryable", err)
	}
	err = c.Post(context.Background(), "/x", body, nil)
	if err == nil || Retryable(err) {
		t.Fatalf("POST marshal err = %v, want non-retryable", err)
	}
	err = c.Get(context.Background(), "/bad\x00path", nil)
	if err == nil || Retryable(err) {
		t.Fatalf("build request err = %v, want non-retryable", err)
	}
	if atomic.LoadInt32(&calls) != before {
		t.Fatalf("transport called %d extra times", atomic.LoadInt32(&calls)-before)
	}
}

func TestWithRetryContextCancellation(t *testing.T) {
	t.Run("already cancelled context skips fn", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c := New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test"})
		calls := 0
		err := c.withRetry(ctx, http.MethodGet, func() error {
			calls++
			return errors.New("boom")
		})
		if !errors.Is(err, context.Canceled) || calls != 0 {
			t.Fatalf("err = %v, calls = %d", err, calls)
		}
	})

	t.Run("cancel during backoff returns ctx error without retrying", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 500, "Error": "boom"})
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: 5 * time.Second})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := c.Get(ctx, "/x", nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		if time.Since(start) > 2*time.Second || atomic.LoadInt32(&calls) != 1 {
			t.Fatalf("elapsed too long or retried: calls=%d", calls)
		}
	})
}

func TestRateLimitWithoutRetryAfterDefaultDelayIs10s(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 429, "Error": "slow down"})
	}))
	defer srv.Close()

	// Backoff 0 means default policy: 10s wait, which never fires inside 900ms.
	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	err := c.Get(ctx, "/x", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d, want 1 (500ms fallback would have retried within 900ms)", calls)
	}
}

func TestParseRetryAfterFormatsAndOverflow(t *testing.T) {
	future := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	tests := []struct {
		name string
		val  string
		set  bool
		want time.Duration
	}{
		{"absent header", "", false, 0},
		{"empty value", "", true, 0},
		{"seconds", "42", true, 42 * time.Second},
		{"zero seconds", "0", true, 0},
		{"negative seconds", "-5", true, 0},
		{"junk", "soon", true, 0},
		{"http date future", future, true, 0}, // checked range below
		{"http date past", past, true, 0},
		{"int64 overflow positive", "99999999999999999999999999", true, time.Duration(math.MaxInt64)},
		{"int64 overflow negative", "-99999999999999999999999999", true, 0},
		{"duration multiplication overflow", "9223372037", true, time.Duration(math.MaxInt64)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			if tt.set {
				h.Set("Retry-After", tt.val)
			}
			got := parseRetryAfter(h)
			if tt.val == future {
				if got < 27*time.Second || got > 31*time.Second {
					t.Fatalf("future date duration = %v, want ~30s", got)
				}
				return
			}
			if got != tt.want {
				t.Fatalf("parseRetryAfter(%q) = %v, want %v", tt.val, got, tt.want)
			}
		})
	}
}

func TestGetRawAndPostMultipartSetAppVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-pm-appversion"); got != "my-app@1.0" {
			t.Errorf("%s x-pm-appversion = %q, want my-app@1.0", r.URL.Path, got)
		}
		if r.URL.Path == "/raw" {
			_, _ = w.Write([]byte("payload"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "my-app@1.0"})
	h1 := map[string]string{"x-pm-appversion": "spoof-attempt", "pm-storage-token": "tok"}
	got, err := c.GetRaw(context.Background(), srv.URL+"/raw", h1)
	if err != nil || string(got) != "payload" {
		t.Fatalf("GetRaw = %q, %v", got, err)
	}
	if h1["x-pm-appversion"] != "spoof-attempt" {
		t.Fatalf("caller header map mutated: %v", h1)
	}

	h2 := map[string]string{"x-pm-appversion": "spoof-attempt", "pm-storage-token": "tok"}
	if err := c.PostMultipart(context.Background(), srv.URL+"/up", h2, "Block", "b", []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if h2["x-pm-appversion"] != "spoof-attempt" {
		t.Fatalf("caller header map mutated: %v", h2)
	}
}

type zeroStreamReader struct{}

func (zeroStreamReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestGetRawRejectsOversizeResponseWithoutRetry(t *testing.T) {
	var calls int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(io.LimitReader(zeroStreamReader{}, maxRawBody+1)),
		}, nil
	})
	c := New(Config{BaseURL: "http://127.0.0.1", AppVersion: "test", Backoff: time.Millisecond, HTTPClient: &http.Client{Transport: rt}})
	out, err := c.GetRaw(context.Background(), "http://127.0.0.1/block", nil)
	if err == nil || Retryable(err) {
		t.Fatalf("err = %v, want non-retryable oversize error", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected empty result on oversize error, got %d bytes", len(out))
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d, want 1 (oversize not retried)", calls)
	}
}

func TestConfigValidationPreventsRequests(t *testing.T) {
	badConfigs := []Config{
		{BaseURL: "http://127.0.0.1", AppVersion: ""},
		{BaseURL: "http://127.0.0.1", AppVersion: "app\r\nInjected: x"},
		{BaseURL: "http://127.0.0.1", AppVersion: "app\x00"},
		{BaseURL: "http://127.0.0.1", AppVersion: "app\x7f"},
		{BaseURL: "://bad-url", AppVersion: "test"},
		{BaseURL: "not-a-url", AppVersion: "test"},
		{BaseURL: "http://", AppVersion: "test"},
	}
	for i, cfg := range badConfigs {
		cfg.Backoff = time.Millisecond
		c := New(cfg)
		if c.cfgErr == nil {
			t.Fatalf("case %d: expected cfgErr", i)
		}
		if Retryable(c.cfgErr) {
			t.Fatalf("case %d: cfgErr must be non-retryable", i)
		}
		errs := []error{
			c.Get(context.Background(), "/x", nil),
			c.Post(context.Background(), "/x", map[string]string{}, nil),
			c.PostWithHeaders(context.Background(), "/x", map[string]string{"X-Test": "1"}, nil, nil),
			c.PostMultipart(context.Background(), "http://127.0.0.1/up", nil, "Block", "b", nil),
		}
		_, rawErr := c.GetRaw(context.Background(), "http://127.0.0.1/raw", nil)
		errs = append(errs, rawErr)
		for j, err := range errs {
			if !errors.Is(err, c.cfgErr) || Retryable(err) {
				t.Fatalf("case %d method %d: err = %v, want cfgErr", i, j, err)
			}
		}
	}

	for _, cfg := range []Config{
		{BaseURL: "http://127.0.0.1", AppVersion: "test"},
		{AppVersion: "external-drive-test@1.0.0-alpha"}, // default official BaseURL validates AppVersion shape
		{BaseURL: "http://127.0.0.1:8080/api", AppVersion: "external-drive-test@0.1"},
	} {
		c := New(cfg)
		if c.cfgErr != nil {
			t.Fatalf("valid config %+v got cfgErr %v", cfg, c.cfgErr)
		}
	}
}

func TestCloseIdleConnections(t *testing.T) {
	var nc *Client
	nc.CloseIdleConnections()

	var conns int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	srv.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.Start()
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	if err := c.Get(context.Background(), "/x", nil); err != nil {
		t.Fatal(err)
	}
	c.CloseIdleConnections()
	if err := c.Get(context.Background(), "/x", nil); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&conns) < 2 {
		t.Fatalf("connections opened = %d, want >= 2 after closing idle ones", atomic.LoadInt32(&conns))
	}
}

func TestPostWithHeadersAppliedOnEveryAttempt(t *testing.T) {
	var calls int32
	seenHeaders := make(map[int]string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(atomic.AddInt32(&calls, 1))
		seenHeaders[n] = r.Header.Get("x-pm-human-verification-token")
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 500, "Error": "retry me"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000, "ok": true})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	extra := map[string]string{"x-pm-human-verification-token": "tok-hv"}
	var out struct{ Ok bool }
	if err := c.PostWithHeaders(context.Background(), "/x", extra, map[string]string{"a": "b"}, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || seenHeaders[1] != "tok-hv" || seenHeaders[2] != "tok-hv" {
		t.Fatalf("headers across attempts = %v, calls=%d", seenHeaders, calls)
	}
	if len(extra) != 1 || extra["x-pm-human-verification-token"] != "tok-hv" {
		t.Fatalf("caller map mutated: %v", extra)
	}
	if !out.Ok {
		t.Fatalf("out = %+v", out)
	}
}
