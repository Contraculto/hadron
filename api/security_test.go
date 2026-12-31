package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateAppVersion(t *testing.T) {
	valid := []string{
		"external-drive-myapp@1.0.0-alpha",
		"external-drive-my_app@2.0.0-beta",
		"external-drive-hadron@0.10.0-alpha+abc123f",
		"external-drive-subatomic@0.8.0-alpha",
		"external-drive-photo_backup@1.2.3-stable+build.001-x",
		"external-drive-test@0.0.0",
	}
	for _, s := range valid {
		if err := ValidateAppVersion(s); err != nil {
			t.Errorf("ValidateAppVersion(%q) = %v, want nil", s, err)
		}
	}
	invalid := []string{
		"",
		"external-drive-@1.0.0-alpha",
		"external-drive-my-app@1.0.0-alpha",
		"external-drive-app1@1.0.0-alpha",
		"external-drive-test@0.1",
		"external-drive-test@1.0.0-rc1",
		"external-drive-test@01.0.0-alpha",
		"external-drive-Test@1.0.0-alpha",
		"external-drive-test@1.0.0-Alpha",
		"windows-drive@1.0.0",
		"first-party-drive@1.0.0-stable",
		"external-drive-test@1.0.0+",
		"external-drive-test@1.0.0+bad!",
		"external-drive-test@1.0.0\n",
		" external-drive-test@1.0.0-alpha",
	}
	for _, s := range invalid {
		if err := ValidateAppVersion(s); err == nil {
			t.Errorf("ValidateAppVersion(%q) = nil, want error", s)
		} else if !strings.Contains(err.Error(), AppVersionShape) {
			t.Errorf("ValidateAppVersion(%q) error missing shape: %v", s, err)
		}
	}
}

func TestBaseURLValidationRules(t *testing.T) {
	valid := []Config{
		{AppVersion: "external-drive-test@1.0.0-alpha"},
		{BaseURL: "https://mail.proton.me/api", AppVersion: "external-drive-test@1.0.0-alpha"},
		{BaseURL: "https://proton.me/api", AppVersion: "external-drive-subatomic@0.8.0-alpha"},
		{BaseURL: "https://drive-api.protonmail.ch/api", AppVersion: "external-drive-a_b@1.0.0-stable"},
		{BaseURL: "http://localhost:8080/api", AppVersion: "test"},
		{BaseURL: "http://127.0.0.1:8080/api", AppVersion: "test"},
		{BaseURL: "http://[::1]:8080/api", AppVersion: "test"},
		// Not official Proton hosts (dot boundary check): https + non-empty AppVersion suffice.
		{BaseURL: "https://evilproton.me/api", AppVersion: "test"},
		{BaseURL: "https://proton.me.evil.example/api", AppVersion: "test"},
		{BaseURL: "https://localhost/api", AppVersion: "external-drive-test@1.0.0"},
	}
	for i, cfg := range valid {
		if c := New(cfg); c.cfgErr != nil {
			t.Errorf("valid[%d] %+v rejected: %v", i, cfg, c.cfgErr)
		}
	}
	invalid := []Config{
		{BaseURL: "http://mail.proton.me/api", AppVersion: "external-drive-test@1.0.0-alpha"},
		{BaseURL: "http://proton.me/api", AppVersion: "external-drive-test@1.0.0-alpha"},
		{BaseURL: "http://non-loopback/api", AppVersion: "test"},
		{BaseURL: "ftp://127.0.0.1/api", AppVersion: "test"},
		{BaseURL: "https://user:pw@proton.me/api", AppVersion: "external-drive-test@1.0.0-alpha"},
		{BaseURL: "https://mail.proton.me/api", AppVersion: "test"},
		{BaseURL: "https://proton.me/api", AppVersion: "external-drive-my-app@1.0.0-alpha"},
		{BaseURL: "https://protonmail.ch/api", AppVersion: "external-drive-test@0.1"},
	}
	for i, cfg := range invalid {
		c := New(cfg)
		if c.cfgErr == nil {
			t.Errorf("invalid[%d] %+v accepted", i, cfg)
			continue
		}
		if err := c.Get(context.Background(), "/x", nil); err == nil || Retryable(err) {
			t.Errorf("invalid[%d] Get err = %v, want non-retryable cfgErr", i, err)
		}
	}
}

func TestRawURLValidation(t *testing.T) {
	var rtCalls atomic.Int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		rtCalls.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	c := New(Config{BaseURL: "https://127.0.0.1/api", AppVersion: "test", HTTPClient: &http.Client{Transport: rt}})

	bad := []string{
		"http://storage.example.com/block",
		"http://non-loopback:8080/block",
		"ftp://127.0.0.1/block",
		"https://user:secret@127.0.0.1/block",
		"not-a-url",
		"",
	}
	for _, raw := range bad {
		_, err := c.GetRaw(context.Background(), raw, map[string]string{"pm-storage-token": "tok"})
		if err == nil || Retryable(err) {
			t.Errorf("GetRaw(%q) err = %v, want non-retryable error", raw, err)
		}
		err = c.PostMultipart(context.Background(), raw, map[string]string{"pm-storage-token": "tok"}, "Block", "b", []byte("x"))
		if err == nil || Retryable(err) {
			t.Errorf("PostMultipart(%q) err = %v, want non-retryable error", raw, err)
		}
	}
	if got := rtCalls.Load(); got != 0 {
		t.Fatalf("transport called %d times for invalid raw URLs, want 0", got)
	}

	// Loopback http raw URLs are allowed even when BaseURL is https.
	if err := c.PostMultipart(context.Background(), "http://127.0.0.1:9000/up", nil, "Block", "b", []byte("x")); err != nil {
		t.Fatalf("loopback raw URL rejected: %v", err)
	}
	if rtCalls.Load() != 1 {
		t.Fatalf("loopback transport calls = %d, want 1", rtCalls.Load())
	}
}

func TestCheckRedirectPolicy(t *testing.T) {
	mkReq := func(raw string, hdr map[string]string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		for k, v := range hdr {
			h.Set(k, v)
		}
		return &http.Request{Method: http.MethodGet, URL: u, Header: h}
	}

	c := New(Config{BaseURL: "https://127.0.0.1", AppVersion: "test"})
	check := c.http.CheckRedirect

	// HTTPS -> HTTP downgrade refused even without auth headers.
	downgrade := mkReq("http://127.0.0.1/next", nil)
	err := check(downgrade, []*http.Request{mkReq("https://127.0.0.1/start", nil)})
	if err == nil || errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("HTTPS->HTTP err = %v, want descriptive refusal error", err)
	}

	// Cross-origin with Authorization or pm-storage-token is refused.
	for _, hdr := range []map[string]string{
		{"Authorization": "Bearer tok"},
		{"pm-storage-token": "stok"},
	} {
		next := mkReq("https://other.example/next", hdr)
		err := check(next, []*http.Request{mkReq("https://api.example/start", hdr)})
		if err == nil || errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("cross-origin credential redirect (%v) err = %v", hdr, err)
		}
		// Same host but different port is cross-origin too.
		nextDiffPort := mkReq("https://api.example:8443/next", hdr)
		if err := check(nextDiffPort, []*http.Request{mkReq("https://api.example:443/start", hdr)}); err == nil {
			t.Fatal("cross-port redirect with credentials allowed")
		}
	}

	// Same-origin redirect (including default port equivalence) is allowed.
	same := mkReq("https://api.example:443/other", map[string]string{"Authorization": "Bearer tok"})
	if err := check(same, []*http.Request{mkReq("https://api.example/start", map[string]string{"Authorization": "Bearer tok"})}); err != nil {
		t.Fatalf("same-origin redirect refused: %v", err)
	}

	// Requests without Authorization/pm-storage-token may cross origins, but
	// our custom credential headers are stripped.
	plainNext := mkReq("https://other.example/next", map[string]string{
		"x-pm-uid":                           "u1",
		"x-pm-human-verification-token":      "hv",
		"x-pm-human-verification-token-type": "captcha",
		"X-Custom":                           "keep",
	})
	if err := check(plainNext, []*http.Request{mkReq("https://api.example/start", nil)}); err != nil {
		t.Fatalf("plain cross-origin redirect refused: %v", err)
	}
	for _, h := range sensitiveHeaders {
		if plainNext.Header.Get(h) != "" {
			t.Errorf("header %s not stripped on cross-origin redirect", h)
		}
	}
	if plainNext.Header.Get("X-Custom") != "keep" {
		t.Fatal("unrelated header stripped")
	}

	// 10-hop limit enforced with or without caller CheckRedirect.
	via10 := make([]*http.Request, 10)
	for i := range via10 {
		via10[i] = mkReq("https://api.example/prev", nil)
	}
	if err := check(mkReq("https://api.example/next", nil), via10); err == nil {
		t.Fatal("10th redirect not capped")
	}
	if err := check(mkReq("https://api.example/next", nil), via10[:9]); err != nil {
		t.Fatalf("9 redirects should be allowed: %v", err)
	}
}

func TestCheckRedirectChainsCallerWithoutMutatingClient(t *testing.T) {
	sentinel := errors.New("caller policy stop")
	var userCalled int32
	userCR := func(req *http.Request, via []*http.Request) error {
		atomic.AddInt32(&userCalled, 1)
		return sentinel
	}
	orig := &http.Client{CheckRedirect: userCR}
	c := New(Config{BaseURL: "https://127.0.0.1", AppVersion: "test", HTTPClient: orig})
	if c.http == orig {
		t.Fatal("caller HTTPClient pointer reused, must shallow copy")
	}
	if orig.CheckRedirect == nil {
		t.Fatal("caller HTTPClient mutated")
	}
	err := c.http.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}, Header: http.Header{}},
		[]*http.Request{{URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}}})
	if !errors.Is(err, sentinel) || atomic.LoadInt32(&userCalled) != 1 {
		t.Fatalf("caller CheckRedirect not chained: err=%v calls=%d", err, userCalled)
	}

	// http.ErrUseLastResponse from caller propagates, and end-to-end 302 then
	// returns a non-2xx error instead of being treated as success.
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c2 := New(Config{BaseURL: "https://127.0.0.1", AppVersion: "test", HTTPClient: hc})
	u2 := &url.URL{Scheme: "https", Host: "127.0.0.1"}
	if err := c2.http.CheckRedirect(&http.Request{URL: u2, Header: http.Header{}}, []*http.Request{{URL: u2}}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("ErrUseLastResponse not propagated: %v", err)
	}
}

func TestCrossOriginRedirectEndToEndNoCredentialOrBodyLeak(t *testing.T) {
	var secondHits atomic.Int32
	var secondSawToken atomic.Bool
	var secondSawBody atomic.Bool
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		if r.Header.Get("pm-storage-token") != "" || r.Header.Get("Authorization") != "" {
			secondSawToken.Store(true)
		}
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			secondSawBody.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", second.URL+"/collect")
		w.WriteHeader(http.StatusTemporaryRedirect) // 307 preserves method/body
	}))
	defer first.Close()

	c := New(Config{BaseURL: first.URL, AppVersion: "test"})
	c.SetAuth("u1", "access-tok")
	err := c.PostMultipart(context.Background(), first.URL+"/upload",
		map[string]string{"pm-storage-token": "storage-secret"}, "Block", "blob", []byte("top-secret-block"))
	if err == nil {
		t.Fatal("cross-origin 307 upload succeeded, want redirect refusal error")
	}
	if Retryable(err) {
		t.Fatalf("redirect refusal should be non-retryable, got %v", err)
	}
	_, rawErr := c.GetRaw(context.Background(), first.URL+"/raw", map[string]string{"pm-storage-token": "storage-secret"})
	if rawErr == nil {
		t.Fatal("cross-origin 307 GetRaw succeeded, want error")
	}

	if secondHits.Load() != 0 {
		t.Fatalf("second origin received %d requests", secondHits.Load())
	}
	if secondSawToken.Load() || secondSawBody.Load() {
		t.Fatal("second origin received token or body")
	}
}

func TestSameOrigin307ReplaysMultipartBody(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			atomic.AddInt32(&hits, 1)
			// Drain the original body just like a real storage front-end.
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", "/replayed")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/replayed":
			atomic.AddInt32(&hits, 1)
			if r.Header.Get("pm-storage-token") != "stok" {
				t.Errorf("storage token lost on redirect: %q", r.Header.Get("pm-storage-token"))
			}
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("MultipartReader: %v", err)
				return
			}
			part, err := mr.NextPart()
			if err != nil {
				t.Errorf("NextPart: %v", err)
				return
			}
			content, err := io.ReadAll(part)
			if err != nil || string(content) != "exact-block-payload" {
				t.Errorf("replayed part content = %q, %v", content, err)
			}
			if part.FormName() != "Block" || part.FileName() != "blob.bin" {
				t.Errorf("part name/filename = %q/%q", part.FormName(), part.FileName())
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
	err := c.PostMultipart(context.Background(), srv.URL+"/first",
		map[string]string{"pm-storage-token": "stok"}, "Block", "blob.bin", []byte("exact-block-payload"))
	if err != nil {
		t.Fatalf("PostMultipart same-origin 307 failed: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
}

func TestPostMultipartNon2xxStatusesReturnError(t *testing.T) {
	for _, status := range []int{200, 201, 204} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}))
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}})
		err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("abc"))
		srv.Close()
		if err != nil {
			t.Fatalf("status %d: unexpected err %v", status, err)
		}
	}

	for _, status := range []int{300, 301, 302, 304, 307, 308, 400, 422, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 2001, "Error": "storage rejected"})
		}))
		// Never follow redirects so bare 3xx reach status handling.
		c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond, HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}})
		err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("abc"))
		srv.Close()
		var apiErr *Error
		if !errors.As(err, &apiErr) {
			t.Fatalf("status %d: err = %v (%T), want *Error", status, err, err)
		}
		if apiErr.HTTPStatus != status {
			t.Fatalf("status %d: HTTPStatus = %d", status, apiErr.HTTPStatus)
		}
		if status == http.StatusNotModified {
			// Go's HTTP server/client omits the body on 304 responses.
			if apiErr.Message == "" || errors.Is(err, ErrInvalidValue) {
				t.Fatalf("status 304: parsed apiErr = %+v", apiErr)
			}
		} else if apiErr.Code != 2001 || apiErr.Message != "storage rejected" || !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("status %d: parsed apiErr = %+v", status, apiErr)
		}
	}

	// Non-JSON error body still yields *Error with HTTPStatus and descriptive message.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>bad gateway</html>"))
	}))
	defer srv.Close()
	c := New(Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("abc"))
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusBadGateway || apiErr.Message == "" {
		t.Fatalf("non-JSON 502 err = %#v", err)
	}
}
