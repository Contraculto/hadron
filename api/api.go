// Package api is the low-level Proton HTTP client: endpoints, headers,
// envelope decoding, retries. It has no Drive semantics.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultBaseURL        = "https://mail.proton.me/api"
	DefaultMaxConcurrency = 15
	DefaultRequestTimeout = 30 * time.Second
	DefaultStorageTimeout = 10 * time.Minute
	// DefaultMaxRetryAfter is the longest server Retry-After duration slept
	// inline by withRetry (5m). Longer server cooldowns are returned to the
	// caller with Error.RetryAfter populated instead of blocking a worker.
	DefaultMaxRetryAfter = 5 * time.Minute
	maxRawBody           = 256 << 20
	maxStorageErrBody    = 1 << 20
)

// Session refreshes authentication tokens. Implemented by auth.Session.
type Session interface {
	Refresh(context.Context, *Client) error
}

// Config configures a Client.
type Config struct {
	// BaseURL overrides the API base URL. Override is for local test mock
	// servers only; production must leave it empty so traffic goes only to
	// official Proton endpoints (no proxies/gateways per Proton rules).
	// Must use https unless the host is loopback (localhost, 127.0.0.1, ::1).
	BaseURL    string
	AppVersion string // required: x-pm-appversion, external-drive-{name}@{semver}-{channel} on Proton endpoints
	HTTPClient *http.Client
	// Backoff is the base delay between ordinary retries; 0 => 500ms (and
	// 10s base for 429 without Retry-After). Setting it overrides the 10s
	// 429 fallback base for tests. MaxRetries fixed at 3.
	Backoff time.Duration
	// MaxConcurrency limits the number of in-flight requests. Values <= 0
	// use DefaultMaxConcurrency (15). Callers should keep this modest to
	// respect Proton's rate-limiting policy.
	MaxConcurrency int
	// RequestTimeout is the per-attempt timeout for JSON API calls. 0 uses
	// DefaultRequestTimeout (30s); a negative value disables the timeout.
	// Not applied when the caller's ctx already has an earlier deadline.
	RequestTimeout time.Duration
	// StorageTimeout is the per-attempt timeout for GetRaw and PostMultipart.
	// 0 uses DefaultStorageTimeout (10m); a negative value disables the
	// timeout. Not applied when the caller's ctx has an earlier deadline.
	StorageTimeout time.Duration
	// MaxRetryAfter caps a single inline Retry-After sleep on HTTP 429/503.
	// 0 uses DefaultMaxRetryAfter (5m); a negative value opts out of the cap
	// (the caller's ctx must then carry a deadline or cancellation). When the
	// server's Retry-After exceeds the cap, withRetry returns the API error
	// immediately with RetryAfter populated so the caller can schedule a
	// cancellable timer instead of holding worker/pair locks asleep.
	MaxRetryAfter time.Duration
	// OnRequirements, when non-nil, is called once per response carrying
	// x-pm-drive-requirements or x-pm-drive-platform-requirements, with both
	// headers parsed together. Called without client locks held.
	OnRequirements func(Requirements)
}

// Client is a Proton API HTTP client. Safe for concurrent use.
type Client struct {
	baseURL        string
	appVersion     string
	http           *http.Client
	backoff        time.Duration
	requestTimeout time.Duration
	storageTimeout time.Duration
	maxRetryAfter  time.Duration
	onRequirements func(Requirements)
	cfgErr         error
	auth           atomic.Pointer[authCreds]
	session        Session
	sem            chan struct{} // concurrency limiter
	timeOffset     atomic.Int64  // server minus local time, in nanoseconds

	refreshMu      sync.Mutex
	refreshCond    *sync.Cond
	refreshing     bool
	refreshEpoch   uint64
	lastRefreshErr error
}

// authCreds is the credential pair sent on each request. Stored as one
// atomic value so a refresh's SetAuth never tears uid and token apart while
// other requests are being built.
type authCreds struct {
	uid         string
	accessToken string
}

func New(cfg Config) *Client {
	var hc *http.Client
	if cfg.HTTPClient != nil {
		// Shallow-copy the caller's client so CheckRedirect is never mutated
		// on a struct the caller may share or inspect.
		cp := *cfg.HTTPClient
		hc = &cp
	} else {
		// Tuned transport: the default keeps only two idle connections per
		// host, so parallel block uploads (4+ workers) kept closing and
		// re-handshaking TLS instead of reusing connections.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConnsPerHost = 32
		hc = &http.Client{Transport: tr}
	}
	hc.CheckRedirect = makeCheckRedirect(hc.CheckRedirect)

	base := cfg.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrency
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout == 0 {
		reqTimeout = DefaultRequestTimeout
	}
	storageTimeout := cfg.StorageTimeout
	if storageTimeout == 0 {
		storageTimeout = DefaultStorageTimeout
	}
	maxRetryAfter := cfg.MaxRetryAfter
	if maxRetryAfter == 0 {
		maxRetryAfter = DefaultMaxRetryAfter
	}
	c := &Client{
		baseURL:        base,
		appVersion:     cfg.AppVersion,
		http:           hc,
		backoff:        cfg.Backoff,
		requestTimeout: reqTimeout,
		storageTimeout: storageTimeout,
		maxRetryAfter:  maxRetryAfter,
		onRequirements: cfg.OnRequirements,
		sem:            make(chan struct{}, maxConc),
	}
	c.refreshCond = sync.NewCond(&c.refreshMu)
	if err := validateConfig(cfg.AppVersion, base); err != nil {
		c.cfgErr = &permanentError{err: err}
	}
	return c
}

func validateConfig(appVersion, base string) error {
	if appVersion == "" {
		return fmt.Errorf("api: AppVersion is required")
	}
	for _, r := range appVersion {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("api: AppVersion contains a control character")
		}
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return fmt.Errorf("api: invalid BaseURL %q", base)
	}
	if u.Scheme != "https" {
		if u.Scheme != "http" || !isLoopbackHostname(u.Hostname()) {
			return fmt.Errorf("api: BaseURL %q must use https (http allowed only for loopback test servers)", base)
		}
	}
	if isOfficialProtonHostname(u.Hostname()) {
		if err := ValidateAppVersion(appVersion); err != nil {
			return err
		}
	}
	return nil
}

// SetAuth sets the session credentials sent on subsequent requests.
func (c *Client) SetAuth(uid, accessToken string) {
	c.auth.Store(&authCreds{uid: uid, accessToken: accessToken})
}

// SetSession registers a session for automatic token refresh on 401.
func (c *Client) SetSession(s Session) {
	c.session = s
}

// CloseIdleConnections closes any keep-alive connections currently idle.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *Client) Post(ctx context.Context, path string, body, out any) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

// PostWithHeaders is Post with additional HTTP headers sent on every attempt.
// The caller's map is never mutated.
func (c *Client) PostWithHeaders(ctx context.Context, path string, headers map[string]string, body, out any) error {
	return c.doWithHeaders(ctx, http.MethodPost, path, headers, body, out)
}

func (c *Client) Put(ctx context.Context, path string, body, out any) error {
	return c.do(ctx, http.MethodPut, path, body, out)
}

func (c *Client) Delete(ctx context.Context, path string) error {
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// GetRaw fetches a raw (non-envelope) URL — used for block downloads where
// BareURL is absolute and the body is binary. Retried like other requests.
func (c *Client) GetRaw(ctx context.Context, rawURL string, headers map[string]string) ([]byte, error) {
	if c.cfgErr != nil {
		return nil, c.cfgErr
	}
	if err := validateRawURL(rawURL); err != nil {
		return nil, &permanentError{err: err}
	}
	var out []byte
	err := c.withRetry(ctx, http.MethodGet, func() error {
		reqCtx, cancel := withTimeoutUnlessEarlier(ctx, c.storageTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			return &permanentError{err: fmt.Errorf("api: build request: %w", err)}
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("x-pm-appversion", c.appVersion)
		if err := c.acquire(ctx); err != nil {
			cancel()
			return err
		}
		defer c.release()
		resp, err := c.http.Do(req)
		if err != nil {
			cancel()
			return err
		}
		resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
		defer func() { _ = resp.Body.Close() }()
		c.observeResponse(resp.Header)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxStorageErrBody))
			return parseErrorEnvelope(raw, resp.StatusCode, resp.Header, "block fetch: HTTP "+resp.Status)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxRawBody+1))
		if rerr != nil {
			return rerr
		}
		if len(raw) > maxRawBody {
			return &permanentError{err: fmt.Errorf("api: raw response exceeds %d bytes", maxRawBody)}
		}
		out = raw
		return nil
	})
	return out, err
}

// PostMultipart POSTs one binary field as multipart/form-data to a raw URL —
// used for block uploads. Only HTTP 2xx counts as success. The multipart
// framing streams around the caller's data (no second copy of the block),
// and GetBody replays the exact framing on same-origin 307/308 redirects.
func (c *Client) PostMultipart(ctx context.Context, rawURL string, headers map[string]string, field, filename string, data []byte) error {
	if c.cfgErr != nil {
		return c.cfgErr
	}
	if err := validateRawURL(rawURL); err != nil {
		return &permanentError{err: err}
	}
	mw := multipart.NewWriter(io.Discard)
	boundary := mw.Boundary()
	disposition := fmt.Sprintf(`form-data; name="%s"; filename="%s"`,
		quoteMIME(field), quoteMIME(filename))
	head := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: " + disposition + "\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n")
	tail := []byte("\r\n--" + boundary + "--\r\n")
	contentType := "multipart/form-data; boundary=" + boundary
	totalLen := int64(len(head) + len(data) + len(tail))
	newBody := func() io.ReadCloser {
		return io.NopCloser(io.MultiReader(bytes.NewReader(head), bytes.NewReader(data), bytes.NewReader(tail)))
	}

	return c.withRetry(ctx, http.MethodPost, func() error {
		reqCtx, cancel := withTimeoutUnlessEarlier(ctx, c.storageTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, rawURL, newBody())
		if err != nil {
			cancel()
			return &permanentError{err: fmt.Errorf("api: build request: %w", err)}
		}
		req.ContentLength = totalLen
		req.GetBody = func() (io.ReadCloser, error) { return newBody(), nil }
		req.Header.Set("Content-Type", contentType)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("x-pm-appversion", c.appVersion)
		if err := c.acquire(ctx); err != nil {
			cancel()
			return err
		}
		defer c.release()
		resp, err := c.http.Do(req)
		if err != nil {
			cancel()
			return err
		}
		resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
		defer func() { _ = resp.Body.Close() }()
		c.observeResponse(resp.Header)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxStorageErrBody))
			return parseErrorEnvelope(raw, resp.StatusCode, resp.Header, "block upload: HTTP "+resp.Status)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	})
}

// quoteMIME escapes a multipart field name or filename.
func quoteMIME(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s)
}

func (c *Client) acquire(ctx context.Context) error {
	if c.sem == nil {
		return nil
	}
	select {
	case c.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseRetryAfter parses Retry-After delay-seconds or an HTTP-date into a
// duration. Past dates and invalid values return 0; huge second counts
// saturate at the maximum duration instead of overflowing negative.
func parseRetryAfter(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return 0
		}
		if n > math.MaxInt64/int64(time.Second) {
			return time.Duration(math.MaxInt64)
		}
		return time.Duration(n) * time.Second
	} else if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(v, "-") {
		return time.Duration(math.MaxInt64)
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d > 0 {
			return d
		}
	}
	return 0
}

func (c *Client) release() {
	if c.sem == nil {
		return
	}
	select {
	case <-c.sem:
	default:
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	return c.doWithHeaders(ctx, method, path, nil, body, out)
}

type envelopeMeta struct {
	Code    int             `json:"Code"`
	Error   string          `json:"Error"`
	Details json.RawMessage `json:"Details"`
}

func parseErrorEnvelope(raw []byte, status int, header http.Header, fallbackMsg string) *Error {
	var env envelopeMeta
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 {
		_ = json.Unmarshal(trimmed, &env)
	}
	code := env.Code
	if code == 0 {
		code = status
	}
	msg := env.Error
	if msg == "" {
		if fallbackMsg != "" {
			msg = fallbackMsg
		} else {
			msg = http.StatusText(status)
		}
	}
	apiErr := &Error{Code: code, Message: msg, HTTPStatus: status, Details: env.Details}
	if header.Get("Retry-After") != "" {
		apiErr.RetryAfter = parseRetryAfter(header)
	}
	return apiErr
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.cancel)
	return err
}

func withTimeoutUnlessEarlier(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= timeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func (c *Client) doWithHeaders(ctx context.Context, method, path string, headers map[string]string, body, out any) error {
	if c.cfgErr != nil {
		return c.cfgErr
	}
	// path may include a query string; concat preserves it (JoinPath would
	// percent-escape the '?').
	u := strings.TrimRight(c.baseURL, "/") + path

	return c.withRetry(ctx, method, func() error {
		// Rebuild the body reader per attempt.
		var rdr io.Reader
		if body != nil {
			buf, err := json.Marshal(body)
			if err != nil {
				return &permanentError{err: fmt.Errorf("api: marshal request: %w", err)}
			}
			rdr = bytes.NewReader(buf)
		}

		reqCtx, cancel := withTimeoutUnlessEarlier(ctx, c.requestTimeout)
		req, err := http.NewRequestWithContext(reqCtx, method, u, rdr)
		if err != nil {
			cancel()
			return &permanentError{err: fmt.Errorf("api: build request: %w", err)}
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("x-pm-appversion", c.appVersion)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if a := c.auth.Load(); a != nil {
			if a.uid != "" {
				req.Header.Set("x-pm-uid", a.uid)
			}
			if a.accessToken != "" {
				req.Header.Set("Authorization", "Bearer "+a.accessToken)
			}
		}

		if err := c.acquire(ctx); err != nil {
			cancel()
			return err
		}
		defer c.release()
		resp, err := c.http.Do(req)
		if err != nil {
			cancel()
			return fmt.Errorf("api: %s %s: %w", method, path, err)
		}
		resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
		defer func() { _ = resp.Body.Close() }()
		c.observeResponse(resp.Header)

		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return fmt.Errorf("api: read response: %w", err)
		}

		var env envelopeMeta
		trimmed := bytes.TrimSpace(raw)
		var envErr error
		if len(trimmed) > 0 {
			envErr = json.Unmarshal(trimmed, &env)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return parseErrorEnvelope(raw, resp.StatusCode, resp.Header, "")
		}

		if len(trimmed) == 0 {
			if out == nil || resp.StatusCode == http.StatusNoContent {
				return nil
			}
		} else if envErr != nil {
			return &permanentError{err: fmt.Errorf("api: decode envelope (HTTP %d): %w", resp.StatusCode, envErr)}
		} else if env.Code != 1000 && env.Code != 1001 && env.Code != 1002 {
			return &Error{Code: env.Code, Message: env.Error, HTTPStatus: resp.StatusCode, Details: env.Details}
		}

		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				return &permanentError{err: fmt.Errorf("api: decode response: %w", err)}
			}
		}
		return nil
	})
}
