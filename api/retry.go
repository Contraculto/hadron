package api

import (
	"context"
	"errors"
	"math/rand"
	"net/http"
	"time"
)

const (
	maxRetries            = 3
	maxRetrySleep         = 60 * time.Second
	defaultRateLimitSleep = 10 * time.Second
	maxRateLimitSleep     = 2 * time.Minute
)

// withRetry runs fn, retrying Retryable errors with exponential backoff
// (base * 2^attempt, plus up to 50% jitter), at most maxRetries times.
//
// Retryable API errors (408, 429, 499, 5xx) are retried for any method: an
// answer from the server means the server rejected the request before normal
// processing (a proxy 502/504 arriving after processing is the rare
// exception; block upload POSTs are idempotent by content/index). An error
// with no HTTP response leaves the request's fate unknown, so it is retried
// only for idempotent methods — replaying a POST could duplicate the
// operation server-side.
//
// On HTTP 429 (and 503) a server Retry-After (integer seconds or HTTP-date)
// up to MaxRetryAfter (default 5m) is slept in full without the 60s backoff
// cap, interruptibly by ctx. A longer Retry-After is returned immediately in
// the *Error with RetryAfter populated so callers can schedule a timer rather
// than blocking a worker lock. A 429 without Retry-After uses the
// test-configured backoff when set, else 10s * 2^attempt plus jitter capped
// at 2 minutes. If retries are exhausted the *Error is returned with
// RetryAfter populated.
//
// If a request returns HTTP 401 and the client has a registered Session,
// withRetry attempts to refresh the access token once and retries the
// request immediately. Concurrent 401s are coalesced into a single refresh.
func (c *Client) withRetry(ctx context.Context, method string, fn func() error) error {
	base := 500 * time.Millisecond
	// Config.Backoff overrides when set (tests use tiny delays).
	if c.backoff > 0 {
		base = c.backoff
	}
	var err error
	refreshed := false
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err = fn(); err == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		var apiErr *Error
		if errors.As(err, &apiErr) && apiErr.HTTPStatus == httpStatusUnauthorized && c.session != nil && !refreshed && !skipsRefresh(ctx) {
			if rerr := c.refreshSession(ctx); rerr == nil {
				refreshed = true
				continue
			}
			// Refresh failed; return the original 401 rather than a confusing
			// refresh error, so callers can detect expiry/revocation via
			// api.Is(err, api.ErrUnauthorized).
			return err
		}

		if apiErr == nil && !idempotent(method) {
			return err
		}

		if !Retryable(err) || attempt == maxRetries {
			return err
		}
		if apiErr != nil && c.maxRetryAfter > 0 && apiErr.RetryAfter > c.maxRetryAfter {
			return err
		}

		var delay time.Duration
		switch {
		case apiErr != nil && (apiErr.HTTPStatus == http.StatusTooManyRequests || apiErr.HTTPStatus == http.StatusServiceUnavailable) && apiErr.RetryAfter > 0:
			// Honor full server Retry-After duration, not capped at 60s.
			delay = apiErr.RetryAfter
		case apiErr != nil && apiErr.HTTPStatus == http.StatusTooManyRequests:
			rateBase := base
			if c.backoff <= 0 {
				rateBase = defaultRateLimitSleep
			}
			delay = backoffDelay(rateBase, attempt)
			if delay > maxRateLimitSleep {
				delay = maxRateLimitSleep
			}
		default:
			delay = backoffDelay(base, attempt)
			if delay > maxRetrySleep {
				delay = maxRetrySleep
			}
		}
		if err := sleepContext(ctx, delay); err != nil {
			return err
		}
	}
	return err
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func backoffDelay(base time.Duration, attempt int) time.Duration {
	d := base << attempt
	return d + time.Duration(rand.Int63n(int64(d)/2+1))
}

// idempotent reports whether replaying a request is safe when the previous
// attempt's outcome is unknown (no response was received).
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

const httpStatusUnauthorized = 401

// ctxKey is the private type for api context values.
type ctxKey int

const skipRefreshKey ctxKey = iota

// WithoutRefresh marks ctx so that a 401 does not trigger an automatic token
// refresh. Callers refreshing the session themselves must use it: the refresh
// endpoint answering 401 would otherwise start a refresh that waits on the one
// already in flight, deadlocking the client forever.
func WithoutRefresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipRefreshKey, true)
}

func skipsRefresh(ctx context.Context) bool {
	v, _ := ctx.Value(skipRefreshKey).(bool)
	return v
}

// refreshSession refreshes the session. Only one goroutine refreshes at a
// time per Client; others wait and share the result. auth.Session adds its
// own lock so clients sharing one session also serialize token rotations.
func (c *Client) refreshSession(ctx context.Context) error {
	c.refreshMu.Lock()
	startEpoch := c.refreshEpoch
	for c.refreshing {
		if ctx.Err() != nil {
			c.refreshMu.Unlock()
			return ctx.Err()
		}
		c.refreshCond.Wait()
	}
	if c.refreshEpoch != startEpoch {
		// Another goroutine refreshed while we waited; use its result.
		c.refreshMu.Unlock()
		return c.lastRefreshErr
	}
	c.refreshing = true
	c.refreshMu.Unlock()

	err := c.session.Refresh(ctx, c)

	c.refreshMu.Lock()
	c.refreshing = false
	c.refreshEpoch++
	c.lastRefreshErr = err
	c.refreshCond.Broadcast()
	c.refreshMu.Unlock()
	return err
}
