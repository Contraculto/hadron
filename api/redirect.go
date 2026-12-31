package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const maxRedirects = 10

var sensitiveHeaders = []string{
	"Authorization",
	"x-pm-uid",
	"pm-storage-token",
	"x-pm-human-verification-token",
	"x-pm-human-verification-token-type",
}

func isLoopbackHostname(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// validateRawURL restricts absolute storage URLs to https, except loopback
// hosts where plain http is allowed for local test servers.
func validateRawURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("api: invalid raw URL %q", rawURL)
	}
	if u.User != nil {
		return fmt.Errorf("api: raw URL must not contain userinfo")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHostname(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("api: raw URL %q must use https (http is only allowed for loopback test servers)", rawURL)
}

func isOfficialProtonHostname(host string) bool {
	h := strings.ToLower(host)
	if h == "proton.me" || h == "protonmail.ch" {
		return true
	}
	return strings.HasSuffix(h, ".proton.me") || strings.HasSuffix(h, ".protonmail.ch")
}

func canonicalOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + host + ":" + port
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return canonicalOrigin(a) == canonicalOrigin(b)
}

func requestHasStorageOrAuthToken(req *http.Request, via []*http.Request) bool {
	if req.Header.Get("Authorization") != "" || req.Header.Get("pm-storage-token") != "" {
		return true
	}
	for _, prev := range via {
		if prev.Header.Get("Authorization") != "" || prev.Header.Get("pm-storage-token") != "" {
			return true
		}
	}
	return false
}

// makeCheckRedirect builds a CheckRedirect policy that never follows HTTPS
// downgrades and never forwards API/storage credentials across origins. A
// non-nil caller hook runs after these checks and its error (including
// http.ErrUseLastResponse) is propagated.
func makeCheckRedirect(user func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 {
			prev := via[len(via)-1].URL
			if prev != nil && req.URL != nil {
				if prev.Scheme == "https" && req.URL.Scheme == "http" {
					return &permanentError{err: fmt.Errorf("api: refusing redirect from HTTPS to insecure HTTP (%s)", req.URL.Redacted())}
				}
				crossOrigin := !sameOrigin(prev, req.URL)
				if crossOrigin && requestHasStorageOrAuthToken(req, via) {
					return &permanentError{err: fmt.Errorf("api: refusing cross-origin redirect with credentials to %s", req.URL.Redacted())}
				}
				if crossOrigin {
					for _, h := range sensitiveHeaders {
						req.Header.Del(h)
					}
				}
			}
		}
		if len(via) >= maxRedirects {
			return &permanentError{err: fmt.Errorf("api: stopped after %d redirects", maxRedirects)}
		}
		if user != nil {
			return user(req, via)
		}
		return nil
	}
}
