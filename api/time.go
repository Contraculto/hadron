package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Now returns the current server-adjusted time (time.Now plus the latest
// offset learned from x-pm-date / Date response headers).
func (c *Client) Now() time.Time {
	return time.Now().Add(c.ServerTimeOffset())
}

// ServerTimeOffset returns the offset between server time and local time.
func (c *Client) ServerTimeOffset() time.Duration {
	return time.Duration(c.timeOffset.Load())
}

func (c *Client) observeResponse(h http.Header) {
	if t, ok := parseServerDate(h.Get("x-pm-date")); ok {
		c.timeOffset.Store(int64(time.Until(t)))
	} else if t, ok := parseServerDate(h.Get("Date")); ok {
		c.timeOffset.Store(int64(time.Until(t)))
	}
	if c.onRequirements != nil {
		if r, ok := parseRequirements(h); ok {
			c.onRequirements(r)
		}
	}
}

func parseServerDate(v string) (time.Time, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return time.Time{}, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		// Unix seconds (very large values are tolerated as milliseconds).
		if n > 1e12 || n < -1e12 {
			return time.UnixMilli(n), true
		}
		return time.Unix(n, 0), true
	}
	if t, err := http.ParseTime(s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}
