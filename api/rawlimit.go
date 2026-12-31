package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// GetRawLimit is GetRaw with an explicit cap on the response body size. It
// reads at most maxBytes+1 bytes and fails with a non-retryable error when the
// body exceeds maxBytes. maxBytes <= 0 falls back to the default maxRawBody cap.
// Auth/storage headers, StorageTimeout, envelope error parsing and retry
// behavior match GetRaw.
func (c *Client) GetRawLimit(ctx context.Context, rawURL string, headers map[string]string, maxBytes int64) ([]byte, error) {
	if c.cfgErr != nil {
		return nil, c.cfgErr
	}
	if err := validateRawURL(rawURL); err != nil {
		return nil, &permanentError{err: err}
	}
	if maxBytes <= 0 || maxBytes > maxRawBody {
		maxBytes = maxRawBody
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
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if rerr != nil {
			return rerr
		}
		if int64(len(raw)) > maxBytes {
			return &permanentError{err: fmt.Errorf("api: raw response exceeds %d bytes", maxBytes)}
		}
		out = raw
		return nil
	})
	return out, err
}
