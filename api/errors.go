package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// Error is a Proton API error: the envelope's Code plus message.
type Error struct {
	Code       int    // Proton error code from the envelope
	Message    string // envelope "Error" field
	HTTPStatus int
	RetryAfter time.Duration   // non-zero when the server asks us to wait (Retry-After header)
	Details    json.RawMessage // the envelope's Details field, when present
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "api error " + strconv.Itoa(e.Code)
}

// MissingScopes returns the scopes the server says are missing from the
// access token, when the error is a 9101 (insufficient scope). Most commonly
// this is "locked": Proton stops granting the locked scope to refreshed
// access tokens, and only a fresh password login restores it.
func (e *Error) MissingScopes() []string {
	if len(e.Details) == 0 {
		return nil
	}
	var d struct {
		MissingScopes []string `json:"MissingScopes"`
	}
	if err := json.Unmarshal(e.Details, &d); err != nil {
		return nil
	}
	return d.MissingScopes
}

// Locked reports whether the error is a 9101 whose missing scopes include
// "locked". Such a session cannot fetch key salts or unlock keys until the
// user signs in with the password again.
func Locked(err error) bool {
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		return false
	}
	for _, s := range apiErr.MissingScopes() {
		if s == "locked" {
			return true
		}
	}
	return false
}

type permanentError struct {
	err error
}

func (e *permanentError) Error() string { return e.err.Error() }

func (e *permanentError) Unwrap() error { return e.err }

// Is maps Proton error codes and HTTP statuses onto the sentinel errors, so
// callers can use errors.Is(err, api.ErrInvalidValue) directly.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrUnauthorized:
		return e.HTTPStatus == http.StatusUnauthorized
	case ErrRateLimited:
		return e.HTTPStatus == http.StatusTooManyRequests
	case ErrServer:
		return e.HTTPStatus >= 500 && e.HTTPStatus < 600
	case ErrNotFound:
		// Code 2501 is a Drive entity that does not exist. HTTP 404 also
		// matches bare storage (BareURL) 404 responses; block download
		// callers should handle storage 404s before errors.Is(err, ErrNotFound).
		return e.Code == 2501 || e.HTTPStatus == http.StatusNotFound
	case ErrPermissionDenied:
		// 2011 is NOT_ENOUGH_PERMISSIONS. Note that 9101 insufficient-scope
		// errors also carry HTTP 403; check ErrInsufficientScope first when
		// distinguishing locked scopes.
		return e.Code == 2011 || e.HTTPStatus == http.StatusForbidden
	}
	if s, ok := codeSentinels[e.Code]; ok {
		return s == target
	}
	return false
}

// Sentinel errors matched by Proton error code or HTTP status.
var (
	ErrUnauthorized       = errors.New("unauthorized")                       // HTTP 401 (session expired/revoked)
	ErrInvalidCredentials = errors.New("invalid credentials")                // code 8002 (wrong login password/credentials)
	ErrInvalidValue       = errors.New("invalid value")                      // code 2001 (Drive INVALID_VALUE)
	ErrNotFound           = errors.New("api: not found")                     // code 2501 or HTTP 404
	ErrPermissionDenied   = errors.New("api: permission denied")             // code 2011 or HTTP 403
	ErrTooManyChildren    = errors.New("api: too many children")             // code 200300
	ErrNestingTooDeep     = errors.New("api: nesting too deep")              // code 200301
	ErrIncompatibleState  = errors.New("api: incompatible state")            // code 2511
	ErrQuotaExceeded      = errors.New("api: quota exceeded")                // quota/capacity codes below
	ErrInsufficientScope  = errors.New("access token lacks required scope")  // 9101
	ErrRequires2FA        = errors.New("two-factor authentication required") // 9002
	ErrHumanVerification  = errors.New("human verification required")        // 9001
	ErrRateLimited        = errors.New("rate limited")                       // HTTP 429
	ErrServer             = errors.New("server error")                       // HTTP 5xx
)

var codeSentinels = map[int]error{
	8002:   ErrInvalidCredentials,
	2001:   ErrInvalidValue,
	9001:   ErrHumanVerification,
	9002:   ErrRequires2FA,
	9101:   ErrInsufficientScope,
	2511:   ErrIncompatibleState,
	200300: ErrTooManyChildren,
	200301: ErrNestingTooDeep,

	// Drive quota and account storage-capacity limits (errorCodes.ts).
	200001: ErrQuotaExceeded, // INSUFFICIENT_QUOTA
	200002: ErrQuotaExceeded, // INSUFFICIENT_SPACE
	200003: ErrQuotaExceeded, // MAX_FILE_SIZE_FOR_FREE_USER
	200004: ErrQuotaExceeded, // MAX_PUBLIC_EDIT_MODE_FOR_FREE_USER
	200100: ErrQuotaExceeded, // INSUFFICIENT_VOLUME_QUOTA
	200101: ErrQuotaExceeded, // INSUFFICIENT_DEVICE_QUOTA
	200600: ErrQuotaExceeded, // INSUFFICIENT_INVITATION_QUOTA
	200601: ErrQuotaExceeded, // INSUFFICIENT_SHARE_QUOTA
	200602: ErrQuotaExceeded, // INSUFFICIENT_SHARE_JOINED_QUOTA
	200800: ErrQuotaExceeded, // INSUFFICIENT_BOOKMARKS_QUOTA
}

// Is reports whether err matches target, including through *Error's code
// mapping. Equivalent to errors.Is; kept for call-site readability.
func Is(err, target error) bool {
	return errors.Is(err, target)
}

// Retryable reports whether err is a transient failure worth retrying:
// network errors, HTTP 408, 429, 499, and HTTP 5xx. Context cancellation,
// deadlines, and local config/marshal/decode errors are never retryable.
// withRetry additionally gates network (transport) errors on method
// idempotency, while status-based errors (where the server answered) follow
// the same method policy across all HTTP methods.
func Retryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var perm *permanentError
	if errors.As(err, &perm) {
		return false
	}
	var apiErr *Error
	if errors.As(err, &apiErr) {
		return apiErr.HTTPStatus == http.StatusTooManyRequests ||
			apiErr.HTTPStatus == http.StatusRequestTimeout ||
			apiErr.HTTPStatus == 499 ||
			apiErr.HTTPStatus >= 500
	}
	return true // other non-API errors are network/transport failures
}
