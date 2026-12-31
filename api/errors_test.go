package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestErrorIsSentinel(t *testing.T) {
	err := &Error{Code: 8002, Message: "bad creds", HTTPStatus: 422}
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("errors.Is failed")
	}
	wrapped := fmt.Errorf("login: %w", err)
	if !errors.Is(wrapped, ErrInvalidCredentials) {
		t.Fatal("errors.Is through wrap failed")
	}
	driveErr := &Error{Code: 2001, Message: "Invalid value", HTTPStatus: 422}
	if !errors.Is(driveErr, ErrInvalidValue) || errors.Is(driveErr, ErrInvalidCredentials) {
		t.Fatal("code 2001 must map to ErrInvalidValue and not ErrInvalidCredentials")
	}
}

func TestRetryClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&Error{Code: 429, HTTPStatus: 429, Message: "rate limited"}, true},
		{&Error{Code: 5001, HTTPStatus: 500, Message: "server"}, true},
		{&Error{Code: 408, HTTPStatus: 408}, true},
		{&Error{Code: 499, HTTPStatus: 499}, true},
		{&Error{Code: 407, HTTPStatus: 407}, false},
		{&Error{Code: 2001, HTTPStatus: 422, Message: "bad value"}, false},
		{fmt.Errorf("connection reset"), true}, // network error
	}
	for i, c := range cases {
		if got := Retryable(c.err); got != c.want {
			t.Errorf("case %d: Retryable = %v, want %v", i, got, c.want)
		}
	}
}

// TestInsufficientScopeIsASentinel pins the locked-scope classification: a
// 403/9101 is not a 401, so nothing retries or refreshes it, but callers must
// be able to recognise it and send the user back to the login screen.
func TestInsufficientScopeIsASentinel(t *testing.T) {
	err := &Error{
		Code: 9101, Message: "Access token does not have sufficient scope", HTTPStatus: 403,
		Details: []byte(`{"MissingScopes":["locked"]}`),
	}
	if !errors.Is(err, ErrInsufficientScope) {
		t.Fatal("errors.Is failed")
	}
	if !Locked(err) {
		t.Fatal("Locked = false, want true for a missing locked scope")
	}
	if !Locked(fmt.Errorf("fetch key salts: %w", err)) {
		t.Fatal("Locked = false through wrap")
	}
	if Retryable(err) {
		t.Fatal("a 403 must not be retried")
	}
	other := &Error{Code: 9101, HTTPStatus: 403, Details: []byte(`{"MissingScopes":["drive"]}`)}
	if Locked(other) {
		t.Fatal("Locked = true for a non-locked scope")
	}
	if Locked(errors.New("boom")) {
		t.Fatal("Locked = true for a plain error")
	}
}

// TestVolumeEventsFlagsAcceptBoolAndInt pins Proton's mixed wire format: the
// v2 volume-events response sends More as a JSON boolean while legacy test
// fixtures and older endpoints use 0/1. Decoding either must not fail.
func TestVolumeEventsFlagsAcceptBoolAndInt(t *testing.T) {
	cases := []struct {
		raw        string
		more, refr Flag
	}{
		{`{"EventID":"e1","More":true,"Refresh":false,"Events":[]}`, 1, 0},
		{`{"EventID":"e1","More":false,"Refresh":true,"Events":[]}`, 0, 1},
		{`{"EventID":"e1","More":1,"Refresh":0,"Events":[]}`, 1, 0},
		{`{"EventID":"e1","More":0,"Refresh":2,"Events":[]}`, 0, 2},
	}
	for _, c := range cases {
		var resp VolumeEventsResponse
		if err := json.Unmarshal([]byte(c.raw), &resp); err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		if resp.More != c.more || resp.Refresh != c.refr {
			t.Fatalf("%s: More=%d Refresh=%d, want %d/%d", c.raw, resp.More, resp.Refresh, c.more, c.refr)
		}
	}
}
