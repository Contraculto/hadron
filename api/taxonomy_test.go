package api

import (
	"errors"
	"fmt"
	"testing"
)

func TestDriveErrorCodeTaxonomy(t *testing.T) {
	cases := []struct {
		name     string
		err      *Error
		match    error
		notMatch []error
	}{
		{"8002 invalid credentials", &Error{Code: 8002, HTTPStatus: 422}, ErrInvalidCredentials, []error{ErrInvalidValue, ErrNotFound}},
		{"2001 invalid value not invalid credentials", &Error{Code: 2001, HTTPStatus: 422}, ErrInvalidValue, []error{ErrInvalidCredentials}},
		{"2501 not found code", &Error{Code: 2501, HTTPStatus: 422}, ErrNotFound, []error{ErrInvalidValue}},
		{"HTTP 404 bare storage also matches ErrNotFound", &Error{Code: 404, HTTPStatus: 404}, ErrNotFound, nil},
		{"2011 permission denied", &Error{Code: 2011, HTTPStatus: 422}, ErrPermissionDenied, nil},
		{"HTTP 403 permission denied", &Error{Code: 403, HTTPStatus: 403}, ErrPermissionDenied, nil},
		{"200300 too many children", &Error{Code: 200300, HTTPStatus: 422}, ErrTooManyChildren, nil},
		{"200301 nesting too deep", &Error{Code: 200301, HTTPStatus: 422}, ErrNestingTooDeep, nil},
		{"2511 incompatible state", &Error{Code: 2511, HTTPStatus: 422}, ErrIncompatibleState, nil},
		{"9001 human verification", &Error{Code: 9001, HTTPStatus: 422}, ErrHumanVerification, nil},
		{"9002 2fa", &Error{Code: 9002, HTTPStatus: 422}, ErrRequires2FA, nil},
		{"9101 scope", &Error{Code: 9101, HTTPStatus: 403}, ErrInsufficientScope, []error{ErrUnauthorized}},
	}
	quotaCodes := []int{200001, 200002, 200003, 200004, 200100, 200101, 200600, 200601, 200602, 200800}
	for _, code := range quotaCodes {
		cases = append(cases, struct {
			name     string
			err      *Error
			match    error
			notMatch []error
		}{fmt.Sprintf("quota %d", code), &Error{Code: code, HTTPStatus: 422}, ErrQuotaExceeded, []error{ErrInvalidValue, ErrInvalidCredentials}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, tc.match) || !Is(fmt.Errorf("wrap: %w", tc.err), tc.match) {
				t.Fatalf("errors.Is(%+v, %v) = false", tc.err, tc.match)
			}
			for _, no := range tc.notMatch {
				if errors.Is(tc.err, no) {
					t.Fatalf("errors.Is(%+v, %v) = true, want false", tc.err, no)
				}
			}
		})
	}

	// Non-matching neighbor codes and unmapped 2000 (handled by drive.linkMutationError).
	neighbors := []int{2000, 2002, 2010, 2012, 2500, 2502, 2510, 2512, 199999, 200000, 200102, 200299, 200302, 200603}
	for _, code := range neighbors {
		err := &Error{Code: code, HTTPStatus: 422}
		for _, sent := range []error{ErrInvalidValue, ErrNotFound, ErrTooManyChildren, ErrNestingTooDeep, ErrIncompatibleState, ErrInvalidCredentials, ErrQuotaExceeded, ErrPermissionDenied} {
			if errors.Is(err, sent) {
				t.Errorf("neighbor code %d unexpectedly matched %v", code, sent)
			}
		}
	}

	if (&Error{Code: 2001, HTTPStatus: 500}).Is(ErrInvalidValue) == false {
		t.Fatal("code mapping independent of HTTP status")
	}
}
