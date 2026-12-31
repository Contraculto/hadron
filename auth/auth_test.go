package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

// Real SRP fixtures from go-srp's own test suite. srp.NewAuth verifies the
// modulus' PGP signature against a pinned Proton pubkey and checks the
// modulus bit length, so fake canned values cannot pass.
const (
	testModulusClearSign = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----`
	testServerEphemeral = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA=="
	testSalt            = "yKlc5/CvObfoiw=="
)

// newTestServer routes the auth endpoints to canned handlers.
func newTestServer(t *testing.T, infoHandler, authHandler, twoFAHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	if twoFAHandler == nil {
		twoFAHandler = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/v4/info", infoHandler)
	mux.HandleFunc("/auth/v4", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			authHandler(w, r)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/auth/v4/2fa", twoFAHandler)
	return httptest.NewServer(mux)
}

func TestLoginSendsSRPProofs(t *testing.T) {
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["Username"] != "rod" {
				t.Errorf("info username = %v", req["Username"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4,
				"Modulus":         testModulusClearSign,
				"ServerEphemeral": testServerEphemeral,
				"Salt":            testSalt,
				"SRPSession":      "sess1",
				"2FA":             map[string]any{"Enabled": 0},
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["SRPSession"] != "sess1" {
				t.Errorf("auth session = %v", req["SRPSession"])
			}
			// ClientProof must be valid base64 and non-trivial length.
			proof, err := base64.StdEncoding.DecodeString(req["ClientProof"].(string))
			if err != nil || len(proof) == 0 {
				t.Errorf("bad ClientProof: %v", err)
			}
			// Deliberately wrong server proof: login must fail verifying it.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1", "AccessToken": "a1", "RefreshToken": "r1",
				"ServerProof": base64.StdEncoding.EncodeToString([]byte("wrong-proof")),
				"Scope":       "full", "PasswordMode": 1,
			})
		},
		nil,
	)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	_, err := Login(context.Background(), c, Credentials{Username: "rod", Password: "pw"})
	if err == nil {
		t.Fatal("expected server-proof verification failure")
	}
	if !strings.Contains(err.Error(), "proof") {
		t.Fatalf("err = %v", err)
	}
}

func TestLogin2FARequiredWithoutCode(t *testing.T) {
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral,
				"Salt":            testSalt,
				"SRPSession":      "sess1",
				"2FA":             map[string]any{"Enabled": 1},
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			// Server signals 2FA needed via error code 9002.
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 9002, "Error": "Two-factor authentication required"})
		},
		nil,
	)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	_, err := Login(context.Background(), c, Credentials{Username: "rod", Password: "pw"})
	if !api.Is(err, api.ErrRequires2FA) {
		t.Fatalf("err = %v, want ErrRequires2FA", err)
	}
}

func TestLoginWith2FACode(t *testing.T) {
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral,
				"Salt":            testSalt,
				"SRPSession":      "sess1",
				"2FA":             map[string]any{"Enabled": 1},
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["TwoFactorCode"] != "123456" {
				t.Errorf("auth TwoFactorCode = %v, want 123456", req["TwoFactorCode"])
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 9002, "Error": "2FA required"})
				return
			}
			// 2FA code was inlined into the auth request; complete login.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1", "AccessToken": "a1", "RefreshToken": "r1",
				"ServerProof": base64.StdEncoding.EncodeToString([]byte("ignored-when-skipped")),
				"Scope":       "full", "PasswordMode": 1,
			})
		},
		nil,
	)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	s, err := Login(context.Background(), c, Credentials{
		Username: "rod", Password: "pw",
		TOTP: func() (string, error) { return "123456", nil },
		// Tests can't produce valid SRP proofs against canned servers; skip
		// proof verification here and rely on TestLoginSendsSRPProofs +
		// integration test for proof semantics.
		skipServerProofVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.UID != "u1" || s.AccessToken != "a1" || s.RefreshToken != "r1" {
		t.Fatalf("session = %+v", s)
	}
}

// TestLogin2FAFallbackEndpoint covers the case where the info response does
// not advertise 2FA but the auth response does: the code must be POSTed to
// the dedicated /auth/v4/2fa endpoint.
func TestLogin2FAFallbackEndpoint(t *testing.T) {
	var gotCode string
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral,
				"Salt":            testSalt,
				"SRPSession":      "sess1",
				"2FA":             map[string]any{"Enabled": 0},
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1", "AccessToken": "a1", "RefreshToken": "r1",
				"ServerProof": base64.StdEncoding.EncodeToString([]byte("ignored-when-skipped")),
				"Scope":       "full", "PasswordMode": 1,
				"2FA": map[string]any{"Enabled": 1},
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer a1" {
				t.Errorf("/auth/v4/2fa Authorization = %q, want Bearer a1", got)
			}
			if got := r.Header.Get("x-pm-uid"); got != "u1" {
				t.Errorf("/auth/v4/2fa x-pm-uid = %q, want u1", got)
			}
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotCode, _ = req["TwoFactorCode"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Scope": "full", "AccessToken": "a2", "RefreshToken": "r2", "PasswordMode": 2,
			})
		},
	)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	s, err := Login(context.Background(), c, Credentials{
		Username: "rod", Password: "pw",
		TOTP:                  func() (string, error) { return "123456", nil },
		skipServerProofVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotCode != "123456" {
		t.Fatalf("/auth/v4/2fa TwoFactorCode = %q, want 123456", gotCode)
	}
	if s.Scope != "full" || s.AccessToken != "a2" || s.RefreshToken != "r2" || s.PasswordMode != 2 {
		t.Fatalf("updated session = %+v", s)
	}
}

func TestSessionJSONRoundTrip(t *testing.T) {
	s := &Session{
		UID:          "uid123",
		AccessToken:  "access",
		RefreshToken: "refresh",
		Scope:        "full",
		PasswordMode: 1,
	}
	data, err := s.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := SessionFromJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.UID != s.UID || got.AccessToken != s.AccessToken || got.RefreshToken != s.RefreshToken || got.Scope != s.Scope || got.PasswordMode != s.PasswordMode {
		t.Fatalf("got = %+v, want = %+v", got, s)
	}
}

func TestSessionFromJSONRejectsEmptyTokens(t *testing.T) {
	_, err := SessionFromJSON([]byte(`{"uid":"u","access_token":"","refresh_token":"r","scope":"full"}`))
	if err == nil {
		t.Fatal("expected error for empty access token")
	}
}

func TestRefresh(t *testing.T) {
	tests := []struct {
		name        string
		handler     http.HandlerFunc
		wantErr     bool
		wantAccess  string
		wantRefresh string
	}{
		{
			name: "success updates tokens",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code": 1000, "AccessToken": "a2", "RefreshToken": "r2",
				})
			},
			wantAccess:  "a2",
			wantRefresh: "r2",
		},
		{
			name: "error envelope leaves session unchanged",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 8002, "Error": "Invalid refresh token"})
			},
			wantErr:     true,
			wantAccess:  "a1",
			wantRefresh: "r1",
		},
		{
			name: "empty tokens in success response",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
			},
			wantErr:     true,
			wantAccess:  "a1",
			wantRefresh: "r1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/auth/v4/refresh", tt.handler)
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
			s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1", Scope: "full", PasswordMode: 1}
			err := s.Refresh(context.Background(), c)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if s.AccessToken != tt.wantAccess || s.RefreshToken != tt.wantRefresh {
				t.Fatalf("session tokens = (%q, %q), want (%q, %q)",
					s.AccessToken, s.RefreshToken, tt.wantAccess, tt.wantRefresh)
			}
			if s.Scope != "full" || s.PasswordMode != 1 || s.UID != "u1" {
				t.Fatalf("omitted scope/passwordMode/UID changed: %+v", s)
			}
		})
	}
}

func TestRefreshUpdatesScopePasswordModeAndUID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v4/refresh" {
			if got := r.Header.Get("Authorization"); got != "Bearer a2" {
				t.Errorf("post-refresh Authorization = %q, want Bearer a2", got)
			}
			if got := r.Header.Get("x-pm-uid"); got != "u2" {
				t.Errorf("post-refresh x-pm-uid = %q, want u2", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000, "AccessToken": "a2", "RefreshToken": "r2",
			"Scope": "full drive", "PasswordMode": 2, "UID": "u2",
		})
	}))
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1", Scope: "full", PasswordMode: 1}
	if err := s.Refresh(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if s.Scope != "full drive" || s.PasswordMode != 2 || s.UID != "u2" {
		t.Fatalf("refreshed session = %+v", s)
	}
	if err := c.Get(context.Background(), "/core/v4/users", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshRejectsMissingCredentialsBeforePost(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})

	if err := (&Session{RefreshToken: "r1"}).Refresh(context.Background(), c); err == nil {
		t.Fatal("expected error for empty UID")
	}
	if err := (&Session{UID: "u1"}).Refresh(context.Background(), c); err == nil {
		t.Fatal("expected error for empty RefreshToken")
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Fatalf("server received %d requests, want 0", calls)
	}
}

type countingRefreshSession struct {
	calls int32
}

func (s *countingRefreshSession) Refresh(context.Context, *api.Client) error {
	atomic.AddInt32(&s.calls, 1)
	return errors.New("refresh should not be called")
}

func TestLogin2FAFallbackEndpointFailureDoesNotRefresh(t *testing.T) {
	var refreshHTTPCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/v4/info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral, "Salt": testSalt, "SRPSession": "sess1",
			})
		case "/auth/v4":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "u1", "AccessToken": "partial-at", "RefreshToken": "partial-rt",
				"ServerProof": base64.StdEncoding.EncodeToString([]byte("ignored")),
				"Scope":       "full", "PasswordMode": 1, "2FA": map[string]any{"Enabled": 1},
			})
		case "/auth/v4/2fa":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 9002, "Error": "Two-factor authentication required"})
		case "/auth/v4/refresh":
			atomic.AddInt32(&refreshHTTPCalls, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	fake := &countingRefreshSession{}
	c.SetSession(fake)
	_, err := Login(context.Background(), c, Credentials{
		Username: "rod", Password: "pw",
		TOTP:                  func() (string, error) { return "000000", nil },
		skipServerProofVerify: true,
	})
	if !api.Is(err, api.ErrRequires2FA) {
		t.Fatalf("err = %v, want wrapped api.ErrRequires2FA", err)
	}
	if atomic.LoadInt32(&refreshHTTPCalls) != 0 || atomic.LoadInt32(&fake.calls) != 0 {
		t.Fatalf("refresh triggered: http=%d session=%d", refreshHTTPCalls, fake.calls)
	}
}

func TestLogin2FAFallbackBranches(t *testing.T) {
	newFallbackServer := func(t *testing.T, twoFA http.HandlerFunc) *httptest.Server {
		t.Helper()
		return newTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
					"ServerEphemeral": testServerEphemeral, "Salt": testSalt, "SRPSession": "sess1",
				})
			},
			func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Code": 1000, "UID": "u1", "AccessToken": "a1", "RefreshToken": "r1",
					"ServerProof": base64.StdEncoding.EncodeToString([]byte("ignored")),
					"Scope":       "full", "PasswordMode": 1, "2FA": map[string]any{"Enabled": 1},
				})
			}, twoFA)
	}

	t.Run("nil TOTP returns ErrRequires2FA without calling endpoint", func(t *testing.T) {
		var twoFACalls int32
		srv := newFallbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&twoFACalls, 1)
		})
		defer srv.Close()
		c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
		_, err := Login(context.Background(), c, Credentials{
			Username: "rod", Password: "pw", skipServerProofVerify: true,
		})
		if !api.Is(err, api.ErrRequires2FA) {
			t.Fatalf("err = %v, want ErrRequires2FA", err)
		}
		if atomic.LoadInt32(&twoFACalls) != 0 {
			t.Fatalf("/2fa called %d times", twoFACalls)
		}
	})

	t.Run("TOTP error aborts before endpoint", func(t *testing.T) {
		var twoFACalls int32
		srv := newFallbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&twoFACalls, 1)
		})
		defer srv.Close()
		c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
		_, err := Login(context.Background(), c, Credentials{
			Username: "rod", Password: "pw",
			TOTP:                  func() (string, error) { return "", errors.New("prompt failed") },
			skipServerProofVerify: true,
		})
		if err == nil || !strings.Contains(err.Error(), "totp:") {
			t.Fatalf("err = %v, want totp error", err)
		}
		if atomic.LoadInt32(&twoFACalls) != 0 {
			t.Fatalf("/2fa called %d times", twoFACalls)
		}
	})

	t.Run("empty fields in 2fa response keep original tokens", func(t *testing.T) {
		srv := newFallbackServer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		})
		defer srv.Close()
		c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
		s, err := Login(context.Background(), c, Credentials{
			Username: "rod", Password: "pw",
			TOTP:                  func() (string, error) { return "123456", nil },
			skipServerProofVerify: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if s.AccessToken != "a1" || s.RefreshToken != "r1" || s.Scope != "full" || s.PasswordMode != 1 {
			t.Fatalf("session = %+v", s)
		}
	})
}

func TestLoginHumanVerificationSurfacesSentinel(t *testing.T) {
	srv := newTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
				"ServerEphemeral": testServerEphemeral, "Salt": testSalt, "SRPSession": "sess",
			})
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 9001, "Error": "Human verification required",
				"Details": map[string]any{"HumanVerificationMethods": []string{"captcha"}},
			})
		}, nil)
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	_, err := Login(context.Background(), c, Credentials{
		Username:              "user@test.local",
		Password:              "pw",
		skipServerProofVerify: true,
	})
	if !api.Is(err, api.ErrHumanVerification) {
		t.Fatalf("err = %v, want api.ErrHumanVerification", err)
	}
	if !strings.Contains(err.Error(), "HumanVerificationToken") {
		t.Fatalf("err = %v, want a hint about the token credential", err)
	}
}

func TestLoginSendsHumanVerificationToken(t *testing.T) {
	for _, tt := range []struct {
		name     string
		hvType   string
		wantType string
	}{
		{"default captcha type", "", "captcha"},
		{"custom email type", "email", "email"},
		{"custom sms type", "sms", "sms"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var infoBody, authBody map[string]any
			var infoTok, infoType, authTok, authType string
			srv := newTestServer(t,
				func(w http.ResponseWriter, r *http.Request) {
					_ = json.NewDecoder(r.Body).Decode(&infoBody)
					infoTok = r.Header.Get("x-pm-human-verification-token")
					infoType = r.Header.Get("x-pm-human-verification-token-type")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
						"ServerEphemeral": testServerEphemeral, "Salt": testSalt, "SRPSession": "sess",
					})
				},
				func(w http.ResponseWriter, r *http.Request) {
					_ = json.NewDecoder(r.Body).Decode(&authBody)
					authTok = r.Header.Get("x-pm-human-verification-token")
					authType = r.Header.Get("x-pm-human-verification-token-type")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Code": 1000, "UID": "u1", "AccessToken": "at", "RefreshToken": "rt",
						"Scope": "full", "PasswordMode": 1, "ServerProof": "AAAA",
					})
				}, nil)
			defer srv.Close()

			c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
			if _, err := Login(context.Background(), c, Credentials{
				Username:               "user@test.local",
				Password:               "pw",
				HumanVerificationToken: "hv-token",
				HumanVerificationType:  tt.hvType,
				skipServerProofVerify:  true,
			}); err != nil {
				t.Fatalf("Login: %v", err)
			}
			if infoTok != "hv-token" || infoType != tt.wantType {
				t.Errorf("/auth/v4/info HV headers = (%q, %q), want (hv-token, %s)", infoTok, infoType, tt.wantType)
			}
			if authTok != "hv-token" || authType != tt.wantType {
				t.Errorf("/auth/v4 HV headers = (%q, %q), want (hv-token, %s)", authTok, authType, tt.wantType)
			}
			if _, ok := authBody["HumanVerificationToken"]; ok {
				t.Errorf("/auth/v4 body still contains HumanVerificationToken: %v", authBody)
			}
			if _, ok := infoBody["HumanVerificationToken"]; ok {
				t.Errorf("/auth/v4/info body still contains HumanVerificationToken: %v", infoBody)
			}
		})
	}
}

// TestRefreshTransportErrorNotRetried pins the refresh-token rotation rule:
// when the response is lost the server may already have rotated the token, so
// the stale token must not be presented again — rotation-reuse detection
// would revoke the session and force a re-login.
func TestRefreshTransportErrorNotRetried(t *testing.T) {
	var calls int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("connection reset")
	})
	c := api.New(api.Config{
		BaseURL: "http://127.0.0.1", AppVersion: "test", Backoff: time.Millisecond,
		HTTPClient: &http.Client{Transport: rt},
	})
	s := &Session{UID: "u1", AccessToken: "a1", RefreshToken: "r1"}
	if err := s.Refresh(context.Background(), c); err == nil {
		t.Fatal("expected error")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("refresh attempts = %d, want 1 (stale token must not be re-sent)", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRefresh401DoesNotDeadlock pins the deadlock where a rejected refresh
// token made the refresh call itself hit 401, which tried to start another
// refresh and waited on the one already in flight — forever.
func TestRefresh401DoesNotDeadlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 10013, "Error": "Invalid refresh token"})
	}))
	defer srv.Close()

	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test", Backoff: time.Millisecond})
	s := &Session{UID: "u1", AccessToken: "at", RefreshToken: "rt", PasswordMode: 1}
	c.SetAuth(s.UID, s.AccessToken)
	c.SetSession(s)

	done := make(chan error, 1)
	go func() { done <- c.Get(context.Background(), "/core/v4/users", nil) }()
	select {
	case err := <-done:
		if !api.Is(err, api.ErrUnauthorized) {
			t.Fatalf("err = %v, want api.ErrUnauthorized", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request deadlocked: a 401 on the refresh endpoint must not re-enter refresh")
	}
}
