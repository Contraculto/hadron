// Package auth implements Proton SRP-6a login, 2FA, and session refresh.
package auth

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/Contraculto/hadron/api"
	"github.com/ProtonMail/go-srp"
)

// Disclosure is the text callers must show when prompting for account
// credentials, per Proton's third-party requirements.
const Disclosure = "This is a third-party application not officially supported by Proton."

// Credentials for SRP login.
type Credentials struct {
	Username string
	Password string
	// TOTP, if non-nil, is called when the account requires a 2FA code.
	TOTP func() (string, error)
	// HumanVerificationToken is the token Proton's human-verification flow
	// issues (normally through a first-party web app). Empty means the caller
	// has none: a flagged account then fails with api.ErrHumanVerification
	// instead of locking the session.
	HumanVerificationToken string
	// HumanVerificationType is the human-verification method type (for
	// example "captcha", "email", or "sms"). Empty defaults to "captcha".
	HumanVerificationType string
	// skipServerProofVerify disables verification of the server's SRP proof.
	// Only for tests against canned mock servers. Never set in production.
	skipServerProofVerify bool
}

// Session is an authenticated Proton session. Token rotation is serialized
// per Session pointer; use Tokens, Snapshot or MarshalJSON to read token
// triples consistently while refreshes may be running.
type Session struct {
	UID          string
	AccessToken  string
	RefreshToken string
	Scope        string
	PasswordMode int // 1 = one-password, 2 = two-password (mailbox password differs)
	mu           *sync.Mutex
}

var sessionMuInit sync.Mutex

// mutex returns the session's shared mutex, lazily allocating it once under
// a package lock so concurrent first use is race-free and value copies never
// copy a live sync.Mutex value.
func (s *Session) mutex() *sync.Mutex {
	sessionMuInit.Lock()
	defer sessionMuInit.Unlock()
	if s.mu == nil {
		s.mu = &sync.Mutex{}
	}
	return s.mu
}

// Tokens returns the current (uid, accessToken, refreshToken) triple read
// atomically with respect to Refresh.
func (s *Session) Tokens() (uid, accessToken, refreshToken string) {
	mu := s.mutex()
	mu.Lock()
	defer mu.Unlock()
	return s.UID, s.AccessToken, s.RefreshToken
}

// Snapshot returns a detached copy of the session with a consistent token
// triple and its own uninitialized lock pointer.
func (s *Session) Snapshot() *Session {
	mu := s.mutex()
	mu.Lock()
	defer mu.Unlock()
	return &Session{
		UID:          s.UID,
		AccessToken:  s.AccessToken,
		RefreshToken: s.RefreshToken,
		Scope:        s.Scope,
		PasswordMode: s.PasswordMode,
	}
}

// MarshalJSON returns a JSON representation of the session suitable for
// persistent storage. Callers must store the result securely (keychain,
// encrypted file, etc.).
func (s *Session) MarshalJSON() ([]byte, error) {
	mu := s.mutex()
	mu.Lock()
	defer mu.Unlock()
	if s.UID == "" || s.AccessToken == "" || s.RefreshToken == "" {
		return nil, fmt.Errorf("session: cannot marshal incomplete session")
	}
	return json.Marshal(sessionJSON{
		UID:          s.UID,
		AccessToken:  s.AccessToken,
		RefreshToken: s.RefreshToken,
		Scope:        s.Scope,
		PasswordMode: s.PasswordMode,
	})
}

// SessionFromJSON restores a Session from JSON produced by MarshalJSON.
func SessionFromJSON(data []byte) (*Session, error) {
	var raw sessionJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("session: unmarshal: %w", err)
	}
	if raw.UID == "" || raw.AccessToken == "" || raw.RefreshToken == "" {
		return nil, fmt.Errorf("session: incomplete tokens")
	}
	return &Session{
		UID:          raw.UID,
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
		Scope:        raw.Scope,
		PasswordMode: raw.PasswordMode,
	}, nil
}

type sessionJSON struct {
	UID          string `json:"uid"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	PasswordMode int    `json:"password_mode"`
}

type authInfo struct {
	Version         int
	Modulus         string
	ServerEphemeral string
	Salt            string
	SRPSession      string
	TwoFA           struct {
		Enabled int
	} `json:"2FA"`
}

type authResponse struct {
	UID          string
	AccessToken  string
	RefreshToken string
	ServerProof  string
	Scope        string
	PasswordMode int
	TwoFA        struct {
		Enabled int
	} `json:"2FA"`
}

// Login performs the full SRP-6a login against the Proton API and returns a
// Session. On success it also calls c.SetAuth so the client is ready to use.
func Login(ctx context.Context, c *api.Client, cred Credentials) (*Session, error) {
	// Human verification travels in Proton headers, not the JSON body.
	var hvHeaders map[string]string
	if cred.HumanVerificationToken != "" {
		hvType := cred.HumanVerificationType
		if hvType == "" {
			hvType = "captcha"
		}
		hvHeaders = map[string]string{
			"x-pm-human-verification-token":      cred.HumanVerificationToken,
			"x-pm-human-verification-token-type": hvType,
		}
	}

	var info authInfo
	if err := c.PostWithHeaders(ctx, "/auth/v4/info", hvHeaders, map[string]string{"Username": cred.Username}, &info); err != nil {
		return nil, fmt.Errorf("auth info: %w", err)
	}

	srpAuth, err := srp.NewAuth(info.Version, cred.Username, []byte(cred.Password), info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return nil, fmt.Errorf("srp init: %w", err)
	}
	proofs, err := srpAuth.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("srp proofs: %w", err)
	}

	authReq := map[string]string{
		"Username":        cred.Username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	}
	// If the account advertises TOTP and we have a provider, inline the code.
	if info.TwoFA.Enabled&1 != 0 && cred.TOTP != nil {
		code, err := cred.TOTP()
		if err != nil {
			return nil, fmt.Errorf("totp: %w", err)
		}
		authReq["TwoFactorCode"] = code
	}

	var auth authResponse
	if err := c.PostWithHeaders(ctx, "/auth/v4", hvHeaders, authReq, &auth); err != nil {
		// 8002 is incorrect login credentials. 9001 => Proton flagged the
		// login for human verification; 9002 => 2FA required but no code
		// provided. All surface as sentinels.
		if api.Is(err, api.ErrInvalidCredentials) {
			return nil, fmt.Errorf("auth: %w", api.ErrInvalidCredentials)
		}
		if api.Is(err, api.ErrHumanVerification) {
			return nil, fmt.Errorf("auth: %w (obtain a token with the Proton web "+
				"app's captcha and pass Credentials.HumanVerificationToken)", api.ErrHumanVerification)
		}
		return nil, fmt.Errorf("auth: %w", err)
	}

	if !cred.skipServerProofVerify {
		expected := proofs.ExpectedServerProof
		got, err := base64.StdEncoding.DecodeString(auth.ServerProof)
		if err != nil || !hmac.Equal(got, expected) {
			return nil, fmt.Errorf("server proof verification failed")
		}
	}

	s := &Session{
		UID:          auth.UID,
		AccessToken:  auth.AccessToken,
		RefreshToken: auth.RefreshToken,
		Scope:        auth.Scope,
		PasswordMode: auth.PasswordMode,
	}

	// Fallback: server accepted credentials but still wants the 2FA code via
	// the dedicated endpoint.
	if auth.TwoFA.Enabled&1 != 0 && authReq["TwoFactorCode"] == "" {
		if cred.TOTP == nil {
			return nil, fmt.Errorf("auth: %w", api.ErrRequires2FA)
		}
		code, err := cred.TOTP()
		if err != nil {
			return nil, fmt.Errorf("totp: %w", err)
		}
		// Authenticate with the partial token issued by /auth/v4 and never
		// let a 401 here start an automatic session refresh.
		c.SetAuth(s.UID, s.AccessToken)
		var tfaResp authResponse
		if err := c.Post(api.WithoutRefresh(ctx), "/auth/v4/2fa", map[string]string{"TwoFactorCode": code}, &tfaResp); err != nil {
			return nil, fmt.Errorf("2fa: %w", err)
		}
		if tfaResp.AccessToken != "" {
			s.AccessToken = tfaResp.AccessToken
		}
		if tfaResp.RefreshToken != "" {
			s.RefreshToken = tfaResp.RefreshToken
		}
		if tfaResp.Scope != "" {
			s.Scope = tfaResp.Scope
		}
		if tfaResp.PasswordMode != 0 {
			s.PasswordMode = tfaResp.PasswordMode
		}
	}

	c.SetAuth(s.UID, s.AccessToken)
	c.SetSession(s)
	return s, nil
}

// Refresh exchanges the refresh token for a new session and updates the
// client's auth headers. The whole rotation (reading the refresh token, the
// HTTP exchange, and storing the rotated tokens) is serialized per Session so
// multiple API clients sharing one Session never rotate concurrently or
// replay a stale refresh token. The request shape matches Proton's official C#
// account client: UID travels in x-pm-uid, not the JSON body, and RedirectURI
// is https://proton.me.
func (s *Session) Refresh(ctx context.Context, c *api.Client) error {
	mu := s.mutex()
	mu.Lock()
	defer mu.Unlock()
	return s.refreshLocked(ctx, c)
}

func (s *Session) refreshLocked(ctx context.Context, c *api.Client) error {
	if s.UID == "" {
		return fmt.Errorf("refresh: missing session UID")
	}
	if s.RefreshToken == "" {
		return fmt.Errorf("refresh: missing refresh token")
	}
	var auth authResponse
	err := c.PostWithHeaders(api.WithoutRefresh(ctx), "/auth/v4/refresh", map[string]string{
		"x-pm-uid":      s.UID,
		"Authorization": "Bearer " + s.AccessToken,
	}, map[string]string{
		"RefreshToken": s.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://proton.me",
	}, &auth)
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	if auth.AccessToken == "" {
		return fmt.Errorf("refresh: empty access token in response")
	}
	s.AccessToken = auth.AccessToken
	// Like official clients (data.RefreshToken ?? refreshToken), an omitted
	// refresh token keeps the current one rather than failing or clearing it.
	if auth.RefreshToken != "" {
		s.RefreshToken = auth.RefreshToken
	}
	if auth.Scope != "" {
		s.Scope = auth.Scope
	}
	if auth.PasswordMode != 0 {
		s.PasswordMode = auth.PasswordMode
	}
	if auth.UID != "" {
		s.UID = auth.UID
	}
	c.SetAuth(s.UID, s.AccessToken)
	return nil
}
