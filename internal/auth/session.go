package auth

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	// ExpirySkew: a session this close to its expiry counts as expired.
	ExpirySkew     = 30 * time.Second
	maxTokenLen    = 2048
	maxSessionLife = 24 * time.Hour
	// maxStoredLen bounds what we accept back from a backend (token + framing).
	maxStoredLen = maxTokenLen + 64
	// cleanupTimeout bounds the best-effort restore after a failed save. It
	// is detached from the caller's context so a Ctrl+C cannot leave a
	// half-written entry behind.
	cleanupTimeout = 5 * time.Second
)

// ErrSecretNotFound is returned by SecretStore.Get for an absent entry.
var ErrSecretNotFound = errors.New("secret not found")

// SecretStore is the OS secure store. Every call is bounded by ctx and must
// have finished (no child process or goroutine still able to write or delete)
// when it returns. Implementations never fall back to plaintext files. Errors
// other than ErrSecretNotFound mean "unavailable" (or context.Canceled).
type SecretStore interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
	Delete(ctx context.Context, key string) error
}

// Session is a short-lived access token. Its String methods redact it.
type Session struct {
	AccessToken string
	Expiry      time.Time
	// Scopes are the scopes the token was granted (a subset of PolicyScopes, in
	// that order). Commands check them before any API call.
	Scopes []string
}

// HasScope reports whether the session was granted scope.
func (s Session) HasScope(scope string) bool {
	for _, g := range s.Scopes {
		if g == scope {
			return true
		}
	}
	return false
}

func (Session) String() string   { return "session <redacted>" }
func (Session) GoString() string { return "auth.Session{<redacted>}" }

// encodeSession: "v2.<expiry unix seconds>.<scope letters>.<token>". The token alphabet
// (validToken) has no quotes, spaces or backslashes, so the value is safe to
// hand to any backend without escaping.
func encodeSession(s Session) string {
	var codes []byte
	for _, sc := range PolicyScopes { // canonical order, only known scopes
		if s.HasScope(sc) {
			codes = append(codes, scopeCodes[sc])
		}
	}
	return "v2." + strconv.FormatInt(s.Expiry.Unix(), 10) + "." + string(codes) + "." + s.AccessToken
}

func decodeSession(v string) (Session, bool) {
	if len(v) > maxStoredLen {
		return Session{}, false
	}
	parts := strings.SplitN(v, ".", 4)
	if len(parts) != 4 || parts[0] != "v2" || validToken(parts[3]) != nil {
		return Session{}, false
	}
	n, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || n <= 0 {
		return Session{}, false
	}
	var scopes []string
	for _, sc := range PolicyScopes {
		if strings.IndexByte(parts[2], scopeCodes[sc]) >= 0 {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) != len(parts[2]) { // unknown or repeated letter
		return Session{}, false
	}
	return Session{AccessToken: parts[3], Expiry: time.Unix(n, 0).UTC(), Scopes: scopes}, true
}

// SaveSession stores the session under the profile's key and verifies it by
// reading it back. On any failure the previous entry (if any) is restored.
func SaveSession(ctx context.Context, st SecretStore, p Profile, s Session) error {
	if err := validToken(s.AccessToken); err != nil {
		return err
	}
	key, val := p.SecretKey(), encodeSession(s)
	prev, perr := st.Get(ctx, key)
	if perr != nil && !errors.Is(perr, ErrSecretNotFound) {
		return storeErr(ctx, perr)
	}
	hadPrev := perr == nil
	restore := func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if hadPrev {
			_ = st.Set(cctx, key, prev)
		} else {
			_ = st.Delete(cctx, key)
		}
	}
	if err := st.Set(ctx, key, val); err != nil {
		restore()
		return storeErr(ctx, err)
	}
	// Read back: a backend that reports success but stored something else
	// (or nothing) must not leave a half-signed-in state.
	if got, err := st.Get(ctx, key); err != nil || got != val {
		restore()
		if err != nil {
			return storeErr(ctx, err)
		}
		return ErrSecureStore
	}
	return nil
}

// storeErr keeps cancellation matchable and hides backend detail.
func storeErr(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || (ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return context.Canceled
	}
	if errors.Is(err, ErrSecureStore) {
		return err
	}
	return ErrSecureStore
}

// LoadSession reads and validates the saved session. It returns ErrNoSession,
// ErrSessionExpired or ErrSecureStore; the token is never part of an error.
func LoadSession(ctx context.Context, st SecretStore, p Profile, now time.Time) (Session, error) {
	raw, err := st.Get(ctx, p.SecretKey())
	if errors.Is(err, ErrSecretNotFound) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, storeErr(ctx, err)
	}
	s, ok := decodeSession(raw)
	if !ok {
		return Session{}, ErrNoSession // corrupt entry: treat as signed out
	}
	if !now.Add(ExpirySkew).Before(s.Expiry) {
		return Session{}, ErrSessionExpired
	}
	return s, nil
}

// DeleteSession removes the saved session and reports whether one existed.
// Absent is not an error (idempotent).
func DeleteSession(ctx context.Context, st SecretStore, p Profile) (bool, error) {
	err := st.Delete(ctx, p.SecretKey())
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrSecretNotFound):
		return false, nil
	}
	return false, storeErr(ctx, err)
}

// validToken accepts an RFC 6750 b64token: opaque bearer tokens need not be
// JWTs. The restricted alphabet also keeps backend payloads free of quoting.
func validToken(t string) error {
	if t == "" || len(t) > maxTokenLen {
		return ErrLoginFailed
	}
	i := 0
	for ; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/", c) >= 0) {
			break
		}
	}
	if i == 0 {
		return ErrLoginFailed
	}
	for ; i < len(t); i++ { // trailing '=' padding only
		if t[i] != '=' {
			return ErrLoginFailed
		}
	}
	return nil
}
