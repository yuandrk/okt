package auth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	// DefaultLoginTimeout bounds the whole interactive sign-in.
	DefaultLoginTimeout = 5 * time.Minute
	exchangeTimeout     = 30 * time.Second
	minLifetime         = ExpirySkew + 30*time.Second
)

// LoginParams are the injected dependencies of Login.
type LoginParams struct {
	Profile Profile
	// Browser opens the authorization URL. Required.
	Browser func(ctx context.Context, authURL string) error
	// HTTPClient is used for the token exchange only. It is copied, redirects
	// are disabled on the copy, and nil means a hardened default (TLS 1.2+,
	// no proxy).
	HTTPClient *http.Client
	// Listen binds the callback socket. nil means the fixed CallbackAddr.
	Listen func() (net.Listener, error)
	Now    func() time.Time // nil: time.Now
	// Timeout for the whole sign-in; zero means DefaultLoginTimeout.
	Timeout time.Duration
}

// ListenFixed binds the one documented loopback callback address.
func ListenFixed() (net.Listener, error) { return net.Listen("tcp4", CallbackAddr) }

// NewHTTPClient returns the hardened client used for the token exchange.
func NewHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.Proxy = nil
	return &http.Client{Transport: tr, Timeout: exchangeTimeout}
}

// Login runs the browser authorization-code flow with PKCE (S256) against the
// org authorization server and returns a validated session. Errors are static
// sentinels: they never contain URLs, codes, tokens or server payloads.
func Login(ctx context.Context, p LoginParams) (Session, error) {
	if err := p.Profile.Validate(); err != nil {
		return Session{}, err
	}
	if p.Profile.Scope != Scope && p.Profile.Scope != ScopeWithPolicies { // a legacy profile must be upgraded first
		return Session{}, ErrOutdatedProfile
	}
	if p.Browser == nil {
		return Session{}, ErrBrowser
	}
	now := p.Now
	if now == nil {
		now = time.Now
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultLoginTimeout
	}
	listen := p.Listen
	if listen == nil {
		listen = ListenFixed
	}

	// Bind BEFORE the browser starts, so the callback cannot race the server.
	ln, err := listen()
	if err != nil {
		return Session{}, ErrCallbackBusy
	}
	defer ln.Close()
	host := ln.Addr().String()

	state, err := randomState()
	if err != nil {
		return Session{}, ErrLoginFailed
	}
	verifier := oauth2.GenerateVerifier()
	conf := &oauth2.Config{
		ClientID: p.Profile.ClientID,
		Endpoint: oauth2.Endpoint{
			AuthURL:   p.Profile.OrgURL + AuthorizePath,
			TokenURL:  p.Profile.OrgURL + TokenPath,
			AuthStyle: oauth2.AuthStyleInParams, // public client: no secret, no Basic auth
		},
		RedirectURL: "http://" + host + CallbackPath,
		Scopes:      p.Profile.RequestScopes(),
	}
	authURL := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	if !strings.HasPrefix(authURL, p.Profile.OrgURL+AuthorizePath+"?") {
		return Session{}, ErrLoginFailed
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := make(chan callbackResult, 1)
	srv := &http.Server{
		Handler:           callbackHandler(host, state, results),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, c := context.WithTimeout(context.Background(), 2*time.Second)
		defer c()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	}()

	if err := p.Browser(ctx, authURL); err != nil {
		if ctx.Err() != nil {
			return Session{}, ctxErr(ctx)
		}
		return Session{}, ErrBrowser
	}

	var cb callbackResult
	select {
	case cb = <-results:
	case <-ctx.Done():
		return Session{}, ctxErr(ctx)
	}
	if cb.err != nil {
		return Session{}, cb.err
	}

	hc := p.HTTPClient
	if hc == nil {
		hc = NewHTTPClient()
	}
	c := *hc // never mutate the caller's client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ectx, ecancel := context.WithTimeout(ctx, exchangeTimeout)
	defer ecancel()
	ectx = context.WithValue(ectx, oauth2.HTTPClient, &c)
	tok, err := conf.Exchange(ectx, cb.code, oauth2.VerifierOption(verifier))
	if err != nil { // RetrieveError carries the response body: drop it
		if ctx.Err() != nil {
			return Session{}, ctxErr(ctx)
		}
		return Session{}, ErrLoginFailed
	}
	return sessionFromToken(tok, now(), p.Profile.RequestScopes())
}

// ctxErr keeps cancellation matchable (context.Canceled) and maps the
// sign-in deadline to ErrLoginTimeout.
func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrLoginTimeout
	}
	return context.Canceled
}

func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// sessionFromToken enforces the token contract: Bearer, only the requested
// scope set (a reported scope must be a non-empty subset of Scopes; extras
// are rejected; an omitted scope means "as requested", RFC 6749 5.1), no
// refresh token, positive bounded lifetime. The granted scopes are recorded.
//
// requested is what the sign-in asked for: a granted scope outside it (e.g.
// okta.policies.read nobody asked for) is rejected, a granted subset is recorded as is.
func sessionFromToken(tok *oauth2.Token, now time.Time, requested []string) (Session, error) {
	if tok == nil || validToken(tok.AccessToken) != nil || !strings.EqualFold(tok.TokenType, "Bearer") || tok.RefreshToken != "" {
		return Session{}, ErrLoginFailed
	}
	granted := requested
	if raw := tok.Extra("scope"); raw != nil {
		s, ok := raw.(string)
		if !ok {
			return Session{}, ErrLoginFailed
		}
		got := map[string]bool{}
		for _, f := range strings.Fields(s) {
			got[f] = true
		}
		granted = nil
		for _, sc := range requested {
			if got[sc] {
				granted = append(granted, sc)
				delete(got, sc)
			}
		}
		if len(got) != 0 || len(granted) == 0 { // an unrequested scope, or none
			return Session{}, ErrLoginFailed
		}
	}
	if tok.Expiry.IsZero() {
		return Session{}, ErrLoginFailed
	}
	life := time.Until(tok.Expiry)
	if life < minLifetime || life > maxSessionLife {
		return Session{}, ErrLoginFailed
	}
	return Session{AccessToken: tok.AccessToken, Expiry: now.Add(life.Round(time.Second)).UTC(), Scopes: append([]string(nil), granted...)}, nil
}
