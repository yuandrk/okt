package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/yuandrk/okt/internal/okta"
)

// An empty after marks a completed stream, except when Skip > 0 requests
// another slice of the first native group page. A fresh read has no token.
type appCursor struct {
	Version int    `json:"v"`
	App     string `json:"app"`
	Scope   string `json:"scope"`
	Users   string `json:"users"`
	Groups  string `json:"groups"`
	Limit   int    `json:"limit"`
	Skip    int    `json:"skip,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// Fits two 1024-byte query values after worst-case JSON escaping and base64.
const maxAppCursorBytes = 20000

// minGroupPageLimit is Okta's minimum native limit for group lists. Smaller
// CLI limits replay one native page in slices (see consumeGroupPage).
const minGroupPageLimit = 20

var errInvalidAppCursor = errors.New("invalid app members continuation")

// validate reports whether the cursor is one that this tool could have issued.
func (c appCursor) validate() error {
	if c.Version != 1 {
		return errInvalidAppCursor
	}
	if len(c.App) > maxAppCursorBytes || !okta.ValidAppPathID(c.App) {
		return errInvalidAppCursor
	}
	if c.Limit < 1 || c.Limit > 1000 {
		return errInvalidAppCursor
	}
	// Each stream is either completed (empty) or an opaque bounded token.
	for _, after := range []string{c.Users, c.Groups} {
		if after != "" && !okta.ValidAppAfter(after) {
			return errInvalidAppCursor
		}
	}
	// A scope marks a single assignment being read; it cannot coexist with a
	// group stream position.
	switch c.Scope {
	case "":
	case okta.ScopeUser, okta.ScopeGroup:
		if c.Groups != "" {
			return errInvalidAppCursor
		}
	default:
		return errInvalidAppCursor
	}
	// Replay state: either none, or a slice of one native group page, which
	// needs a small limit, an unscoped cursor and the page's SHA-256 digest.
	// Limit >= 1 is guaranteed above, so the modulo cannot divide by zero.
	if c.Skip != 0 || c.Digest != "" {
		digest, err := hex.DecodeString(c.Digest)
		if c.Scope != "" || c.Limit >= minGroupPageLimit ||
			c.Skip < 1 || c.Skip >= minGroupPageLimit || c.Skip%c.Limit != 0 ||
			err != nil || len(digest) != sha256.Size {
			return errInvalidAppCursor
		}
	}
	// A continuation must point somewhere: a stream position or a replay.
	if c.Users == "" && c.Groups == "" && c.Skip == 0 {
		return errInvalidAppCursor
	}
	return nil
}

func (c appCursor) encode() (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	if base64.RawURLEncoding.EncodedLen(len(b)) > maxAppCursorBytes {
		return "", errors.New("app members continuation too large")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func parseAppCursor(s string) (appCursor, error) {
	invalid := usageError{errors.New("invalid --after: use the returned next_cursor unchanged")}
	if len(s) == 0 || len(s) > maxAppCursorBytes {
		return appCursor{}, invalid
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	var c appCursor
	if err != nil || json.Unmarshal(b, &c) != nil {
		return appCursor{}, invalid
	}
	// Require our canonical encoding to reject unknown, duplicate or missing fields.
	encoded, err := c.encode()
	if err != nil || encoded != s {
		return appCursor{}, invalid
	}
	return c, nil
}

// Group lists have a minimum native limit of 20. For smaller CLI limits,
// replay the same sorted page and reject changes before slicing it again.
func (c *appCursor) consumeGroupPage(p okta.AppGroupAssignments) ([]okta.Group, error) {
	if c.Limit >= minGroupPageLimit {
		c.Groups = p.NextAfter
		return p.Groups, nil
	}
	// A provider may issue a fresh next token for the same rows on replay.
	// Compare the rows, not that token; advance using the latest response.
	b, err := json.Marshal(p.Groups)
	if err != nil {
		return nil, err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(b))
	if c.Skip != 0 && (sum != c.Digest || c.Skip >= len(p.Groups)) {
		return nil, fmt.Errorf("group page changed during continuation: %w", okta.ErrAPI)
	}
	start := c.Skip
	end := min(start+c.Limit, len(p.Groups))
	if end < len(p.Groups) {
		c.Skip, c.Digest = end, sum
	} else {
		c.Groups, c.Skip, c.Digest = p.NextAfter, 0, ""
	}
	return p.Groups[start:end], nil
}
