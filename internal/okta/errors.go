package okta

import (
	"errors"
	"fmt"
	"net/http"
)

// Sentinel errors that callers can check with errors.Is. Each maps to a
// stable machine-readable code in the CLI's JSON output.
var (
	ErrNotFound     = errors.New("not found")
	ErrUnauthorized = errors.New("unauthorized: token missing, invalid or expired")
	ErrForbidden    = errors.New("forbidden: token lacks permission")
	ErrRateLimited  = errors.New("rate limited by Okta")
	ErrAPI          = errors.New("okta API error")
)

// APIError carries the HTTP status and Okta's own error code (e.g. E0000007)
// while still matching one of the sentinels above through errors.Is.
type APIError struct {
	Op         string // what we were doing, e.g. "get user"
	StatusCode int
	OktaCode   string
	kind       error // one of the sentinels
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("%s: %v (HTTP %d", e.Op, e.kind, e.StatusCode)
	if e.OktaCode != "" {
		msg += ", " + e.OktaCode
	}
	return msg + ")"
}

// Unwrap lets errors.Is(err, ErrNotFound) see through APIError.
func (e *APIError) Unwrap() error { return e.kind }

// kindForStatus maps an HTTP status to a sentinel.
func kindForStatus(status int) error {
	switch status {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusTooManyRequests:
		return ErrRateLimited
	default:
		return ErrAPI
	}
}

// NewAPIError builds the error for an HTTP response with the given status, as
// the reader does. Fakes use it to simulate an answer from Okta.
func NewAPIError(op string, status int) *APIError {
	return &APIError{Op: op, StatusCode: status, kind: kindForStatus(status)}
}
