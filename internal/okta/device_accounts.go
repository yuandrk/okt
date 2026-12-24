package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// LinkedEnrollment is one Okta Device Access enrollment of an OS account.
type LinkedEnrollment struct {
	Type                 string `json:"type"` // platform_sso or desktop_mfa
	Status               string `json:"status,omitempty"`
	AuthenticationMethod string `json:"authentication_method,omitempty"` // PASSWORD or SECURE_ENCLAVE
	Created              string `json:"created,omitempty"`               // RFC 3339 UTC
	LastUpdated          string `json:"last_updated,omitempty"`
	LastAuthenticated    string `json:"last_authenticated,omitempty"`
}

// DeviceAccount is one local OS account linked to the queried user.
type DeviceAccount struct {
	ID          string             `json:"id"`
	Username    string             `json:"username,omitempty"` // local account name, untrusted: sanitized
	Status      string             `json:"status,omitempty"`
	LastSeen    string             `json:"last_seen,omitempty"`
	Enrollments []LinkedEnrollment `json:"enrollments"`
}

// DeviceAccounts are the OS accounts of one device. Accounts that Okta does
// not link to the queried user are only counted, never described.
type DeviceAccounts struct {
	Accounts      []DeviceAccount
	OtherAccounts int
	Truncated     bool
}

// osAccountsKey marks one call whose carrier request (ListDeviceUsers) the
// transport turns into the os-accounts read. SDK v9.0.0 has the models for
// GET /api/v1/devices/{id}/os-accounts but no method, so the neighbouring GET
// carries auth, retries, budgets and tracing (as in simulationBodyOverride).
type osAccountsKey struct{}

const (
	devicesPrefix       = "/api/v1/devices/"
	carrierSuffix       = "/users"
	osAccountsSuffix    = "/os-accounts"
	osAccountsRawQuery  = "expand=users,account_linked_enrollments"
	maxOSAccountsBody   = 4 << 20
	listDeviceAccountOp = "list device OS accounts"
)

// osAccountsOverride returns the attempt's request pointed at os-accounts when
// the context asks for it. Fail closed: only the exact carrier GET of that
// device is rewritten. The original request is never mutated.
func osAccountsOverride(req *http.Request) (*http.Request, error) {
	id, ok := req.Context().Value(osAccountsKey{}).(string)
	if !ok {
		return req, nil
	}
	if req.Method != http.MethodGet || req.URL == nil || req.URL.Path != devicesPrefix+id+carrierSuffix || req.URL.RawQuery != "" {
		closeBody(req)
		return nil, errors.New("OS accounts read used on an unexpected request")
	}
	cp := req.Clone(req.Context())
	cp.URL.Path = devicesPrefix + id + osAccountsSuffix
	cp.URL.RawPath = ""
	cp.URL.RawQuery = osAccountsRawQuery
	return cp, nil
}

type osAccountWire struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	LastSeenAt *string `json:"lastSeenAt"`
	Profile    struct {
		Username          string `json:"username"`          // macOS
		DownLevelUsername string `json:"downLevelUsername"` // Windows
	} `json:"profile"`
	Embedded struct {
		Users []struct {
			ID string `json:"id"`
		} `json:"users"`
		Enrollments []struct {
			Type        string  `json:"type"`
			Status      string  `json:"status"`
			Created     *string `json:"created"`
			LastUpdated *string `json:"lastUpdated"`
			Profile     struct {
				AuthenticationMethod string `json:"authenticationMethod"`
			} `json:"profile"`
			Embedded struct {
				LastAuthenticatedOn *string `json:"lastAuthenticatedOn"`
			} `json:"_embedded"`
		} `json:"accountLinkedEnrollments"`
	} `json:"_embedded"`
}

// ListDeviceAccounts reads the OS accounts of one device once, with their
// Platform SSO and Desktop MFA enrollments, and keeps those linked to userID.
// The endpoint is Early Access: a 400 or 404 is ErrAPI with a clear message.
func (r *SDKReader) ListDeviceAccounts(ctx context.Context, deviceID, userID string) (DeviceAccounts, error) {
	if !validLogID(deviceID) || !validLogID(userID) {
		return DeviceAccounts{}, fmt.Errorf("%s: %w: unexpected device or user ID", listDeviceAccountOp, ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	ctx = context.WithValue(ctx, osAccountsKey{}, deviceID)
	_, resp, err := r.api.DeviceAPI.ListDeviceUsers(ctx, deviceID).Execute()
	// The SDK decodes the answer as device users, which may or may not fail.
	// Its buffered body is the evidence, so only a non-200 is an error here.
	if resp == nil || resp.Response == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
		if err == nil {
			return DeviceAccounts{}, fmt.Errorf("%s: %w: unexpected response", listDeviceAccountOp, ErrAPI)
		}
		werr := tr.wrapErr(listDeviceAccountOp, resp, err)
		if ae, ok := werr.(*APIError); ok && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusBadRequest) {
			ae.Op = listDeviceAccountOp + " (Early Access endpoint unavailable for this org or edition, or the device was removed)"
			ae.kind = ErrAPI
			if ae.OktaCode == "" {
				ae.OktaCode = rawOktaCode(err)
			}
		}
		return DeviceAccounts{}, werr
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxOSAccountsBody+1))
	var ws []osAccountWire
	if rerr != nil || len(body) > maxOSAccountsBody || json.Unmarshal(body, &ws) != nil {
		return DeviceAccounts{}, fmt.Errorf("%s: %w: unreadable response", listDeviceAccountOp, ErrAPI)
	}
	out := newDeviceAccounts(ws, userID)
	if _, more, err := nextCursor(resp); err != nil || more {
		out.Truncated = true
	}
	return out, nil
}

func newDeviceAccounts(ws []osAccountWire, userID string) DeviceAccounts {
	s := func(v string) string { return detail(&v) }
	out := DeviceAccounts{Accounts: []DeviceAccount{}}
	for _, w := range ws {
		linked := false
		for _, u := range w.Embedded.Users {
			linked = linked || u.ID == userID
		}
		if !linked {
			out.OtherAccounts++
			continue
		}
		a := DeviceAccount{ID: s(w.ID), Username: s(w.Profile.Username), Status: s(w.Status), LastSeen: normTime(w.LastSeenAt), Enrollments: []LinkedEnrollment{}}
		if a.Username == "" {
			a.Username = s(w.Profile.DownLevelUsername)
		}
		for _, e := range w.Embedded.Enrollments {
			a.Enrollments = append(a.Enrollments, LinkedEnrollment{
				Type: s(e.Type), Status: s(e.Status), AuthenticationMethod: s(e.Profile.AuthenticationMethod),
				Created: normTime(e.Created), LastUpdated: normTime(e.LastUpdated), LastAuthenticated: normTime(e.Embedded.LastAuthenticatedOn),
			})
		}
		sort.SliceStable(a.Enrollments, func(i, j int) bool { return a.Enrollments[i].Type > a.Enrollments[j].Type }) // platform_sso first
		out.Accounts = append(out.Accounts, a)
	}
	sort.SliceStable(out.Accounts, func(i, j int) bool {
		return strings.ToLower(out.Accounts[i].Username) < strings.ToLower(out.Accounts[j].Username)
	})
	return out
}
