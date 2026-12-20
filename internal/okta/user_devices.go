package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxUserDevices bounds the devices returned for one user. The endpoint
// (GET /api/v1/users/{userId}/devices) takes no limit or after parameter in
// SDK v9, so it is read once and cut here.
const MaxUserDevices = 200

// UserDevice is an allowlisted view of one device enrolled by a user. Managed
// is exactly what Okta sent: nil (absent or null) is "unknown", never false.
// Registered is decoded by the SDK as a plain bool, so an absent value reads
// as false. Serial numbers, IMEI, MEID, UDID, SID, TPM key hashes and
// registration grants are never decoded.
type UserDevice struct {
	ID                    string `json:"id"`
	Status                string `json:"status,omitempty"`
	Created               string `json:"created,omitempty"`      // device record, RFC 3339 UTC
	LastUpdated           string `json:"last_updated,omitempty"` // RFC 3339 UTC
	EnrolledAt            string `json:"enrolled_at,omitempty"`  // UserDevice.created (user-device link)
	DisplayName           string `json:"display_name,omitempty"`
	Platform              string `json:"platform,omitempty"`
	OSVersion             string `json:"os_version,omitempty"`
	Manufacturer          string `json:"manufacturer,omitempty"`
	Model                 string `json:"model,omitempty"`
	Managed               *bool  `json:"managed,omitempty"`
	Registered            bool   `json:"registered"`
	SecureHardwarePresent *bool  `json:"secure_hardware_present,omitempty"`
	DiskEncryptionType    string `json:"disk_encryption_type,omitempty"`
}

// UserDevices is the bounded list of devices of one user.
type UserDevices struct {
	Devices   []UserDevice `json:"devices"`
	Truncated bool         `json:"truncated"`
}

type userDeviceWire struct {
	Created *string `json:"created"`
	Device  struct {
		ID          string  `json:"id"`
		Status      string  `json:"status"`
		Created     *string `json:"created"`
		LastUpdated *string `json:"lastUpdated"`
		Profile     struct {
			DisplayName           string  `json:"displayName"`
			Platform              string  `json:"platform"`
			OSVersion             string  `json:"osVersion"`
			Manufacturer          string  `json:"manufacturer"`
			Model                 string  `json:"model"`
			Managed               *bool   `json:"managed"`
			Registered            bool    `json:"registered"`
			SecureHardwarePresent *bool   `json:"secureHardwarePresent"`
			DiskEncryptionType    *string `json:"diskEncryptionType"`
		} `json:"profile"`
	} `json:"device"`
}

// ListUserDevices reads the devices a user enrolled, once, bounded to
// MaxUserDevices, sorted by display name then id. A 404 from this endpoint
// (the user was already resolved by the caller) means the endpoint is not
// available for this org or edition; it is reported as ErrAPI with a clear
// message instead of ErrNotFound, which would wrongly say the user is missing.
func (r *SDKReader) ListUserDevices(ctx context.Context, userID string) (UserDevices, error) {
	ctx, tr := traceCall(ctx)
	raw, resp, err := r.api.UserResourcesAPI.ListUserDevices(ctx, userID).Execute()
	if err != nil {
		werr := tr.wrapErr("list user devices", resp, err)
		if ae, ok := werr.(*APIError); ok && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusBadRequest) {
			ae.Op = "list user devices (devices endpoint unavailable for this org or edition, or the user was removed)"
			ae.kind = ErrAPI
			// The SDK decodes the error model for 400 but not 404 here, so
			// read just the errorCode from the raw body (shape-checked).
			if ae.OktaCode == "" {
				ae.OktaCode = rawOktaCode(err)
			}
		}
		return UserDevices{}, werr
	}
	ws, err := convertAll[sdk.UserDevice, userDeviceWire](raw)
	if err != nil {
		return UserDevices{}, fmt.Errorf("decode user devices: %w", err)
	}
	out := newUserDevices(ws)
	// The SDK exposes no after/limit for this call, so a next link is never
	// followed; it only marks the list as partial.
	// An unusable Link header also counts: the list cannot be called complete.
	if _, more, err := nextCursor(resp); err != nil || more {
		out.Truncated = true
	}
	return out, nil
}

func newUserDevices(ws []userDeviceWire) UserDevices {
	s := func(v string) string {
		if strings.TrimSpace(v) == "" {
			return ""
		}
		return sanitizeText(v, maxAppDetailRunes)
	}
	ds := make([]UserDevice, 0, len(ws))
	for _, w := range ws {
		p := w.Device.Profile
		d := UserDevice{
			ID: s(w.Device.ID), Status: s(w.Device.Status),
			Created: normTime(w.Device.Created), LastUpdated: normTime(w.Device.LastUpdated), EnrolledAt: normTime(w.Created),
			DisplayName: s(p.DisplayName), Platform: s(p.Platform), OSVersion: s(p.OSVersion),
			Manufacturer: s(p.Manufacturer), Model: s(p.Model),
			Managed: p.Managed, Registered: p.Registered, SecureHardwarePresent: p.SecureHardwarePresent,
		}
		if p.DiskEncryptionType != nil {
			d.DiskEncryptionType = s(*p.DiskEncryptionType)
		}
		ds = append(ds, d)
	}
	sort.Slice(ds, func(i, j int) bool {
		return ds[i].DisplayName < ds[j].DisplayName || (ds[i].DisplayName == ds[j].DisplayName && ds[i].ID < ds[j].ID)
	})
	out := UserDevices{Devices: ds}
	if len(ds) > MaxUserDevices {
		out.Devices = ds[:MaxUserDevices]
		out.Truncated = true
	}
	return out
}

var oktaCodeRe = regexp.MustCompile(`^E[0-9]{7}$`)

// rawOktaCode returns the errorCode of an SDK error's raw body when it looks
// like an Okta code (E0000007), else "". Nothing else of the body is kept.
func rawOktaCode(err error) string {
	var g *sdk.GenericOpenAPIError
	if !errors.As(err, &g) {
		return ""
	}
	var b struct {
		ErrorCode string `json:"errorCode"`
	}
	if json.Unmarshal(g.Body(), &b) != nil || !oktaCodeRe.MatchString(b.ErrorCode) {
		return ""
	}
	return b.ErrorCode
}
