package okta

import (
	"context"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// maxFactorDetails bounds the factors returned for one user (Okta allows far
// fewer enrollments in practice).
const maxFactorDetails = 200

// FactorTypeSignedNonce is how Okta Verify FastPass appears in the Factors API
// (Identity Engine). Classic orgs never report it.
const FactorTypeSignedNonce = "signed_nonce"

// FactorDetail is an allowlisted, PII-free view of one enrolled factor. Only
// non-identifying profile keys are kept. Okta-controlled strings are sanitized
// and capped; absent values are omitted, nothing is fabricated.
type FactorDetail struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Provider    string `json:"provider,omitempty"`
	Status      string `json:"status,omitempty"`
	VendorName  string `json:"vendor_name,omitempty"`
	Created     string `json:"created,omitempty"`      // RFC 3339 UTC
	LastUpdated string `json:"last_updated,omitempty"` // RFC 3339 UTC
	Platform    string `json:"platform,omitempty"`
	DeviceType  string `json:"device_type,omitempty"`
	Version     string `json:"version,omitempty"`
	DeviceName  string `json:"device_name,omitempty"`
	// FastPass is true only for factorType signed_nonce (Okta Verify FastPass).
	FastPass bool `json:"fastpass,omitempty"`
}

// FactorDetails is the bounded list of FactorDetail.
type FactorDetails struct {
	Factors   []FactorDetail `json:"factors"`
	Truncated bool           `json:"truncated"`
}

// factorDetailWire is an allowlist: phoneNumber, email, credentialId, keys,
// _embedded and every other profile key are never decoded.
type factorDetailWire struct {
	ID          string  `json:"id"`
	FactorType  string  `json:"factorType"`
	Provider    string  `json:"provider"`
	VendorName  string  `json:"vendorName"`
	Status      string  `json:"status"`
	Created     *string `json:"created"`
	LastUpdated *string `json:"lastUpdated"`
	Profile     struct {
		Platform   string `json:"platform"`
		DeviceType string `json:"deviceType"`
		Version    string `json:"version"`
		Name       string `json:"name"`
	} `json:"profile"`
}

// ListFactorDetails returns the user's factors with the allowlisted fields of
// FactorDetail, sorted by type then id, at most maxFactorDetails. It is
// separate from ListFactors, whose output feeds `why` and must not change.
func (r *SDKReader) ListFactorDetails(ctx context.Context, userID string) (FactorDetails, error) {
	ctx, tr := traceCall(ctx)
	raw, resp, err := r.api.UserFactorAPI.ListFactors(ctx, userID).Execute()
	if err != nil {
		return FactorDetails{}, tr.wrapErr("list factors", resp, err)
	}
	ws, err := convertAll[sdk.ListFactors200ResponseInner, factorDetailWire](raw)
	if err != nil {
		return FactorDetails{}, fmt.Errorf("decode factors: %w", err)
	}
	return newFactorDetails(ws), nil
}

func newFactorDetails(ws []factorDetailWire) FactorDetails {
	s := func(v string) string {
		if strings.TrimSpace(v) == "" {
			return ""
		}
		return sanitizeText(v, maxAppDetailRunes)
	}
	fs := make([]FactorDetail, 0, len(ws))
	for _, w := range ws {
		fs = append(fs, FactorDetail{
			ID: s(w.ID), Type: s(w.FactorType), Provider: s(w.Provider), Status: s(w.Status),
			VendorName: s(w.VendorName), Created: normTime(w.Created), LastUpdated: normTime(w.LastUpdated),
			Platform: s(w.Profile.Platform), DeviceType: s(w.Profile.DeviceType),
			Version: s(w.Profile.Version), DeviceName: s(w.Profile.Name),
			FastPass: w.FactorType == FactorTypeSignedNonce,
		})
	}
	sort.Slice(fs, func(i, j int) bool {
		return fs[i].Type < fs[j].Type || (fs[i].Type == fs[j].Type && fs[i].ID < fs[j].ID)
	})
	out := FactorDetails{Factors: fs}
	if len(fs) > maxFactorDetails {
		out.Factors = fs[:maxFactorDetails]
		out.Truncated = true
	}
	return out
}
