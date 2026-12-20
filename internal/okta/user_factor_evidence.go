package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// maxFactorEvidenceBody bounds the response bytes decoded locally.
const maxFactorEvidenceBody = 8 << 20

const factorStatusActive = "ACTIVE"

// factorEvidenceWire decodes only the factor identity and status. Profile,
// names, devices and every other key are never decoded.
type factorEvidenceWire struct {
	ID     *string `json:"id"`
	Status *string `json:"status"`
}

// safeFactorPathToken reports whether s is 1..128 ASCII letters or digits.
func safeFactorPathToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// ListActiveFactorEvidence reports whether the Factors API returned an ACTIVE
// factor. Validate the entire response even after finding a match. A negative
// result is limited to the caller's view under the applicable enrollment policy.
func (r *SDKReader) ListActiveFactorEvidence(ctx context.Context, userID string) (bool, error) {
	bad := func() (bool, error) {
		return false, fmt.Errorf("invalid factor evidence: %w", ErrAPI)
	}
	if !safeFactorPathToken(userID) {
		return false, fmt.Errorf("invalid factor evidence request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	_, resp, err := r.api.UserFactorAPI.ListFactors(ctx, userID).Execute()
	if ctx.Err() != nil {
		return false, tr.wrapErr("list factor evidence", resp, ctx.Err())
	}
	var body []byte
	if err != nil {
		// The SDK's union model may reject a factor it does not know. Only a
		// confirmed decode failure of a complete HTTP 200 body is recovered
		// from the same single response; everything else keeps its mapping.
		var ge *sdk.GenericOpenAPIError
		if !errors.As(err, &ge) || resp == nil || resp.Response == nil ||
			resp.StatusCode != http.StatusOK || len(ge.Body()) == 0 {
			return false, tr.wrapErr("list factor evidence", resp, err)
		}
		body = ge.Body()
	} else {
		if resp == nil || resp.Response == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
			return bad()
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxFactorEvidenceBody+1))
		if err != nil {
			return bad()
		}
	}
	if len(body) > maxFactorEvidenceBody {
		return bad()
	}
	if _, more, lerr := nextCursor(resp); lerr != nil || more {
		return bad()
	}
	var rows []factorEvidenceWire
	if json.Unmarshal(body, &rows) != nil || rows == nil || len(rows) > maxFactorDetails {
		return bad()
	}
	seen := make(map[string]bool, len(rows))
	active := false
	for _, w := range rows {
		if w.ID == nil || w.Status == nil || !safeFactorPathToken(*w.ID) || seen[*w.ID] {
			return bad()
		}
		seen[*w.ID] = true
		switch *w.Status {
		case factorStatusActive:
			active = true
		case "DISABLED", "ENROLLED", "EXPIRED", "INACTIVE", "NOT_SETUP", "PENDING_ACTIVATION", "SUSPENDED":
		default:
			return bad()
		}
	}
	return active, nil
}
