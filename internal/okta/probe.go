package okta

import (
	"context"
	"fmt"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// Probe areas accepted by ProbeRead.
const (
	AreaUsers  = "users"
	AreaGroups = "groups"
	AreaApps   = "apps"
	AreaLogs   = "logs"
	AreaRoles  = "roles"
)

// logProbeWindow is how far back the System Log probe looks. It is short on
// purpose: the probe only proves the credential may read the log.
const logProbeWindow = 5 * time.Minute

// Prober is the readiness probe `okt doctor` uses. It is separate from
// Reader so no command can reach it by accident.
type Prober interface {
	// ProbeRead makes ONE read request (limit=1, no pagination) to the area's
	// list endpoint and returns only success or an error. The response body is
	// never returned or logged; an empty result is success.
	ProbeRead(ctx context.Context, area string) error
}

var _ Prober = (*SDKReader)(nil)

// ProbeRead implements Prober.
func (r *SDKReader) ProbeRead(ctx context.Context, area string) error {
	return r.probe(ctx, probeOp(area), area)
}

// probeOp returns a fixed label per known area; an unknown area is never echoed.
func probeOp(area string) string {
	switch area {
	case AreaUsers, AreaGroups, AreaApps, AreaLogs, AreaRoles:
		return "probe " + area
	}
	return "probe"
}

// probeErr maps an SDK error. A 2xx response whose single item the SDK could
// not decode (unknown enum value, wrong-typed field) still proves the read is
// permitted, which is all a probe asks: it is success, not an API error.
func probeErr(tr *callTrace, op string, resp *sdk.APIResponse, err error, logs bool) error {
	if err == nil {
		return nil
	}
	if resp != nil && resp.Response != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if logs {
		return tr.logsErr(op, resp, err)
	}
	return tr.wrapErr(op, resp, err)
}

func (r *SDKReader) probe(ctx context.Context, op, area string) error {
	ctx, tr := traceCall(ctx)
	switch area {
	case AreaUsers:
		_, resp, err := r.api.UserAPI.ListUsers(ctx).Limit(1).Execute()
		return probeErr(tr, op, resp, err, false)
	case AreaGroups:
		_, resp, err := r.api.GroupAPI.ListGroups(ctx).Limit(1).Execute()
		return probeErr(tr, op, resp, err, false)
	case AreaApps:
		_, resp, err := r.api.ApplicationAPI.ListApplications(ctx).Limit(1).Execute()
		return probeErr(tr, op, resp, err, false)
	case AreaLogs:
		since := FormatLogTime(time.Now().Add(-logProbeWindow))
		_, resp, err := r.api.SystemLogAPI.ListLogEvents(ctx).Since(since).Limit(1).Execute()
		return probeErr(tr, op, resp, err, true)
	case AreaRoles:
		// The endpoint ListAdmins starts with.
		_, resp, err := r.api.RoleAssignmentAUserAPI.ListUsersWithRoleAssignments(ctx).Limit(1).Execute()
		return probeErr(tr, op, resp, err, false)
	}
	return fmt.Errorf("%s: %w: unknown area", op, ErrAPI)
}
