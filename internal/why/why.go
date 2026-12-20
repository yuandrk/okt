// Package why evaluates Okta access facts without calling Okta.
package why

import (
	"fmt"
	"slices"
)

// Reason codes are a stable contract for scripts and agents: never rename
// one, only add. `okt describe` publishes them via Codes().
const (
	CodeUserLockedOut       = "USER_LOCKED_OUT"
	CodeUserSuspended       = "USER_SUSPENDED"
	CodeUserDeprovisioned   = "USER_DEPROVISIONED"
	CodeUserNotActivated    = "USER_NOT_ACTIVATED"
	CodeUserInRecovery      = "USER_IN_RECOVERY"
	CodeUserPasswordExpired = "USER_PASSWORD_EXPIRED"
	CodeUserStatusUnknown   = "USER_STATUS_UNKNOWN"
	CodeAppInactive         = "APP_INACTIVE"
	CodeAppStatusUnknown    = "APP_STATUS_UNKNOWN"
	CodeNotAssigned         = "NOT_ASSIGNED"
	CodeNoMFAFactor         = "NO_MFA_FACTOR"
	// CodeGroupAttributionUnresolved: Okta confirms a group assignment but
	// none of the visible groups explain it. Informational only.
	CodeGroupAttributionUnresolved = "GROUP_ATTRIBUTION_UNRESOLVED"
	// CodeBuiltInApp: a first-party Okta app that needs no explicit
	// assignment. Informational only.
	CodeBuiltInApp = "BUILT_IN_APP"
)

// builtInAppNames is the explicit allowlist of first-party Okta apps that
// active users can use without an assignment. Matched on the technical app
// name, never on the label (labels are admin-editable).
var builtInAppNames = []string{"okta_enduser", "okta_browser_plugin"}

// IsBuiltInApp reports whether the technical app name is an allowlisted
// first-party Okta app.
func IsBuiltInApp(name string) bool {
	return slices.Contains(builtInAppNames, name)
}

// CodeSpec documents one reason code.
//
// Blocking means the data positively shows access is denied.
// Inconclusive means the data is missing or unrecognised, so oktool can
// neither confirm nor rule out a blocker. The two are never both true.
type CodeSpec struct {
	Code         string `json:"code"`
	Blocking     bool   `json:"blocking"`
	Inconclusive bool   `json:"inconclusive"`
	Meaning      string `json:"meaning"`
}

// Codes lists every reason code Evaluate can return, in a stable order.
func Codes() []CodeSpec {
	return []CodeSpec{
		{Code: CodeUserLockedOut, Blocking: true, Meaning: "User status LOCKED_OUT: too many failed sign-ins."},
		{Code: CodeUserSuspended, Blocking: true, Meaning: "User status SUSPENDED by an admin."},
		{Code: CodeUserDeprovisioned, Blocking: true, Meaning: "User status DEPROVISIONED (deactivated)."},
		{Code: CodeUserNotActivated, Blocking: true, Meaning: "User status STAGED or PROVISIONED: activation not completed."},
		{Code: CodeUserInRecovery, Blocking: true, Meaning: "User status RECOVERY: password reset in progress, old password no longer works."},
		{Code: CodeUserPasswordExpired, Meaning: "User status PASSWORD_EXPIRED: can sign in but must change the password first."},
		{Code: CodeUserStatusUnknown, Inconclusive: true, Meaning: "User status is missing or not one oktool knows; access cannot be confirmed either way."},
		{Code: CodeAppInactive, Blocking: true, Meaning: "App status INACTIVE (or DELETED)."},
		{Code: CodeAppStatusUnknown, Inconclusive: true, Meaning: "App status is missing or not one oktool knows; access cannot be confirmed either way."},
		{Code: CodeNotAssigned, Blocking: true, Meaning: "User has no direct or group assignment to the app."},
		{Code: CodeNoMFAFactor, Meaning: "No ACTIVE MFA factor enrolled; blocks only if a sign-on policy requires MFA."},
		{Code: CodeGroupAttributionUnresolved, Meaning: "Okta confirms a group assignment to the app, but none of the app's currently assigned groups matches the user's visible group memberships. Not a blocker."},
		{Code: CodeBuiltInApp, Meaning: "The app is a built-in first-party Okta app (okta_enduser or okta_browser_plugin) that does not need an explicit assignment. Informational; does not guarantee sign-in."},
	}
}

// Facts contains the statuses and assignments for one resolved user and app.
// A caller should collect all facts successfully before evaluating them.
type Facts struct {
	UserStatus string
	AppStatus  string
	// AppName is the technical Okta app name (not the label).
	AppName        string
	DirectAssigned bool
	// GroupAssigned only means Okta reported GROUP scope for the user's app
	// assignment, whether or not a source group is visible. Assignment.GroupAssigned
	// in the result is broader: scope evidence OR a matching group membership.
	GroupAssigned  bool
	UserGroupIDs   []string
	AppGroupIDs    []string
	FactorStatuses []string
}

type Assignment struct {
	Direct   bool     `json:"direct"`
	GroupIDs []string `json:"group_ids"`
	// GroupAssigned: group assignment is evidenced, either by GROUP scope from
	// Okta or by a user group that is also assigned to the app.
	GroupAssigned bool `json:"group_assigned"`
	// GroupAttributionUnresolved: group assignment is confirmed but no source
	// group was identified; group_ids is then empty and nothing is invented.
	GroupAttributionUnresolved bool `json:"group_attribution_unresolved"`
}

type Reason struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
	Blocking    bool   `json:"blocking"`
	// Inconclusive: the input was missing or unrecognised (see CodeSpec).
	Inconclusive bool `json:"inconclusive"`
}

type Assessment struct {
	UserStatus       string     `json:"user_status"`
	AppStatus        string     `json:"app_status"`
	Assignment       Assignment `json:"assignment"`
	ActiveMFAFactors int        `json:"active_mfa_factors"`
	Blocked          bool       `json:"blocked"`      // at least one confirmed blocker
	Inconclusive     bool       `json:"inconclusive"` // some input was missing or unknown
	Reasons          []Reason   `json:"reasons"`
}

// Evaluate reports blockers visible in the supplied facts. A result without
// blockers does not guarantee sign-in: Okta can enforce session and app policies
// that these facts do not describe.
func Evaluate(facts Facts) Assessment {
	result := Assessment{
		UserStatus: facts.UserStatus,
		AppStatus:  facts.AppStatus,
		Assignment: Assignment{
			Direct:   facts.DirectAssigned,
			GroupIDs: sharedGroupIDs(facts.UserGroupIDs, facts.AppGroupIDs),
		},
		Reasons: []Reason{},
	}
	for _, status := range facts.FactorStatuses {
		if status == "ACTIVE" {
			result.ActiveMFAFactors++
		}
	}

	if r, ok := userStatusReason(facts.UserStatus); ok {
		result.Reasons = append(result.Reasons, r)
	}
	if r, ok := appStatusReason(facts.AppStatus); ok {
		result.Reasons = append(result.Reasons, r)
	}
	shared := len(result.Assignment.GroupIDs) > 0
	result.Assignment.GroupAssigned = facts.GroupAssigned || shared
	result.Assignment.GroupAttributionUnresolved = facts.GroupAssigned && !facts.DirectAssigned && !shared
	if result.Assignment.GroupAttributionUnresolved {
		result.Reasons = append(result.Reasons, Reason{
			Code:        CodeGroupAttributionUnresolved,
			Message:     "Okta confirms the user is assigned to the app through a group, but none of the app's currently assigned groups matches the user's visible group memberships.",
			Remediation: "Compare the groups currently assigned to the app with the user's visible group memberships in the Okta admin console.",
		})
	}
	if !result.Assignment.Direct && !result.Assignment.GroupAssigned && IsBuiltInApp(facts.AppName) {
		result.Reasons = append(result.Reasons, Reason{
			Code:        CodeBuiltInApp,
			Message:     "This is a built-in Okta app that does not require an explicit assignment; the missing assignment is expected. This does not guarantee sign-in.",
			Remediation: "No assignment is needed. If access still fails, check the user status and the applicable sign-in policies.",
		})
	} else if !result.Assignment.Direct && !result.Assignment.GroupAssigned {
		result.Reasons = append(result.Reasons, Reason{
			Code:        CodeNotAssigned,
			Message:     "The user has no direct or group assignment to the app.",
			Remediation: "Request access through an approved group assigned to the app or request a direct assignment.",
			Blocking:    true,
		})
	}
	if result.ActiveMFAFactors == 0 {
		result.Reasons = append(result.Reasons, Reason{
			Code:        CodeNoMFAFactor,
			Message:     "No active MFA factor was reported for the user.",
			Remediation: "Check the applicable sign-in policy and enroll an allowed factor if required.",
		})
	}

	result.Blocked = slices.ContainsFunc(result.Reasons, func(reason Reason) bool {
		return reason.Blocking
	})
	result.Inconclusive = slices.ContainsFunc(result.Reasons, func(reason Reason) bool {
		return reason.Inconclusive
	})
	return result
}

// userStatusReason maps an Okta user status to a reason. ok is false for ACTIVE.
func userStatusReason(status string) (r Reason, ok bool) {
	msg := func(text string) string {
		return fmt.Sprintf("The Okta user status is %s: %s", orUnknown(status), text)
	}
	switch status {
	case "ACTIVE":
		return Reason{}, false
	case "LOCKED_OUT":
		return Reason{Code: CodeUserLockedOut, Message: msg("locked out after failed sign-ins."),
			Remediation: "Ask an Okta admin to verify the lockout and unlock the account if appropriate.", Blocking: true}, true
	case "SUSPENDED":
		return Reason{Code: CodeUserSuspended, Message: msg("suspended by an admin."),
			Remediation: "Find out why the account was suspended before unsuspending it.", Blocking: true}, true
	case "DEPROVISIONED":
		return Reason{Code: CodeUserDeprovisioned, Message: msg("deactivated."),
			Remediation: "Confirm the person should have access (e.g. leaver/rehire) before reactivating.", Blocking: true}, true
	case "STAGED", "PROVISIONED":
		return Reason{Code: CodeUserNotActivated, Message: msg("the account was never activated."),
			Remediation: "Send or resend the activation email, or activate the user.", Blocking: true}, true
	case "RECOVERY":
		return Reason{Code: CodeUserInRecovery, Message: msg("a password reset is in progress."),
			Remediation: "The user must finish the password reset from the email/link they received.", Blocking: true}, true
	case "PASSWORD_EXPIRED":
		return Reason{Code: CodeUserPasswordExpired, Message: msg("the password has expired."),
			Remediation: "The user can sign in and will be asked to set a new password; no admin action needed.", Blocking: false}, true
	default:
		// Missing or a status Okta added after this code was written: we
		// don't know, so we must not claim a denial.
		return Reason{Code: CodeUserStatusUnknown, Message: msg("oktool does not recognise this status."),
			Remediation: "Check the user in the Okta admin console; update oktool if Okta added a new status.", Inconclusive: true}, true
	}
}

// appStatusReason maps an Okta app status to a reason. ok is false for ACTIVE.
func appStatusReason(status string) (r Reason, ok bool) {
	switch status {
	case "ACTIVE":
		return Reason{}, false
	case "INACTIVE", "DELETED":
		return Reason{Code: CodeAppInactive, Message: fmt.Sprintf("The Okta app status is %s, not ACTIVE.", status),
			Remediation: "Ask the app owner to confirm whether the app should be activated.", Blocking: true}, true
	default:
		return Reason{Code: CodeAppStatusUnknown,
			Message:     fmt.Sprintf("The Okta app status is %s: oktool does not recognise this status.", orUnknown(status)),
			Remediation: "Check the app in the Okta admin console; update oktool if Okta added a new status.", Inconclusive: true}, true
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

func sharedGroupIDs(userGroupIDs, appGroupIDs []string) []string {
	userGroups := make(map[string]struct{}, len(userGroupIDs))
	for _, id := range userGroupIDs {
		userGroups[id] = struct{}{}
	}
	shared := []string{}
	for _, id := range appGroupIDs {
		if _, exists := userGroups[id]; exists {
			shared = append(shared, id)
			delete(userGroups, id)
		}
	}
	slices.Sort(shared)
	return shared
}
