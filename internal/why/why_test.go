package why

import (
	"slices"
	"testing"
)

// blockingByCode comes from Codes(), so the published contract and Evaluate
// can't disagree.
var specByCode = func() map[string]CodeSpec {
	m := map[string]CodeSpec{}
	for _, c := range Codes() {
		m[c.Code] = c
	}
	return m
}()

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name    string
		facts   Facts
		groups  []string
		factors int
		blocked bool
		// inconclusive: some input was missing/unknown
		inconclusive bool
		codes        []string
	}{
		{
			name:    "direct assignment",
			facts:   Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
		},
		{
			name: "group assignment",
			facts: Facts{
				UserStatus:     "ACTIVE",
				AppStatus:      "ACTIVE",
				UserGroupIDs:   []string{"user-only", "group-b", "group-a", "group-a"},
				AppGroupIDs:    []string{"group-b", "app-only", "group-a", "group-b"},
				FactorStatuses: []string{"ACTIVE", "PENDING_ACTIVATION", "ACTIVE"},
			},
			groups:  []string{"group-a", "group-b"},
			factors: 2,
		},
		{
			name: "direct and group assignments",
			facts: Facts{
				UserStatus:     "ACTIVE",
				AppStatus:      "ACTIVE",
				DirectAssigned: true,
				UserGroupIDs:   []string{"group-a"},
				AppGroupIDs:    []string{"group-a"},
				FactorStatuses: []string{"ACTIVE"},
			},
			groups:  []string{"group-a"},
			factors: 1,
		},
		{
			name: "disjoint groups do not grant access",
			facts: Facts{
				UserStatus:     "ACTIVE",
				AppStatus:      "ACTIVE",
				UserGroupIDs:   []string{"user-only"},
				AppGroupIDs:    []string{"app-only"},
				FactorStatuses: []string{"ACTIVE"},
			},
			factors: 1,
			blocked: true,
			codes:   []string{"NOT_ASSIGNED"},
		},
		{
			name:    "suspended user with an assignment",
			facts:   Facts{UserStatus: "SUSPENDED", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
			blocked: true,
			codes:   []string{"USER_SUSPENDED"},
		},
		{
			name:    "password expired is advisory",
			facts:   Facts{UserStatus: "PASSWORD_EXPIRED", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
			codes:   []string{"USER_PASSWORD_EXPIRED"},
		},
		{
			name:    "staged user is not activated",
			facts:   Facts{UserStatus: "STAGED", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
			blocked: true,
			codes:   []string{"USER_NOT_ACTIVATED"},
		},
		{
			name:         "future user status is inconclusive, not a denial",
			facts:        Facts{UserStatus: "SOMETHING_NEW", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors:      1,
			inconclusive: true,
			codes:        []string{"USER_STATUS_UNKNOWN"},
		},
		{
			name:         "missing user status is inconclusive",
			facts:        Facts{UserStatus: "", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors:      1,
			inconclusive: true,
			codes:        []string{"USER_STATUS_UNKNOWN"},
		},
		{
			name:         "missing app status is inconclusive",
			facts:        Facts{UserStatus: "ACTIVE", AppStatus: "", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors:      1,
			inconclusive: true,
			codes:        []string{"APP_STATUS_UNKNOWN"},
		},
		{
			name:         "future app status is inconclusive",
			facts:        Facts{UserStatus: "ACTIVE", AppStatus: "ARCHIVED", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors:      1,
			inconclusive: true,
			codes:        []string{"APP_STATUS_UNKNOWN"},
		},
		{
			name:    "deleted app is a confirmed blocker",
			facts:   Facts{UserStatus: "ACTIVE", AppStatus: "DELETED", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
			blocked: true,
			codes:   []string{"APP_INACTIVE"},
		},
		{
			name:         "confirmed blocker plus unknown data: both flags set",
			facts:        Facts{UserStatus: "", AppStatus: "INACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors:      1,
			blocked:      true,
			inconclusive: true,
			codes:        []string{"USER_STATUS_UNKNOWN", "APP_INACTIVE"},
		},
		{
			name:    "inactive app with an assignment",
			facts:   Facts{UserStatus: "ACTIVE", AppStatus: "INACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			factors: 1,
			blocked: true,
			codes:   []string{"APP_INACTIVE"},
		},
		{
			name:  "pending factor is advisory",
			facts: Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"PENDING_ACTIVATION"}},
			codes: []string{"NO_MFA_FACTOR"},
		},
		{
			name:    "all findings in stable order",
			facts:   Facts{UserStatus: "LOCKED_OUT", AppStatus: "INACTIVE"},
			blocked: true,
			codes:   []string{"USER_LOCKED_OUT", "APP_INACTIVE", "NOT_ASSIGNED", "NO_MFA_FACTOR"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.facts)
			if got.UserStatus != tt.facts.UserStatus || got.AppStatus != tt.facts.AppStatus {
				t.Errorf("statuses = (%q, %q), want (%q, %q)", got.UserStatus, got.AppStatus, tt.facts.UserStatus, tt.facts.AppStatus)
			}
			if got.Assignment.Direct != tt.facts.DirectAssigned {
				t.Errorf("Direct = %t, want %t", got.Assignment.Direct, tt.facts.DirectAssigned)
			}
			if got.Assignment.GroupIDs == nil || !slices.Equal(got.Assignment.GroupIDs, tt.groups) {
				t.Errorf("GroupIDs = %#v, want %v (non-nil slice)", got.Assignment.GroupIDs, tt.groups)
			}
			if got.ActiveMFAFactors != tt.factors {
				t.Errorf("ActiveMFAFactors = %d, want %d", got.ActiveMFAFactors, tt.factors)
			}
			if got.Blocked != tt.blocked {
				t.Errorf("Blocked = %t, want %t", got.Blocked, tt.blocked)
			}
			if got.Inconclusive != tt.inconclusive {
				t.Errorf("Inconclusive = %t, want %t", got.Inconclusive, tt.inconclusive)
			}
			codes := make([]string, 0, len(got.Reasons))
			for _, reason := range got.Reasons {
				codes = append(codes, reason.Code)
				if reason.Message == "" || reason.Remediation == "" {
					t.Errorf("reason %q must have a message and remediation", reason.Code)
				}
				spec := specByCode[reason.Code]
				if reason.Blocking != spec.Blocking || reason.Inconclusive != spec.Inconclusive {
					t.Errorf("reason %q blocking/inconclusive = %t/%t, Codes() says %t/%t",
						reason.Code, reason.Blocking, reason.Inconclusive, spec.Blocking, spec.Inconclusive)
				}
			}
			if got.Reasons == nil || !slices.Equal(codes, tt.codes) {
				t.Errorf("reason codes = %v, want %v (non-nil reasons slice)", codes, tt.codes)
			}
		})
	}
}

// Every code Evaluate can emit must be documented in Codes(), and the
// published semantics must be consistent.
func TestCodesAreDocumented(t *testing.T) {
	statuses := []string{"", "ACTIVE", "LOCKED_OUT", "SUSPENDED", "DEPROVISIONED", "STAGED", "PROVISIONED", "RECOVERY", "PASSWORD_EXPIRED", "INACTIVE", "DELETED", "WHATEVER"}
	for _, us := range statuses {
		for _, as := range statuses {
			for _, r := range Evaluate(Facts{UserStatus: us, AppStatus: as}).Reasons {
				if _, ok := specByCode[r.Code]; !ok {
					t.Errorf("user=%q app=%q produced undocumented code %s", us, as, r.Code)
				}
			}
		}
	}
	for _, c := range Codes() {
		if c.Blocking && c.Inconclusive {
			t.Errorf("%s is both blocking and inconclusive", c.Code)
		}
	}
}

func TestGroupAssignmentEvidence(t *testing.T) {
	tests := []struct {
		name       string
		facts      Facts
		groupIDs   []string
		assigned   bool
		unresolved bool
		codes      []string
	}{
		{"group scope, no matching ids", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", GroupAssigned: true,
			UserGroupIDs: []string{"g1"}, AppGroupIDs: []string{"g2"}, FactorStatuses: []string{"ACTIVE"}},
			[]string{}, true, true, []string{CodeGroupAttributionUnresolved}},
		{"group scope, known group", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", GroupAssigned: true,
			UserGroupIDs: []string{"g1"}, AppGroupIDs: []string{"g1"}, FactorStatuses: []string{"ACTIVE"}},
			[]string{"g1"}, true, false, nil},
		{"direct plus matched membership", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", DirectAssigned: true,
			UserGroupIDs: []string{"g1"}, AppGroupIDs: []string{"g1"}, FactorStatuses: []string{"ACTIVE"}},
			[]string{"g1"}, true, false, nil},
		{"membership match without scope fact", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE",
			UserGroupIDs: []string{"g1"}, AppGroupIDs: []string{"g1"}, FactorStatuses: []string{"ACTIVE"}},
			[]string{"g1"}, true, false, nil},
		{"direct", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			[]string{}, false, false, nil},
		{"unassigned", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", FactorStatuses: []string{"ACTIVE"}},
			[]string{}, false, false, []string{CodeNotAssigned}},
		{"group scope keeps other blockers", Facts{UserStatus: "SUSPENDED", AppStatus: "INACTIVE", GroupAssigned: true},
			[]string{}, true, true, []string{CodeUserSuspended, CodeAppInactive, CodeGroupAttributionUnresolved, CodeNoMFAFactor}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.facts)
			a := got.Assignment
			if !slices.Equal(a.GroupIDs, tt.groupIDs) || a.GroupAssigned != tt.assigned || a.GroupAttributionUnresolved != tt.unresolved {
				t.Errorf("assignment = %+v", a)
			}
			var codes []string
			for _, r := range got.Reasons {
				codes = append(codes, r.Code)
				if r.Code == CodeGroupAttributionUnresolved && (r.Blocking || r.Inconclusive) {
					t.Errorf("attribution reason must be informational")
				}
			}
			if !slices.Equal(codes, tt.codes) {
				t.Errorf("codes = %v, want %v", codes, tt.codes)
			}
		})
	}
}

func TestBuiltInApps(t *testing.T) {
	active := func(name string) Facts {
		return Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", AppName: name, FactorStatuses: []string{"ACTIVE"}}
	}
	tests := []struct {
		name    string
		facts   Facts
		blocked bool
		codes   []string
	}{
		{"okta_enduser unassigned", active("okta_enduser"), false, []string{CodeBuiltInApp}},
		{"okta_browser_plugin unassigned", active("okta_browser_plugin"), false, []string{CodeBuiltInApp}},
		{"other app unassigned", active("slack"), true, []string{CodeNotAssigned}},
		{"label is not a name", active("Okta Dashboard"), true, []string{CodeNotAssigned}},
		{"case differs", active("OKTA_ENDUSER"), true, []string{CodeNotAssigned}},
		{"empty name", active(""), true, []string{CodeNotAssigned}},
		{"built-in with suspended user", Facts{UserStatus: "SUSPENDED", AppStatus: "ACTIVE", AppName: "okta_enduser", FactorStatuses: []string{"ACTIVE"}},
			true, []string{CodeUserSuspended, CodeBuiltInApp}},
		{"built-in with inactive app", Facts{UserStatus: "ACTIVE", AppStatus: "INACTIVE", AppName: "okta_enduser", FactorStatuses: []string{"ACTIVE"}},
			true, []string{CodeAppInactive, CodeBuiltInApp}},
		{"built-in with direct assignment", Facts{UserStatus: "ACTIVE", AppStatus: "ACTIVE", AppName: "okta_enduser", DirectAssigned: true, FactorStatuses: []string{"ACTIVE"}},
			false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.facts)
			var codes []string
			for _, r := range got.Reasons {
				codes = append(codes, r.Code)
			}
			if !slices.Equal(codes, tt.codes) {
				t.Errorf("codes = %v, want %v", codes, tt.codes)
			}
			if got.Blocked != tt.blocked || got.Inconclusive {
				t.Errorf("blocked=%v inconclusive=%v, want blocked=%v", got.Blocked, got.Inconclusive, tt.blocked)
			}
			for _, r := range got.Reasons {
				if r.Code == CodeBuiltInApp && (r.Blocking || r.Inconclusive || r.Message == "" || r.Remediation == "") {
					t.Errorf("BUILT_IN_APP must be informational with message and remediation: %+v", r)
				}
			}
		})
	}
	if s := specByCode[CodeBuiltInApp]; s.Blocking || s.Inconclusive {
		t.Errorf("spec must be informational: %+v", s)
	}
}
