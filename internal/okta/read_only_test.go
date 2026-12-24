package okta

import (
	"context"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// wireRecorder is a fake Okta that records every request the SDK really sends
// (method + path) and answers with minimal synthetic data, enough for
// multi-request paths (ListAdmins reads assignees, then each user and roles).
type wireRecorder struct {
	mu   sync.Mutex
	reqs []string // "METHOD /path"
}

func (w *wireRecorder) handler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.reqs = append(w.reqs, req.Method+" "+req.URL.Path)
		w.mu.Unlock()
		p := req.URL.Path
		switch {
		case p == "/api/v1/iam/assignees/users":
			writeJSON(rw, 200, `{"value":[{"id":"00u1"},{"id":"00u2"}]}`)
		case p == "/api/v1/policies/simulate":
			writeJSON(rw, 200, `{"evaluation":[]}`)
		case strings.HasPrefix(p, "/api/v1/users/") && !strings.HasSuffix(p, "/roles") && strings.Count(p, "/") == 4:
			writeJSON(rw, 200, `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`)
		default:
			writeJSON(rw, 200, `[]`)
		}
	})
}

func (w *wireRecorder) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.reqs
	w.reqs = nil
	return out
}

const simulationRequest = "POST /api/v1/policies/simulate"

// disallowedWrites returns the requests that are not GET, except the fixed
// policy simulation when allowSimulation is set.
func disallowedWrites(reqs []string, allowSimulation bool) []string {
	var bad []string
	for _, r := range reqs {
		if strings.HasPrefix(r, "GET ") || (allowSimulation && r == simulationRequest) {
			continue
		}
		bad = append(bad, r)
	}
	return bad
}

// readerPaths exercises every exported method of the SDK reader (Reader, the
// PolicySimulator capability and the Prober) with valid-looking synthetic
// input. The drift guard below fails when a method has no entry.
func readerPaths(r *SDKReader) map[string]func(ctx context.Context) {
	now := time.Now().UTC()
	since, until := now.Add(-time.Hour), now
	ignore := func(_ ...any) {}
	return map[string]func(context.Context){
		"GetUser":          func(c context.Context) { ignore(r.GetUser(c, "00u1")) },
		"GetApp":           func(c context.Context) { ignore(r.GetApp(c, "0oa1")) },
		"GetAppConfig":     func(c context.Context) { ignore(r.GetAppConfig(c, "0oa1")) },
		"GetAppLinks":      func(c context.Context) { ignore(r.GetAppLinks(c, "0oa1")) },
		"ListApps":         func(c context.Context) { ignore(r.ListApps(c, "a")) },
		"GetAppAssignment": func(c context.Context) { ignore(r.GetAppAssignment(c, "0oa1", "00u1")) },
		"ListAppGroups":    func(c context.Context) { ignore(r.ListAppGroups(c, "0oa1")) },
		"ListAppUsers":     func(c context.Context) { ignore(r.ListAppUsers(c, "0oa1", "", 10)) },
		"ListAppGroupAssignments": func(c context.Context) {
			ignore(r.ListAppGroupAssignments(c, "0oa1", "", 20))
		},
		"GetAppAssignmentPresence": func(c context.Context) { ignore(r.GetAppAssignmentPresence(c, "0oa1")) },
		"ListUserGroups":           func(c context.Context) { ignore(r.ListUserGroups(c, "00u1")) },
		"ListUserGroupsPage":       func(c context.Context) { ignore(r.ListUserGroupsPage(c, "00u1", "", 10)) },
		"ListUsersByStatusPage": func(c context.Context) {
			ignore(r.ListUsersByStatusPage(c, "ACTIVE", "", 10))
		},
		"ListUsersBySearchPage":    func(c context.Context) { ignore(r.ListUsersBySearchPage(c, "alx", "", 10)) },
		"ListAppsPage":             func(c context.Context) { ignore(r.ListAppsPage(c, "a", "ACTIVE", "", 10)) },
		"ListUserAppsPage":         func(c context.Context) { ignore(r.ListUserAppsPage(c, "00u1abcd2EFGH3ij4k5L", "", 10)) },
		"ListGroupAppsPage":        func(c context.Context) { ignore(r.ListGroupAppsPage(c, "00g1", "", 10)) },
		"ListGroupStatsPage":       func(c context.Context) { ignore(r.ListGroupStatsPage(c, "", 10)) },
		"GetGroup":                 func(c context.Context) { ignore(r.GetGroup(c, "00g1")) },
		"ListGroupsByName":         func(c context.Context) { ignore(r.ListGroupsByName(c, "g")) },
		"ListGroupMembers":         func(c context.Context) { ignore(r.ListGroupMembers(c, "00g1", 5)) },
		"GetGroupMemberTotal":      func(c context.Context) { ignore(r.GetGroupMemberTotal(c, "00g1")) },
		"GetGroupMemberMatch":      func(c context.Context) { ignore(r.GetGroupMemberMatch(c, "00g1", "00u1")) },
		"ListGroupMembersPage":     func(c context.Context) { ignore(r.ListGroupMembersPage(c, "00g1", "", 5)) },
		"ListAdmins":               func(c context.Context) { ignore(r.ListAdmins(c, 5)) },
		"ListFactors":              func(c context.Context) { ignore(r.ListFactors(c, "00u1")) },
		"ListFactorDetails":        func(c context.Context) { ignore(r.ListFactorDetails(c, "00u1")) },
		"ListActiveFactorEvidence": func(c context.Context) { ignore(r.ListActiveFactorEvidence(c, "00u1")) },
		"ListUserDevices":          func(c context.Context) { ignore(r.ListUserDevices(c, "00u1")) },
		"ListDeviceAccounts":       func(c context.Context) { ignore(r.ListDeviceAccounts(c, "guo1", "00u1")) },
		"ListSessionStartFailures": func(c context.Context) {
			ignore(r.ListSessionStartFailures(c, SessionFailuresQuery{Actor: "00u1", Since: since, Until: until, Limit: 5}))
		},
		"ListUserChanges": func(c context.Context) {
			ignore(r.ListUserChanges(c, UserChangesQuery{UserID: "00u1abcdefghijklmnop", Since: since, Until: until, Limit: 5}))
		},
		"ListDeviceAccessEvents": func(c context.Context) {
			ignore(r.ListDeviceAccessEvents(c, DeviceAccessQuery{UserID: "00u1abcdefghijklmnop", Outcome: DeviceOutcomeAll, Since: since, Until: until, Limit: 5}))
		},
		"ListGroupMembershipEvents": func(c context.Context) {
			ignore(r.ListGroupMembershipEvents(c, GroupMembershipQuery{UserID: "00u1abcdefghijklmnop", GroupID: "00g1", Since: since, Until: until}))
		},
		"GetGroupRule": func(c context.Context) { ignore(r.GetGroupRule(c, "0pr1", "00g1")) },
		"ListSignInFailuresByIP": func(c context.Context) {
			ignore(r.ListSignInFailuresByIP(c, SprayQuery{Since: since, Until: until, MinUsers: MinSprayUsers, Top: 5}))
		},
		"ScanAppSSO": func(c context.Context) {
			ignore(r.ScanAppSSO(c, AppSSOQuery{AppID: "0oa1", Since: since, Until: until, Users: map[string]struct{}{"00u1": {}}}))
		},
		"GetLogEvent": func(c context.Context) {
			ignore(r.GetLogEvent(c, "6a7ba3f2-0000-4000-8000-000000000001", since, until, false))
		},
		"GetPolicySimulation": func(c context.Context) {
			ignore(r.GetPolicySimulation(c, PolicySimulationQuery{AppID: "0oa1", UserID: "00u1"}))
		},
		"ProbeRead": func(c context.Context) {
			for _, a := range []string{AreaUsers, AreaGroups, AreaApps, AreaLogs, AreaRoles} {
				ignore(r.ProbeRead(c, a))
			}
		},
	}
}

func exportedMethods(t reflect.Type) []string {
	var names []string
	for i := 0; i < t.NumMethod(); i++ {
		names = append(names, t.Method(i).Name)
	}
	sort.Strings(names)
	return names
}

// TestReaderPathsInventoryMatchesSDKReader fails when the reader gains or loses
// an exported method without this test's table (and so the wire test) knowing.
func TestReaderPathsInventoryMatchesSDKReader(t *testing.T) {
	table := readerPaths(nil)
	have := []string{"HTTPStats"} // Local snapshot only; not a Reader API path.
	for n := range table {
		have = append(have, n)
	}
	sort.Strings(have)
	want := exportedMethods(reflect.TypeOf(&SDKReader{}))
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("readerPaths is out of sync with SDKReader methods:\n table %v\n sdk   %v", have, want)
	}
	// Every interface method is a method of SDKReader too (so covered above).
	for _, it := range []reflect.Type{
		reflect.TypeOf((*Reader)(nil)).Elem(),
		reflect.TypeOf((*PolicySimulator)(nil)).Elem(),
		reflect.TypeOf((*Prober)(nil)).Elem(),
	} {
		for _, m := range exportedMethods(it) {
			if _, ok := table[m]; !ok {
				t.Errorf("%s.%s has no wire-test entry", it.Name(), m)
			}
		}
	}
}

// TestOnlyPolicySimulationIsNotGET observes the requests the real SDK sends
// for every reader path: all are GET, except the one fixed policy simulation.
func TestOnlyPolicySimulationIsNotGET(t *testing.T) {
	rec := &wireRecorder{}
	r := newTestReader(t, rec.handler(), Options{NoRetries: true})
	paths := readerPaths(r)
	names := make([]string, 0, len(paths))
	for n := range paths {
		names = append(names, n)
	}
	sort.Strings(names)
	total, posts := 0, 0
	for _, name := range names {
		rec.take()
		paths[name](context.Background())
		got := rec.take()
		if len(got) == 0 {
			t.Errorf("%s sent no request: the case is vacuous", name)
			continue
		}
		total += len(got)
		allowSim := name == "GetPolicySimulation"
		if bad := disallowedWrites(got, allowSim); len(bad) > 0 {
			t.Errorf("%s sent non-GET request(s): %v", name, bad)
		}
		for _, q := range got {
			if q == simulationRequest {
				posts++
				if !allowSim {
					t.Errorf("%s sent the policy simulation", name)
				}
			}
		}
		if allowSim && !contains(got, simulationRequest) {
			t.Errorf("%s did not send %s: %v", name, simulationRequest, got)
		}
		if name == "ListAdmins" && len(got) < 3 {
			t.Errorf("ListAdmins multi-request path not exercised: %v", got)
		}
	}
	if posts != 1 || total < len(names) {
		t.Errorf("posts=%d total=%d for %d paths", posts, total, len(names))
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// TestDisallowedWritesFlagsWrites keeps the predicate from passing vacuously.
func TestDisallowedWritesFlagsWrites(t *testing.T) {
	in := []string{"GET /api/v1/users", "POST /api/v1/users", "DELETE /api/v1/users/1", "POST /api/v1/policies/simulate", "PUT /api/v1/policies/simulate", "POST /api/v1/policies/simulate/x"}
	if got := disallowedWrites(in, true); len(got) != 4 {
		t.Errorf("with simulation allowed: %v", got)
	}
	if got := disallowedWrites(in, false); len(got) != 5 {
		t.Errorf("without: %v", got)
	}
}
