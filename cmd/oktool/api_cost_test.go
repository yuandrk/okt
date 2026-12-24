package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// Synthetic API-cost baseline (see docs/api-measurements.md).
//
// Every command in the describe inventory is run through the real SDK reader
// against an in-process TLS httptest server that serves small synthetic JSON
// fixtures. The server counts actual HTTP attempts per "METHOD /path-template".
// Counts describe these fixtures only; they are not guarantees, not Okta
// quotas, and no real tenant, credential, browser or keychain is involved.
//
// Each case asserts its exact per-endpoint attempt counts and exit code. Run
// with OKTOOL_API_COST_REPORT=1 -v to print the observed table for the doc:
//
//	OKTOOL_API_COST_REPORT=1 go test ./cmd/oktool -run TestAPICostBaseline -v -count=1

type costServer struct {
	srv    *httptest.Server
	client *http.Client
	mu     sync.Mutex
	calls  []string // "METHOD template"
	pages  map[string]int
	// Size knobs for heavier cases: admin count, rows per page, pages offered.
	adminCount int
	pageSize   int
	pageCount  int
	logPages   int  // pages of SSO events offered by /api/v1/logs
	emptyLogs  bool // no events in any follow polling window
	// staleUsers makes /users return ACTIVE rows; staleLogin is their lastLogin.
	staleUsers bool
	staleLogin string
	// noFactors makes the factors endpoint return an empty list (users no-mfa).
	noFactors bool
	// statsGroups > 0 makes an unfiltered /groups?expand=stats return that many
	// groups with usersCount 0 (statsZero) or 5, plus a next link (statsNext).
	statsGroups int
	statsZero   bool
	statsNext   bool
	// orphanApps > 0 makes an unfiltered /apps return that many apps 0oaOrph000...
	// (orphanNext adds a next link). orphanMode decides what each app's
	// /users and /groups answer: "user" (one user), "group" (no user, one
	// group), anything else (nothing assigned).
	orphanApps int
	orphanNext bool
	orphanMode string
}

var (
	reUserID  = regexp.MustCompile(`^/api/v1/users/(00u[A-Za-z0-9]+)`)
	reGroupID = regexp.MustCompile(`^/api/v1/groups/(00g[A-Za-z0-9]+)`)
	reAppID   = regexp.MustCompile(`^/api/v1/apps/(0oa[A-Za-z0-9]+)`)
	reID      = regexp.MustCompile(`/(00[ugp][A-Za-z0-9]+|0oa[A-Za-z0-9]+|guo[A-Za-z0-9]+)`)
)

// template replaces opaque ids with placeholders so counts group per endpoint.
func template(path string) string {
	return reID.ReplaceAllString(path, "/{id}")
}

func newCostServer(t *testing.T) *costServer {
	t.Helper()
	c := &costServer{pages: map[string]int{}, pageSize: 1, pageCount: 1, logPages: 1}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	cl := c.srv.Client()
	tr := cl.Transport.(*http.Transport).Clone()
	addr := c.srv.Listener.Addr().String()
	tr.TLSClientConfig.InsecureSkipVerify = true // loopback httptest certificate, synthetic org host
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr) // never leaves the loopback server
	}
	cl.Transport = tr
	c.client = cl
	return c
}

func (c *costServer) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = nil
}

func (c *costServer) snapshot() (total int, byEndpoint map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	byEndpoint = map[string]int{}
	for _, k := range c.calls {
		byEndpoint[k]++
	}
	return len(c.calls), byEndpoint
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func costUser(id, login, status string) map[string]any {
	return map[string]any{
		"id": id, "status": status,
		"created": "2024-01-01T00:00:00.000Z", "activated": "2024-01-01T00:00:00.000Z",
		"lastLogin": "2026-01-01T00:00:00.000Z", "lastUpdated": "2026-01-01T00:00:00.000Z",
		"passwordChanged": "2025-01-01T00:00:00.000Z",
		"profile":         map[string]any{"login": login, "email": login, "firstName": "A", "lastName": "B"},
	}
}

func costGroup(id, name string) map[string]any {
	return map[string]any{
		"id": id, "type": "OKTA_GROUP", "created": "2024-01-01T00:00:00.000Z",
		"lastUpdated": "2025-01-01T00:00:00.000Z", "lastMembershipUpdated": "2025-01-01T00:00:00.000Z",
		"profile": map[string]any{"name": name, "description": "synthetic"},
	}
}

func costApp(id, label string) map[string]any {
	return map[string]any{
		"id": id, "name": "slack", "label": label, "status": "ACTIVE", "signOnMode": "SAML_2_0",
		"created": "2024-01-01T00:00:00.000Z", "lastUpdated": "2025-01-01T00:00:00.000Z",
		"settings": map[string]any{"app": map[string]any{}, "signOn": map[string]any{}},
		"_links":   map[string]any{"appLinks": []any{map[string]any{"name": "slack_1", "href": "https://example.invalid/home", "type": "text/html"}}},
	}
}

func costLog(uuid, eventType, outcome string, published time.Time) map[string]any {
	return map[string]any{
		"uuid": uuid, "eventType": eventType, "published": published.Format("2006-01-02T15:04:05.000Z"),
		"displayMessage": "synthetic", "severity": "INFO",
		"actor":                 map[string]any{"id": "00u1abcd2EFGH3ij4k5L", "type": "User", "alternateId": "alice@example.com", "displayName": "Alice"},
		"outcome":               map[string]any{"result": outcome, "reason": "synthetic"},
		"target":                []any{map[string]any{"id": "00u1", "type": "User", "alternateId": "alice@example.com"}},
		"client":                map[string]any{"ipAddress": "203.0.113.7", "userAgent": map[string]any{"rawUserAgent": "x"}},
		"authenticationContext": map[string]any{"externalSessionId": "s1"},
		"transaction":           map[string]any{"id": "t1", "type": "WEB"},
	}
}

func (c *costServer) serve(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	c.mu.Lock()
	c.calls = append(c.calls, r.Method+" "+template(path))
	c.mu.Unlock()
	q := r.URL.Query()
	now := time.Now().UTC()

	switch {
	case path == "/api/v1/policies/simulate" && r.Method == http.MethodPost && q.Get("expand") == "EVALUATED":
		writeJSON(w, 200, map[string]any{"evaluation": []any{map[string]any{"policyType": "ACCESS_POLICY", "status": "MATCH"}}})
	// ---- users ----
	case path == "/api/v1/users" && r.Method == http.MethodGet:
		users := []any{}
		for i := 0; i < c.pageSize; i++ {
			u := costUser(fmt.Sprintf("00u%dabcd2EFGH3ij4k5L", i+1), fmt.Sprintf("u%d@example.com", i+1), "LOCKED_OUT")
			if c.staleUsers {
				u["status"], u["lastLogin"] = "ACTIVE", c.staleLogin
			}
			users = append(users, u)
		}
		c.nextLink(w, r, "after")
		writeJSON(w, 200, users)
	case regexp.MustCompile(`^/api/v1/users/[^/]+/groups$`).MatchString(path):
		writeJSON(w, 200, []any{costGroup("00gSyn1", "Admins")})
	case regexp.MustCompile(`^/api/v1/users/[^/]+/factors$`).MatchString(path):
		if c.noFactors {
			writeJSON(w, 200, []any{})
			return
		}
		writeJSON(w, 200, []any{map[string]any{"id": "ufs1", "factorType": "token:software:totp", "provider": "OKTA", "status": "ACTIVE", "created": "2024-01-01T00:00:00.000Z", "lastUpdated": "2025-01-01T00:00:00.000Z", "profile": map[string]any{}}})
	case regexp.MustCompile(`^/api/v1/users/[^/]+/roles$`).MatchString(path):
		writeJSON(w, 200, []any{map[string]any{"id": "ra1", "type": "SUPER_ADMIN", "label": "Super Administrator", "status": "ACTIVE", "assignmentType": "USER"}})
	case regexp.MustCompile(`^/api/v1/users/[^/]+/devices$`).MatchString(path):
		writeJSON(w, 200, []any{map[string]any{"created": "2025-01-01T00:00:00.000Z", "deviceUserId": "duo1", "device": map[string]any{"id": "guoSyn1", "status": "ACTIVE", "profile": map[string]any{"displayName": "Mac", "platform": "MACOS", "registered": true}}}})
	case path == "/api/v1/devices/guoSyn1/os-accounts":
		writeJSON(w, 200, []any{})
	case regexp.MustCompile(`^/api/v1/users/[^/]+/appLinks$`).MatchString(path):
		writeJSON(w, 200, []any{})
	case reUserID.MatchString(path) || strings.HasPrefix(path, "/api/v1/users/"):
		id := strings.TrimPrefix(path, "/api/v1/users/")
		uid, login := "00u1abcd2EFGH3ij4k5L", "alice@example.com"
		switch {
		case id == "bob@example.com":
			uid, login = "00u2abcd2EFGH3ij4k5L", id
		case strings.HasPrefix(id, "00u"):
			uid, login = id, strings.ToLower(id)+"@example.com"
		}
		writeJSON(w, 200, costUser(uid, login, "LOCKED_OUT"))

	// ---- groups ----
	case path == "/api/v1/groups" && r.Method == http.MethodGet && c.statsGroups > 0 && r.URL.Query().Get("expand") == "stats" && !r.URL.Query().Has("filter") && !r.URL.Query().Has("q"):
		count := 5
		if c.statsZero {
			count = 0
		}
		gs := []any{}
		for i := 0; i < c.statsGroups; i++ {
			g := costGroup(fmt.Sprintf("00gStat%03d", i), fmt.Sprintf("Group %03d", i))
			g["_embedded"] = map[string]any{"stats": map[string]any{"usersCount": count}}
			gs = append(gs, g)
		}
		if c.statsNext {
			w.Header().Set("Link", fmt.Sprintf("<https://%s/api/v1/groups?limit=%s&expand=stats&after=nextcur>; rel=\"next\"", r.Host, r.URL.Query().Get("limit")))
		}
		writeJSON(w, 200, gs)
	case path == "/api/v1/groups" && r.Method == http.MethodGet:
		writeJSON(w, 200, []any{costGroup("00gSyn1", "Admins")})
	case regexp.MustCompile(`^/api/v1/groups/[^/]+/users$`).MatchString(path):
		users := []any{}
		for i := 0; i < c.pageSize; i++ {
			users = append(users, costUser(fmt.Sprintf("00u%dabcd2EFGH3ij4k5L", i+1), fmt.Sprintf("u%d@example.com", i+1), "ACTIVE"))
		}
		c.nextLink(w, r, "after")
		writeJSON(w, 200, users)
	case regexp.MustCompile(`^/api/v1/groups/[^/]+/apps$`).MatchString(path):
		c.nextLink(w, r, "after")
		writeJSON(w, 200, []any{costApp("0oaSyn1", "Slack")})
	case regexp.MustCompile(`^/api/v1/groups/[^/]+/roles$`).MatchString(path):
		writeJSON(w, 200, []any{})
	case reGroupID.MatchString(path):
		// A direct lookup answers for the requested ID (the SDK checks the echo).
		writeJSON(w, 200, costGroup(reGroupID.FindStringSubmatch(path)[1], "Admins"))

	// ---- apps ----
	case path == "/api/v1/apps" && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Query().Get("filter"), "user.id eq "):
		// user access: flat _embedded.user = {id, scope, status}; one GROUP row.
		uid := strings.Trim(strings.TrimPrefix(r.URL.Query().Get("filter"), "user.id eq "), `"`)
		app := costApp("0oaSyn1", "Slack")
		app["_embedded"] = map[string]any{"user": map[string]any{"id": uid, "scope": "GROUP", "status": "ACTIVE"}}
		writeJSON(w, 200, []any{app})
	case path == "/api/v1/apps" && r.Method == http.MethodGet && c.orphanApps > 0:
		as := []any{}
		for i := 0; i < c.orphanApps; i++ {
			as = append(as, costApp(fmt.Sprintf("0oaOrph%03d", i), fmt.Sprintf("App %03d", i)))
		}
		if c.orphanNext {
			w.Header().Set("Link", fmt.Sprintf("<https://%s/api/v1/apps?limit=%s&after=nextcur>; rel=\"next\"", r.Host, r.URL.Query().Get("limit")))
		}
		writeJSON(w, 200, as)
	case c.orphanApps > 0 && regexp.MustCompile(`^/api/v1/apps/[^/]+/users$`).MatchString(path):
		if c.orphanMode == "user" {
			writeJSON(w, 200, []any{map[string]any{"id": "00u1abcd2EFGH3ij4k5L", "scope": "USER", "status": "ACTIVE"}})
		} else {
			writeJSON(w, 200, []any{})
		}
	case c.orphanApps > 0 && regexp.MustCompile(`^/api/v1/apps/[^/]+/groups$`).MatchString(path):
		if c.orphanMode == "group" {
			writeJSON(w, 200, []any{map[string]any{"id": "00gSyn1", "priority": 0}})
		} else {
			writeJSON(w, 200, []any{})
		}
	case path == "/api/v1/apps" && r.Method == http.MethodGet:
		c.nextLink(w, r, "after")
		writeJSON(w, 200, []any{costApp("0oaSyn1", "Slack")})
	case regexp.MustCompile(`^/api/v1/apps/[^/]+/groups$`).MatchString(path):
		writeJSON(w, 200, []any{map[string]any{"id": "00gSyn1", "priority": 0, "_embedded": map[string]any{"group": map[string]any{"profile": map[string]any{"name": "Admins"}}}}})
	case regexp.MustCompile(`^/api/v1/apps/[^/]+/users$`).MatchString(path):
		c.nextLink(w, r, "after")
		writeJSON(w, 200, []any{map[string]any{"id": "00u1abcd2EFGH3ij4k5L", "scope": "USER", "status": "ACTIVE", "created": "2024-01-01T00:00:00.000Z", "lastUpdated": "2025-01-01T00:00:00.000Z", "_embedded": map[string]any{"user": map[string]any{"status": "ACTIVE", "profile": map[string]any{"login": "alice@example.com"}}}}})
	case regexp.MustCompile(`^/api/v1/apps/[^/]+/users/[^/]+$`).MatchString(path):
		writeJSON(w, 200, map[string]any{"id": "00u1abcd2EFGH3ij4k5L", "scope": "USER", "status": "ACTIVE", "created": "2024-01-01T00:00:00.000Z", "lastUpdated": "2025-01-01T00:00:00.000Z"})
	case reAppID.MatchString(path):
		id := reAppID.FindStringSubmatch(path)[1] // echo the requested ID, as Okta does
		writeJSON(w, 200, costApp(id, "Slack"))

	// ---- roles / admins ----
	case strings.HasPrefix(path, "/api/v1/iam/assignees/users"):
		adm := []any{}
		for i := 0; i < c.adminCount; i++ {
			adm = append(adm, map[string]any{"id": fmt.Sprintf("00uAdm%d", i+1), "_links": map[string]any{}})
		}
		writeJSON(w, 200, map[string]any{"value": adm, "_links": map[string]any{}})
	case strings.HasPrefix(path, "/api/v1/iam/roles"), strings.HasPrefix(path, "/api/v1/iam/resource-sets"):
		writeJSON(w, 200, map[string]any{"roles": []any{}, "resource-sets": []any{}})

	// ---- system log ----
	case path == "/api/v1/logs":
		if c.emptyLogs {
			writeJSON(w, 200, []any{})
			return
		}
		if strings.Contains(q.Get("filter"), "target.id eq") && !strings.Contains(q.Get("filter"), "user.authentication.sso") {
			// Any /logs query filtering on target.id (and not the SSO scan) gets an
			// empty list: a valid "no matching events" answer.
			writeJSON(w, 200, []any{})
			return
		}
		ev := []any{costLog("5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d", "user.session.start", "FAILURE", now.Add(-time.Hour))}
		if strings.Contains(q.Get("filter"), "user.authentication.sso") {
			c.nextLinkN(w, r, "after", c.logPages)
			c.mu.Lock()
			page := c.pages[path]
			c.mu.Unlock()
			if page == 0 {
				page = 1
			}
			e := costLog(fmt.Sprintf("7c9a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c%02d", page), "user.authentication.sso", "SUCCESS", now.Add(-time.Duration(page)*time.Hour))
			e["target"] = []any{map[string]any{"id": "0oaSyn1", "type": "AppInstance", "displayName": "Slack"}}
			ev = []any{e}
		}
		writeJSON(w, 200, ev)

	case strings.HasPrefix(path, "/api/v1/policies"):
		writeJSON(w, 200, []any{})
	default:
		writeJSON(w, 404, map[string]any{"errorCode": "E0000007", "errorSummary": "synthetic: no fixture for " + template(path)})
	}
}

// nextLink offers pageCount pages of a list endpoint (see nextLinkN).
func (c *costServer) nextLink(w http.ResponseWriter, r *http.Request, param string) {
	c.nextLinkN(w, r, param, c.pageCount)
}

// nextLinkN emits a Link rel=next header on all but the last of total pages, so
// pagination cases can be measured. Pages are counted per path.
func (c *costServer) nextLinkN(w http.ResponseWriter, r *http.Request, param string, total int) {
	if total <= 1 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := r.URL.Path
	c.pages[key]++
	if c.pages[key] < total {
		extra := ""
		if sq := r.URL.Query().Get("search"); sq != "" {
			extra = "&search=" + url.QueryEscape(sq) // search pages must echo the expression
		}
		w.Header().Add("Link", fmt.Sprintf(`<https://%s%s?%s=cursor%d&limit=%s%s>; rel="next"`, r.Host, r.URL.Path, param, c.pages[key], r.URL.Query().Get("limit"), extra))
	}
}

// ---------------------------------------------------------------------------

// reqs is an exact expected request multiset: "METHOD template" -> count.
type reqs map[string]int

type costCase struct {
	name  string
	cmd   string // describe inventory entry this case belongs to
	args  []string
	setup func(c *costServer)
	exit  int  // expected exit code (exitOK, or exitProblem for a finding)
	want  reqs // exact per-endpoint attempts; any other request fails the case
}

func costRoot(c *costServer, onReader func(*okta.SDKReader)) deps {
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "SYNTH-COST-TOKEN"}
	d := depsWith(func(k string) string { return env[k] }, nil)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	d.newReader = func(cfg config.Config) (okta.Reader, error) {
		r, err := okta.NewSDKReader(cfg.OrgURL, cfg.Token, okta.Options{HTTPClient: c.client, NoRetries: true})
		if err == nil {
			onReader(r)
		}
		return r, err
	}
	return d
}

func costCases() []costCase {
	const appRef = "0oa1abcd2EFGH3ij4k5L" // a direct, valid 20-character app ID
	const ev = "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d"
	const (
		alice = "alice@example.com"
		aID   = "00u1abcd2EFGH3ij4k5L"
		gIDa  = "00g1abcd2EFGH3ij4k5A"
		gIDb  = "00g1abcd2EFGH3ij4k5B"
		uget  = "GET /api/v1/users/" + alice
		uid   = "GET /api/v1/users/{id}"
		ugrp  = "GET /api/v1/users/{id}/groups"
		apps  = "GET /api/v1/apps"
		app   = "GET /api/v1/apps/{id}"
		grps  = "GET /api/v1/groups"
		logs  = "GET /api/v1/logs"
	)
	heavy := func(admins, size, pages int) func(*costServer) {
		return func(c *costServer) { c.adminCount, c.pageSize, c.pageCount = admins, size, pages }
	}
	return []costCase{
		{name: "whoami", cmd: "whoami", args: []string{"whoami", "-o", "json"},
			want: reqs{"GET /api/v1/users/me": 1}},
		{name: "doctor", cmd: "doctor", args: []string{"doctor", "-o", "json"},
			want: reqs{"GET /api/v1/users": 1, grps: 1, apps: 1, "GET /api/v1/iam/assignees/users": 1, logs: 1}},
		// why exits 1: the fixture's verdict is a finding, not a tool error.
		{name: "why (login, app label)", cmd: "why", args: []string{"why", alice, "Slack", "-o", "json"}, exit: exitProblem,
			want: reqs{apps: 1, uget: 1, ugrp: 1, "GET /api/v1/users/{id}/factors": 1, "GET /api/v1/apps/{id}/groups": 1, "GET /api/v1/apps/{id}/users/{id}": 1}},
		{name: "access check (login, app label)", cmd: "access check", args: []string{"access", "check", alice, "Slack", "-o", "json"}, exit: exitProblem,
			want: reqs{apps: 1, uget: 1, ugrp: 1, "GET /api/v1/users/{id}/factors": 1, "GET /api/v1/apps/{id}/groups": 1, "GET /api/v1/apps/{id}/users/{id}": 1}},
		{name: "user get (login)", cmd: "user get", args: []string{"user", "get", alice, "-o", "json"},
			want: reqs{uget: 1, ugrp: 1, "GET /api/v1/users/{id}/factors": 1}},
		{name: "users (1 page, 1 row)", cmd: "users", args: []string{"users", "--status", "LOCKED_OUT", "-o", "json"},
			want: reqs{"GET /api/v1/users": 1}},
		{name: "users (--limit 200, 200 rows, server offers a next page)", cmd: "users", args: []string{"users", "--status", "LOCKED_OUT", "--limit", "200", "-o", "json"}, setup: heavy(0, 200, 3),
			want: reqs{"GET /api/v1/users": 1}},
		{name: "users stale (old login)", cmd: "users stale", args: []string{"users", "stale", "-o", "json"},
			setup: func(c *costServer) { c.staleUsers, c.staleLogin, c.pageSize = true, "2000-01-01T00:00:00.000Z", 1 },
			want:  reqs{"GET /api/v1/users": 1}},
		{name: "users stale (no matches, server offers a next page)", cmd: "users stale", args: []string{"users", "stale", "--limit", "200", "-o", "json"},
			setup: func(c *costServer) {
				c.staleUsers, c.staleLogin, c.pageSize, c.pageCount = true, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), 200, 3
			},
			want: reqs{"GET /api/v1/users": 1}},
		{name: "users no-mfa (1 active, no reported factors)", cmd: "users no-mfa", args: []string{"users", "no-mfa", "-o", "json"},
			setup: func(c *costServer) {
				c.staleUsers, c.staleLogin, c.pageSize, c.noFactors = true, "2000-01-01T00:00:00.000Z", 1, true
			},
			want: reqs{"GET /api/v1/users": 1, "GET /api/v1/users/{id}/factors": 1}},
		{name: "users no-mfa (--limit 20, 20 active with a factor, server offers a next page)", cmd: "users no-mfa", args: []string{"users", "no-mfa", "--limit", "20", "-o", "json"},
			setup: func(c *costServer) {
				c.staleUsers, c.staleLogin, c.pageSize, c.pageCount = true, "2000-01-01T00:00:00.000Z", 20, 3
			},
			want: reqs{"GET /api/v1/users": 1, "GET /api/v1/users/{id}/factors": 20}},
		{name: "audit (1 active, old login, no reported factors)", cmd: "audit", args: []string{"audit", "-o", "json"},
			setup: func(c *costServer) {
				c.staleUsers, c.staleLogin, c.pageSize, c.noFactors = true, "2000-01-01T00:00:00.000Z", 1, true
			},
			want: reqs{"GET /api/v1/users": 1, "GET /api/v1/users/{id}/factors": 1}},
		{name: "audit (--limit 20, 20 active recent with a factor, server offers a next page)", cmd: "audit", args: []string{"audit", "--limit", "20", "-o", "json"},
			setup: func(c *costServer) {
				c.staleUsers, c.staleLogin, c.pageSize, c.pageCount = true, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), 20, 3
			},
			want: reqs{"GET /api/v1/users": 1, "GET /api/v1/users/{id}/factors": 20}},
		{name: "user search (1 page, 1 row)", cmd: "user search", args: []string{"user", "search", "alice", "-o", "json"},
			want: reqs{"GET /api/v1/users": 1}},
		{name: "user search (--limit 200, 200 rows, server offers a next page)", cmd: "user search", args: []string{"user", "search", "alice", "--limit", "200", "-o", "json"}, setup: heavy(0, 200, 3),
			want: reqs{"GET /api/v1/users": 1}},
		{name: "apps (1 page)", cmd: "apps", args: []string{"apps", "-o", "json"},
			want: reqs{apps: 1}},
		{name: "user factors (login)", cmd: "user factors", args: []string{"user", "factors", alice, "-o", "json"},
			want: reqs{uget: 1, "GET /api/v1/users/{id}/factors": 1}},
		{name: "user devices (login)", cmd: "user devices", args: []string{"user", "devices", alice, "-o", "json"},
			want: reqs{uget: 1, "GET /api/v1/users/{id}/devices": 1}},
		{name: "user psso (login)", cmd: "user psso", args: []string{"user", "psso", alice, "-o", "json"},
			want: reqs{uget: 1, "GET /api/v1/users/{id}/devices": 1, "GET /api/v1/devices/{id}/os-accounts": 1}},
		{name: "user diff (logins)", cmd: "user diff", args: []string{"user", "diff", alice, "bob@example.com", "-o", "json"},
			want: reqs{uget: 1, "GET /api/v1/users/bob@example.com": 1, ugrp: 2}},
		{name: "user access (login, 1 GROUP row)", cmd: "user access", args: []string{"user", "access", alice, "-o", "json"},
			want: reqs{uget: 1, apps: 1, ugrp: 1, "GET /api/v1/apps/{id}/groups": 1}},
		{name: "user peers (login)", cmd: "user peers", args: []string{"user", "peers", alice, "-o", "json"},
			want: reqs{uget: 1, ugrp: 1, "GET /api/v1/groups/{id}/users": 1}},
		// The second GET /groups is the separate expand=stats member-total read.
		{name: "group members (name, 1 page)", cmd: "group members", args: []string{"group", "members", "Admins", "-o", "json"},
			want: reqs{grps: 2, "GET /api/v1/groups/{id}/users": 1}},
		{name: "group apps (group ID, 1 page)", cmd: "group apps", args: []string{"group", "apps", gIDa, "-o", "json"},
			want: reqs{"GET /api/v1/groups/{id}": 1, "GET /api/v1/groups/{id}/apps": 1}},
		{name: "group apps (group name, 1 page)", cmd: "group apps", args: []string{"group", "apps", "Admins", "-o", "json"},
			want: reqs{grps: 1, "GET /api/v1/groups/{id}/apps": 1}},
		{name: "group empty (1 explicit zero)", cmd: "group empty", args: []string{"group", "empty", "-o", "json"}, setup: func(c *costServer) { c.statsGroups, c.statsZero = 1, true },
			want: reqs{grps: 1}},
		{name: "group empty (200 groups, no matches, next page)", cmd: "group empty", args: []string{"group", "empty", "--limit", "200", "-o", "json"}, setup: func(c *costServer) { c.statsGroups, c.statsNext = 200, true },
			want: reqs{grps: 1}},
		{name: "group diff (two distinct group IDs)", cmd: "group diff", args: []string{"group", "diff", gIDa, gIDb, "-o", "json"},
			want: reqs{"GET /api/v1/groups/{id}": 2, "GET /api/v1/groups/{id}/users": 2}},
		{name: "group diff (identical group ID)", cmd: "group diff", args: []string{"group", "diff", gIDa, gIDa, "-o", "json"},
			want: reqs{"GET /api/v1/groups/{id}": 1, "GET /api/v1/groups/{id}/users": 1}},
		{name: "group source (user ID, group name)", cmd: "group source", args: []string{"group", "source", aID, "Admins", "-o", "json"},
			want: reqs{grps: 1, uid: 1, ugrp: 1, logs: 1}},
		{name: "app get (label)", cmd: "app get", args: []string{"app", "get", "Slack", "-o", "json"},
			want: reqs{apps: 1, app: 1}},
		{name: "app get (20-char ID)", cmd: "app get", args: []string{"app", "get", appRef, "-o", "json"},
			want: reqs{app: 1}},
		{name: "app link (label)", cmd: "app link", args: []string{"app", "link", "Slack", "-o", "json"},
			want: reqs{apps: 1, app: 1}},
		{name: "app link (20-char ID)", cmd: "app link", args: []string{"app", "link", appRef, "-o", "json"},
			want: reqs{app: 1}},
		{name: "app members (label, 1 page)", cmd: "app members", args: []string{"app", "members", "Slack", "-o", "json"},
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/groups": 1, "GET /api/v1/apps/{id}/users": 1}},
		{name: "app orphaned (1 app, assigned user)", cmd: "app orphaned", args: []string{"app", "orphaned", "--limit", "1", "-o", "json"}, setup: func(c *costServer) { c.orphanApps, c.orphanMode = 1, "user" },
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/users": 1}},
		{name: "app orphaned (1 app, group assignment only)", cmd: "app orphaned", args: []string{"app", "orphaned", "--limit", "1", "-o", "json"}, setup: func(c *costServer) { c.orphanApps, c.orphanMode = 1, "group" },
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/users": 1, "GET /api/v1/apps/{id}/groups": 1}},
		{name: "app orphaned (10 unassigned apps, next page)", cmd: "app orphaned", args: []string{"app", "orphaned", "--limit", "10", "-o", "json"}, setup: func(c *costServer) { c.orphanApps, c.orphanNext = 10, true },
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/users": 10, "GET /api/v1/apps/{id}/groups": 10}},
		{name: "app unused (label)", cmd: "app unused", args: []string{"app", "unused", "Slack", "-o", "json"},
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/users": 1, logs: 1}},
		{name: "app unused (label, SSO log scan over 3 pages)", cmd: "app unused", args: []string{"app", "unused", "Slack", "-o", "json"}, setup: func(c *costServer) { c.logPages = 3 },
			want: reqs{apps: 1, "GET /api/v1/apps/{id}/users": 1, logs: 3}},
		{name: "open user (login)", cmd: "open user", args: []string{"open", "user", alice, "-o", "json"},
			want: reqs{uget: 1}},
		{name: "open app (label)", cmd: "open app", args: []string{"open", "app", "Slack", "-o", "json"},
			want: reqs{apps: 1}},
		{name: "open group (name)", cmd: "open group", args: []string{"open", "group", "Admins", "-o", "json"},
			want: reqs{grps: 1}},
		{name: "admins (0 admins)", cmd: "admins", args: []string{"admins", "-o", "json"},
			want: reqs{"GET /api/v1/iam/assignees/users": 1}},
		{name: "admins (25 admins)", cmd: "admins", args: []string{"admins", "-o", "json"}, setup: heavy(25, 1, 1),
			want: reqs{"GET /api/v1/iam/assignees/users": 1, uid: 25, "GET /api/v1/users/{id}/roles": 25}},
		{name: "logs failures (login)", cmd: "logs failures", args: []string{"logs", "failures", "--user", alice, "-o", "json"},
			want: reqs{logs: 1}},
		{name: "logs changes (user ID)", cmd: "logs changes", args: []string{"logs", "changes", "--user", aID, "-o", "json"},
			want: reqs{uid: 1, logs: 1}},
		{name: "logs device-access (user ID)", cmd: "logs device-access", args: []string{"logs", "device-access", "--user", aID, "-o", "json"},
			want: reqs{uid: 1, logs: 1}},
		{name: "logs spray", cmd: "logs spray", args: []string{"logs", "spray", "-o", "json"},
			want: reqs{logs: 1}},
		{name: "user timeline (user ID)", cmd: "user timeline", args: []string{"user", "timeline", aID, "-o", "json"},
			want: reqs{uid: 1, logs: 2}},
		{name: "user fastpass (user ID)", cmd: "user fastpass", args: []string{"user", "fastpass", aID, "-o", "json"},
			want: reqs{uid: 1, "GET /api/v1/users/{id}/factors": 1, "GET /api/v1/users/{id}/devices": 1, logs: 1}},
		{name: "user troubleshoot (user ID)", cmd: "user troubleshoot", args: []string{"user", "troubleshoot", aID, "-o", "json"},
			want: reqs{uid: 1, "GET /api/v1/users/{id}/factors": 1, logs: 1}},
		{name: "event", cmd: "event", args: []string{"event", ev, "-o", "json"},
			want: reqs{logs: 1}},
	}
}

// Commands in the describe inventory that never reach Okta, with the reason.
var costLocalCommands = map[string]string{
	"config":     "local: prints effective configuration, no reader",
	"describe":   "local: prints the command contract",
	"init":       "local/auth: interactive browser sign-in; talks to the OAuth endpoints, not the Management API; not measurable offline",
	"login":      "local/auth: interactive browser sign-in; not measurable offline",
	"logout":     "local: deletes the saved session from the OS secure store",
	"mac status": "local: reads this Mac only, no reader",
	"update":     "local: checks GitHub releases through the gh CLI (GitHub only, never Okta)",
}

type costResult struct {
	Case       costCase
	Exit       int
	Total      int
	ByEndpoint map[string]int
}

func measureCost(t *testing.T, tc costCase) costResult {
	t.Helper()
	c := newCostServer(t)
	if tc.setup != nil {
		tc.setup(c)
	}
	prevNow := logsNow
	logsNow = func() time.Time { return time.Now().UTC() }
	t.Cleanup(func() { logsNow = prevNow })
	c.reset()
	var reader *okta.SDKReader
	d := costRoot(c, func(r *okta.SDKReader) {
		if reader != nil {
			t.Fatal("multiple readers: one reader's counters would not cover this run")
		}
		reader = r
	})
	code, stdout, stderr := runCLI(t, d, tc.args...)
	total, by := c.snapshot()
	if reader == nil {
		t.Fatal("command did not construct a Management API reader")
	}
	if got := reader.HTTPStats().Attempts; got != uint64(total) {
		t.Errorf("reader counted %d attempts, server received %d", got, total)
	}
	if code == exitError && os.Getenv("OKTOOL_API_COST_REPORT") != "" {
		fmt.Printf("FAILDETAIL | %s | %.300s | %.200s\n", tc.name, strings.ReplaceAll(stdout, "\n", " "), strings.ReplaceAll(stderr, "\n", " "))
	}
	return costResult{Case: tc, Exit: code, Total: total, ByEndpoint: by}
}

func TestAPICostBaseline(t *testing.T) {
	cases := costCases()
	var results []costResult
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.cmd] = true
		t.Run(tc.name, func(t *testing.T) {
			r := measureCost(t, tc)
			results = append(results, r)
			// Only reads: no POST (or any non-GET) in any of these cases.
			for ep := range r.ByEndpoint {
				if !strings.HasPrefix(ep, "GET ") {
					t.Errorf("non-GET request %s", ep)
				}
			}
			if r.Exit != tc.exit {
				t.Errorf("exit = %d, want %d", r.Exit, tc.exit)
			}
			wantTotal := 0
			for ep, n := range tc.want {
				wantTotal += n
				if r.ByEndpoint[ep] != n {
					t.Errorf("%s: %d attempts, want %d", ep, r.ByEndpoint[ep], n)
				}
			}
			for ep, n := range r.ByEndpoint {
				if _, ok := tc.want[ep]; !ok {
					t.Errorf("unexpected request %s x%d", ep, n)
				}
			}
			if r.Total != wantTotal {
				t.Errorf("total = %d, want %d", r.Total, wantTotal)
			}
		})
	}

	t.Run("inventory is fully accounted for", func(t *testing.T) {
		code, stdout, stderr := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
		if code != exitOK {
			t.Fatalf("describe: %d %s", code, stderr)
		}
		var d struct {
			Result struct {
				Commands []struct {
					Command string `json:"command"`
				} `json:"commands"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(stdout), &d); err != nil {
			t.Fatal(err)
		}
		for _, c := range d.Result.Commands {
			if !covered[c.Command] && costLocalCommands[c.Command] == "" {
				t.Errorf("describe command %q is neither measured nor explained in costLocalCommands", c.Command)
			}
		}
		inInventory := map[string]bool{}
		for _, c := range d.Result.Commands {
			inInventory[c.Command] = true
		}
		for c := range costLocalCommands {
			if !inInventory[c] {
				t.Errorf("costLocalCommands lists %q, which describe no longer lists", c)
			}
			if covered[c] {
				t.Errorf("%q is both measured and listed as local", c)
			}
		}
		for c := range covered {
			if !inInventory[c] {
				t.Errorf("a measured case names %q, which describe no longer lists", c)
			}
		}
	})

	if os.Getenv("OKTOOL_API_COST_REPORT") != "" {
		sort.SliceStable(results, func(i, j int) bool { return results[i].Case.name < results[j].Case.name })
		for _, r := range results {
			eps := make([]string, 0, len(r.ByEndpoint))
			for k, n := range r.ByEndpoint {
				eps = append(eps, fmt.Sprintf("%dx %s", n, k))
			}
			sort.Strings(eps)
			fmt.Printf("COST | %s | exit=%d | total=%d | %s\n", r.Case.name, r.Exit, r.Total, strings.Join(eps, "; "))
		}
	}
}

// A direct app ID costs exactly one request, so --max-requests 1 must pass.
func TestDirectAppReadsFitOneRequest(t *testing.T) {
	for _, sub := range []string{"get", "link"} {
		tc := costCase{name: "app " + sub, cmd: "app " + sub,
			args: []string{"app", sub, "0oa1abcd2EFGH3ij4k5L", "--max-requests", "1", "-o", "json"},
			want: reqs{"GET /api/v1/apps/{id}": 1}}
		if r := measureCost(t, tc); r.Exit != exitOK || r.Total != 1 {
			t.Errorf("app %s: exit %d, total %d, %v", sub, r.Exit, r.Total, r.ByEndpoint)
		}
	}
}
