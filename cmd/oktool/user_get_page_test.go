package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListUserGroupsPage(_ context.Context, id, after string, limit int) (okta.UserGroupsPage, error) {
	start := 0
	if after != "" {
		var err error
		start, err = strconv.Atoi(after)
		if err != nil || start < 0 || start > len(f.groups[id]) {
			return okta.UserGroupsPage{}, okta.ErrAPI
		}
	}
	end := min(start+limit, len(f.groups[id]))
	page := okta.UserGroupsPage{Groups: f.groups[id][start:end]}
	if end < len(f.groups[id]) {
		page.NextAfter = strconv.Itoa(end)
	}
	return page, f.err
}

type userPageProbe struct {
	*fakeReader
	lookups, factorReads int
	reads                int
	after                string
	limit                int
	pageErr              error
}

func (p *userPageProbe) GetUser(ctx context.Context, ref string) (okta.User, error) {
	p.lookups++
	return p.fakeReader.GetUser(ctx, ref)
}

func (p *userPageProbe) ListFactors(ctx context.Context, id string) ([]okta.Factor, error) {
	p.factorReads++
	return p.fakeReader.ListFactors(ctx, id)
}

func (p *userPageProbe) ListUserGroupsPage(ctx context.Context, id, after string, n int) (okta.UserGroupsPage, error) {
	p.reads++
	p.after, p.limit = after, n
	if p.pageErr != nil {
		return okta.UserGroupsPage{}, p.pageErr
	}
	return p.fakeReader.ListUserGroupsPage(ctx, id, after, n)
}

func TestUserGetGroupPages(t *testing.T) {
	r := &userPageProbe{fakeReader: aliceReader()}
	// An ID-shaped shortname still resolves through GetUser, including on resume.
	const alias = "00u12345678901234567"
	r.users[alias] = r.users["alice@example.com"]
	r.factors["00u1"] = []okta.Factor{{ID: "canonical-factor"}}
	r.groups["00u1"] = nil
	read := func(flags ...string) userGetResult {
		t.Helper()
		code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "get", alias, "-o", "json"}, flags...)...)
		var env struct{ Result userGetResult }
		if code != 0 || json.Unmarshal([]byte(out), &env) != nil {
			t.Fatal(out)
		}
		for _, key := range []string{"groups_total", "groups_truncated", "dates", "user", "groups", "factors"} {
			if !strings.Contains(out, `"`+key+`":`) {
				t.Fatalf("missing %s: %s", key, out)
			}
		}
		if (env.Result.NextCursor != "") != strings.Contains(out, `"next_cursor"`) {
			t.Fatal(out)
		}
		if env.Result.User.ID != "00u1" || len(env.Result.Factors) != 1 || env.Result.Factors[0].ID != "canonical-factor" {
			t.Fatal(out)
		}
		return env.Result
	}
	empty := read()
	if r.limit != 20 || empty.Groups == nil || empty.GroupsTotal == nil || *empty.GroupsTotal != 0 || empty.GroupsTruncated {
		t.Fatal(empty)
	}
	for i := 0; i < 21; i++ {
		r.groups["00u1"] = append(r.groups["00u1"], okta.Group{ID: fmt.Sprintf("g%02d", i)})
	}
	a := read("--limit", "11")
	if len(a.Groups) != 11 || a.GroupsTotal != nil || !a.GroupsTruncated || a.NextCursor == "" || r.after != "" {
		t.Fatal(a)
	}
	b := read("--after", a.NextCursor)
	if len(b.Groups) != 10 || b.GroupsTotal != nil || b.GroupsTruncated || b.NextCursor != "" || r.after != "11" || r.limit != 11 {
		t.Fatal(b)
	}
	for i, g := range append(a.Groups, b.Groups...) {
		if g.ID != fmt.Sprintf("g%02d", i) {
			t.Fatalf("row %d: %+v", i, g)
		}
	}
	full := read("--limit", "21")
	if full.GroupsTotal == nil || *full.GroupsTotal != 21 || full.GroupsTruncated {
		t.Fatal(full)
	}

	for _, args := range [][]string{
		{"bob@example.com", "--after", a.NextCursor},
		{"alice@example.com", "--after", a.NextCursor, "--limit", "20"},
		{"alice@example.com", "--after="}, {"alice@example.com", "--after", "garbage"},
		{"alice@example.com", "--limit", "201"}, {"alice@example.com", "--limit", "0"}, {""}, {" \n"},
	} {
		// Only the cross-user test needs a lookup; malformed inputs need none.
		d := depsWith(validEnv, nil)
		if args[0] == "bob@example.com" {
			d = depsWith(validEnv, r)
		}
		code, out, _ := runCLI(t, d, append([]string{"user", "get", "-o", "json"}, args...)...)
		env := decodeEnvelope(t, out)
		if code != 2 || env.Result != nil || env.Error == nil || env.Error.Code != "USAGE" || r.reads != 4 {
			t.Fatal(out)
		}
	}
	if r.lookups != 5 || r.factorReads != 4 {
		t.Fatalf("cross-user resume: %d lookups, %d group reads, %d factor reads", r.lookups, r.reads, r.factorReads)
	}
	r.pageErr = okta.ErrRateLimited
	code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "get", "alice@example.com", "-o", "json")
	env := decodeEnvelope(t, out)
	if code != 2 || env.Result != nil || env.Error == nil || env.Error.Code != "RATE_LIMITED" {
		t.Fatal(out)
	}
}

func TestDescribeUserGetPagination(t *testing.T) {
	for _, cmd := range testDescribe().Commands {
		if cmd.Command != "user get" {
			continue
		}
		flags := map[string]flagSpec{}
		for _, f := range cmd.Flags {
			flags[f.Name] = f
		}
		if !cmd.ReadOnly || flags["limit"].Default != "20" || flags["after"].Type != "string" || strings.Join(cmd.RequiredScopes, ",") != "okta.users.read" {
			t.Fatal(cmd)
		}
		return
	}
	t.Fatal("missing user get")
}
