package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

// lateErrReader fails ListUserGroups for one user ID, after lookups succeeded.
type lateErrReader struct {
	*fakeReader
	failFor string
	err     error
}

func (l *lateErrReader) ListUserGroups(ctx context.Context, id string) ([]okta.Group, error) {
	if id == l.failFor {
		return nil, l.err
	}
	return l.fakeReader.ListUserGroups(ctx, id)
}

func diffReader(a, b []okta.Group) *fakeReader {
	return &fakeReader{
		users: map[string]okta.User{
			"a": {ID: "00uA", Login: "a@example.com"},
			"b": {ID: "00uB", Login: "b@example.com"},
		},
		groups: map[string][]okta.Group{"00uA": a, "00uB": b},
	}
}

func grp(ids ...string) []okta.Group {
	var out []okta.Group
	for _, id := range ids {
		out = append(out, okta.Group{ID: id, Name: "name-" + id})
	}
	return out
}

type userDiffJSON struct {
	OK     bool           `json:"ok"`
	Result userDiffResult `json:"result"`
	Error  *struct {
		Code string `json:"code"`
	} `json:"error"`
}

func ids(gs []diffGroup) []string {
	out := []string{}
	for _, g := range gs {
		out = append(out, g.ID)
	}
	return out
}

func TestUserDiffJSON(t *testing.T) {
	r := diffReader(grp("z", "a", "z", "c"), grp("c", "m", "m"))
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "user", "diff", "a", "b", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code = %d stderr = %q", code, stderr)
	}
	decodeEnvelope(t, stdout)
	var out userDiffJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	res := out.Result
	if res.UserA != (diffUser{"00uA", "a@example.com"}) || res.UserB != (diffUser{"00uB", "b@example.com"}) {
		t.Errorf("users = %+v %+v", res.UserA, res.UserB)
	}
	if !reflect.DeepEqual(ids(res.OnlyA), []string{"a", "z"}) || !reflect.DeepEqual(ids(res.OnlyB), []string{"m"}) || res.CommonCount != 1 {
		t.Errorf("result = %+v", res)
	}
	if res.OnlyA[0].Name != "name-a" {
		t.Errorf("name missing: %+v", res.OnlyA[0])
	}
}

func TestUserDiffEmptyListsAreNotNull(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(validEnv, diffReader(nil, nil)), "user", "diff", "a", "b", "-o", "json")
	var out struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if code != exitOK || string(out.Result["only_a"]) != "[]" || string(out.Result["only_b"]) != "[]" {
		t.Errorf("code = %d\n%s", code, stdout)
	}
}

func TestUserDiffText(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(validEnv, diffReader(grp("a"), grp("b"))), "user", "diff", "a", "b")
	for _, want := range []string{"a@example.com (00uA)", "Only A: 1", "name-a (a)", "Only B: 1", "name-b (b)", "In both: 0", "not app assignments"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in\n%s", want, stdout)
		}
	}
	if code != exitOK {
		t.Errorf("code = %d", code)
	}
}

func TestUserDiffErrorsExit2WithoutPartialResult(t *testing.T) {
	cases := map[string]struct {
		r    okta.Reader
		a, b string
		code string
	}{
		"unknown a":  {diffReader(nil, nil), "nobody", "b", codeNotFound},
		"unknown b":  {diffReader(nil, nil), "a", "nobody", codeNotFound},
		"late a err": {&lateErrReader{diffReader(grp("x"), nil), "00uA", fmt.Errorf("list: %w", okta.ErrRateLimited)}, "a", "b", codeRateLimited},
		"late b err": {&lateErrReader{diffReader(grp("x"), nil), "00uB", fmt.Errorf("list: %w", okta.ErrRateLimited)}, "a", "b", codeRateLimited},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			code, stdout, _ := runCLI(t, depsWith(validEnv, tt.r), "user", "diff", tt.a, tt.b, "-o", "json")
			var out struct {
				OK     bool            `json:"ok"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(stdout), &out); err != nil {
				t.Fatal(err)
			}
			if code != exitError || out.OK || out.Error == nil || out.Error.Code != tt.code || string(out.Result) != "null" {
				t.Errorf("code = %d\n%s", code, stdout)
			}
		})
	}
	t.Run("text mode prints no result", func(t *testing.T) {
		r := &lateErrReader{diffReader(grp("a"), nil), "00uA", errors.New("boom")}
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "user", "diff", "a", "b")
		// Only the Org line: no partial result.
		if code != exitError || stdout != "Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)\n" {
			t.Errorf("code = %d stdout = %q", code, stdout)
		}
	})
}

func TestUserDiffUsageAndNoCloneAlias(t *testing.T) {
	for _, args := range [][]string{{"user", "diff", "a"}, {"user", "diff", "a", "b", "--apply"}, {"clone", "a", "b"}} {
		code, stdout, _ := runCLI(t, depsWith(validEnv, diffReader(nil, nil)), append(args, "-o", "json")...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage {
			t.Errorf("%v: code = %d\n%s", args, code, stdout)
		}
	}
}

func TestUserDiffDescribed(t *testing.T) {
	for _, c := range testDescribe().Commands {
		if c.Command == "user diff" {
			if !c.ReadOnly || c.Usage != "okt user diff <a> <b>" {
				t.Errorf("spec = %+v", c)
			}
			return
		}
	}
	t.Error("user diff missing from describe")
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestPrintUserDiffTextPropagatesWriteError(t *testing.T) {
	if err := printUserDiffText(failWriter{}, userDiffResult{}); err == nil {
		t.Fatal("want write error")
	}
}

func TestUserDiffSameUser(t *testing.T) {
	r := diffReader(grp("a", "b"), nil)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "user", "diff", "a", "a", "-o", "json")
	var out userDiffJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	res := out.Result
	if code != exitOK || !out.OK || len(res.OnlyA) != 0 || len(res.OnlyB) != 0 || res.CommonCount != 2 || res.UserA != res.UserB {
		t.Errorf("code = %d\n%s", code, stdout)
	}
}

func TestUserDiffBlankRefsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"", "bob@example.com"}, {"alice@example.com", "  "}} {
		code, stdout, _ := runCLI(t, depsWith(validEnv, nil), append([]string{"user", "diff"}, append(args, "-o", "json")...)...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage {
			t.Errorf("%q: code=%d env=%+v", args, code, env)
		}
	}
}
