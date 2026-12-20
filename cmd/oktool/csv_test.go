package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

func csvPage(t *testing.T, r okta.Reader, args ...string) ([][]string, map[string]any) {
	t.Helper()
	code, out, stderr := runCLI(t, depsWith(validEnv, r), args...)
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	var page map[string]any
	if code != exitOK || err != nil || json.Unmarshal([]byte(stderr), &page) != nil {
		t.Fatalf("%v: exit %d, csv %v, stdout %q, stderr %q", args, code, err, out, stderr)
	}
	return rows, page
}

func TestGroupCSV(t *testing.T) {
	r := groupReader()
	r.grpMembers[adminsID][0].Login = " =\"x,y\"\nline"
	header := []string{"group_id", "member_id", "login", "status"}
	rows, page := csvPage(t, r, "group", "members", adminsID, "--output=csv", "--limit=1")
	if !reflect.DeepEqual(rows, [][]string{header, {adminsID, "00u3", "' =\"x,y\"\nline", "ACTIVE"}}) ||
		page["truncated"] != true || page["total"] != float64(3) || page["next_cursor"] != "1" {
		t.Fatal(rows, page)
	}
	rows, _ = csvPage(t, r, "-ocsv", "group", "members", adminsID, "--after="+page["next_cursor"].(string), "--limit=1")
	if len(rows) != 2 || rows[1][1] != "00u1" {
		t.Fatal(rows)
	}
	rows, page = csvPage(t, r, "group", "members", emptyGrpID, "-o=csv")
	if !reflect.DeepEqual(rows, [][]string{header}) || page["truncated"] != false || page["total"] != nil {
		t.Fatal(rows, page)
	}
	_, env, _ := groupMembers(t, r, adminsID, "--limit=1", "-ojson")
	if env.Result.Members[0].Login != r.grpMembers[adminsID][0].Login {
		t.Fatal("CSV escaping changed JSON")
	}
}

func TestAppCSV(t *testing.T) {
	r := appMembersReader()
	r.appGroupAs[slackID][0].Name = " ＠Zürich, \"東京\"\nOps"
	rows, page := csvPage(t, r, "app", "members", slackID, "--limit=2", "-o", "csv")
	header := []string{"app_id", "row_type", "member_id", "login", "status", "scope", "group_name"}
	want := [][]string{header,
		{slackID, "user", "00u3", "carol@example.com", "ACTIVE", "USER", ""},
		{slackID, "user", "00u1", "alice@example.com", "LOCKED_OUT", "GROUP", ""},
		{slackID, "group", "00g1", "", "", "", "' ＠Zürich, \"東京\"\nOps"},
		{slackID, "group", "00g2", "", "", "", "Ops"},
	}
	if !reflect.DeepEqual(rows, want) || page["users_truncated"] != true || page["groups_truncated"] != false || page["groups_queried"] != true {
		t.Fatal(rows, page)
	}
	rows, page = csvPage(t, r, "app", "members", slackID, "--limit=2", "--after="+page["next_cursor"].(string), "--output", "csv")
	if len(rows) != 2 || rows[1][2] != "00u2" || page["groups_queried"] != false || page["next_cursor"] != "" || !reflect.DeepEqual(r.appMemMax, []int{2, 20, 2}) {
		t.Fatal(rows, page, r.appMemMax)
	}
	rows, page = csvPage(t, r, "app", "members", enduserID, "-o", "csv")
	if len(rows) != 2 || page["built_in"] != true || page["note"] != builtInAppNote {
		t.Fatal(rows, page)
	}
	r = appMembersReader()
	rows, page = csvPage(t, r, "app", "members", slackID, "--scope=GROUP", "--limit=1", "-ocsv")
	if !reflect.DeepEqual(rows, [][]string{header}) || page["users_truncated"] != true || page["groups_queried"] != false || page["scope"] != "GROUP" || page["filter_note"] == "" {
		t.Fatal(rows, page)
	}
	rows, _ = csvPage(t, r, "app", "members", slackID, "--scope=GROUP", "--after="+page["next_cursor"].(string), "-ocsv")
	if len(rows) != 2 || rows[1][2] != "00u1" || !reflect.DeepEqual(r.appMemMax, []int{1, 1}) {
		t.Fatal(rows, r.appMemMax)
	}
}

func TestCSVUsageBeforeSideEffects(t *testing.T) {
	for _, args := range [][]string{
		{"init", "-ocsv"}, {"login", "--output", "csv"}, {"logout", "-ocsv"}, {"describe", "-ocsv"},
		{"config", "-ocsv"}, {"user", "get", "me", "-ocsv"}, {"app", "-ocsv"}, {"admins", "-ocsv"},
		{"group", "members", adminsID, "--snapshot", "-ocsv"}, {"group", "members", adminsID, "--user=a", "-ocsv"},
		{"app", "members", "Slack", "--scope=bad", "-ocsv"}, {"app", "members", "Slack", "-ojson", "--limit=bad", "-ocsv"},
		{"group", "members", adminsID, "--nope", "--output=csv"}, {"nope", "-ocsv"},
	} {
		code, out, stderr := runCLI(t, deps{}, args...)
		if code != exitError || out != "" || !strings.Contains(stderr, "[USAGE]") {
			t.Errorf("%v: %d %q %q", args, code, out, stderr)
		}
	}
}

func TestCSVBackendFailureSuppressesRows(t *testing.T) {
	code, out, stderr := runCLI(t, depsWith(validEnv, appGroupsForbidden{appMembersReader()}), "app", "members", slackID, "-ocsv")
	if code != exitError || out != "" || !strings.Contains(stderr, codeForbidden) {
		t.Fatal(code, out, stderr)
	}
}

func TestErrorUsesEffectiveOutput(t *testing.T) {
	for _, tc := range []struct {
		args []string
		json bool
	}{
		// Successful parse followed by validation. Cobra, not the fallback,
		// decides what grouped short flags and --help=false mean.
		{[]string{"group", "members", "Admins", "-ojson", "-hocsv", "--help=false", "--limit=0"}, false},
		{[]string{"group", "members", "Admins", "-ocsv", "-hojson", "--help=false", "--limit=0"}, true},
		// Real parse failures, including commands with redacted flag errors.
		{[]string{"app", "members", "Slack", "-ojson", "--unknown", "-hocsv"}, false},
		{[]string{"group", "members", "Admins", "--limit=bad", "-ocsv", "-ho=json"}, true},
		{[]string{"init", "--unknown", "-ocsv", "--org", "-hojson"}, false},
		{[]string{"logs", "changes", "--unknown", "-ho", "json", "--user", "-ocsv"}, true},
		{[]string{"login", "--unknown", "-ho", "-ojson"}, false},
		{[]string{"admins", "--unknown", "-ocsv", "--", "-hojson"}, false},
	} {
		code, out, stderr := runCLI(t, deps{}, tc.args...)
		if code != exitError || (tc.json && (errCode(t, out) != codeUsage || stderr != "")) ||
			(!tc.json && (out != "" || !strings.Contains(stderr, "[USAGE]"))) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, stderr)
		}
	}
}

func TestCSVWriterErrors(t *testing.T) {
	for _, size := range []int{0, 10000} {
		var meta strings.Builder
		err := writeCSVPage(csvFailWriter{}, &meta, []string{"id"}, [][]string{{strings.Repeat("x", size)}}, nil)
		if !errors.Is(err, io.ErrClosedPipe) || meta.Len() != 0 {
			t.Fatal(err, meta.String())
		}
	}
	if err := writeGroupCSV(io.Discard, csvFailWriter{}, groupMembersResult{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

type csvFailWriter struct{}

func (csvFailWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSpreadsheetCell(t *testing.T) {
	for _, s := range []string{"=1", " +2", "\u00a0-3", "@func", "＝1", " ＋2", "\u00a0－3", "＠func", "\tvalue", " \rvalue", "\n", " \x00x", "\ufeff+1"} {
		if got := spreadsheetCell(s); got != "'"+s {
			t.Errorf("%q => %q", s, got)
		}
	}
}

func TestCSVAnnotationSet(t *testing.T) {
	var got []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if _, ok := c.Annotations[annotationCSV]; ok {
			got = append(got, commandName(c))
			if c.Annotations[annotationCSV] != "true" || c.Annotations[annotationReadOnly] != "true" {
				t.Errorf("%s: annotations %v", commandName(c), c.Annotations)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	sort.Strings(got)
	if want := []string{"app members", "app orphaned", "app unused", "apps", "group apps", "group empty", "group members", "user access", "user search", "users", "users no-mfa", "users stale"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("csv commands %v, want %v", got, want)
	}
	if _, ok := readOnly[annotationCSV]; ok {
		t.Fatal("shared readOnly map gained annotationCSV")
	}
}

func TestCSVRejectedMessage(t *testing.T) {
	const msg = "--output csv is only supported by app members, app orphaned, app unused, group apps, group empty, group members, user access, user search, users, users no-mfa, users stale and apps"
	for _, args := range [][]string{{"admins", "-ocsv"}, {"why", "a", "b", "-ocsv"}} {
		code, out, stderr := runCLI(t, deps{}, args...)
		if code != exitError || out != "" || !strings.Contains(stderr, "[USAGE]") || !strings.Contains(stderr, msg) {
			t.Errorf("%v: %d %q %q", args, code, out, stderr)
		}
	}
}

func TestCSVHelpNamesEveryCSVCommand(t *testing.T) {
	names := []string{"app members", "app orphaned", "app unused", "group apps", "group empty", "group members", "user access", "user search", "users", "apps"}
	root := newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)})
	flag := root.PersistentFlags().Lookup("output").Usage
	_, descOut, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	var env struct {
		Result struct {
			Usage string `json:"usage"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(descOut), &env); err != nil || env.Result.Usage == "" {
		t.Fatalf("describe: %v %q", err, descOut)
	}
	desc := env.Result.Usage
	for _, n := range names {
		if !strings.Contains(flag, n) || !strings.Contains(desc, n) {
			t.Errorf("%q missing from --output help or describe", n)
		}
	}
	for _, args := range [][]string{{"-ocsv", "admins"}, {"-ofoo", "apps"}} {
		_, _, stderr := runCLI(t, deps{}, args...)
		if !strings.Contains(stderr, "app unused") {
			t.Errorf("%v: %q", args, stderr)
		}
	}
}
