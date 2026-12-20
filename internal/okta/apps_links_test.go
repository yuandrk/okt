package okta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func linksBody(hrefs ...string) string {
	var parts []string
	for i, h := range hrefs {
		parts = append(parts, fmt.Sprintf(`{"name":"L%d","href":%q,"type":"text/html"}`, i, h))
	}
	return `{"id":"0oa1","name":"slack","label":"Slack","status":"ACTIVE","signOnMode":"BOOKMARK","settings":{"app":{"url":"https://x.example.com"}},"_links":{"appLinks":[` + strings.Join(parts, ",") + `]}}`
}

func TestGetAppLinksKeepsSafeAndFlagsOrgHost(t *testing.T) {
	good := "https://example.com/home/slack/0oa1/aln1"
	body := linksBody(good,
		"https://login.corp.com/home/x/0oa1/aln1",
		"https://EXAMPLE.com/home/up",
		"https://example.com:8443/home/x",
		"javascript:alert(1)",
		"http://example.com/home/x",
		"https://user@example.com/home/x",
		"mailto:a@example.com",
		"https://example.com/a b",
		"https://example.com/x ",
		"https://exämple.com/x",
		"/home/relative",
		"https:///nohost",
		"")
	l, err := appCfgReader(t, body).GetAppLinks(context.Background(), "0oa1")
	if err != nil {
		t.Fatal(err)
	}
	if l.ID != "0oa1" || l.Name != "slack" || l.Label != "Slack" || l.Status != "ACTIVE" {
		t.Fatalf("missing app metadata: %+v", l)
	}
	want := []AppLink{
		{Name: "L0", Href: good, OrgHost: true},
		{Name: "L1", Href: "https://login.corp.com/home/x/0oa1/aln1", OrgHost: false},
		{Name: "L2", Href: "https://EXAMPLE.com/home/up", OrgHost: true},
		{Name: "L3", Href: "https://example.com:8443/home/x", OrgHost: false},
	}
	if l.ID != "0oa1" || len(l.Links) != len(want) || l.LinksDropped != 10 {
		t.Fatalf("links: %+v", l)
	}
	for i, w := range want {
		if l.Links[i] != w {
			t.Errorf("link %d: %+v want %+v", i, l.Links[i], w)
		}
	}
}

func TestAppDetailReadsRejectMismatchedIDs(t *testing.T) {
	for _, id := range []string{"", "0oa2", `0oa1\u001b`, strings.Repeat("x", maxAppDetailRunes+1)} {
		body := strings.Replace(linksBody("https://example.com/home"), `"id":"0oa1"`, `"id":"`+id+`"`, 1)
		r := appCfgReader(t, body)
		if cfg, err := r.GetAppConfig(context.Background(), "0oa1"); !errors.Is(err, ErrAPI) || cfg.ID != "" {
			t.Fatalf("unexpected config: %+v, err=%v", cfg, err)
		}
		if links, err := r.GetAppLinks(context.Background(), "0oa1"); !errors.Is(err, ErrAPI) || len(links.Links) != 0 {
			t.Fatalf("unexpected links: %+v, err=%v", links, err)
		}
	}
}

func TestGetAppLinksCapEmptyAndSanitize(t *testing.T) {
	var hrefs []string
	for i := 0; i < 25; i++ {
		hrefs = append(hrefs, fmt.Sprintf("https://example.com/home/x/0oa1/%d", i))
	}
	l, err := appCfgReader(t, linksBody(hrefs...)).GetAppLinks(context.Background(), "0oa1")
	if err != nil || len(l.Links) != 20 || !l.LinksTruncated || l.LinksDropped != 0 {
		t.Fatalf("cap: %+v %v", l, err)
	}
	l, err = appCfgReader(t, `{"id":"0oa1","name":"api","label":"Api","status":"ACTIVE","signOnMode":"BOOKMARK","settings":{"app":{"url":"https://x.example.com"}}}`).GetAppLinks(context.Background(), "0oa1")
	if err != nil || l.Links == nil || len(l.Links) != 0 || l.LinksDropped != 0 {
		t.Fatalf("empty: %+v %v", l, err)
	}
	body := `{"id":"0oa1","name":"x","label":"X","status":"ACTIVE","signOnMode":"BOOKMARK","settings":{"app":{"url":"https://x.example.com"}},"_links":{"appLinks":[{"name":"a` + "\\u202e" + `b\nc","href":"https://example.com/home/x"}]}}`
	l, _ = appCfgReader(t, body).GetAppLinks(context.Background(), "0oa1")
	if len(l.Links) != 1 || strings.ContainsAny(l.Links[0].Name, string(rune(0x202e))+"\n") {
		t.Errorf("name not sanitized: %+v", l)
	}
	if _, err := appCfgReader(t, body).GetAppLinks(context.Background(), "../x"); err == nil {
		t.Error("invalid id must fail")
	}
}
