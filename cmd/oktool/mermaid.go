package main

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/why"
)

// Mermaid output (--output mermaid, `user get` and `why` only).
//
// Okta strings are tenant-controlled, so they are never used as node IDs
// (synthetic: u, g1, g2, ..., app) and only appear inside double-quoted labels
// after mermaidLabel. The diagram has no click lines, links or HTML, and never
// colors. Every statement is one of the shapes in mermaidShapes (tests).

const mermaidMaxLabel = 80

// mermaidLabel sanitizes s (control characters, via groupText), truncates it to
// mermaidMaxLabel runes and escapes it for a double-quoted Mermaid label: every
// character that could close the label, start a statement, an entity, a
// directive, a comment or HTML becomes a numeric entity (#NN;). Use it for
// Okta-controlled text; verdict, codes and caveats go through mermaidFixed so a
// long Okta label can never truncate them away.
func mermaidLabel(s string) string {
	s = groupText(s)
	if r := []rune(s); len(r) > mermaidMaxLabel {
		s = string(r[:mermaidMaxLabel-1]) + "…"
	}
	out := mermaidEscape(s)
	if strings.TrimSpace(out) == "" {
		return "(empty)"
	}
	return out
}

// mermaidFixed escapes oktool-controlled text without truncating it.
func mermaidFixed(s string) string { return mermaidEscape(s) }

func mermaidEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString("#quot;")
		case r == '<':
			b.WriteString("#lt;")
		case r == '>':
			b.WriteString("#gt;")
		case r == '&':
			b.WriteString("#amp;")
		case strings.ContainsRune("#;`[]{}|\\%'\n\r\t", r), r == utf8.RuneError:
			fmt.Fprintf(&b, "#%d;", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

const mermaidClassDefs = "  classDef bad fill:#f8d7da,stroke:#b02a37\n" +
	"  classDef warn fill:#fff3cd,stroke:#b08900\n"

// userStatusClass maps a user status to a fixed classDef name ("" = none).
func userStatusClass(status string) string {
	switch status {
	case "LOCKED_OUT", "SUSPENDED", "DEPROVISIONED":
		return "bad"
	case "STAGED", "PROVISIONED", "RECOVERY", "PASSWORD_EXPIRED":
		return "warn"
	}
	return ""
}

// mermaidNode writes a node; pieces are already escaped (mermaidLabel/mermaidFixed).
func mermaidNode(id string, pieces ...string) string {
	return fmt.Sprintf("  %s[\"%s\"]\n", id, strings.Join(pieces, ""))
}

func userNode(u okta.User) string {
	return mermaidNode("u", mermaidLabel(u.Login), mermaidFixed(" ("), mermaidLabel(u.Status), mermaidFixed(")"))
}

func groupLabel(name, id string) string {
	if name == "" {
		return id
	}
	return name
}

func writeUserMermaid(w io.Writer, r userGetResult) error {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	b.WriteString(userNode(r.User))
	if r.resumed {
		b.WriteString(mermaidNode("earlier", mermaidFixed("earlier groups not shown")))
		b.WriteString("  u -.-> earlier\n")
	}
	for i, g := range r.Groups {
		id := fmt.Sprintf("g%d", i+1)
		b.WriteString(mermaidNode(id, mermaidLabel(groupLabel(g.Name, g.ID))))
		fmt.Fprintf(&b, "  u --> %s\n", id)
	}
	if r.GroupsTruncated {
		b.WriteString(mermaidNode("more", mermaidFixed("more groups not shown (use --after)")))
		b.WriteString("  u -.-> more\n")
	}
	if c := userStatusClass(r.User.Status); c != "" {
		b.WriteString(mermaidClassDefs)
		fmt.Fprintf(&b, "  class u %s\n", c)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeWhyMermaid(w io.Writer, r whyResult) error {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	b.WriteString(userNode(r.User))

	// App label: verdict plus the reason codes that decided it (fixed codes).
	codes := verdictCodes(r)
	suffix := ": " + r.Verdict
	if len(codes) > 0 {
		suffix += " " + strings.Join(codes, ", ")
	}
	if r.Verdict == verdictNoBlocker {
		// Same caveat as text output: not "access works".
		suffix += " (sign-on policies, network zones, device rules not checked)"
	}
	b.WriteString(mermaidNode("app", mermaidLabel(r.App.Label), mermaidFixed(suffix)))

	a := r.Assessment.Assignment
	linked := false
	if a.Direct {
		b.WriteString("  u --> app\n")
		linked = true
	}
	for i, g := range r.ViaGroups {
		id := fmt.Sprintf("g%d", i+1)
		b.WriteString(mermaidNode(id, mermaidLabel(groupLabel(g.Name, g.ID))))
		fmt.Fprintf(&b, "  u --> %s\n  %s --> app\n", id, id)
		linked = true
	}
	if a.GroupAttributionUnresolved {
		b.WriteString(mermaidNode("ug", mermaidFixed("a group (source group not identified)")))
		b.WriteString("  u -.-> ug\n  ug -.-> app\n")
		linked = true
	}
	if !linked {
		if hasReason(r, why.CodeBuiltInApp) {
			b.WriteString("  u -.->|built-in app, no assignment needed| app\n")
		} else {
			b.WriteString("  u -.->|not assigned| app\n")
		}
	}

	b.WriteString(mermaidClassDefs)
	switch r.Verdict {
	case verdictBlocked:
		b.WriteString("  class app bad\n")
	case verdictInconclusive:
		b.WriteString("  class app warn\n")
	}
	if c := userStatusClass(r.User.Status); c != "" {
		fmt.Fprintf(&b, "  class u %s\n", c)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func hasReason(r whyResult, code string) bool {
	for _, rs := range r.Assessment.Reasons {
		if rs.Code == code {
			return true
		}
	}
	return false
}

// verdictCodes lists the reason codes that decided the verdict: blocking codes
// for BLOCKED, inconclusive codes for INCONCLUSIVE, none otherwise.
func verdictCodes(r whyResult) []string {
	var codes []string
	for _, rs := range r.Assessment.Reasons {
		if (r.Verdict == verdictBlocked && rs.Blocking) || (r.Verdict == verdictInconclusive && rs.Inconclusive) {
			codes = append(codes, rs.Code)
		}
	}
	return codes
}
