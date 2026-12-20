package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/yuandrk/okt/internal/why"
)

// Tree output (--output tree, `user get` and `why` only): a human-readable
// tree for terminals. Tree glyphs are fixed; every Okta string goes through
// groupText (one line, no control characters) before styling.

const (
	treeMid  = "├─ "
	treeLast = "└─ "
	treeArr  = " ──▶ "
)

// treeBranches prints items as branches of the root; the last gets └─.
func treeBranches(w io.Writer, st styler, items []string) error {
	var sb strings.Builder
	for i, it := range items {
		glyph := treeMid
		if i == len(items)-1 {
			glyph = treeLast
		}
		sb.WriteString(st.dim(glyph) + it + "\n")
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

// treeText sanitizes an Okta string; blank values become "(empty)" so no
// branch is ever bare.
func treeText(s string) string {
	s = groupText(s)
	if strings.TrimSpace(s) == "" {
		return "(empty)"
	}
	return s
}

func treeUserLine(st styler, login, status string) string {
	return "User: " + treeText(login) + "  " + st.status(groupText(status)) + "\n"
}

func writeUserTree(w io.Writer, r userGetResult, st styler) error {
	if _, err := io.WriteString(w, treeUserLine(st, r.User.Login, r.User.Status)); err != nil {
		return err
	}
	var items []string
	if r.resumed {
		items = append(items, st.dim("(earlier groups not shown)"))
	}
	for _, g := range r.Groups {
		items = append(items, treeText(groupLabel(g.Name, g.ID)))
	}
	if len(r.Groups) == 0 && !r.GroupsTruncated && !r.resumed {
		items = append(items, st.dim("(no groups)"))
	}
	if r.GroupsTruncated {
		items = append(items, st.dim("… more groups not shown (use --after "+groupText(r.NextCursor)+")"))
	}
	return treeBranches(w, st, items)
}

// writeWhyTree prints one branch per access path, then one "Verdict:" line.
func writeWhyTree(w io.Writer, r whyResult, st styler) error {
	if _, err := io.WriteString(w, treeUserLine(st, r.User.Login, r.User.Status)); err != nil {
		return err
	}
	app := treeText(r.App.Label)
	a := r.Assessment.Assignment
	var items []string
	if a.Direct {
		items = append(items, "direct assignment"+st.dim(treeArr)+app)
	}
	for _, g := range r.ViaGroups {
		items = append(items, treeText(groupLabel(g.Name, g.ID))+st.dim(treeArr)+app)
	}
	if a.GroupAttributionUnresolved {
		items = append(items, "a group (source not identified)"+st.dim(treeArr)+app)
	}
	if len(items) == 0 {
		if hasReason(r, why.CodeBuiltInApp) {
			items = append(items, "built-in app, no assignment needed"+st.dim(treeArr)+app)
		} else {
			items = append(items, st.status("✗")+" not assigned to "+app)
		}
	}
	if err := treeBranches(w, st, items); err != nil {
		return err
	}
	// NO_BLOCKERS_FOUND is bold only: never green, it does not mean "allowed".
	verdict := st.bold(r.Verdict)
	switch r.Verdict {
	case verdictBlocked:
		verdict = st.wrap(sgrBold+";"+sgrRed, r.Verdict)
	case verdictInconclusive:
		verdict = st.wrap(sgrBold+";"+sgrYellow, r.Verdict)
	}
	line := "Verdict: " + verdict
	if codes := verdictCodes(r); len(codes) > 0 {
		line += "  " + strings.Join(codes, ", ")
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}
	if r.Verdict == verdictNoBlocker {
		_, err := fmt.Fprintln(w, "  "+st.dim("sign-on policies, network zones and device rules are not checked"))
		return err
	}
	return nil
}
