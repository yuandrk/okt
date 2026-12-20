package main

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode"
)

// spreadsheetCell preserves the original bytes after a protective apostrophe.
// Check controls before skipping whitespace: a leading tab alone is suspicious.
func spreadsheetCell(s string) string {
	for _, r := range s {
		switch {
		case unicode.IsControl(r), unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp), strings.ContainsRune("=+-@＝＋－＠", r):
			return "'" + s
		case unicode.IsSpace(r):
			continue
		}
		break
	}
	return s
}

// csvText escapes terminal-dangerous characters (ESC and other controls, CR,
// bidi and other formatting characters, line separators) as \xNN or \uNNNN,
// like groupText does for text output. It runs after spreadsheetCell, so a value
// that was dangerous at the start still gets its protective apostrophe. Newline and tab stay as they are: they
// are valid inside a quoted CSV cell and do not change the record shape.
// Printable text, including non-ASCII letters, is unchanged.
func csvText(s string) string {
	if strings.IndexFunc(s, unsafeTextRune) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unsafeTextRune(r) {
			q := strconv.QuoteToASCII(string(r))
			b.WriteString(q[1 : len(q)-1])
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeTextRune(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

func writeCSVPage(out, meta io.Writer, header []string, rows [][]string, page map[string]any) error {
	w := csv.NewWriter(out)
	if err := w.Write(header); err != nil {
		return err
	}
	for _, row := range rows {
		for i, v := range row {
			row[i] = csvText(spreadsheetCell(v))
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	if m, ok := meta.(interface{ augmentMeta(map[string]any) }); ok {
		m.augmentMeta(page)
	}
	return json.NewEncoder(meta).Encode(page)
}

func writeGroupCSV(out, meta io.Writer, r groupMembersResult) error {
	rows := make([][]string, 0, len(r.Members))
	for _, m := range r.Members {
		rows = append(rows, []string{r.Group.ID, m.ID, m.Login, m.Status})
	}
	return writeCSVPage(out, meta, []string{"group_id", "member_id", "login", "status"}, rows, map[string]any{
		"group_id": r.Group.ID, "truncated": r.Truncated, "next_cursor": r.NextCursor, "total": r.Total,
	})
}

func writeAppCSV(out, meta io.Writer, r appMembersResult) error {
	rows := make([][]string, 0, len(r.Users)+len(r.Groups))
	for _, u := range r.Users {
		rows = append(rows, []string{r.App.ID, "user", u.ID, u.Login, u.Status, u.Scope, ""})
	}
	for _, g := range r.Groups {
		rows = append(rows, []string{r.App.ID, "group", g.ID, "", "", "", g.Name})
	}
	return writeCSVPage(out, meta, []string{"app_id", "row_type", "member_id", "login", "status", "scope", "group_name"}, rows, map[string]any{
		"app_id": r.App.ID, "next_cursor": r.NextCursor, "built_in": r.BuiltIn, "note": r.Note,
		"users_truncated": r.UsersTruncated, "groups_truncated": r.GroupsTruncated, "groups_queried": r.GroupsQueried,
		"scope": r.Scope, "filter_note": r.FilterNote,
	})
}
