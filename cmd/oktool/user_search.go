package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const defaultUserSearchLimit = 20

// userSearchResult is the JSON `result` of `user search`. Part of the contract.
// It never echoes the search text.
type userSearchResult struct {
	Users      []okta.SearchUser `json:"users"` // one page; never null
	Truncated  bool              `json:"truncated"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

// userSearchCursor is a versioned, bounded token bound to the SHA-256 of the
// original search text and the limit: no search text, login, credentials, URL
// or fetched rows.
type userSearchCursor struct {
	digest, after string // digest is lowercase hex SHA-256 of the search text
	limit         int
}

func userSearchDigest(term string) string {
	sum := sha256.Sum256([]byte(term))
	return hex.EncodeToString(sum[:])
}

func (c userSearchCursor) encode() string {
	return "se1." + strconv.Itoa(c.limit) + "." + c.digest + "." + base64.RawURLEncoding.EncodeToString([]byte(c.after))
}

func parseUserSearchCursor(s string) (userSearchCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return userSearchCursor{}, invalid
	}
	p := strings.SplitN(s, ".", 4)
	if len(p) != 4 || p[0] != "se1" {
		return userSearchCursor{}, invalid
	}
	n, err := strconv.Atoi(p[1])
	a, e := base64.RawURLEncoding.DecodeString(p[3])
	c := userSearchCursor{digest: p[2], after: string(a), limit: n}
	if err != nil || e != nil || n < 1 || n > okta.MaxUserSearchLimit || len(c.digest) != sha256.Size*2 || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return userSearchCursor{}, invalid
	}
	return c, nil
}

func newUserSearchCmd(opts *rootOptions) *cobra.Command {
	var limit int
	var after string
	cmd := &cobra.Command{
		Use:   "search <text>",
		Short: "Find users whose name, email or login contains the text (min 3 characters), one page",
		Long: `Find users whose first name, last name, email or login contains <text> (a
case-insensitive substring match, ORed across those four attributes;
diacritics are significant). Output is id, login, display name and status.

<text> is at least 3 characters (Unicode code points; Okta rejects shorter
contains searches) and at most 128 bytes of valid UTF-8 with no control characters and no
leading or trailing whitespace. It is matched as one literal string: a full
name such as "Ada Lovelace" is not split into first and last name.

One bounded read per call: up to --limit users (1..200, default 20). When
truncated, resume with --after="$next_cursor"; the token is bound to the same
<text> and limit (omit --limit to reuse the original size) and never contains
the text. An empty list is normal and exits 0. Nothing is selected for you:
use the ID to disambiguate, then run another command such as "okt user get <id>".

Okta search is eventually consistent: a user created or changed moments ago may
be missing or stale for a short time.`,
		Example: `  okt user search ada
  okt user search lovelace --limit 50 -o json
  okt user search example.com -o csv`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			term := args[0]
			if !okta.ValidUserSearchTerm(term) {
				return usageError{fmt.Errorf("expected search text of at least 3 characters and at most 128 bytes of UTF-8 without control characters or surrounding whitespace")}
			}
			if limit < 1 || limit > okta.MaxUserSearchLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxUserSearchLimit)}
			}
			digest := userSearchDigest(term)
			var cursor userSearchCursor
			if cmd.Flags().Changed("after") {
				var err error
				if cursor, err = parseUserSearchCursor(after); err != nil {
					return err
				}
				if cursor.digest != digest {
					return usageError{fmt.Errorf("--after search text mismatch: use the cursor with the same search text")}
				}
				if cmd.Flags().Changed("limit") && limit != cursor.limit {
					return usageError{fmt.Errorf("--after limit mismatch: omit --limit or reuse the initial value")}
				}
				limit = cursor.limit
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			page, err := r.ListUsersBySearchPage(cmd.Context(), term, cursor.after, limit)
			if err != nil {
				return err
			}
			res := userSearchResult{Users: nonNil(page.Users), Truncated: page.NextAfter != ""}
			if res.Truncated {
				res.NextCursor = (userSearchCursor{digest: digest, after: page.NextAfter, limit: limit}).encode()
			}
			if opts.output == outputCSV {
				return writeUserSearchCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserSearchText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultUserSearchLimit, "maximum users per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same search text and original limit")
	return cmd
}

func printUserSearchText(w io.Writer, r userSearchResult, st styler) error {
	fmt.Fprintf(w, "Users (this page): %d\n", len(r.Users))
	if len(r.Users) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("  LOGIN"), st.headCell("ID"), st.headCell("NAME"), st.headCell("STATUS"))
		for _, u := range r.Users {
			tw.row(st.plainCell("  "+groupText(u.Login)), st.plainCell(groupText(u.ID)), st.plainCell(groupText(u.DisplayName)), st.plainCell(groupText(u.Status)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if r.Truncated {
		_, err := fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

func writeUserSearchCSV(out, meta io.Writer, r userSearchResult) error {
	rows := make([][]string, 0, len(r.Users))
	for _, u := range r.Users {
		rows = append(rows, []string{u.ID, u.Login, u.DisplayName, u.Status})
	}
	return writeCSVPage(out, meta, []string{"id", "login", "display_name", "status"}, rows, map[string]any{
		"truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
