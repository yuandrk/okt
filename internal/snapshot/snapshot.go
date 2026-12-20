// Package snapshot renders a canonical, deterministic JSON snapshot of a
// single group's membership, suitable for committing to a private git
// repository and diffing in CI for drift detection.
//
// The package is pure: no I/O, network, SDK, environment or mutation.
//
// Callers MUST supply the complete membership of the group (every page
// fully read). A partial list produces a valid-looking but wrong snapshot,
// and would show up as false drift. Callers are also responsible for
// storing the output only in an approved private destination: member IDs
// are identity data.
package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"unicode"
	"unicode/utf8"
)

// SchemaVersion is the snapshot format version.
const SchemaVersion = "1"

// ErrInvalidGroupID is returned when the group ID is not a valid ID.
var ErrInvalidGroupID = errors.New("snapshot: invalid group id")

// ErrInvalidMemberID is returned when any member ID is not a valid ID.
var ErrInvalidMemberID = errors.New("snapshot: invalid member id")

// validID reports whether id is non-empty, valid UTF-8 and has no leading or
// trailing whitespace. IDs are never trimmed or normalized, so distinct
// inputs can never collapse into the same snapshot entry.
func validID(id string) bool {
	if id == "" || !utf8.ValidString(id) {
		return false
	}
	first, _ := utf8.DecodeRuneInString(id)
	last, _ := utf8.DecodeLastRuneInString(id)
	return !unicode.IsSpace(first) && !unicode.IsSpace(last)
}

type document struct {
	SchemaVersion string   `json:"schema_version"`
	GroupID       string   `json:"group_id"`
	MemberIDs     []string `json:"member_ids"`
}

// Marshal returns the canonical snapshot bytes for a group: two-space
// indented JSON ending in a single newline, with member IDs sorted and
// deduplicated byte-wise (case-sensitive). The input slice is never modified.
// Empty IDs, invalid UTF-8 and IDs with leading or trailing whitespace are
// rejected rather than dropped or trimmed so malformed upstream data is not
// hidden. Errors never contain ID values.
func Marshal(groupID string, memberIDs []string) ([]byte, error) {
	if !validID(groupID) {
		return nil, ErrInvalidGroupID
	}
	members := make([]string, 0, len(memberIDs))
	for i, id := range memberIDs {
		if !validID(id) {
			return nil, fmt.Errorf("%w (index %d)", ErrInvalidMemberID, i)
		}
		members = append(members, id)
	}
	sort.Strings(members)
	out := members[:0]
	for i, id := range members {
		if i == 0 || id != members[i-1] {
			out = append(out, id)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(document{SchemaVersion: SchemaVersion, GroupID: groupID, MemberIDs: out}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
