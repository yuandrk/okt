package okta

import (
	"context"
	"fmt"
	"sort"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxGroupStatsLimit is the largest page ListGroupStatsPage accepts.
const MaxGroupStatsLimit = 200

// GroupStats is a group with the member count Okta reports for it.
type GroupStats struct {
	Group GroupRef
	// UsersCount is nil when Okta sent no stats (unknown, not zero); an
	// explicit 0 is a pointer to 0.
	UsersCount *int32
}

// GroupStatsPage is one page of groups with their stats.
type GroupStatsPage struct {
	// Groups is sorted by name then ID.
	Groups    []GroupStats
	NextAfter string
}

// ListGroupStatsPage reads exactly one page (limit 1..MaxGroupStatsLimit) of
// the org's groups with expand=stats, using one GET /api/v1/groups call and
// no q or filter. It never follows a Link: only the validated after token is
// returned, and only when the link stays on the request's own host and path
// and changes nothing but after. Any malformed, null, oversized, duplicate
// or negative-count item fails the whole page closed.
func (r *SDKReader) ListGroupStatsPage(ctx context.Context, after string, limit int) (GroupStatsPage, error) {
	if limit < 1 || limit > MaxGroupStatsLimit || (after != "" && !ValidAppAfter(after)) {
		return GroupStatsPage{}, fmt.Errorf("invalid group stats page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	req := r.api.GroupAPI.ListGroups(ctx).Expand("stats").Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return GroupStatsPage{}, ctx.Err()
		}
		return GroupStatsPage{}, safeGroupError(tr.wrapErr("list group stats", resp, err))
	}
	bad := func() (GroupStatsPage, error) {
		return GroupStatsPage{}, fmt.Errorf("invalid group stats page: %w", ErrAPI)
	}
	next, err := groupPageNextAfter(resp, limit, "/groups", "stats")
	if err != nil || items == nil || len(items) > limit || (next != "" && next == after) {
		return bad()
	}
	ws, err := convertAll[sdk.Group, groupRefWire](items)
	if err != nil {
		return GroupStatsPage{}, fmt.Errorf("decode group stats: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	out := make([]GroupStats, 0, len(ws))
	for i, w := range ws {
		if !validGroupRef(w) || seen[w.ID] {
			return bad()
		}
		seen[w.ID] = true
		var n *int32
		if e := items[i].Embedded; e != nil && e.Stats != nil {
			n = e.Stats.UsersCount
		}
		if n != nil && *n < 0 {
			return bad()
		}
		out = append(out, GroupStats{Group: toGroupRef(w), UsersCount: n})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Group, out[j].Group
		return a.Name < b.Name || (a.Name == b.Name && a.ID < b.ID)
	})
	return GroupStatsPage{Groups: out, NextAfter: next}, nil
}
