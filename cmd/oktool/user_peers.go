package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// Fixed bounds of `user peers`. They are part of the contract (reported in
// the result) and are never raised by a flag.
const (
	peersMaxUserGroups      = 20  // one page of the user's groups
	peersMaxMembersPerGroup = 200 // one page of members per scanned group
	peersMaxTop             = 100
	peersMaxMinShared       = 20
	peersEveryoneGroup      = "Everyone" // Okta's built-in all-users group name
	peersCriterion          = "distinct group IDs shared with the user, observed in the bounded reads"
	peersCaveat             = "Shared groups are a lead, not proof of equal access: group membership visible to this read-only caller only, not app assignments, roles, policies or effective access."
)

type peersUser struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

type peersLimits struct {
	MaxUserGroups      int `json:"max_user_groups"`
	MaxMembersPerGroup int `json:"max_members_per_group"`
}

type peerGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type peerEntry struct {
	ID           string      `json:"id"`
	Login        string      `json:"login"`
	Status       string      `json:"status"`
	SharedCount  int         `json:"shared_count"` // distinct shared group IDs observed
	SharedGroups []peerGroup `json:"shared_groups"`
}

// userPeersResult is the JSON `result` of `user peers`. Part of the contract.
//
// Counts are lower bounds whenever source_incomplete is true: a peer outside
// the scanned pages may be missing or ranked too low. truncated is true when
// source_incomplete or display_truncated is.
type userPeersResult struct {
	User                  peersUser   `json:"user"`
	Criterion             string      `json:"criterion"`
	MinShared             int         `json:"min_shared"`
	Top                   int         `json:"top"`
	Limits                peersLimits `json:"limits"`
	GroupsScanned         int         `json:"groups_scanned"`
	GroupsSkippedEveryone int         `json:"groups_skipped_everyone"`
	UserGroupsIncomplete  bool        `json:"user_groups_incomplete"` // Okta indicated continuation; later pages were not read
	GroupsMemberPartial   int         `json:"groups_members_incomplete"`
	SourceIncomplete      bool        `json:"source_incomplete"`
	PeersMatching         int         `json:"peers_matching"` // peers at or above min_shared, before --top
	DisplayTruncated      bool        `json:"display_truncated"`
	Truncated             bool        `json:"truncated"`
	Peers                 []peerEntry `json:"peers"`
	Note                  string      `json:"note"`
}

func newUserPeersCmd(opts *rootOptions) *cobra.Command {
	var minShared, top int
	cmd := &cobra.Command{
		Use:   "peers <id|login>",
		Short: "List users who share the most groups with a user (a lead, not proof of equal access)",
		Long: `List users who share groups with <user>, ranked by the number of distinct group
IDs they share, then by login, then by ID. Only group membership is compared:
not app assignments, roles, policies or effective access, so shared groups do
not prove equal access.

Bounds are fixed: one page of at most 20 of the user's groups, then one page of
at most 200 members of each of those groups (group "Everyone", Okta's built-in
all-users group, is skipped by that exact name and not counted). The user
themselves and repeated members of a group are never counted. No other users
are looked up.

--min-shared (1..20, default 1) is the least number of shared groups a peer
needs; --top (1..100, default 10) limits what is shown.

source_incomplete is true when Okta indicated continuation (a next cursor, even on
a short or empty page) for the user's groups or for any scanned group's members;
the subsequent pages were not read. A cursor does not prove how many more groups
or members exist. Counts are then lower bounds, and peers may be missing
or ranked too low. display_truncated is true when more peers matched than --top
shows. truncated is true if either is. A completed run exits 0 (also with no
peers); any read error exits 2 with no partial result.

<user> is resolved as in "user get" (ID, login or login shortname).`,
		Example: `  okt user peers alice@example.com
  okt user peers alice@example.com --min-shared 2 --top 5 -o json`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if minShared < 1 || minShared > peersMaxMinShared {
				return usageError{fmt.Errorf("--min-shared must be 1..%d", peersMaxMinShared)}
			}
			if top < 1 || top > peersMaxTop {
				return usageError{fmt.Errorf("--top must be 1..%d", peersMaxTop)}
			}
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			res, err := findPeers(cmd.Context(), r, u, minShared, top)
			if err != nil {
				return err
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserPeersText(w, res) })
		},
	}
	cmd.Flags().IntVar(&minShared, "min-shared", 1, "least number of shared groups a peer needs, 1..20")
	cmd.Flags().IntVar(&top, "top", 10, "maximum peers to show, 1..100")
	return cmd
}

func peersAPIError(what string) error {
	return fmt.Errorf("%s: %w", what, okta.ErrAPI)
}

// findPeers does all I/O; any error aborts with no partial result.
func findPeers(ctx context.Context, r okta.Reader, u okta.User, minShared, top int) (userPeersResult, error) {
	page, err := r.ListUserGroupsPage(ctx, u.ID, "", peersMaxUserGroups)
	if err != nil {
		return userPeersResult{}, err
	}
	if len(page.Groups) > peersMaxUserGroups {
		return userPeersResult{}, peersAPIError("user groups page exceeds the requested limit")
	}
	res := userPeersResult{
		User:                 peersUser{ID: u.ID, Login: u.Login},
		Criterion:            peersCriterion,
		MinShared:            minShared,
		Top:                  top,
		Limits:               peersLimits{MaxUserGroups: peersMaxUserGroups, MaxMembersPerGroup: peersMaxMembersPerGroup},
		UserGroupsIncomplete: page.NextAfter != "",
		Note:                 peersCaveat,
	}
	type acc struct {
		member okta.GroupMember
		groups []peerGroup
	}
	byID := map[string]*acc{}
	seenGroup := map[string]bool{}
	for _, g := range page.Groups {
		if g.ID == "" || seenGroup[g.ID] {
			return userPeersResult{}, peersAPIError("invalid or duplicate user group identity")
		}
		seenGroup[g.ID] = true
		if g.Name == peersEveryoneGroup {
			res.GroupsSkippedEveryone++
			continue
		}
		ms, err := r.ListGroupMembersPage(ctx, g.ID, "", peersMaxMembersPerGroup)
		if err != nil {
			return userPeersResult{}, err
		}
		if len(ms.Members) > peersMaxMembersPerGroup {
			return userPeersResult{}, peersAPIError("group members page exceeds the requested limit")
		}
		res.GroupsScanned++
		if ms.More || ms.NextCursor != "" {
			res.GroupsMemberPartial++
		}
		inGroup := map[string]bool{}
		for _, m := range ms.Members {
			if m.ID == "" {
				return userPeersResult{}, peersAPIError("group member without an ID")
			}
			if m.ID == u.ID || inGroup[m.ID] {
				continue
			}
			inGroup[m.ID] = true
			a := byID[m.ID]
			if a == nil {
				a = &acc{member: m}
				byID[m.ID] = a
			}
			a.groups = append(a.groups, peerGroup{ID: g.ID, Name: g.Name})
		}
	}
	res.SourceIncomplete = res.UserGroupsIncomplete || res.GroupsMemberPartial > 0
	peers := []peerEntry{}
	for _, a := range byID {
		if len(a.groups) < minShared {
			continue
		}
		sort.Slice(a.groups, func(i, j int) bool { return a.groups[i].ID < a.groups[j].ID })
		peers = append(peers, peerEntry{ID: a.member.ID, Login: a.member.Login, Status: a.member.Status, SharedCount: len(a.groups), SharedGroups: a.groups})
	}
	sort.Slice(peers, func(i, j int) bool {
		a, b := peers[i], peers[j]
		if a.SharedCount != b.SharedCount {
			return a.SharedCount > b.SharedCount
		}
		if a.Login != b.Login {
			return a.Login < b.Login
		}
		return a.ID < b.ID
	})
	res.PeersMatching = len(peers)
	if len(peers) > top {
		peers = peers[:top]
		res.DisplayTruncated = true
	}
	res.Peers = peers
	res.Truncated = res.SourceIncomplete || res.DisplayTruncated
	return res, nil
}

func printUserPeersText(w io.Writer, r userPeersResult) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "User: %s (%s)\n", groupText(r.User.Login), groupText(r.User.ID))
	fmt.Fprintf(&sb, "Counted: %s\n", r.Criterion)
	fmt.Fprintf(&sb, "Threshold: at least %d shared group(s); showing top %d\n", r.MinShared, r.Top)
	fmt.Fprintf(&sb, "Groups scanned: %d (the user's own groups read: at most %d; members read per group: at most %d; %d \"Everyone\" skipped)\n",
		r.GroupsScanned, r.Limits.MaxUserGroups, r.Limits.MaxMembersPerGroup, r.GroupsSkippedEveryone)
	if r.UserGroupsIncomplete {
		fmt.Fprintf(&sb, "Source incomplete: Okta indicated more user groups (continuation); subsequent pages were not read (first page up to %d).\n", r.Limits.MaxUserGroups)
	}
	if r.GroupsMemberPartial > 0 {
		fmt.Fprintf(&sb, "Source incomplete: Okta indicated continuation for the members of %d scanned group(s); subsequent pages were not read (first page up to %d).\n", r.GroupsMemberPartial, r.Limits.MaxMembersPerGroup)
	}
	if r.SourceIncomplete {
		sb.WriteString("Counts are lower bounds and the ranking may be incomplete.\n")
	}
	fmt.Fprintf(&sb, "Peers matching: %d, shown: %d\n", r.PeersMatching, len(r.Peers))
	if r.DisplayTruncated {
		fmt.Fprintf(&sb, "Display limit: only the top %d are shown; more peers matched.\n", r.Top)
	}
	if len(r.Peers) > 0 {
		tw := tabwriter.NewWriter(&sb, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SHARED\tLOGIN\tSTATUS\tID\tGROUPS")
		for _, p := range r.Peers {
			names := make([]string, len(p.SharedGroups))
			for i, g := range p.SharedGroups {
				names[i] = groupText(g.Name) + " (" + groupText(g.ID) + ")"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", p.SharedCount, groupText(p.Login), groupText(p.Status), groupText(p.ID), strings.Join(names, ", "))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if r.Truncated {
		sb.WriteString("Truncated: yes (source incomplete or display limit).\n")
	}
	sb.WriteString(r.Note + "\n")
	_, err := io.WriteString(w, sb.String())
	return err
}
