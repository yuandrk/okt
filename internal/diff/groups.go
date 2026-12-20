// Package diff contains pure, read-only comparison logic for two users' group memberships.
package diff

import "sort"

// Group is a group reference: ID and display name.
type Group struct {
	ID   string
	Name string
}

// Result describes group-membership differences between users A and B.
// It is informational only: it implies no grant, removal, or app/policy access.
type Result struct {
	OnlyA       []Group // sorted by ID, unique, never nil
	OnlyB       []Group // sorted by ID, unique, never nil
	CommonCount int     // unique groups both users are in
}

// CompareGroups compares complete group lists of A and B in both directions.
// Groups with empty IDs are ignored; duplicates are collapsed (first name
// wins). Inputs are not modified.
func CompareGroups(a, b []Group) Result {
	ma, mb := index(a), index(b)
	res := Result{OnlyA: []Group{}, OnlyB: []Group{}}
	for id, g := range ma {
		if _, ok := mb[id]; ok {
			res.CommonCount++
		} else {
			res.OnlyA = append(res.OnlyA, g)
		}
	}
	for id, g := range mb {
		if _, ok := ma[id]; !ok {
			res.OnlyB = append(res.OnlyB, g)
		}
	}
	byID := func(s []Group) { sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID }) }
	byID(res.OnlyA)
	byID(res.OnlyB)
	return res
}

func index(gs []Group) map[string]Group {
	m := make(map[string]Group, len(gs))
	for _, g := range gs {
		if g.ID == "" {
			continue
		}
		if _, ok := m[g.ID]; !ok {
			m[g.ID] = g
		}
	}
	return m
}
