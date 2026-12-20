package okta

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

const (
	sprayOp = "list sign-in failures by IP"

	// MinSprayUsers and MaxSprayUsers bound SprayQuery.MinUsers; MaxSprayTop
	// bounds SprayQuery.Top.
	MinSprayUsers = 2
	MaxSprayUsers = 1000
	MaxSprayTop   = 100

	// SprayPageSize is the System Log page size of the spray scan (Okta's
	// maximum) and SprayMaxPages the page cap: at most 10,000 events are
	// scanned; beyond that the result is marked truncated.
	SprayPageSize = 1000
	SprayMaxPages = 10

	maxSprayReasons    = 3  // reasons reported per IP
	maxSprayReasonKeys = 20 // distinct reasons tracked per IP (memory bound)
)

// sprayFilter is the whole server-side filter: exact, no actor.
const sprayFilter = `eventType eq "` + EventTypeSessionStart + `" and outcome.result eq "` + ResultFailure + `"`

// SprayQuery asks which client IPs failed to sign in as many different
// usernames in [Since, Until]. No defaults are applied here.
type SprayQuery struct {
	Since    time.Time
	Until    time.Time
	MinUsers int // MinSprayUsers..MaxSprayUsers
	Top      int // 1..MaxSprayTop
	// Details adds the coarse location (city, country) of the IP.
	Details bool
}

// SprayReason is one failure reason and how often it occurred for an IP.
type SprayReason struct {
	Reason string `json:"reason"` // untrusted: sanitized and truncated
	Count  int    `json:"count"`
}

// SprayIP is the aggregate of failed sign-ins of one client IP. It never
// carries the attempted usernames (they can hold typed passwords): only how
// many distinct ones there were.
type SprayIP struct {
	IP         string        `json:"ip"`
	Users      int           `json:"users"` // distinct attempted usernames (count only)
	Failures   int           `json:"failures"`
	FirstSeen  string        `json:"first_seen"` // RFC 3339, UTC
	LastSeen   string        `json:"last_seen"`
	TopReasons []SprayReason `json:"top_reasons"`
	City       string        `json:"city,omitempty"` // only with Details
	Country    string        `json:"country,omitempty"`
}

// SprayResult is the result of a completed scan. When Truncated is true the
// page cap was reached: every count is a lower bound and IPs may be missing.
type SprayResult struct {
	ScannedEvents     int
	Truncated         bool
	UnknownIPFailures int // failures without a valid client IP
	IPs               []SprayIP
	More              bool // more IPs reach MinUsers than Top
}

// Validate checks the query's bounds.
func (q SprayQuery) Validate() error {
	switch {
	case q.MinUsers < MinSprayUsers || q.MinUsers > MaxSprayUsers:
		return fmt.Errorf("%w: min users must be %d..%d", ErrInvalidLogQuery, MinSprayUsers, MaxSprayUsers)
	case q.Top < 1 || q.Top > MaxSprayTop:
		return fmt.Errorf("%w: top must be 1..%d", ErrInvalidLogQuery, MaxSprayTop)
	case q.Since.IsZero() || q.Until.IsZero() || !q.Since.Before(q.Until):
		return fmt.Errorf("%w: since must be before until", ErrInvalidLogQuery)
	case q.Until.Sub(q.Since) > MaxLogWindow:
		return fmt.Errorf("%w: window is longer than %s", ErrInvalidLogQuery, MaxLogWindow)
	}
	return nil
}

type sprayAgg struct {
	addr        netip.Addr
	users       map[[sha256.Size]byte]struct{} // hashes of lowercased usernames; never the names
	failures    int
	first, last time.Time
	reasons     map[string]int
	city, ctry  string
}

// ListSignInFailuresByIP scans failed user.session.start events of the
// window (newest first, at most SprayMaxPages pages of SprayPageSize) and
// aggregates them per client IP while streaming; raw events and attempted
// usernames are never kept. Hitting the cap is not an error: the result is
// Truncated. Any other problem returns no result at all.
func (r *SDKReader) ListSignInFailuresByIP(ctx context.Context, q SprayQuery) (SprayResult, error) {
	if err := q.Validate(); err != nil {
		return SprayResult{}, fmt.Errorf("%s: %w", sprayOp, err)
	}
	since, until := FormatLogTime(q.Since), FormatLogTime(q.Until)
	lo, hi := q.Since.UTC().Truncate(time.Millisecond), q.Until.UTC().Truncate(time.Millisecond)
	bad := func() (SprayResult, error) {
		return SprayResult{}, fmt.Errorf("%s: %w: unexpected event in response", sprayOp, ErrAPI)
	}

	aggs := map[netip.Addr]*sprayAgg{}
	ids := map[string]struct{}{}
	seenCursor := map[string]struct{}{}
	var res SprayResult
	var prev time.Time
	havePrev := false
	after := ""
	for page := 0; page < SprayMaxPages; page++ {
		if err := ctx.Err(); err != nil {
			return SprayResult{}, fmt.Errorf("%s: %w", sprayOp, err)
		}
		pctx, tr := traceCall(ctx)
		req := r.api.SystemLogAPI.ListLogEvents(pctx).
			Filter(sprayFilter).Until(until).
			SortOrder("DESCENDING").Limit(SprayPageSize)
		if after == "" {
			req = req.Since(since)
		} else {
			req = req.After(after)
		}
		raw, resp, err := req.Execute()
		if err != nil {
			return SprayResult{}, tr.logsErr(sprayOp, resp, err)
		}
		if len(raw) > SprayPageSize {
			return SprayResult{}, fmt.Errorf("%s: %w: page larger than requested", sprayOp, ErrAPI)
		}
		for i := range raw {
			e := &raw[i]
			if e.EventType == nil || *e.EventType != EventTypeSessionStart ||
				e.Outcome == nil || e.Outcome.Result == nil || *e.Outcome.Result != ResultFailure ||
				e.Uuid == nil || *e.Uuid == "" || e.Published == nil || e.Published.IsZero() {
				return bad()
			}
			pub := e.Published.UTC()
			if pub.Before(lo) || pub.After(hi) || (havePrev && pub.After(prev)) {
				return bad()
			}
			if _, dup := ids[*e.Uuid]; dup {
				return bad()
			}
			ids[*e.Uuid] = struct{}{}
			prev, havePrev = pub, true
			res.ScannedEvents++

			var ip string
			if e.Client != nil {
				ip = detailIP(e.Client.IpAddress)
			}
			if ip == "" {
				res.UnknownIPFailures++
				continue
			}
			addr := netip.MustParseAddr(ip).Unmap() // ::ffff:a.b.c.d is a.b.c.d
			a := aggs[addr]
			if a == nil {
				a = &sprayAgg{addr: addr, users: map[[sha256.Size]byte]struct{}{}, reasons: map[string]int{}, first: pub, last: pub}
				aggs[addr] = a
			}
			a.add(e, pub, q.Details)
		}
		next, has, err := nextCursor(resp)
		if err != nil {
			return SprayResult{}, fmt.Errorf("%s: %w: %v", sprayOp, ErrAPI, err)
		}
		if !has {
			break
		}
		if _, dup := seenCursor[next]; dup || next == after {
			return SprayResult{}, fmt.Errorf("%s: %w: repeated pagination cursor", sprayOp, ErrAPI)
		}
		seenCursor[next] = struct{}{}
		after = next
		if page == SprayMaxPages-1 {
			res.Truncated = true
		}
	}

	var hits []*sprayAgg
	for _, a := range aggs {
		if len(a.users) >= q.MinUsers {
			hits = append(hits, a)
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if len(a.users) != len(b.users) {
			return len(a.users) > len(b.users)
		}
		if a.failures != b.failures {
			return a.failures > b.failures
		}
		return a.addr.Less(b.addr)
	})
	if len(hits) > q.Top {
		hits, res.More = hits[:q.Top], true
	}
	res.IPs = make([]SprayIP, 0, len(hits))
	for _, a := range hits {
		res.IPs = append(res.IPs, a.result())
	}
	return res, nil
}

func (a *sprayAgg) add(e *sdk.LogEvent, pub time.Time, details bool) {
	a.failures++
	if pub.Before(a.first) {
		a.first = pub
	}
	if pub.After(a.last) {
		a.last = pub
	}
	if e.Actor != nil && e.Actor.AlternateId != nil {
		if u := strings.ToLower(strings.TrimSpace(*e.Actor.AlternateId)); u != "" {
			a.users[sha256.Sum256([]byte(u))] = struct{}{}
		}
	}
	if e.Outcome != nil && e.Outcome.Reason != nil {
		if reason := sanitizeReason(*e.Outcome.Reason); reason != "" {
			if _, ok := a.reasons[reason]; ok || len(a.reasons) < maxSprayReasonKeys {
				a.reasons[reason]++
			}
		}
	}
	if details && e.Client != nil && e.Client.GeographicalContext != nil && a.ctry == "" && a.city == "" {
		a.city, a.ctry = detail(e.Client.GeographicalContext.City), detail(e.Client.GeographicalContext.Country)
	}
}

func (a *sprayAgg) result() SprayIP {
	reasons := make([]SprayReason, 0, len(a.reasons))
	for k, n := range a.reasons {
		reasons = append(reasons, SprayReason{Reason: k, Count: n})
	}
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].Count != reasons[j].Count {
			return reasons[i].Count > reasons[j].Count
		}
		return reasons[i].Reason < reasons[j].Reason
	})
	if len(reasons) > maxSprayReasons {
		reasons = reasons[:maxSprayReasons]
	}
	return SprayIP{
		IP: a.addr.String(), Users: len(a.users), Failures: a.failures,
		FirstSeen: a.first.Format(time.RFC3339Nano), LastSeen: a.last.Format(time.RFC3339Nano),
		TopReasons: reasons, City: a.city, Country: a.ctry,
	}
}
