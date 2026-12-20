package okta

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

const (
	// EventTypeSSO is the only event type the app-usage scan counts.
	EventTypeSSO = "user.authentication.sso"

	appSSOOp = "scan app sso"
	// MaxAppSSODays is the longest look-back: Okta keeps the System Log about 90 days.
	MaxAppSSODays = 90
	// MaxAppSSOPages and appSSOPageSize bound one scan (50 x 1000 events).
	MaxAppSSOPages = 50
	appSSOPageSize = 1000
	// MaxAppSSOUsers bounds the assignment set a scan keeps in memory.
	MaxAppSSOUsers = 5000
)

// AppSSOQuery asks which of Users signed in to the app through Okta SSO in
// [Since, Until]. Users is the set of user IDs worth remembering.
type AppSSOQuery struct {
	AppID        string
	Since, Until time.Time
	Users        map[string]struct{}
}

// AppSSOScan is the result of a scan. LastSSO holds only IDs from the query's
// user set. EffectiveSince is Since when Complete, otherwise the time of the
// oldest event scanned (nothing older was examined). No other actor's data is kept.
type AppSSOScan struct {
	LastSSO        map[string]time.Time
	Complete       bool
	EffectiveSince time.Time
	Events         int
}

// Validate checks the query's bounds.
func (q AppSSOQuery) Validate() error {
	switch {
	case !ValidAppPathID(q.AppID):
		return fmt.Errorf("%w: invalid app ID", ErrInvalidLogQuery)
	case q.Since.IsZero() || q.Until.IsZero() || !q.Since.Before(q.Until):
		return fmt.Errorf("%w: since must be before until", ErrInvalidLogQuery)
	case q.Until.Sub(q.Since) > MaxAppSSODays*24*time.Hour:
		return fmt.Errorf("%w: window is longer than %d days", ErrInvalidLogQuery, MaxAppSSODays)
	case len(q.Users) > MaxAppSSOUsers:
		return fmt.Errorf("%w: too many users", ErrInvalidLogQuery)
	}
	return nil
}

func appSSOFilter(appID string) string {
	return `eventType eq "` + EventTypeSSO + `" and target.id eq ` + quoteSCIM(appID)
}

// ScanAppSSO is one bounded, descending stream. Every event is re-checked
// (type, exact app target, window, order, unique UUID); a violation or any
// error fails the whole scan. Reaching the page cap is not an error: the scan
// reports Complete=false and the oldest time it reached.
func (r *SDKReader) ScanAppSSO(ctx context.Context, q AppSSOQuery) (AppSSOScan, error) {
	if err := q.Validate(); err != nil {
		return AppSSOScan{}, fmt.Errorf("%s: %w", appSSOOp, err)
	}
	filter, since, until := appSSOFilter(q.AppID), FormatLogTime(q.Since), FormatLogTime(q.Until)
	lo, hi := q.Since.UTC().Truncate(time.Millisecond), q.Until.UTC().Truncate(time.Millisecond)
	out := AppSSOScan{LastSSO: map[string]time.Time{}}
	var prev time.Time
	havePrev := false
	oldest := hi
	after := ""
	seen := map[string]struct{}{}
	ids := map[string]struct{}{}
	for page := 0; ; page++ {
		if err := ctx.Err(); err != nil {
			return AppSSOScan{}, fmt.Errorf("%s: %w", appSSOOp, err)
		}
		pctx, tr := traceCall(ctx)
		req := r.api.SystemLogAPI.ListLogEvents(pctx).
			Filter(filter).Until(until).SortOrder("DESCENDING").Limit(appSSOPageSize)
		if after == "" {
			req = req.Since(since)
		} else {
			req = req.After(after)
		}
		raw, resp, err := req.Execute()
		if err != nil {
			return AppSSOScan{}, tr.logsErr(appSSOOp, resp, err)
		}
		if len(raw) > appSSOPageSize {
			return AppSSOScan{}, fmt.Errorf("%s: %w: page larger than requested", appSSOOp, ErrAPI)
		}
		for i := range raw {
			pub, err := checkAppSSOEvent(&raw[i], q.AppID, lo, hi)
			if err == nil && havePrev && pub.After(prev) {
				err = errors.New("events not in descending order")
			}
			if err == nil {
				if _, dup := ids[*raw[i].Uuid]; dup {
					err = errors.New("duplicate event")
				}
				ids[*raw[i].Uuid] = struct{}{}
			}
			if err != nil {
				return AppSSOScan{}, fmt.Errorf("%s: %w: unexpected event in response", appSSOOp, ErrAPI)
			}
			prev, havePrev, oldest = pub, true, pub
			out.Events++
			if a := raw[i].Actor; a != nil && a.Id != nil {
				if _, want := q.Users[*a.Id]; want && pub.After(out.LastSSO[*a.Id]) {
					out.LastSSO[*a.Id] = pub
				}
			}
		}
		next, has, err := nextCursor(resp)
		if err != nil {
			return AppSSOScan{}, fmt.Errorf("%s: %w: %v", appSSOOp, ErrAPI, err)
		}
		if !has {
			out.Complete, out.EffectiveSince = true, q.Since.UTC()
			return out, nil
		}
		if _, dup := seen[next]; dup || next == after {
			return AppSSOScan{}, fmt.Errorf("%s: %w: repeated pagination cursor", appSSOOp, ErrAPI)
		}
		seen[next] = struct{}{}
		after = next
		if page+1 >= MaxAppSSOPages {
			out.EffectiveSince = oldest
			return out, nil
		}
	}
}

func checkAppSSOEvent(e *sdk.LogEvent, appID string, lo, hi time.Time) (time.Time, error) {
	if e.EventType == nil || *e.EventType != EventTypeSSO {
		return time.Time{}, errors.New("unexpected event type")
	}
	if e.Uuid == nil || *e.Uuid == "" {
		return time.Time{}, errors.New("event without id")
	}
	if appTarget(e, appID) == nil {
		return time.Time{}, errors.New("unexpected target")
	}
	if e.Published == nil || e.Published.IsZero() {
		return time.Time{}, errors.New("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(lo) || pub.After(hi) {
		return time.Time{}, errors.New("event outside the queried window")
	}
	return pub, nil
}
