package okta

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
)

type probeLog struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (p *probeLog) add(r *http.Request) { p.mu.Lock(); p.reqs = append(p.reqs, r); p.mu.Unlock() }

func TestProbeReadOneBoundedGET(t *testing.T) {
	paths := map[string]string{
		AreaUsers: "/api/v1/users", AreaGroups: "/api/v1/groups", AreaApps: "/api/v1/apps",
		AreaLogs: "/api/v1/logs", AreaRoles: "/api/v1/iam/assignees/users",
	}
	for area, path := range paths {
		t.Run(area, func(t *testing.T) {
			var log probeLog
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				log.add(req)
				// A next link must never be followed.
				w.Header().Set("Link", `<https://example.okta.com`+path+`?after=NEXT&limit=1>; rel="next"`)
				if area == AreaRoles {
					writeJSON(w, 200, `{"value":[{"id":"00u1"}],"_links":{"next":{"href":"https://example.okta.com`+path+`?after=NEXT&limit=1"}}}`)
					return
				}
				writeJSON(w, 200, `[]`)
			}), Options{NoRetries: true})
			if err := r.ProbeRead(context.Background(), area); err != nil {
				t.Fatal(err)
			}
			if len(log.reqs) != 1 {
				t.Fatalf("requests = %d, want 1", len(log.reqs))
			}
			q := log.reqs[0]
			if q.Method != http.MethodGet || q.URL.Path != path || q.URL.Query().Get("limit") != "1" || q.URL.Query().Get("after") != "" {
				t.Errorf("request %s %s", q.Method, q.URL.String())
			}
			if (area == AreaLogs) != (q.URL.Query().Get("since") != "") {
				t.Errorf("since param: %s", q.URL.RawQuery)
			}
		})
	}
}

func TestProbeReadErrorsAndUnknownArea(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{{401, ErrUnauthorized}, {403, ErrForbidden}, {500, ErrAPI}} {
		for _, area := range []string{AreaUsers, AreaGroups, AreaApps, AreaLogs, AreaRoles} {
			var log probeLog
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				log.add(req)
				writeJSON(w, tc.status, `{"errorCode":"E0000006","errorSummary":"x"}`)
			}), Options{NoRetries: true})
			if err := r.ProbeRead(context.Background(), area); !errors.Is(err, tc.want) || len(log.reqs) != 1 {
				t.Errorf("%s %d: err=%v reqs=%d", area, tc.status, err, len(log.reqs))
			}
		}
	}
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { t.Error("request sent") }), Options{NoRetries: true})
	if err := r.ProbeRead(context.Background(), "nope"); !errors.Is(err, ErrAPI) {
		t.Errorf("unknown area: %v", err)
	}
}

// A 2xx response proves the read is permitted even when the SDK cannot decode
// the single item (unknown enum value, wrong-typed field): not an API error.
func TestProbeReadUndecodableItemIsSuccess(t *testing.T) {
	bodies := map[string]string{
		AreaApps:   `[{"id":"0oa1","signOnMode":"FUTURE_MODE","label":"x","name":"x"}]`,
		AreaUsers:  `[{"id":"00u1","status":{"bad":"type"},"created":12345,"profile":"not-an-object"}]`,
		AreaGroups: `[{"id":"00g1","created":{"bad":true},"profile":"not-an-object","type":["x"]}]`,
		AreaLogs:   `[{"uuid":{"bad":1},"published":12345,"actor":"not-an-object"}]`,
		AreaRoles:  `{"value":[{"id":{"bad":1}}]}`,
	}
	for area, body := range bodies {
		t.Run(area, func(t *testing.T) {
			var log probeLog
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				log.add(req)
				writeJSON(w, 200, body)
			}), Options{NoRetries: true})
			if err := r.ProbeRead(context.Background(), area); err != nil {
				t.Errorf("err = %v", err)
			}
			if len(log.reqs) != 1 {
				t.Errorf("requests = %d, want 1", len(log.reqs))
			}
		})
	}
}
