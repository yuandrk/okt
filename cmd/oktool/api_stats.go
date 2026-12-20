package main

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// httpStatsReader is the optional interface of readers that count transport
// attempts (okta.SDKReader). It is deliberately not part of okta.Reader.
type httpStatsReader interface{ HTTPStats() okta.HTTPStats }

// apiStatsCollector remembers every reader built during one invocation so
// --api-stats can total them at the end. It keeps no URLs, tokens or IDs.
type apiStatsCollector struct {
	mu      sync.Mutex
	readers []httpStatsReader
	merged  bool // stats already went out inside the CSV metadata object
}

func (c *apiStatsCollector) track(r okta.Reader) {
	if s, ok := r.(httpStatsReader); ok {
		c.mu.Lock()
		c.readers = append(c.readers, s)
		c.mu.Unlock()
	}
}

// wrapDeps makes every reader the command builds, SSWS or Bearer, observable.
func (c *apiStatsCollector) wrapDeps(d deps) deps {
	if nr := d.newReader; nr != nil {
		d.newReader = func(cfg config.Config) (okta.Reader, error) {
			r, err := nr(cfg)
			if err == nil {
				c.track(r)
			}
			return r, err
		}
	}
	if ns := d.authDeps.newSessionReader; ns != nil {
		d.authDeps.newSessionReader = func(p auth.Profile, tok string) (okta.Reader, error) {
			r, err := ns(p, tok)
			if err == nil {
				c.track(r)
			}
			return r, err
		}
	}
	return d
}

type apiStatsLast struct {
	Status    *int   `json:"status"`
	Limit     *int64 `json:"limit"`
	Remaining *int64 `json:"remaining"`
	Reset     *int64 `json:"reset"`
}

type apiStatsDoc struct {
	Attempts          uint64        `json:"attempts"`
	RateLimited       uint64        `json:"rate_limited"`
	TransportFailures uint64        `json:"transport_failures"`
	Last              *apiStatsLast `json:"last"`
}

func known(h okta.HeaderValue) *int64 {
	if !h.Known() {
		return nil
	}
	v := h.Value
	return &v
}

// doc totals all readers. Last comes from the most recently built reader that
// completed any attempt.
func (c *apiStatsCollector) doc() apiStatsDoc {
	c.mu.Lock()
	defer c.mu.Unlock()
	var d apiStatsDoc
	for _, r := range c.readers {
		s := r.HTTPStats()
		d.Attempts += s.Attempts
		d.RateLimited += s.RateLimited
		d.TransportFailures += s.TransportFailures
		if s.Last != nil {
			l := &apiStatsLast{Limit: known(s.Last.Limit), Remaining: known(s.Last.Remaining), Reset: known(s.Last.Reset)}
			if s.Last.HasResponse {
				st := s.Last.Status
				l.Status = &st
			}
			d.Last = l
		}
	}
	return d
}

// metaWriter is the stderr handed to cobra. It lets CSV writers merge
// api_stats into their single metadata object instead of a second line.
type metaWriter struct {
	io.Writer
	enabled func() bool
	c       *apiStatsCollector
	// beforeMeta runs just before a CSV metadata object is written, so the
	// --debug summary precedes it and the object stays the last stderr line.
	beforeMeta func()
}

func (m *metaWriter) augmentMeta(page map[string]any) {
	if m.beforeMeta != nil {
		m.beforeMeta()
	}
	if m.enabled() {
		page["api_stats"] = m.c.doc()
		m.c.mu.Lock()
		m.c.merged = true
		m.c.mu.Unlock()
	}
}

func (c *apiStatsCollector) emit(w io.Writer) {
	c.mu.Lock()
	merged := c.merged
	c.mu.Unlock()
	if merged {
		return
	}
	b, err := json.Marshal(map[string]apiStatsDoc{"api_stats": c.doc()})
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
}
