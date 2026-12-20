package main

import (
	"errors"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/yuandrk/okt/internal/okta"
)

// waitLimitValue is the --max-wait flag: a non-negative Go duration. Absent
// means unchanged SDK behavior; an explicit 0 is a real limit that allows no
// retry delay at all. Signs are rejected (a negative limit is a mistake, not
// zero).
type waitLimitValue struct {
	set   bool
	limit time.Duration
}

var _ pflag.Value = (*waitLimitValue)(nil)

var errWaitValue = errors.New("want a non-negative Go duration such as 30s or 2m (0 allows no retry wait)")

func (v *waitLimitValue) Type() string { return "duration" }

func (v *waitLimitValue) String() string {
	if v == nil || !v.set {
		return ""
	}
	return v.limit.String()
}

func (v *waitLimitValue) Set(s string) error {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return errWaitValue
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return errWaitValue
	}
	v.set, v.limit = true, d
	return nil
}

// budget returns the run's wait budget, or nil when the flag is absent.
func (v *waitLimitValue) budget() *okta.WaitBudget {
	if !v.set {
		return nil
	}
	return okta.NewWaitBudget(v.limit)
}
