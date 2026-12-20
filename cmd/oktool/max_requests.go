package main

import (
	"errors"
	"io"
	"strconv"

	"github.com/spf13/pflag"

	"github.com/yuandrk/okt/internal/okta"
)

// requestLimitValue is the --max-requests flag. Absent means unlimited; an
// explicit 0 is a real limit that allows no Management API attempt. Only
// ASCII digits are accepted: no sign, space, underscore, base prefix or
// exponent, and anything above the uint64 range is rejected, never clamped.
type requestLimitValue struct {
	set   bool
	limit uint64
}

var _ pflag.Value = (*requestLimitValue)(nil)

// Suppress reports after a refused read even if a command swallows its error.
// run writes the single error envelope directly to the original stdout.
// The same holds for the --max-wait budget.
type budgetOutput struct {
	io.Writer
	budget *okta.RequestBudget
	wait   *okta.WaitBudget
}

func (w budgetOutput) Write(p []byte) (int, error) {
	if w.budget.Exceeded() {
		return 0, okta.ErrRequestBudgetExceeded
	}
	if w.wait.Exceeded() {
		return 0, okta.ErrWaitBudgetExceeded
	}
	return w.Writer.Write(p)
}

func (v *requestLimitValue) Type() string { return "uint" }

func (v *requestLimitValue) String() string {
	if v == nil || !v.set {
		return ""
	}
	return strconv.FormatUint(v.limit, 10)
}

func (v *requestLimitValue) Set(s string) error {
	if s == "" {
		return errors.New("want a non-negative whole number such as 100 (0 allows no Okta request)")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return errors.New("want a non-negative whole number such as 100 (0 allows no Okta request)")
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return errors.New("number is too large")
	}
	v.set, v.limit = true, n
	return nil
}

// budget returns the run's request budget, or nil when the flag is absent.
func (v *requestLimitValue) budget() *okta.RequestBudget {
	if !v.set {
		return nil
	}
	return okta.NewRequestBudget(v.limit)
}
