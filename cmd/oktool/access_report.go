package main

import (
	"fmt"
	"io"
	"strconv"

	"github.com/yuandrk/okt/internal/why"
)

// Check statuses of the shared text report (`access check` and legacy `why`).
// rowInfo is neutral evidence (policy simulation results): never PASS/FAIL.
const (
	rowPass    = "PASS"
	rowFail    = "FAIL"
	rowWarn    = "WARN"
	rowSkip    = "SKIP"
	rowUnknown = "UNKNOWN"
	rowInfo    = "INFO"
)

func rowCode(status string) string {
	switch status {
	case rowPass:
		return sgrGreen
	case rowFail:
		return sgrRed
	case rowWarn, rowUnknown:
		return sgrYellow
	case rowSkip, rowInfo:
		return sgrDim
	}
	return ""
}

type accessRow struct{ name, status, details string }

func reasonFor(r whyResult, codes ...string) (why.Reason, bool) {
	for _, reason := range r.Assessment.Reasons {
		for _, c := range codes {
			if reason.Code == c {
				return reason, true
			}
		}
	}
	return why.Reason{}, false
}

// reasonStatus maps the reason found for a fact to a check status.
func reasonStatus(reason why.Reason, found bool) string {
	switch {
	case !found:
		return rowPass
	case reason.Blocking:
		return rowFail
	case reason.Inconclusive:
		return rowUnknown
	}
	return rowWarn
}

func statusDetail(s string) string {
	if s == "" {
		return "(not reported)"
	}
	return groupText(s)
}

// accessChecks builds the CHECK / STATUS / DETAILS rows from facts and reasons.
func accessChecks(r whyResult) []accessRow {
	ur, uok := reasonFor(r, why.CodeUserLockedOut, why.CodeUserSuspended, why.CodeUserDeprovisioned,
		why.CodeUserNotActivated, why.CodeUserInRecovery, why.CodeUserPasswordExpired, why.CodeUserStatusUnknown)
	ar, aok := reasonFor(r, why.CodeAppInactive, why.CodeAppStatusUnknown)
	rows := []accessRow{
		{"User status", reasonStatus(ur, uok), statusDetail(r.User.Status)},
		{"Application status", reasonStatus(ar, aok), statusDetail(r.App.Status)},
	}

	asg := rowPass
	switch {
	case r.Assessment.Assignment.GroupAttributionUnresolved:
		asg = rowWarn
	case !r.Assessment.Assignment.Direct && !r.Assessment.Assignment.GroupAssigned:
		asg = rowFail
		if _, ok := reasonFor(r, why.CodeBuiltInApp); ok {
			asg = rowSkip
		}
	}
	detail := describeAssignment(r)
	if asg == rowSkip {
		detail = "none (built-in app, no assignment needed)"
	}
	rows = append(rows, accessRow{"Assignment", asg, detail})

	mfa := rowPass
	if r.Assessment.ActiveMFAFactors == 0 {
		mfa = rowWarn
	}
	rows = append(rows, accessRow{"MFA factors", mfa, strconv.Itoa(r.Assessment.ActiveMFAFactors) + " active"})

	if r.Policies == nil {
		rows = append(rows, accessRow{"Policy simulation", rowSkip, "Not requested"})
	} else {
		n := len(r.Policies.Evaluations)
		unit := "evaluations"
		if n == 1 {
			unit = "evaluation"
		}
		rows = append(rows, accessRow{"Policy simulation", rowInfo, fmt.Sprintf("%d %s returned (evidence only, see below)", n, unit)})
	}
	return rows
}

func resultCodes(v string) string {
	switch v {
	case verdictBlocked:
		return sgrBold + ";" + sgrRed
	case verdictInconclusive:
		return sgrBold + ";" + sgrYellow
	case verdictNoBlocker:
		return sgrBold + ";" + sgrGreen
	}
	return ""
}

// printWhyText renders the shared text report. Every tenant-controlled value
// goes through groupText; SGR wraps only sanitized text.
func printWhyText(w io.Writer, r whyResult, st styler) error {
	head := st.newTable(w)
	head.row(st.headCell("USER"), st.plainCell(groupText(r.User.Login)))
	head.row(st.headCell("APPLICATION"), st.plainCell(groupText(r.App.Label)))
	head.row(st.headCell("RESULT"), cell{text: r.Verdict, codes: resultCodes(r.Verdict)})
	if err := head.flush(); err != nil {
		return err
	}
	fmt.Fprintln(w)

	t := st.newTable(w)
	t.row(st.headCell("CHECK"), st.headCell("STATUS"), st.headCell("DETAILS"))
	for _, c := range accessChecks(r) {
		t.row(st.plainCell(c.name), cell{text: c.status, codes: rowCode(c.status)}, st.plainCell(c.details))
	}
	if err := t.flush(); err != nil {
		return err
	}

	if r.Policies != nil {
		printPolicies(w, r.Policies, st)
		fmt.Fprintf(w, "\n%s\n", st.dim("Note: not a sign-in guarantee."))
	} else if r.Verdict == verdictNoBlocker {
		fmt.Fprintf(w, "\n%s\n", st.dim("Note: sign-on policies, network zones and device rules are not checked."))
	}

	var blockers, inconclusive, warnings []string
	for _, reason := range r.Assessment.Reasons {
		switch {
		case reason.Blocking:
			blockers = append(blockers, reason.Code)
		case reason.Inconclusive:
			inconclusive = append(inconclusive, reason.Code)
		case reason.Code == why.CodeBuiltInApp:
			// informational, not a warning
		default:
			warnings = append(warnings, reason.Code)
		}
	}
	section := func(title, codes string, list []string) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", st.wrap(sgrBold+";"+codes, title))
		for _, c := range list {
			fmt.Fprintf(w, "  %s\n", groupText(c))
		}
	}
	section("BLOCKERS", sgrRed, blockers)
	section("INCONCLUSIVE", sgrYellow, inconclusive)
	section("WARNINGS", sgrYellow, warnings)
	return nil
}
