package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Terminal styling for human text output. Everything goes through styler: with
// styling off every method is the identity function, so plain output (pipes,
// agents, tests, --plain, NO_COLOR, TERM=dumb) is byte-identical to unstyled
// text. SGR is only ever applied around text that is already sanitized.
const (
	sgrBold   = "1"
	sgrDim    = "2"
	sgrRed    = "31"
	sgrGreen  = "32"
	sgrYellow = "33"
	sgrCyan   = "36"
)

// proseWidth is the column at which oktool's own prose lines are wrapped.
const proseWidth = 100

type styler struct{ on bool }

// wrap puts text in an SGR sequence. Empty codes or text are left alone.
func (s styler) wrap(codes, text string) string {
	if !s.on || codes == "" || text == "" {
		return text
	}
	return "\x1b[" + codes + "m" + text + "\x1b[0m"
}

func (s styler) bold(t string) string { return s.wrap(sgrBold, t) }
func (s styler) dim(t string) string  { return s.wrap(sgrDim, t) }
func (s styler) red(t string) string  { return s.wrap(sgrRed, t) }

// statusCode returns the SGR code for a known status value, or "". Unknown
// values (including anything tenant-controlled) are never styled.
func statusCode(v string) string {
	switch v {
	case "ACTIVE", "ok", "✓", "SUCCESS":
		return sgrGreen
	case "LOCKED_OUT", "SUSPENDED", "DEPROVISIONED", "FAILURE", "DENY", "BLOCKED", "✗":
		return sgrRed
	case "PASSWORD_EXPIRED", "STAGED", "PROVISIONED", "RECOVERY", "INACTIVE", "INCONCLUSIVE":
		return sgrYellow
	}
	return ""
}

// status styles a known status value; anything else is returned unchanged.
func (s styler) status(v string) string { return s.wrap(statusCode(v), v) }

// cell is one table cell: plain text plus optional SGR codes.
type cell struct{ text, codes string }

func (s styler) plainCell(t string) cell  { return cell{text: t} }
func (s styler) headCell(t string) cell   { return cell{text: t, codes: sgrBold} }
func (s styler) statusCell(t string) cell { return cell{text: t, codes: statusCode(t)} }

// table aligns rows like text/tabwriter (padding 2, last cell unpadded) but
// measures plain text only, so SGR sequences never disturb the columns.
type table struct {
	s    styler
	w    io.Writer
	rows [][]cell
}

func (s styler) newTable(w io.Writer) *table { return &table{s: s, w: w} }

func (t *table) row(cells ...cell) { t.rows = append(t.rows, cells) }

// flush writes the rows added so far and starts a new column block.
func (t *table) flush() error {
	var widths []int
	for _, r := range t.rows {
		if len(r) == 0 {
			continue
		}
		for i, c := range r[:len(r)-1] {
			for len(widths) <= i {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(c.text))
		}
	}
	var sb strings.Builder
	for _, r := range t.rows {
		for i, c := range r {
			sb.WriteString(t.s.wrap(c.codes, c.text))
			if i < len(r)-1 {
				sb.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c.text)+2))
			}
		}
		sb.WriteByte('\n')
	}
	t.rows = nil
	_, err := io.WriteString(t.w, sb.String())
	return err
}

// wrapProse word-wraps oktool's own prose at width columns. A word longer than
// the width stays whole. Never use it for data cells or URLs.
func wrapProse(text string, width int) string {
	var sb strings.Builder
	col := 0
	for i, word := range strings.Fields(text) {
		n := utf8.RuneCountInString(word)
		switch {
		case i == 0:
		case col+1+n > width:
			sb.WriteByte('\n')
			col = 0
		default:
			sb.WriteByte(' ')
			col++
		}
		sb.WriteString(word)
		col += n
	}
	return sb.String()
}

// fprintProse prints a wrapped prose line.
func fprintProse(w io.Writer, text string) error {
	_, err := fmt.Fprintln(w, wrapProse(text, proseWidth))
	return err
}

// realTTY reports whether f is a terminal.
func realTTY(f *os.File) func() bool {
	return func() bool { return term.IsTerminal(int(f.Fd())) }
}

// stylerFor decides whether a stream gets styling: it must be a terminal, text
// output, no --plain, NO_COLOR empty and TERM not "dumb".
func (o *rootOptions) stylerFor(isTTY func() bool) styler {
	if o.plain || (o.output != outputText && o.output != outputTree) || isTTY == nil || !isTTY() {
		return styler{}
	}
	if o.getenv != nil && (o.getenv("NO_COLOR") != "" || o.getenv("TERM") == "dumb") {
		return styler{}
	}
	return styler{on: true}
}

// style is the styler for stdout.
func (o *rootOptions) style() styler { return o.stylerFor(o.stdoutTTY) }

// styleErr is the styler for stderr.
func (o *rootOptions) styleErr() styler { return o.stylerFor(o.stderrTTY) }

// resultRowCodes styles an overall PASS / FAIL result cell in bold status colour.
func resultRowCodes(status string) string {
	if c := rowCode(status); c != "" {
		return sgrBold + ";" + c
	}
	return sgrBold
}

// heading prints a bold uppercase section heading preceded by a blank line.
func (s styler) heading(w io.Writer, title string) {
	fmt.Fprintf(w, "\n%s\n", s.bold(title))
}
