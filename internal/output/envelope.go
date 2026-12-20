// Package output renders command results for humans (text) and for scripts
// and AI agents (JSON). The JSON shape is a contract: change it only together
// with SchemaVersion.
package output

import (
	"encoding/json"
	"io"
)

// SchemaVersion is bumped on any breaking change to the JSON envelope or to
// a command's result shape. Agents should check it.
const SchemaVersion = "1"

// Envelope is the single JSON document printed to stdout in --output json,
// for successes and failures alike, so a caller only ever parses one thing.
type Envelope struct {
	SchemaVersion string `json:"schema_version"`
	Command       string `json:"command"` // e.g. "user get"
	OK            bool   `json:"ok"`
	Result        any    `json:"result"` // command-specific; null on error
	Error         *Error `json:"error"`  // null on success
}

// Error is a machine-readable failure. Code is stable (UPPER_SNAKE); Message
// is for humans and may change; Hint says what to do next.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	// Details is optional structured data, e.g. candidates for AMBIGUOUS.
	Details any `json:"details,omitempty"`
}

// Success builds an OK envelope.
func Success(command string, result any) Envelope {
	return Envelope{SchemaVersion: SchemaVersion, Command: command, OK: true, Result: result}
}

// Failure builds an error envelope.
func Failure(command string, e Error) Envelope {
	return Envelope{SchemaVersion: SchemaVersion, Command: command, OK: false, Error: &e}
}

// WriteJSON prints v as indented JSON followed by a newline.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
