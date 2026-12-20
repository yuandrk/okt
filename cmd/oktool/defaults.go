package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

// defaultsFileName is the optional defaults file in the okt config dir.
const defaultsFileName = "config.yaml"

const maxDefaultsSize = 8 << 10

// defaults are the values from config.yaml. An empty field means "not set".
type defaults struct {
	Output  string
	Since   string
	Profile string
}

// defaultsError is a problem with the defaults file. Its message names the
// file and the key, never a value. It is classified INVALID_CONFIG.
type defaultsError struct{ msg string }

func (e defaultsError) Error() string { return "defaults file " + defaultsFileName + ": " + e.msg }

func defaultsPath(dir string) string { return filepath.Join(dir, defaultsFileName) }

// loadDefaults reads <dir>/config.yaml. A missing file (or an empty dir) is
// not an error: no defaults. The read is as careful as the profile file's:
// Lstat, a regular file (no symlink), at most 8 KiB.
func loadDefaults(dir string) (d defaults, present bool, err error) {
	if dir == "" {
		return d, false, nil
	}
	path := defaultsPath(dir)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, false, nil
	}
	if err != nil {
		return d, true, defaultsError{"cannot read the file"}
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDefaultsSize {
		return d, true, defaultsError{"not a plain regular file of at most 8 KiB (symlinks are refused)"}
	}
	f, err := os.Open(path)
	if err != nil {
		return d, true, defaultsError{"cannot read the file"}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDefaultsSize+1))
	if err != nil || len(data) > maxDefaultsSize {
		return d, true, defaultsError{"cannot read the file"}
	}
	d, err = parseDefaults(data)
	return d, true, err
}

// parseDefaults decodes strictly: only the keys output, since and profile, each
// a plain string, no duplicates, one document. Errors name the key only.
func parseDefaults(data []byte) (defaults, error) {
	var d defaults
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return d, nil // empty file
		}
		return d, defaultsError{"not valid YAML"}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return d, defaultsError{"want a single YAML document"}
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return d, nil // only comments or "null"
	}
	if root.Kind != yaml.MappingNode {
		return d, defaultsError{"want a mapping of keys (output, since, profile)"}
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return d, defaultsError{"unknown key (allowed: output, since, profile)"}
		}
		key := k.Value
		var dst *string
		switch key {
		case "output":
			dst = &d.Output
		case "since":
			dst = &d.Since
		case "profile":
			dst = &d.Profile
		default:
			return d, defaultsError{"unknown key (allowed: output, since, profile)"}
		}
		if seen[key] {
			return d, defaultsError{"duplicate key " + key}
		}
		seen[key] = true
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" {
			return d, defaultsError{"key " + key + " must be a plain string"}
		}
		*dst = v.Value
	}
	if err := d.validate(); err != nil {
		return defaults{}, err
	}
	return d, nil
}

func (d defaults) validate() error {
	if d.Output != "" && d.Output != outputText && d.Output != outputJSON {
		return defaultsError{"key output must be text or json (csv, mermaid and tree cannot be a default)"}
	}
	if d.Since != "" {
		dur, err := parseSince(d.Since)
		if err != nil || dur <= 0 || dur > okta.MaxLogWindow || dur < time.Millisecond {
			return defaultsError{fmt.Sprintf("key since must be a positive window of at most %dh (7d): days such as 7d or a duration such as 90m", int(okta.MaxLogWindow/time.Hour))}
		}
	}
	if d.Profile != "" && !auth.ValidProfileName(d.Profile) {
		return defaultsError{"key profile is not a valid profile name"}
	}
	return nil
}

// loadDefaultsForRun loads the file once per run (describe never reads it).
func (o *rootOptions) loadDefaultsForRun(name string) {
	o.defaults, o.defaultsPresent, o.defaultsErr = defaults{}, false, nil
	if name == "describe" {
		return
	}
	o.defaults, o.defaultsPresent, o.defaultsErr = loadDefaults(o.configDir)
}

// defaultsInfo is the additive part of `config`: the file path and the
// effective defaults (built-in values where the file sets nothing).
type defaultsInfo struct {
	Output  string `json:"output"`
	Since   string `json:"since"`
	Profile string `json:"profile"`
}

func (o *rootOptions) effectiveDefaults() defaultsInfo {
	return defaultsInfo{Output: orDefault(o.defaults.Output, outputText), Since: orDefault(o.defaults.Since, "24h"), Profile: orDefault(o.defaults.Profile, auth.DefaultProfileName)}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
