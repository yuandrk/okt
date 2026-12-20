package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Lint-style guard: production Go code must not log or dump requests.
// oktool never needs a logger; its only output is the command result and the
// error envelope, both of which are tested for credential absence. A logger
// or a request dump is the easiest way to put an Authorization header or a
// token response into a terminal or a CI log without anyone noticing.
//
// Forbidden in every non-test .go file:
//   - importing log, log/slog, net/http/httputil or a common third-party
//     logging package;
//   - calling the builtin print/println;
//   - calling a function named Dump* (httputil.DumpRequest, DumpResponse and
//     lookalikes).
//
// Documented exception (the only one): internal/auth/login.go imports "log"
// solely to build http.Server.ErrorLog as log.New(io.Discard, "", 0), which
// silences the net/http server's own diagnostics for the loopback callback
// server. Any other use of the log package in that file, or a different
// destination than io.Discard, fails this test.

var bannedImports = map[string]string{
	"log":                           "standard logger",
	"log/slog":                      "structured logger",
	"net/http/httputil":             "request/response dumps",
	"golang.org/x/exp/slog":         "structured logger",
	"github.com/sirupsen/logrus":    "logrus",
	"go.uber.org/zap":               "zap",
	"github.com/rs/zerolog":         "zerolog",
	"github.com/rs/zerolog/log":     "zerolog",
	"github.com/golang/glog":        "glog",
	"k8s.io/klog":                   "klog",
	"k8s.io/klog/v2":                "klog",
	"github.com/hashicorp/go-hclog": "hclog",
	"github.com/apex/log":           "apex log",
	"github.com/go-kit/log":         "go-kit log",
	"github.com/charmbracelet/log":  "charm log",
	"github.com/op/go-logging":      "go-logging",
}

// logExceptionFile is the single file allowed to import "log" (slash path
// relative to the module root), and only for the discarded server log.
const logExceptionFile = "internal/auth/login.go"

// scanHygiene returns one finding per violation in the given source. rel is
// the slash path relative to the module root.
func scanHygiene(t *testing.T, rel string, src any) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	var found []string
	add := func(pos token.Pos, msg string) {
		found = append(found, rel+":"+strconv.Itoa(fset.Position(pos).Line)+": "+msg)
	}

	logName := "" // local name of the log import, when the exception applies
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("%s: bad import literal %s", rel, imp.Path.Value)
		}
		why, banned := bannedImports[path]
		if !banned {
			continue
		}
		if path == "log" && rel == logExceptionFile && imp.Name == nil {
			logName = "log"
			continue
		}
		add(imp.Pos(), "imports "+path+" ("+why+")")
	}

	// Under the exception, the only allowed use of the log package is a direct
	// call log.New(io.Discard, ...). Any other selector on it (an alias such
	// as f := log.New, or log.Printf) is a finding.
	allowedSel := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			switch fn := x.Fun.(type) {
			case *ast.Ident:
				if fn.Name == "print" || fn.Name == "println" {
					add(x.Pos(), "calls builtin "+fn.Name)
				}
			case *ast.SelectorExpr:
				if strings.HasPrefix(fn.Sel.Name, "Dump") {
					add(x.Pos(), "calls "+fn.Sel.Name+" (request/response dump)")
				}
				if id, ok := fn.X.(*ast.Ident); ok && logName != "" && id.Name == logName && fn.Sel.Name == "New" {
					allowedSel[fn] = true // reported once, here, if not io.Discard
					if !isIODiscard(x) {
						add(x.Pos(), "log.New must write to io.Discard")
					}
				}
			}
		}
		return true
	})
	if logName != "" {
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && !allowedSel[sel] {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == logName {
					add(sel.Pos(), "uses log."+sel.Sel.Name+" outside a direct log.New(io.Discard, ...) call")
				}
			}
			return true
		})
	}
	return found
}

func isIODiscard(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	sel, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Discard" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "io"
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		if d == filepath.Dir(d) {
			t.Fatal("go.mod not found above " + dir)
		}
	}
}

func TestProductionCodeDoesNotLogOrDumpRequests(t *testing.T) {
	root := moduleRoot(t)
	var findings []string
	files := 0
	sawException := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "dist") {
				return filepath.SkipDir // includes .worktrees and .git
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		files++
		if rel == logExceptionFile {
			sawException = true
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		findings = append(findings, scanHygiene(t, rel, src)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("scanned only %d production files; the walk is broken", files)
	}
	if !sawException {
		t.Errorf("%s not found; update logExceptionFile and the documented exception", logExceptionFile)
	}
	sort.Strings(findings)
	for _, f := range findings {
		t.Error(f)
	}
}

// The scanner itself must catch what it claims to catch, and accept the one
// documented exception.
func TestHygieneScannerDetectsViolations(t *testing.T) {
	cases := []struct {
		name string
		rel  string
		src  string
		want []string // substrings, one per expected finding
	}{
		{"clean", "a/a.go", "package a\nimport \"fmt\"\nfunc f() { fmt.Println(1) }\n", nil},
		{"log import", "a/a.go", "package a\nimport \"log\"\nfunc f() { log.Println(1) }\n", []string{"imports log"}},
		{"slog import", "a/a.go", "package a\nimport \"log/slog\"\nfunc f() { slog.Info(\"x\") }\n", []string{"imports log/slog"}},
		{"third party", "a/a.go", "package a\nimport \"go.uber.org/zap\"\nvar _ = zap.NewNop\n", []string{"imports go.uber.org/zap"}},
		{"httputil", "a/a.go", "package a\nimport \"net/http/httputil\"\nfunc f() { httputil.DumpRequest(nil, true) }\n", []string{"imports net/http/httputil", "DumpRequest"}},
		{"builtin print", "a/a.go", "package a\nfunc f() { println(\"x\") }\n", []string{"builtin println"}},
		{"dump lookalike", "a/a.go", "package a\nfunc f(d interface{ DumpResponseBody() }) { d.DumpResponseBody() }\n", []string{"DumpResponseBody"}},
		{"exception ok", logExceptionFile, "package auth\nimport (\"io\"; \"log\")\nvar _ = log.New(io.Discard, \"\", 0)\n", nil},
		{"exception wrong file", "internal/okta/x.go", "package okta\nimport (\"io\"; \"log\")\nvar _ = log.New(io.Discard, \"\", 0)\n", []string{"imports log"}},
		{"exception to stderr", logExceptionFile, "package auth\nimport (\"os\"; \"log\")\nvar _ = log.New(os.Stderr, \"\", 0)\n", []string{"io.Discard"}},
		{"exception other use", logExceptionFile, "package auth\nimport (\"io\"; \"log\")\nvar _ = log.New(io.Discard, \"\", 0)\nfunc f() { log.Printf(\"x\") }\n", []string{"log.Printf"}},
		{"exception alias assignment", logExceptionFile, "package auth\nimport (\"io\"; \"log\")\nvar mk = log.New\nvar _ = mk(io.Discard, \"\", 0)\n", []string{"outside a direct"}},
		{"raw string import", "a/a.go", "package a\nimport `log`\nfunc f() { log.Println(1) }\n", []string{"imports log"}},
		{"raw string slog", "a/a.go", "package a\nimport `log/slog`\nvar _ = slog.Info\n", []string{"imports log/slog"}},
		{"exception aliased", logExceptionFile, "package auth\nimport l \"log\"\nvar _ = l.New(nil, \"\", 0)\n", []string{"imports log"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanHygiene(t, tc.rel, tc.src)
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %q, want %d matching %q", got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				if !strings.Contains(strings.Join(got, "\n"), w) {
					t.Errorf("finding %d: want substring %q in %q", i, w, got)
				}
			}
		})
	}
}
