package auth

import (
	"context"
	"net/url"
	"os/exec"
	"runtime"
	"time"
)

// launcherWait bounds how long OpenBrowser waits for the OS launcher. open(1)
// and rundll32 return at once; xdg-open may keep running while it starts a
// browser, and is then left to finish on its own.
const launcherWait = 3 * time.Second

// OpenBrowser opens rawURL with the OS URL handler. The URL is a single argv
// element (no shell), must be https, and the child's output is discarded.
//
// The launcher is deliberately not tied to ctx: a short-lived caller such as
// `okt open` returns right after this call, and cancelling ctx on exit would
// kill the launcher before it hands the URL to the browser. Instead we wait up
// to launcherWait (or until ctx is cancelled) for it to finish.
func OpenBrowser(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ErrBrowser
	}
	cmd, ok := launcher(rawURL)
	if !ok {
		return ErrBrowser
	}
	if err := cmd.Start(); err != nil {
		return ErrBrowser
	}
	// The exit status is not used: xdg-open in particular can exit non-zero
	// after handing the URL to a running browser, and failing here would abort
	// a sign-in whose browser did open. Only a launcher that cannot start is an
	// error; callers print the URL anyway.
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }() // always reaps the child
	select {
	case <-done:
	case <-time.After(launcherWait):
	case <-ctx.Done():
	}
	return nil
}

func launcher(rawURL string) (*exec.Cmd, bool) {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("/usr/bin/open", rawURL), true
	case "linux", "freebsd", "openbsd", "netbsd":
		return exec.Command("xdg-open", rawURL), true
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL), true
	}
	return nil, false
}
