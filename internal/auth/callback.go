package auth

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"sync/atomic"
)

type callbackResult struct {
	code string
	err  error
}

const maxCodeLen = 2048

const pageOK = `<!doctype html><meta charset="utf-8"><title>oktool</title><p>Callback received. Return to the terminal: it finishes the sign-in and reports the result.</p>`
const pageBad = `<!doctype html><meta charset="utf-8"><title>oktool</title><p>This request was not accepted. Return to the terminal.</p>`

// callbackHandler accepts exactly one valid callback. Requests for another
// host, path or method are rejected without consuming the flow. A request to
// the callback path without exactly one correct state are rejected the same
// way. After a correct state, a denial or malformed result ends the flow. Nothing from the request is echoed back or logged.
func callbackHandler(host, state string, out chan<- callbackResult) http.Handler {
	var done atomic.Bool
	finish := func(w http.ResponseWriter, status int, page string, r callbackResult) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(page))
		if r.err != nil || r.code != "" {
			out <- r // buffered(1); done guarantees a single send
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != host:
			finish(w, http.StatusBadRequest, pageBad, callbackResult{})
			return
		case r.URL.Path != CallbackPath:
			finish(w, http.StatusNotFound, pageBad, callbackResult{})
			return
		case r.Method != http.MethodGet:
			w.Header().Set("Allow", http.MethodGet)
			finish(w, http.StatusMethodNotAllowed, pageBad, callbackResult{})
			return
		}
		// Anything without exactly one correct state is not from our flow:
		// reject it without ending the flow, so a stray request cannot
		// cancel a real sign-in.
		q, err := url.ParseQuery(r.URL.RawQuery)
		sv := q["state"]
		if err != nil || len(sv) != 1 || subtle.ConstantTimeCompare([]byte(sv[0]), []byte(state)) != 1 {
			finish(w, http.StatusBadRequest, pageBad, callbackResult{})
			return
		}
		if !done.CompareAndSwap(false, true) {
			finish(w, http.StatusGone, pageBad, callbackResult{})
			return
		}
		bad := func(err error) { finish(w, http.StatusBadRequest, pageBad, callbackResult{err: err}) }
		for _, vs := range q { // a duplicated parameter is ambiguous: fail closed
			if len(vs) != 1 {
				bad(ErrLoginFailed)
				return
			}
		}
		_, hasErr := q["error"]
		code := q.Get("code")
		switch {
		case hasErr && code == "":
			bad(ErrLoginDenied) // error / error_description are never shown
		case hasErr, code == "", len(code) > maxCodeLen:
			bad(ErrLoginFailed)
		default:
			finish(w, http.StatusOK, pageOK, callbackResult{code: code})
		}
	})
}
