package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// SDKReader implements Reader on top of okta-sdk-golang.
type SDKReader struct {
	api     *sdk.APIClient
	orgHost string     // host[:port] of the configured org URL, for link validation
	stats   *httpStats // per-reader transport statistics; never shared
}

// compile-time check: if SDKReader stops satisfying Reader, the build fails.
var _ Reader = (*SDKReader)(nil)

// Options tune the client. The zero value is fine for real use.
type Options struct {
	UserAgent  string       // appended to the SDK's User-Agent, e.g. "oktool/v0.1.0"
	MaxRetries int32        // retries on HTTP 429; 0 means the default below
	NoRetries  bool         // fail fast on the first 429 (tests, strict CI)
	HTTPClient *http.Client // tests inject httptest's TLS client here
}

const defaultMaxRetries = 2

// NewSDKReader builds a read-only client for one org. orgURL and token come
// from internal/config. The SDK configuration is built explicitly (see
// sdk_config.go): no ~/.okta/okta.yaml, no OKTA_* environment variables.
func NewSDKReader(orgURL, token string, opts Options) (*SDKReader, error) {
	st := &httpStats{}
	cfg, err := buildSDKConfigMode(orgURL, token, authSSWS, opts, st)
	if err != nil {
		return nil, fmt.Errorf("configure okta client: %w", err)
	}
	return &SDKReader{api: sdk.NewAPIClient(cfg), orgHost: orgHostOf(orgURL), stats: st}, nil
}

// NewBearerSDKReader is NewSDKReader for an OAuth access token from a browser
// session. The token is sent as "Authorization: Bearer" to orgURL only;
// redirects are never followed.
func NewBearerSDKReader(orgURL, accessToken string, opts Options) (*SDKReader, error) {
	st := &httpStats{}
	cfg, err := buildSDKConfigMode(orgURL, accessToken, authBearer, opts, st)
	if err != nil {
		return nil, fmt.Errorf("configure okta client: %w", err)
	}
	return &SDKReader{api: sdk.NewAPIClient(cfg), orgHost: orgHostOf(orgURL), stats: st}, nil
}

// ---- wire structs -------------------------------------------------------
//
// The SDK models are generated from OpenAPI and lean on pointers and
// "oneOf" wrappers (an app is one of 9 Go types, a factor one of 13). We don't
// want that leaking out, so we re-encode SDK values to JSON and decode only the
// fields we need into these small structs. Slightly slower, much simpler, and
// immune to most SDK model churn.

type groupWire struct {
	ID      string `json:"id"`
	Profile struct {
		Name string `json:"name"`
	} `json:"profile"`
}

// convert re-encodes src (an SDK model) into dst (one of our wire structs).
func convert(src, dst any) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// convertAll is convert for slices. It is generic: one function works for
// []sdk.Group → []groupWire, []sdk.ListFactors200ResponseInner → []factorWire, ...
func convertAll[S, W any](src []S) ([]W, error) {
	out := make([]W, 0, len(src))
	for i := range src {
		var w W
		if err := convert(src[i], &w); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

// ---- error mapping -------------------------------------------------------

// safeOktaCode keeps an Okta error code only when it is E plus seven ASCII
// digits (E0000007); anything else is untrusted text and is dropped.
func safeOktaCode(c string) string {
	if oktaCodeRe.MatchString(c) {
		return c
	}
	return ""
}

// wrapErr turns an SDK error into our APIError (or a context sentinel). It
// never copies SDK or transport text: those can carry the request URL and
// control characters. op must be a fixed label.
func wrapErr(op string, resp *sdk.APIResponse, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrRequestBudgetExceeded) {
		return fmt.Errorf("%s: %w", op, ErrRequestBudgetExceeded)
	}
	if errors.Is(err, ErrWaitBudgetExceeded) {
		return fmt.Errorf("%s: %w", op, ErrWaitBudgetExceeded)
	}
	// Ctrl+C / timeout: keep matchability with errors.Is but return the bare
	// sentinel, not a *url.Error that embeds the URL.
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", op, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", op, context.DeadlineExceeded)
	}
	if resp == nil || resp.Response == nil {
		return noResponseErr(op, err)
	}
	apiErr := &APIError{Op: op, StatusCode: resp.StatusCode, kind: kindForStatus(resp.StatusCode)}
	var g *sdk.GenericOpenAPIError
	if errors.As(err, &g) {
		if m, ok := g.Model().(sdk.Error); ok && m.ErrorCode != nil {
			apiErr.OktaCode = safeOktaCode(*m.ErrorCode)
		}
	}
	return apiErr
}

// ---- pagination ----------------------------------------------------------

// maxPages protects against an endless Link chain (bug or hostile server).
const maxPages = 1000

// paginate calls fetch with an empty cursor, then keeps following the
// `after` cursor from Okta's `Link: <...>; rel="next"` header until there is
// no next page. We pass the cursor ourselves instead of the SDK's resp.Next()
// so every page uses our ctx (Ctrl+C works mid-pagination) and so a server
// can never steer us to another host: only the cursor value is used.
//
// A next link that is present but unusable (unparsable, no `after`), a cursor
// seen before (cycle), or more than maxPages pages all fail with ErrAPI and
// no partial items. Errors never include the link itself.
func paginate[T any](ctx context.Context, op string, fetch func(ctx context.Context, after string) ([]T, *sdk.APIResponse, error)) ([]T, error) {
	var all []T
	after := ""
	seen := map[string]struct{}{}
	for page := 0; page < maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		// One trace per page: a status seen on an earlier page never counts.
		pctx, tr := traceCall(ctx)
		items, resp, err := fetch(pctx, after)
		if err != nil {
			return nil, tr.wrapErr(op, resp, err)
		}
		all = append(all, items...)

		next, has, err := nextCursor(resp)
		if err != nil {
			return nil, fmt.Errorf("%s: %w: %v", op, ErrAPI, err)
		}
		if !has {
			return all, nil
		}
		if _, dup := seen[next]; dup || next == after {
			return nil, fmt.Errorf("%s: %w: repeated pagination cursor", op, ErrAPI)
		}
		seen[next] = struct{}{}
		after = next
	}
	return nil, fmt.Errorf("%s: %w: more than %d pages", op, ErrAPI, maxPages)
}

// nextCursor reports whether the response advertises a next page and, if so,
// its `after` cursor. It reads the raw Link headers instead of the pinned
// SDK's NextPage(): v9.0.0 matches `rel="next"` by substring, looks only at
// the first target of each header (a combined `<self>; rel="self", <next>;
// rel="next"` is missed, so is an unquoted rel=next), merges the request's own
// query into the result, and dereferences nil on an unparsable target.
//
// Only the documented Okta subset is accepted (see parseLinkHeader). Any Link
// header outside it, more than one next link, or a next target without exactly
// one non-empty `after` is an error: never "no next page", never a guess.
func nextCursor(resp *sdk.APIResponse) (cursor string, has bool, err error) {
	if resp == nil || resp.Response == nil {
		return "", false, nil
	}
	var target string
	found := 0
	for _, h := range resp.Header.Values("Link") {
		links, err := parseLinkHeader(h)
		if err != nil {
			return "", false, err
		}
		for _, l := range links {
			if l.next {
				target = l.target
				found++
			}
		}
	}
	switch {
	case found == 0:
		return "", false, nil
	case found > 1:
		return "", false, errors.New("ambiguous next links")
	}
	cursor, err = afterCursor(target)
	if err != nil {
		return "", false, err
	}
	return cursor, true, nil
}

type linkValue struct {
	target string
	next   bool
}

var errLinkHeader = errors.New("unsupported Link header")

// parseLinkHeader parses one Link header value in a deliberately small subset
// of RFC 8288:
//
//	link-header = link *( "," link )
//	link        = "<" target ">" 1*( ";" name "=" value )
//	value       = token | DQUOTE 1*qchar DQUOTE
//
// target has no whitespace, quotes, "<" or ">". Names and tokens use
// [A-Za-z0-9_.*-]; quoted values may not contain backslashes or the
// punctuation `,;<>` (so commas inside titles are rejected, not guessed at).
// Every link needs exactly one rel parameter, whose space-separated types are
// matched case-insensitively against "next". Anything else is an error.
func parseLinkHeader(h string) ([]linkValue, error) {
	var out []linkValue
	i := 0
	skipSpace := func() {
		for i < len(h) && (h[i] == ' ' || h[i] == '\t') {
			i++
		}
	}
	token := func() string {
		start := i
		for i < len(h) && isTokenChar(h[i]) {
			i++
		}
		return h[start:i]
	}
	for {
		skipSpace()
		if i >= len(h) || h[i] != '<' {
			return nil, errLinkHeader
		}
		i++
		end := strings.IndexByte(h[i:], '>')
		if end <= 0 {
			return nil, errLinkHeader
		}
		l := linkValue{target: h[i : i+end]}
		if strings.ContainsAny(l.target, " \t\"<") {
			return nil, errLinkHeader
		}
		i += end + 1
		rels := 0
		for params := 0; ; params++ {
			skipSpace()
			if i >= len(h) || h[i] != ';' {
				if params == 0 {
					return nil, errLinkHeader
				}
				break
			}
			i++
			skipSpace()
			name := token()
			if name == "" || i >= len(h) || h[i] != '=' {
				return nil, errLinkHeader
			}
			i++
			var val string
			if i < len(h) && h[i] == '"' {
				i++
				end := strings.IndexByte(h[i:], '"')
				if end <= 0 {
					return nil, errLinkHeader
				}
				val = h[i : i+end]
				if strings.ContainsAny(val, "\\,;<>") {
					return nil, errLinkHeader
				}
				i += end + 1
			} else if val = token(); val == "" {
				return nil, errLinkHeader
			}
			if strings.EqualFold(name, "rel") {
				rels++
				types := strings.Fields(val)
				if len(types) == 0 {
					return nil, errLinkHeader
				}
				for _, ty := range types {
					if strings.EqualFold(ty, "next") {
						l.next = true
					}
				}
			}
		}
		if rels != 1 {
			return nil, errLinkHeader
		}
		out = append(out, l)
		skipSpace()
		if i >= len(h) {
			return out, nil
		}
		if h[i] != ',' {
			return nil, errLinkHeader
		}
		i++
	}
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '.' || c == '*' || c == '-'
}

// afterCursor extracts the single, non-empty `after` query parameter from a
// next-page target. The target is never fetched and never echoed in errors.
func afterCursor(target string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", errors.New("malformed next link")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("malformed next link query")
	}
	if v := q["after"]; len(v) != 1 || v[0] == "" {
		return "", errors.New("next link without a single cursor")
	}
	return q.Get("after"), nil
}

// ---- Reader methods --------------------------------------------------------

const pageSize = 200

func toGroups(ws []groupWire) []Group {
	gs := make([]Group, len(ws))
	for i, w := range ws {
		gs[i] = Group{ID: w.ID, Name: w.Profile.Name}
	}
	sort.Slice(gs, func(i, j int) bool {
		return gs[i].Name < gs[j].Name || (gs[i].Name == gs[j].Name && gs[i].ID < gs[j].ID)
	})
	return gs
}
