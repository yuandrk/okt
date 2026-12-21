package main

import (
	"fmt"
	"io"
	"time"

	"github.com/yuandrk/okt/internal/auth"
)

// sessionWarnWindow: an active browser session that expires in strictly less
// than this gets one stderr warning from doctor and whoami.
const sessionWarnWindow = 10 * time.Minute

// warnSessionExpiry writes one renewal warning to w when the active browser
// session expires in strictly less than sessionWarnWindow. Recheck the expiry
// skew because the session may have aged during the API requests.
func (o *rootOptions) warnSessionExpiry(w io.Writer, expiry time.Time) {
	if expiry.IsZero() {
		return
	}
	d := expiry.Sub(o.clock())
	if d <= auth.ExpirySkew || d >= sessionWarnWindow {
		return
	}
	fmt.Fprintf(w, "warning: browser session expires in %s; run %s to renew it.\n", humanDuration(d), o.withProfile("`okt login`"))
}
