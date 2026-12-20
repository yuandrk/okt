package okta

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const factorsFixture = `[
 {"id":"ufs2","factorType":"signed_nonce","provider":"OKTA","vendorName":"OKTA","status":"ACTIVE","created":"2025-01-02T04:04:05+01:00","lastUpdated":"2025-02-03T04:05:06Z",
  "profile":{"credentialId":"CRED-SECRET","deviceType":"SmartPhone_IPhone","name":"Alice\u202e iPhone","platform":"IOS","version":"17.2","keys":[{"kty":"RSA","n":"KEY-SECRET"}]}},
 {"id":"ufs1","factorType":"sms","provider":"OKTA","status":"ACTIVE","profile":{"phoneNumber":"+15555550123"}},
 {"id":"ufs3","factorType":"email","provider":"OKTA","status":"ACTIVE","profile":{"email":"alice@example.com"}},
 {"id":"ufs0","factorType":"push","provider":"OKTA","status":"ACTIVE"}
]`

func TestListFactorDetailsAllowlistAndFastPass(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/users/00u1/factors" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		writeJSON(w, 200, factorsFixture)
	}), Options{NoRetries: true})
	fd, err := r.ListFactorDetails(context.Background(), "00u1")
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, f := range fd.Factors {
		order = append(order, f.Type+"/"+f.ID)
	}
	if got := strings.Join(order, ","); got != "email/ufs3,push/ufs0,signed_nonce/ufs2,sms/ufs1" {
		t.Errorf("order %s", got)
	}
	fp := fd.Factors[2]
	if !fp.FastPass || fp.Platform != "IOS" || fp.DeviceType != "SmartPhone_IPhone" || fp.Version != "17.2" || fp.VendorName != "OKTA" ||
		fp.Created != "2025-01-02T03:04:05Z" || fp.LastUpdated != "2025-02-03T04:05:06Z" || !strings.HasPrefix(fp.DeviceName, "Alice") || strings.ContainsRune(fp.DeviceName, '\u202e') {
		t.Errorf("fastpass factor: %+v", fp)
	}
	for _, f := range fd.Factors {
		if f.Type != FactorTypeSignedNonce && f.FastPass {
			t.Errorf("fastpass on %s", f.Type)
		}
	}
	all := fmt.Sprintf("%+v", fd)
	for _, secret := range []string{"CRED-SECRET", "KEY-SECRET", "15555550123", "alice@example.com", "alice@example.com"} {
		if strings.Contains(all, secret) {
			t.Errorf("%s leaked: %s", secret, all)
		}
	}
}

func TestListFactorsUnchanged(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 200, factorsFixture) }), Options{NoRetries: true})
	fs, err := r.ListFactors(context.Background(), "00u1")
	if err != nil || len(fs) != 4 || fs[0] != (Factor{ID: "ufs3", Type: "email", Provider: "OKTA", Status: "ACTIVE"}) {
		t.Errorf("%v %+v", err, fs)
	}
}

func TestFactorDetailsBound(t *testing.T) {
	ws := make([]factorDetailWire, maxFactorDetails+5)
	for i := range ws {
		ws[i] = factorDetailWire{ID: fmt.Sprintf("f%04d", i), FactorType: "push"}
	}
	fd := newFactorDetails(ws)
	if len(fd.Factors) != maxFactorDetails || !fd.Truncated {
		t.Errorf("%d %v", len(fd.Factors), fd.Truncated)
	}
}
