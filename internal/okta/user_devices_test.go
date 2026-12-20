package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const devicesFixture = `[
 {"created":"2025-01-02T04:05:00+01:00","deviceUserId":"DUID-SECRET","device":{"id":"guo2","status":"ACTIVE","created":"2025-01-02T03:04:05Z","lastUpdated":"2025-02-03T04:05:06Z",
   "registrationGrants":[{"grantType":"GRANT-SECRET"}],
   "profile":{"displayName":"Zed MacBook","platform":"MACOS","osVersion":"14.2","manufacturer":"Apple","model":"MBP","managed":false,"registered":true,"secureHardwarePresent":true,"diskEncryptionType":"ALL_INTERNAL_VOLUMES",
     "serialNumber":"SERIAL-SECRET","imei":"IMEI-SECRET","meid":"MEID-SECRET","udid":"UDID-SECRET","sid":"SID-SECRET","tpmPublicKeyHash":"TPM-SECRET"}}},
 {"device":{"id":"guo1","status":"ACTIVE","profile":{"displayName":"Alice Phone","platform":"IOS","registered":true,"managed":true}}},
 {"device":{"id":"guo3","status":"CREATED","profile":{"displayName":"Unknown managed","platform":"ANDROID","registered":false,"managed":null}}},
 {"device":{"id":"guo4","status":"CREATED","profile":{"displayName":"Absent managed","platform":"ANDROID","registered":false}}}
]`

func devicesReader(t *testing.T, status int, body string) *SDKReader {
	return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/users/00u1/devices" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		writeJSON(w, status, body)
	}), Options{NoRetries: true})
}

func TestListUserDevicesAllowlistAndManaged(t *testing.T) {
	ud, err := devicesReader(t, 200, devicesFixture).ListUserDevices(context.Background(), "00u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ud.Devices) != 4 || ud.Truncated {
		t.Fatalf("%+v", ud)
	}
	by := map[string]UserDevice{}
	for _, d := range ud.Devices {
		by[d.ID] = d
	}
	z := by["guo2"]
	if z.Managed == nil || *z.Managed || z.DisplayName != "Zed MacBook" || z.Platform != "MACOS" || z.OSVersion != "14.2" || z.Manufacturer != "Apple" || z.Model != "MBP" ||
		!z.Registered || z.SecureHardwarePresent == nil || !*z.SecureHardwarePresent || z.DiskEncryptionType != "ALL_INTERNAL_VOLUMES" ||
		z.Created != "2025-01-02T03:04:05Z" || z.LastUpdated != "2025-02-03T04:05:06Z" || z.EnrolledAt != "2025-01-02T03:05:00Z" {
		t.Errorf("guo2: %+v", z)
	}
	if m := by["guo1"].Managed; m == nil || !*m {
		t.Errorf("managed true lost")
	}
	if by["guo3"].Managed != nil || by["guo4"].Managed != nil {
		t.Errorf("null/absent managed must stay nil: %+v %+v", by["guo3"], by["guo4"])
	}
	if ud.Devices[0].DisplayName != "Absent managed" {
		t.Errorf("sort: %+v", ud.Devices[0])
	}
	all := fmt.Sprintf("%+v", ud)
	for _, s := range []string{"SERIAL-SECRET", "IMEI-SECRET", "MEID-SECRET", "UDID-SECRET", "SID-SECRET", "TPM-SECRET", "GRANT-SECRET", "DUID-SECRET"} {
		if strings.Contains(all, s) {
			t.Errorf("%s leaked", s)
		}
	}
}

func TestListUserDevicesEndpointUnavailable(t *testing.T) {
	for _, status := range []int{404, 400} {
		_, err := devicesReader(t, status, oktaNotFound).ListUserDevices(context.Background(), "00u1")
		if !errors.Is(err, ErrAPI) || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "devices endpoint unavailable") {
			t.Errorf("%d: %v", status, err)
		}
	}
	if _, err := devicesReader(t, 403, oktaNotFound).ListUserDevices(context.Background(), "00u1"); !errors.Is(err, ErrForbidden) {
		t.Errorf("403: %v", err)
	}
}

func TestUserDevicesBound(t *testing.T) {
	ws := make([]userDeviceWire, MaxUserDevices+3)
	for i := range ws {
		ws[i].Device.ID = fmt.Sprintf("d%04d", i)
	}
	ud := newUserDevices(ws)
	if len(ud.Devices) != MaxUserDevices || !ud.Truncated {
		t.Errorf("%d %v", len(ud.Devices), ud.Truncated)
	}
}

func TestListUserDevicesLinkNextTruncates(t *testing.T) {
	two := `[{"device":{"id":"g1","status":"ACTIVE","profile":{"displayName":"A","platform":"IOS","registered":true}}},{"device":{"id":"g2","status":"ACTIVE","profile":{"displayName":"B","platform":"IOS","registered":true}}}]`
	for _, tc := range []struct {
		link string
		want bool
	}{
		{"", false},
		{`<https://example.okta.com/api/v1/users/00u1/devices?after=g2>; rel="next"`, true},
		{`<https://example.okta.com/api/v1/users/00u1/devices>; rel="self"`, false},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.link != "" {
				w.Header().Set("Link", tc.link)
			}
			writeJSON(w, 200, two)
		}), Options{NoRetries: true})
		ud, err := r.ListUserDevices(context.Background(), "00u1")
		if err != nil || len(ud.Devices) != 2 || ud.Truncated != tc.want {
			t.Errorf("%q: %v %d %v", tc.link, err, len(ud.Devices), ud.Truncated)
		}
	}
}

func TestListUserDevices404KeepsOktaCode(t *testing.T) {
	_, err := devicesReader(t, 404, oktaNotFound).ListUserDevices(context.Background(), "00u1")
	var ae *APIError
	if !errors.As(err, &ae) || ae.OktaCode != "E0000007" || !errors.Is(err, ErrAPI) || errors.Is(err, ErrNotFound) ||
		!strings.Contains(err.Error(), "devices endpoint unavailable for this org or edition, or the user was removed") {
		t.Errorf("%v", err)
	}
}
