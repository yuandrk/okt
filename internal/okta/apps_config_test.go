package okta

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func appCfgReader(t *testing.T, body string) *SDKReader {
	return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/apps/0oa1" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		writeJSON(w, 200, body)
	}), Options{NoRetries: true})
}

const oidcApp = `{
 "id":"0oa1","name":"oidc_client","label":"Web","status":"ACTIVE","signOnMode":"OPENID_CONNECT",
 "created":"2025-01-02T04:04:05+01:00","lastUpdated":"2025-02-03T04:05:06Z",
 "credentials":{"oauthClient":{"client_id":"cid1","client_secret":"SECRET-VALUE-1","token_endpoint_auth_method":"client_secret_basic"},
   "signing":{"kid":"KID-SECRET"},"userNameTemplate":{"template":"x"}},
 "settings":{"app":{"password":"PASSWORD-VALUE-2","key":"-----BEGIN PRIVATE KEY-----ABC"},
   "oauthClient":{"application_type":"web","grant_types":["authorization_code","refresh_token"],"response_types":["code"],
     "redirect_uris":["https://a.example.com/cb","https://b.example.com/cb"],"post_logout_redirect_uris":["https://a.example.com/"],
     "initiate_login_uri":"https://a.example.com/login"}},
 "_links":{"accessPolicy":{"href":"https://example.okta.com/api/v1/policies/rst1abcd2EFGH3ij4k56"}}
}`

func TestGetAppConfigOIDCAndNoSecrets(t *testing.T) {
	c, err := appCfgReader(t, oidcApp).GetAppConfig(context.Background(), "0oa1")
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "0oa1" || c.Label != "Web" || c.Status != "ACTIVE" || c.SignOnMode != "OPENID_CONNECT" ||
		c.Created != "2025-01-02T03:04:05Z" || c.LastUpdated != "2025-02-03T04:05:06Z" ||
		c.ClientID != "cid1" || c.TokenEndpointAuthMethod != "client_secret_basic" || c.ApplicationType != "web" ||
		strings.Join(c.GrantTypes, ",") != "authorization_code,refresh_token" || strings.Join(c.RedirectURIs, ",") != "https://a.example.com/cb,https://b.example.com/cb" ||
		c.PostLogoutRedirectURIs[0] != "https://a.example.com/" || c.InitiateLoginURI != "https://a.example.com/login" ||
		c.AccessPolicyID != "rst1abcd2EFGH3ij4k56" || c.SSOACSURL != "" {
		t.Errorf("config: %+v", c)
	}
	b, _ := json.Marshal(c)
	for _, s := range []string{"SECRET-VALUE-1", "PASSWORD-VALUE-2", "PRIVATE KEY", "KID-SECRET", `"client_secret"`} {
		if strings.Contains(string(b), s) {
			t.Errorf("%q leaked: %s", s, b)
		}
	}
}

func TestGetAppConfigSAMLAndMinimal(t *testing.T) {
	c, err := appCfgReader(t, `{"id":"0oa1","name":"x","label":"Saml","status":"INACTIVE","signOnMode":"SAML_2_0",
	 "settings":{"signOn":{"ssoAcsUrl":"https://sp.example.com/acs","audience":"urn:sp","recipient":"https://sp.example.com/acs","destination":"https://sp.example.com/acs","subjectNameIdFormat":"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"}}}`).GetAppConfig(context.Background(), "0oa1")
	if err != nil || c.SSOACSURL != "https://sp.example.com/acs" || c.Audience != "urn:sp" || c.Recipient == "" || c.Destination == "" || c.SubjectNameIDFormat == "" || c.ClientID != "" {
		t.Fatalf("saml: %+v %v", c, err)
	}
	c, err = appCfgReader(t, `{"id":"0oa1","name":"bookmark","label":"Bm","status":"ACTIVE","signOnMode":"BOOKMARK","settings":{"app":{"url":"https://x.example.com"}}}`).GetAppConfig(context.Background(), "0oa1")
	if err != nil || c.ID != "0oa1" || c.Created != "" || c.LastUpdated != "" || c.GrantTypes != nil || c.AccessPolicyID != "" || c.SSOACSURL != "" {
		t.Fatalf("minimal: %+v %v", c, err)
	}
}

func TestAccessPolicyIDValidation(t *testing.T) {
	for href, want := range map[string]string{
		"https://x.okta.com/api/v1/policies/rst1abcd2EFGH3ij4k56":   "rst1abcd2EFGH3ij4k56",
		"https://x.okta.com/api/v1/policies/rst1abcd2EFGH3ij4k56/":  "rst1abcd2EFGH3ij4k56",
		"https://x.okta.com/api/v1/policies/short":                  "",
		"https://x.okta.com/api/v1/policies/rst1abcd2EFGH3ij4k5%0A": "",
		"https://x.okta.com/api/v1/policies/rst1abcd2EFGH3ij-4k56":  "",
		"": "", "::": "",
	} {
		if got := accessPolicyID(href); got != want {
			t.Errorf("%q: got %q want %q", href, got, want)
		}
	}
}

func TestGetAppConfigSanitizesAndBounds(t *testing.T) {
	var uris []string
	for i := 0; i < 60; i++ {
		uris = append(uris, `"https://a.example.com/`+strings.Repeat("x", i)+`"`)
	}
	body := `{"id":"0oa1","name":"oidc_client","signOnMode":"OPENID_CONNECT","label":"Ev\u202eil\u001b[31m","status":"ACTIVE","credentials":{"oauthClient":{"client_id":"c","token_endpoint_auth_method":"none"}},"settings":{"oauthClient":{"application_type":"web","grant_types":["authorization_code"],"response_types":["code"],"redirect_uris":[` + strings.Join(uris, ",") + `]}}}`
	c, err := appCfgReader(t, body).GetAppConfig(context.Background(), "0oa1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(c.Label, "\u202e\x1b") || len(c.RedirectURIs) != maxAppDetailList || len(c.ListsTruncated) != 1 || c.ListsTruncated[0] != "redirect_uris" {
		t.Errorf("label %q n=%d trunc=%v", c.Label, len(c.RedirectURIs), c.ListsTruncated)
	}
	if _, err := appCfgReader(t, body).GetAppConfig(context.Background(), "../x"); err == nil {
		t.Error("invalid id accepted")
	}
}

// Other sign-on modes decode through the same allowlist: the common fields
// survive and scheme credentials or settings.app values never do.
func TestGetAppConfigOtherSignOnModes(t *testing.T) {
	for _, body := range []string{
		`{"id":"0oa1","name":"template_swa","label":"Swa","status":"ACTIVE","signOnMode":"BROWSER_PLUGIN",
		 "credentials":{"scheme":"EDIT_USERNAME_AND_PASSWORD","password":{"value":"PASSWORD-VALUE-3"}},
		 "settings":{"app":{"buttonField":"btn","passwordField":"pw","usernameField":"user","url":"https://swa.example.com/login"}}}`,
		`{"id":"0oa1","name":"auto_login_app","label":"Auto","status":"ACTIVE","signOnMode":"AUTO_LOGIN",
		 "credentials":{"scheme":"SHARED_USERNAME_AND_PASSWORD","userName":"shared","password":{"value":"PASSWORD-VALUE-3"}},
		 "settings":{"signOn":{"loginUrl":"https://auto.example.com/login"},"app":{"secret":"PASSWORD-VALUE-3"}}}`,
		`{"id":"0oa1","name":"template_wsfed","label":"WsFed","status":"ACTIVE","signOnMode":"WS_FEDERATION",
		 "settings":{"app":{"audienceRestriction":"urn:a","authnContextClassRef":"urn:c","groupValueFormat":"windowsDomainQualifiedName","nameIDFormat":"urn:n","siteURL":"https://w.example.com/","usernameAttribute":"username","wReplyURL":"https://w.example.com/","realm":"PASSWORD-VALUE-3"}}}`,
	} {
		c, err := appCfgReader(t, body).GetAppConfig(context.Background(), "0oa1")
		if err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		if c.ID != "0oa1" || c.Label == "" || c.SignOnMode == "" || c.Status != "ACTIVE" || c.ClientID != "" || c.SSOACSURL != "" {
			t.Errorf("config: %+v", c)
		}
		if b, _ := json.Marshal(c); strings.Contains(string(b), "PASSWORD-VALUE-3") {
			t.Errorf("secret leaked: %s", b)
		}
	}
}
