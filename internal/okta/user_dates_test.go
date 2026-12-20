package okta

import (
	"context"
	"net/http"
	"testing"
)

func getUserWith(t *testing.T, body string) User {
	t.Helper()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, body)
	}), Options{})
	u, err := r.GetUser(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	return u
}

func TestGetUserDates(t *testing.T) {
	tests := []struct {
		name string
		body string
		want UserDates
	}{
		{"all", `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"},
			"created":"2024-01-02T03:04:05.000Z","activated":"2024-01-03T03:04:05.000Z",
			"statusChanged":"2024-02-01T10:00:00.000Z","lastLogin":"2025-03-04T05:06:07+01:00",
			"lastUpdated":"2025-04-01T00:00:00.000Z","passwordChanged":"2025-01-01T00:00:00.000Z"}`,
			UserDates{
				Created: "2024-01-02T03:04:05Z", Activated: "2024-01-03T03:04:05Z",
				StatusChanged: "2024-02-01T10:00:00Z", LastLogin: "2025-03-04T04:06:07Z",
				LastUpdated: "2025-04-01T00:00:00Z", PasswordChanged: "2025-01-01T00:00:00Z",
			}},
		{"missing and null", `{"id":"00u1","status":"STAGED","profile":{"login":"a@example.com"},
			"created":"2024-01-02T03:04:05.000Z","activated":null,"lastLogin":null}`,
			UserDates{Created: "2024-01-02T03:04:05Z"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getUserWith(t, tt.body).Dates; got != tt.want {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

// The SDK model itself rejects malformed timestamps; toUser is the second line
// of defence and must drop anything that is not RFC 3339.
func TestToUserDropsInvalidDates(t *testing.T) {
	bad, empty, ok := "yesterday", "", "2025-01-01T00:00:00.000Z"
	u := toUser(userWire{Created: &bad, LastLogin: &empty, PasswordChanged: &ok})
	want := UserDates{PasswordChanged: "2025-01-01T00:00:00Z"}
	if u.Dates != want {
		t.Errorf("got %+v want %+v", u.Dates, want)
	}
}
