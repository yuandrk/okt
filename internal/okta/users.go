package okta

import (
	"context"
	"fmt"
	"sort"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

type userWire struct {
	ID     string `json:"id"`
	Status string `json:"status"`

	Created         *string `json:"created"`
	Activated       *string `json:"activated"`
	StatusChanged   *string `json:"statusChanged"`
	LastLogin       *string `json:"lastLogin"`
	LastUpdated     *string `json:"lastUpdated"`
	PasswordChanged *string `json:"passwordChanged"`

	Profile struct {
		Login       string `json:"login"`
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		FirstName   string `json:"firstName"`
		LastName    string `json:"lastName"`
	} `json:"profile"`
}

type factorWire struct {
	ID         string `json:"id"`
	FactorType string `json:"factorType"`
	Provider   string `json:"provider"`
	Status     string `json:"status"`
}

func (r *SDKReader) GetUser(ctx context.Context, idOrLogin string) (User, error) {
	ctx, tr := traceCall(ctx)
	u, resp, err := r.api.UserAPI.GetUser(ctx, idOrLogin).Execute()
	if err != nil {
		return User{}, tr.wrapErr("get user", resp, err)
	}
	var w userWire
	if err := convert(u, &w); err != nil {
		return User{}, fmt.Errorf("decode user: %w", err)
	}
	return toUser(w), nil
}

func toUser(w userWire) User {
	name := w.Profile.DisplayName
	if name == "" && (w.Profile.FirstName != "" || w.Profile.LastName != "") {
		name = w.Profile.FirstName + " " + w.Profile.LastName
	}
	return User{ID: w.ID, Login: w.Profile.Login, Email: w.Profile.Email, DisplayName: name, Status: w.Status, Dates: UserDates{
		Created:         normTime(w.Created),
		Activated:       normTime(w.Activated),
		StatusChanged:   normTime(w.StatusChanged),
		LastLogin:       normTime(w.LastLogin),
		LastUpdated:     normTime(w.LastUpdated),
		PasswordChanged: normTime(w.PasswordChanged),
	}}
}

// normTime returns v as RFC 3339 UTC, or "" when absent, null or invalid.
func normTime(v *string) string {
	if v == nil || *v == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, *v)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (r *SDKReader) ListUserGroups(ctx context.Context, userID string) ([]Group, error) {
	raw, err := paginate(ctx, "list user groups", func(ctx context.Context, after string) ([]sdk.Group, *sdk.APIResponse, error) {
		req := r.api.UserResourcesAPI.ListUserGroups(ctx, userID).Limit(pageSize)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	if err != nil {
		return nil, err
	}
	ws, err := convertAll[sdk.Group, groupWire](raw)
	if err != nil {
		return nil, fmt.Errorf("decode user groups: %w", err)
	}
	return toGroups(ws), nil
}

func (r *SDKReader) ListFactors(ctx context.Context, userID string) ([]Factor, error) {
	ctx, tr := traceCall(ctx)
	raw, resp, err := r.api.UserFactorAPI.ListFactors(ctx, userID).Execute()
	if err != nil {
		return nil, tr.wrapErr("list factors", resp, err)
	}
	ws, err := convertAll[sdk.ListFactors200ResponseInner, factorWire](raw)
	if err != nil {
		return nil, fmt.Errorf("decode factors: %w", err)
	}
	fs := make([]Factor, len(ws))
	for i, w := range ws {
		fs[i] = Factor{ID: w.ID, Type: w.FactorType, Provider: w.Provider, Status: w.Status}
	}
	sort.Slice(fs, func(i, j int) bool {
		return fs[i].Type < fs[j].Type || (fs[i].Type == fs[j].Type && fs[i].ID < fs[j].ID)
	})
	return fs, nil
}
