package okta

import (
	"context"
	"fmt"
	"sort"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

type appWire struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	SignOnMode string `json:"signOnMode"`
}

type appUserWire struct {
	ID     string `json:"id"`
	Scope  string `json:"scope"`
	Status string `json:"status"`
}

func (r *SDKReader) GetApp(ctx context.Context, appID string) (App, error) {
	ctx, tr := traceCall(ctx)
	a, resp, err := r.api.ApplicationAPI.GetApplication(ctx, appID).Execute()
	if err != nil {
		return App{}, tr.wrapErr("get app", resp, err)
	}
	var w appWire
	if err := convert(a, &w); err != nil {
		return App{}, fmt.Errorf("decode app: %w", err)
	}
	return App(w), nil
}

func (r *SDKReader) ListApps(ctx context.Context, query string) ([]App, error) {
	raw, err := paginate(ctx, "list apps", func(ctx context.Context, after string) ([]sdk.ListApplications200ResponseInner, *sdk.APIResponse, error) {
		req := r.api.ApplicationAPI.ListApplications(ctx).Q(query).Limit(pageSize)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	if err != nil {
		return nil, err
	}
	ws, err := convertAll[sdk.ListApplications200ResponseInner, appWire](raw)
	if err != nil {
		return nil, fmt.Errorf("decode apps: %w", err)
	}
	apps := make([]App, len(ws))
	for i, w := range ws {
		apps[i] = App(w)
	}
	// Deterministic order: agents and diff-based tests rely on it.
	sort.Slice(apps, func(i, j int) bool { return apps[i].Label < apps[j].Label })
	return apps, nil
}

func (r *SDKReader) GetAppAssignment(ctx context.Context, appID, userID string) (AppAssignment, error) {
	ctx, tr := traceCall(ctx)
	au, resp, err := r.api.ApplicationUsersAPI.GetApplicationUser(ctx, appID, userID).Execute()
	if err != nil {
		return AppAssignment{}, tr.wrapErr("get app assignment", resp, err)
	}
	var w appUserWire
	if err := convert(au, &w); err != nil {
		return AppAssignment{}, fmt.Errorf("decode app assignment: %w", err)
	}
	return AppAssignment{AppID: appID, UserID: w.ID, Scope: w.Scope, Status: w.Status}, nil
}

func (r *SDKReader) ListAppGroups(ctx context.Context, appID string) ([]Group, error) {
	raw, err := paginate(ctx, "list app groups", func(ctx context.Context, after string) ([]sdk.ApplicationGroupAssignment, *sdk.APIResponse, error) {
		req := r.api.ApplicationGroupsAPI.ListApplicationGroupAssignments(ctx, appID).Limit(pageSize)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	if err != nil {
		return nil, err
	}
	// An app-group assignment's id is the group's id. Names come from the
	// user's group list later, so we only need ids here.
	ws, err := convertAll[sdk.ApplicationGroupAssignment, groupWire](raw)
	if err != nil {
		return nil, fmt.Errorf("decode app groups: %w", err)
	}
	return toGroups(ws), nil
}
