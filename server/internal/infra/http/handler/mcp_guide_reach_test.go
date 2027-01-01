package handler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// countingAssets answers the count of the caller's own view with own and of
// the administrator's view with org, and keeps every count it was asked for.
type countingAssets struct {
	fakeTotalAssets
	err   error
	asked []assetapp.ListAssetsInput
}

func (a *countingAssets) ListAssets(ctx context.Context, in assetapp.ListAssetsInput) (pagination.Result[*assetdom.Asset], error) {
	a.asked = append(a.asked, in)
	if a.err != nil {
		return pagination.Result[*assetdom.Asset]{}, a.err
	}
	return a.fakeTotalAssets.ListAssets(ctx, in)
}

type failingRoles struct{}

func (failingRoles) HoldsFullDataRole(context.Context, shared.ID, string) (bool, error) {
	return false, errors.New("database: connection refused to 192.0.2.10")
}

// about_connection says in fields whose data the connection reads, how many
// assets that is and how an application signed in, by the rule the reads
// follow. A field that is not known is left out.
func TestAboutConnection_SaysWhatItSees(t *testing.T) {
	const all, groups = "all_organization", "own_groups"
	app, key, session := middleware.AuthProviderMCPOAuth, middleware.AuthProviderAPIKey, "local"
	reads, none := []string{"assets:read"}, []string{"findings:read"}
	browser, device := mcpoauthdom.FlowCode, mcpoauthdom.FlowDevice
	down := errors.New("database: connection refused to 192.0.2.10")
	for _, c := range []struct {
		name      string
		provider  string
		flow      mcpoauthdom.Flow
		full      bool // the application may read all organization data
		admin     bool
		roles     mcpFullDataRoles
		perms     []string
		own, org  int64
		countErr  error
		scope     any
		visible   any // nil: no number
		flowField any
		notice    string // substring; "" = no notice
		counts    int
	}{
		{name: "application, all data", provider: app, flow: browser, full: true, roles: fakeRoles{full: true}, perms: reads, own: 950, org: 960, scope: all, visible: 950.0, flowField: "browser", counts: 1},
		{name: "application, some assets", provider: app, flow: browser, roles: fakeRoles{}, perms: reads, own: 4, org: 960, scope: groups, visible: 4.0, flowField: "browser", counts: 1},
		{name: "application, no asset", provider: app, flow: browser, roles: fakeRoles{}, perms: reads, own: 0, org: 960, scope: groups, visible: 0.0, flowField: "browser", notice: "You can see 0 assets", counts: 1},
		{name: "application, no asset, full-data role", provider: app, flow: browser, roles: fakeRoles{full: true}, perms: reads, own: 0, org: 960, scope: groups, visible: 0.0, flowField: "browser", notice: "You can see 0 of 960 assets", counts: 2},
		{name: "application, signed in with a code", provider: app, flow: device, roles: fakeRoles{}, perms: reads, own: 4, org: 960, scope: groups, visible: 4.0, flowField: "device", counts: 1},
		{name: "application, unknown sign-in", provider: app, roles: fakeRoles{}, perms: reads, own: 4, org: 960, scope: groups, visible: 4.0, counts: 1},
		{name: "may not read assets", provider: app, flow: browser, roles: fakeRoles{}, perms: none, own: 4, org: 960, scope: groups, flowField: "browser", counts: 1},
		{name: "all data, may not read assets", provider: app, flow: browser, full: true, roles: fakeRoles{full: true}, perms: none, own: 960, org: 960, scope: all, flowField: "browser"},
		{name: "count failed", provider: app, flow: browser, roles: fakeRoles{}, perms: reads, countErr: down, scope: groups, flowField: "browser", counts: 1},
		{name: "count failed, all data", provider: app, flow: browser, full: true, roles: fakeRoles{full: true}, perms: reads, countErr: down, scope: all, flowField: "browser", counts: 1},
		{name: "key", provider: key, roles: fakeRoles{}, perms: reads, own: 4, org: 960, scope: groups, visible: 4.0, counts: 1},
		{name: "key of an administrator", provider: key, admin: true, roles: fakeRoles{full: true}, perms: reads, own: 960, org: 960, scope: groups, visible: 960.0, counts: 2},
		{name: "session of a member", provider: session, roles: fakeRoles{}, perms: reads, own: 4, org: 960, scope: groups, visible: 4.0, counts: 1},
		{name: "session with a full-data role", provider: session, roles: fakeRoles{full: true}, perms: reads, own: 950, org: 960, scope: all, visible: 950.0, counts: 1},
		{name: "session of an administrator", provider: session, admin: true, roles: failingRoles{}, perms: reads, own: 950, org: 960, scope: all, visible: 960.0, counts: 1},
		{name: "session, role not known", provider: session, roles: failingRoles{}, perms: reads, own: 4, org: 960, visible: 4.0, counts: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _ := newIdentityMCP(t)
			assets := &countingAssets{fakeTotalAssets: fakeTotalAssets{total: c.own, org: c.org}, err: c.countErr}
			h.assets = assets
			h.SetFullDataRoles(c.roles)
			ctx := context.WithValue(t.Context(), middleware.TenantIDKey, wtTenant)
			ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
			ctx = context.WithValue(ctx, middleware.PermissionsKey, c.perms)
			ctx = context.WithValue(ctx, middleware.IsAdminKey, c.admin)
			ctx = context.WithValue(ctx, middleware.AuthProviderKey, c.provider)
			if c.provider == app {
				ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{FullData: c.full, Flow: c.flow})
			}
			res, err := h.toolAboutConnection(ctx, wtTenant, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			for field, want := range map[string]any{"data_scope": c.scope, "visible_assets": c.visible, "sign_in_flow": c.flowField} {
				if v, there := got[field]; v != want || there != (want != nil) {
					t.Errorf("%s = %v (present %v), want %v", field, v, there, want)
				}
			}
			notice, _ := got["scope_notice"].(string)
			if !strings.Contains(notice, c.notice) || (c.notice == "") != (notice == "") {
				t.Errorf("scope_notice %q, want %q", notice, c.notice)
			}
			if strings.Contains(string(raw), "192.0.2.10") {
				t.Errorf("says why a lookup failed: %s", raw)
			}
			if len(assets.asked) != c.counts {
				t.Errorf("%d counts, want %d: %+v", len(assets.asked), c.counts, assets.asked)
			}
			for _, in := range assets.asked {
				if in.TenantID != wtTenant || in.ActingUserID != wtUser {
					t.Errorf("counted as somebody else: %+v", in)
				}
			}
		})
	}
}

// Assets that stay hidden from a person who reads all organization data are
// never hinted at: the number is their own count and no sentence explains it.
func TestAboutConnection_NeverHintsAtHiddenAssets(t *testing.T) {
	h, _ := newIdentityMCP(t)
	h.assets = fakeTotalAssets{total: 950, org: 960}
	h.SetFullDataRoles(fakeRoles{full: true})
	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{"assets:read"})
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{FullData: true, Flow: mcpoauthdom.FlowCode})
	res, err := h.toolAboutConnection(ctx, wtTenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := res.(map[string]any)
	fields := make([]string, 0, len(m))
	for k := range m {
		fields = append(fields, k)
	}
	slices.Sort(fields)
	want := []string{"data_scope", "may_change_data", "notice", "server_version", "sign_in", "sign_in_flow", "skills_version", "untrusted_data", "visible_assets"}
	if !slices.Equal(fields, want) || m["visible_assets"] != int64(950) || m["notice"] != mcpUntrustedNotice {
		t.Errorf("answer %v, want only %v with 950 assets and the usual notice", m, want)
	}
}
