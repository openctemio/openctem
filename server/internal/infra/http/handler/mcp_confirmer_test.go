package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	wtGrant      = "55555555-5555-5555-5555-555555555555"
	wtOtherGrant = "66666666-6666-6666-6666-666666666666"
)

// fakeConfirmer keeps proposals in memory with the rules of the table
// (confirmations_db_test.go proves those on the real one).
type fakeConfirmer struct {
	rows    map[string]*mcpoauthapp.ConfirmationView
	last    string // id of the newest
	stopped []string
	// perms are what the connection may do at the press; nil: all of them.
	perms []string
	// scopes are those the connection was allowed, when the tool needs one.
	scopes []mcpoauth.Scope
	// held are what the person holds at the press, connection aside.
	held []string
	// ended: the connection is gone.
	ended bool
	// unread: what the connection may do cannot be read.
	unread bool
	// maxResult is what the table takes for a result, 0 for its real limit.
	maxResult int
	// chosen are the records of the last claim.
	chosen []string
	// beforeClaim runs just before a claim.
	beforeClaim func()
}

func (f *fakeConfirmer) add(o mcpoauthapp.Origin, a mcpoauthapp.Proposal, st mcpoauth.ConfirmationStatus) shared.ID {
	if f.rows == nil {
		f.rows = map[string]*mcpoauthapp.ConfirmationView{}
	}
	c := mcpoauth.Confirmation{ID: shared.NewID(), TenantID: o.TenantID, UserID: o.UserID, GrantID: o.GrantID,
		Tool: a.Tool, Args: a.Args, ArgsDigest: a.ArgsDigest, Status: st, ExpiresAt: time.Now().Add(mcpoauth.ConfirmationTTL)}
	if st == mcpoauth.ConfirmationUsed {
		c.DecidedAt = time.Now()
	}
	setFakeShown(&c, a)
	f.last = c.ID.String()
	f.rows[f.last] = &mcpoauthapp.ConfirmationView{Confirmation: c}
	return c.ID
}

func setFakeShown(c *mcpoauth.Confirmation, a mcpoauthapp.Proposal) {
	c.Summary, c.Items, c.ViewDigest = a.Summary, a.Items, a.Digest()
	if a.Message != nil {
		// As the table returns them.
		raw, _ := json.Marshal(a.Message.Params)
		c.SummaryCode, c.SummaryParams = a.Message.Code, map[string]any{}
		_ = json.Unmarshal(raw, &c.SummaryParams)
	}
}

func (f *fakeConfirmer) shown() *mcpoauthapp.ConfirmationView { return f.rows[f.last] }

func (f *fakeConfirmer) RequestConfirmation(_ context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal, _ mcpoauthapp.Actor) (*mcpoauthapp.PendingConfirmation, error) {
	id := f.add(o, a, mcpoauth.ConfirmationPending).String()
	return &mcpoauthapp.PendingConfirmation{ID: id, URL: f.ConfirmationPage("", id), EndsIn: mcpoauth.ConfirmationTTL}, nil
}

func (f *fakeConfirmer) RecordChange(_ context.Context, o mcpoauthapp.Origin, a mcpoauthapp.Proposal) (shared.ID, error) {
	return f.add(o, a, mcpoauth.ConfirmationUsed), nil
}

func (f *fakeConfirmer) GetConfirmation(_ context.Context, tenantID, userID, id shared.ID) (*mcpoauthapp.ConfirmationView, error) {
	v := f.rows[id.String()]
	if v == nil || v.TenantID != tenantID || v.UserID != userID {
		return nil, mcpoauth.ErrNotFound
	}
	c := *v
	return &c, nil
}

func (f *fakeConfirmer) ConfirmationStatus(ctx context.Context, p *mcpoauthapp.Principal, id string) (*mcpoauthapp.ConfirmationView, error) {
	v := f.rows[id]
	if v == nil || v.GrantID.String() != p.GrantID {
		return nil, mcpoauth.ErrNotFound
	}
	c := *v
	return &c, nil
}

func (f *fakeConfirmer) ConfirmationPage(_, id string) string {
	return "https://openctem.example/mcp/confirm/" + id
}

func (f *fakeConfirmer) ReplaceConfirmation(_ context.Context, v *mcpoauthapp.ConfirmationView, a mcpoauthapp.Proposal) (*mcpoauthapp.ConfirmationView, error) {
	row := f.rows[v.ID.String()]
	if !row.Waits() || row.ViewDigest != v.ViewDigest {
		return nil, mcpoauth.ErrNotFound
	}
	setFakeShown(&row.Confirmation, a)
	c := *row
	return &c, nil
}

func (f *fakeConfirmer) ClaimConfirmation(ctx context.Context, v *mcpoauthapp.ConfirmationView, _ mcpoauthapp.Actor, chosen ...string) error {
	f.chosen = chosen
	if f.beforeClaim != nil {
		f.beforeClaim()
	}
	row := f.rows[v.ID.String()]
	if !row.Waits() || row.ViewDigest != v.ViewDigest {
		return mcpoauth.ErrNotFound
	}
	row.Status, row.DecidedAt = mcpoauth.ConfirmationUsed, time.Now()
	return ctx.Err() // as a database that wrote the row and lost the caller
}

func (f *fakeConfirmer) SaveConfirmationResult(ctx context.Context, _, id shared.ID, result json.RawMessage) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	limit := f.maxResult
	if limit == 0 {
		limit = 1 << 20
	}
	if !json.Valid(result) || strings.Contains(string(result), `\u0000`) || len(result) > limit {
		return errors.New("the table refuses this result")
	}
	f.rows[id.String()].Result = result
	return nil
}

func (f *fakeConfirmer) ConfirmationStopped(_ context.Context, _, _, _ shared.ID, reason string, _ mcpoauthapp.Actor) {
	f.stopped = append(f.stopped, reason)
}

func (f *fakeConfirmer) PrincipalOfConnection(ctx context.Context, tenantID, userID, grantID shared.ID) (*mcpoauthapp.Principal, error) {
	if f.ended {
		return nil, mcpoauthapp.ErrInvalidToken
	}
	if f.unread {
		return nil, mcpoauthapp.ErrRightsUnread
	}
	perms := f.perms
	if p := middleware.GetMCPPrincipal(ctx); p != nil && perms == nil {
		// A call of the application: its rights did not change meanwhile.
		same := *p
		same.Permissions, _ = ctx.Value(middleware.PermissionsKey).([]string)
		return &same, nil
	}
	if perms == nil {
		perms = []string{"findings:read", "findings:comment", "findings:write", "findings:request", "findings:assign", "findings:status"}
	}
	scopes := f.scopes
	if scopes == nil {
		scopes = []mcpoauth.Scope{mcpoauth.ScopeWrite}
	}
	return &mcpoauthapp.Principal{GrantID: grantID.String(), TenantID: tenantID.String(), UserID: userID.String(), ClientID: "c1", ClientName: "Desk", Permissions: perms, Scopes: scopes, HeldAll: f.scopes != nil, Held: f.held}, nil
}

// webSession is a request of the person's browser: an administrator, whose
// own rights must not reach what an application does.
func webSession() *http.Request {
	ctx := context.Background()
	for k, v := range map[any]any{
		middleware.TenantIDKey: wtTenant, middleware.UserIDKey: wtUser, middleware.SessionIDKey: "s1", middleware.RoleKey: "owner",
		middleware.IsAdminKey: true, middleware.AuthProviderKey: middleware.AuthProviderLocal,
		middleware.FetchedPermissionsKey: []string{"findings:read", "findings:comment", "findings:delete"},
	} {
		ctx = context.WithValue(ctx, k, v)
	}
	return httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp-access/confirmations/x/approve", strings.NewReader("{}"))
}

// press presses Confirm on the newest proposal, in the version it has now.
func (f *fakeConfirmer) press(h *MCPHandler) (*mcpoauthapp.ConfirmationView, error) {
	return f.pressVersion(h, f.shown().ViewDigest)
}

func (f *fakeConfirmer) pressVersion(h *MCPHandler, digest string) (*mcpoauthapp.ConfirmationView, error) {
	return h.Press(webSession(), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser), shared.MustIDFromString(f.last), digest)
}

func resultOf(t *testing.T, v *mcpoauthapp.ConfirmationView) ActResult {
	t.Helper()
	var r ActResult
	if v == nil || json.Unmarshal(v.Result, &r) != nil {
		t.Fatalf("no result: %+v", v)
	}
	return r
}
