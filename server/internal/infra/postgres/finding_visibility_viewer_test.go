package postgres

// The pentest member rule fails closed for a person's request even when the
// caller recorded neither a finding viewer nor a data scope: only work with no
// request caller (background jobs) reads unnarrowed.

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestFindingViewerCond_FailsClosedForPeople(t *testing.T) {
	user := shared.NewID()
	zero := "'" + shared.ID{}.String() + "'::uuid"
	req := func(uid string, admin bool) context.Context {
		ctx := context.WithValue(context.Background(), logger.ContextKeyUserID, uid)
		return context.WithValue(ctx, logger.ContextKeyIsAdmin, admin)
	}
	cases := []struct {
		name     string
		ctx      context.Context
		scope    *shared.DataScope
		wantTrue bool
		wantUser string
	}{
		{name: "system work, no caller", ctx: context.Background(), wantTrue: true},
		{name: "member request, nothing recorded", ctx: req(user.String(), false), wantUser: "'" + user.String() + "'::uuid"},
		{name: "admin request, nothing recorded", ctx: req(user.String(), true), wantTrue: true},
		{name: "API key without a user", ctx: context.WithValue(context.Background(), logger.ContextKeyIsAdmin, false), wantUser: zero},
		{name: "API key without a user, claims admin flag only", ctx: context.WithValue(context.Background(), logger.ContextKeyIsAdmin, true), wantTrue: true},
		{name: "platform admin acting in an organization", ctx: context.WithValue(context.Background(), logger.ContextKeyUserID, ""), wantUser: zero},
		{name: "empty user id, not admin", ctx: req("", false), wantUser: zero},
		{name: "unparseable user id", ctx: req("not-an-id' OR TRUE --", false), wantUser: zero},
		{name: "viewer recorded wins", ctx: shared.WithFindingViewer(req(user.String(), true), shared.FindingViewer{UserID: user}), wantUser: "'" + user.String() + "'::uuid"},
		{name: "scope user", ctx: context.Background(), scope: &shared.DataScope{UserID: user}, wantUser: "'" + user.String() + "'::uuid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingViewerCond(tc.ctx, "f", "$1", tc.scope)
			if tc.wantTrue {
				if got != sqlTrue {
					t.Fatalf("want unnarrowed, got %s", got)
				}
				return
			}
			if got == sqlTrue || !strings.Contains(got, tc.wantUser) {
				t.Fatalf("want the member rule for %s, got %s", tc.wantUser, got)
			}
			if strings.Contains(got, "OR TRUE --") {
				t.Fatalf("caller text reached the SQL: %s", got)
			}
		})
	}
}
