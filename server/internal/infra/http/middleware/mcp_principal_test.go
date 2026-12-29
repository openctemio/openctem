package middleware

import (
	"context"
	"errors"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
)

// A confirmed change has the rights of the connection: nothing of an
// administrator's browser session reaches it, and it does not end with it.
func TestActAsConnection_TakesNothingOfTheSession(t *testing.T) {
	session, cancel := context.WithCancel(context.Background())
	for key, v := range map[any]any{
		UserIDKey: "admin", SessionIDKey: "s1", IsAdminKey: true, TenantRoleKey: "owner", TenantIDKey: "other",
		PermissionsKey:        []string{permission.FindingsDelete.String()},
		FetchedPermissionsKey: []string{permission.FindingsDelete.String()},
	} {
		session = context.WithValue(session, key, v)
	}
	ctx := ActAsConnection(session, &mcpoauthapp.Principal{TenantID: "t1", UserID: "u1", Permissions: []string{permission.FindingsComment.String()}})
	cancel()
	if ctx.Err() != nil {
		t.Error("it ends with the browser's request")
	}
	if GetUserID(ctx) != "u1" || GetTenantID(ctx) != "t1" || IsAdmin(ctx) || GetSessionID(ctx) != "" || !IsDelegatedCredential(ctx) {
		t.Errorf("user %q, organization %q, admin %v, session %q", GetUserID(ctx), GetTenantID(ctx), IsAdmin(ctx), GetSessionID(ctx))
	}
	if HasPermission(ctx, permission.FindingsDelete.String()) || !HasPermission(ctx, permission.FindingsComment.String()) {
		t.Error("the permissions are not the connection's")
	}
	if HasPermission(ActAsConnection(session, &mcpoauthapp.Principal{TenantID: "t1", UserID: "u1"}), permission.FindingsDelete.String()) {
		t.Error("a connection without permissions got the session's")
	}
}

// A press of a critical act passes the sensitive rule too, so the stricter of
// the two decides, and one proof is spent once for both.
func TestSignedInAgain_TheStricterRuleDecides(t *testing.T) {
	session := context.Background()
	for k, v := range map[any]any{TenantIDKey: "t1", UserIDKey: "u1", SessionIDKey: "s1", AuthProviderKey: AuthProviderLocal} {
		session = context.WithValue(session, k, v)
	}
	conn := ActAsConnection(session, &mcpoauthapp.Principal{TenantID: "t1", UserID: "u1"})
	off, tenMinutes, always := stepup.Rule{Mode: stepup.ModeOff}, stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m}, stepup.Rule{Mode: stepup.ModeEveryTime}
	for _, tc := range []struct {
		name                string
		critical, sensitive stepup.Rule
		tier                stepup.Tier
		age                 time.Duration
		admitted            bool
	}{
		{"within the time", tenMinutes, tenMinutes, stepup.TierCritical, 8 * time.Minute, true},
		{"after the time", tenMinutes, off, stepup.TierCritical, 11 * time.Minute, false},
		{"the sensitive rule is the stricter", tenMinutes, always, stepup.TierCritical, 8 * time.Minute, false},
		{"both spend one proof", always, always, stepup.TierCritical, time.Minute, true},
		{"spending a proof for one keeps it for the other", always, tenMinutes, stepup.TierCritical, time.Minute, true},
		{"a sensitive act has its own rule only", always, tenMinutes, stepup.TierSensitive, 8 * time.Minute, true},
	} {
		policy := stepup.LegacyPolicy()
		policy.Critical, policy.Sensitive = tc.critical, tc.sensitive
		_, err := SignedInAgain(session, conn, &spendOnce{at: time.Now().Add(-tc.age)}, fixedPolicy{policy}, tc.tier)
		if (err == nil) != tc.admitted || (err != nil && !errors.Is(err, ErrStepUpRequired)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

type fixedPolicy struct{ p stepup.Policy }

func (f fixedPolicy) StepUpPolicy(context.Context, string) (stepup.Policy, error) { return f.p, nil }

// spendOnce is a session whose proof can be spent once.
type spendOnce struct {
	at    time.Time
	spent bool
}

func (s *spendOnce) RecentAuthAt(context.Context, string, string) (time.Time, error) {
	return s.at, nil
}

func (s *spendOnce) SpendRecentAuth(_ context.Context, _, _ string, notBefore time.Time) (bool, error) {
	ok := !s.spent && !s.at.Before(notBefore)
	s.spent = true
	return ok, nil
}

func TestSignedInAgain(t *testing.T) {
	conn := ActAsConnection(context.Background(), &mcpoauthapp.Principal{TenantID: "t1", UserID: "u1"})
	fresh := &stubRecentAuth{at: time.Now()}
	session := context.WithValue(context.WithValue(context.Background(), UserIDKey, "u1"), SessionIDKey, "s1")
	after := func(tier stepup.Tier) context.Context {
		t.Helper()
		ctx, err := SignedInAgain(session, conn, fresh, nil, tier)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		tier     stepup.Tier
		admitted bool
	}{
		{"an application alone", conn, stepup.TierCritical, false},
		{"critical after critical", after(stepup.TierCritical), stepup.TierCritical, true},
		{"sensitive after critical", after(stepup.TierCritical), stepup.TierSensitive, true},
		{"critical after sensitive", after(stepup.TierSensitive), stepup.TierCritical, false},
		{"no tier", after(""), stepup.TierCritical, false},
	} {
		if err := CheckStepUp(tc.ctx, fresh, nil, tc.tier); (err == nil) != tc.admitted || (err != nil && !errors.Is(err, ErrStepUpUnavailable)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
