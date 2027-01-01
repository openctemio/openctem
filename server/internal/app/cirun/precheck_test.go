package cirun

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// The over-budget check of a sign-in fetches no keys.
func TestCIExchange_OverBudgetNeverFetchesKeys(t *testing.T) {
	f := newKeysFixture(t)
	check := f.svc.PrecheckSignIn(context.Background(), f.cfg.TenantID.String(),
		gitlabToken(t, f.key, "unknown-key", f.cfg.TenantID), cirun.Hints{})
	if check != nil {
		t.Fatal("a token signed with a key the server does not hold must not be checked")
	}
	if n := f.calls.Load(); n != 0 {
		t.Fatalf("%d network requests", n)
	}
}

// Only a token the organization's trust rules admit passes the check.
func TestPrecheckSignIn_AdmitsOnlyWhatTheTrustAdmits(t *testing.T) {
	f := newKeysFixture(t)
	ctx := context.Background()
	tenant := f.cfg.TenantID.String()
	good := gitlabToken(t, f.key, "old-key", f.cfg.TenantID)

	check := f.svc.PrecheckSignIn(ctx, tenant, good, cirun.Hints{})
	if check == nil || !check(ctx) {
		t.Fatal("a valid token of a trusted issuer must pass")
	}
	forged := good[:len(good)-6] + "AAAAAA"
	if c := f.svc.PrecheckSignIn(ctx, tenant, forged, cirun.Hints{}); c != nil && c(ctx) {
		t.Fatal("a wrong signature passed")
	}
	if c := f.svc.PrecheckSignIn(ctx, "not-an-id", good, cirun.Hints{}); c != nil {
		t.Fatal("no organization, nothing to check")
	}
}
