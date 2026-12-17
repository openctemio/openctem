package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
)

// An SSO domain is claimed by one organization, platform-wide (migration
// 001303): the partial unique index refuses a second verified SSO row for the
// same domain even when two verifications race past the service check, while
// pending rows and EASM rows stay per organization. Requires DATABASE_URL.
func TestVerifiedDomainRepository_SSOClaimIsExclusive(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	r := NewVerifiedDomainRepository(&DB{DB: sqlDB})
	a := seedTestTenant(ctx, t, sqlDB)
	b := seedTestTenant(ctx, t, sqlDB)
	c := seedTestTenant(ctx, t, sqlDB)
	domain := "claim-" + shared.NewID().String()[28:] + ".example.com"

	rowA, _ := verifieddomain.New(shared.NewID(), a, domain, "tok-a")
	rowB, _ := verifieddomain.New(shared.NewID(), b, domain, "tok-b")
	easmC, _ := verifieddomain.New(shared.NewID(), c, domain, "tok-c")
	easmC.WithPurpose(verifieddomain.PurposeEASM)
	for _, row := range []*verifieddomain.VerifiedDomain{rowA, rowB, easmC} {
		if err := r.Create(ctx, row); err != nil {
			t.Fatalf("create pending rows for several organizations: %v", err)
		}
	}

	now := time.Now()
	rowA.MarkVerified(now)
	if err := r.Update(ctx, rowA); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	// The race the service check cannot close: B verifies too.
	rowB.MarkVerified(now)
	if err := r.Update(ctx, rowB); !errors.Is(err, verifieddomain.ErrDomainClaimed) {
		t.Fatalf("a second verified SSO claim must be refused by the database, got %v", err)
	}
	// EASM proof is not exclusive.
	easmC.MarkVerified(now)
	if err := r.Update(ctx, easmC); err != nil {
		t.Fatalf("an EASM row may be verified next to an SSO claim: %v", err)
	}

	claims, err := r.ListSSOClaims(ctx, domain)
	if err != nil {
		t.Fatalf("ListSSOClaims: %v", err)
	}
	if len(claims) != 2 {
		t.Fatalf("ListSSOClaims must return the SSO rows of every organization (2), got %d", len(claims))
	}
	for _, cl := range claims {
		if cl.Purpose() != verifieddomain.PurposeSSO {
			t.Fatal("ListSSOClaims must not return EASM rows")
		}
	}

	// The holder loses its proof: lapsed_at round-trips, and the challenger
	// may then hold the claim in the database.
	rowA.MarkChecked(now.Add(time.Minute))
	if err := r.Update(ctx, rowA); err != nil {
		t.Fatalf("downgrade: %v", err)
	}
	got, err := r.GetByID(ctx, a, rowA.ID())
	if err != nil || got.LapsedAt() == nil || got.Status() != verifieddomain.StatusFailed {
		t.Fatalf("lapsed_at must persist on a downgrade, got %+v %v", got, err)
	}
	if err := r.Update(ctx, rowB); err != nil {
		t.Fatalf("after the holder lapsed the index admits the challenger: %v", err)
	}

	// A conflict-flagged row (pre-exclusivity data) is outside the index.
	rowA.MarkVerified(now.Add(2 * time.Minute))
	rowA.WithClaimState(nil, true)
	if err := r.Update(ctx, rowA); err != nil {
		t.Fatalf("a flagged conflict row may stay verified next to the claim: %v", err)
	}
	got, _ = r.GetByID(ctx, a, rowA.ID())
	if !got.ClaimConflict() {
		t.Fatal("claim_conflict must round-trip")
	}
}

// The guardrails read every organization's verified domain under a
// government suffix, each for its own organization; a pending domain, or one
// outside the rule, is not listed. Requires DATABASE_URL.
func TestVerifiedDomainRepository_ListVerifiedGovernmentDomains(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	r := NewVerifiedDomainRepository(&DB{DB: sqlDB})
	a := seedTestTenant(ctx, t, sqlDB)
	b := seedTestTenant(ctx, t, sqlDB)
	suffix := shared.NewID().String()[28:]
	gov := "agency-" + suffix + ".gov.xx"
	pending := "pending-" + suffix + ".gov.xx"
	plain := "shop-" + suffix + ".example.com"

	mk := func(tenant shared.ID, domain string, verified bool) {
		t.Helper()
		row, _ := verifieddomain.New(shared.NewID(), tenant, domain, "tok")
		row.WithPurpose(verifieddomain.PurposeEASM)
		if err := r.Create(ctx, row); err != nil {
			t.Fatalf("create %s: %v", domain, err)
		}
		if verified {
			row.MarkVerified(time.Now())
			if err := r.Update(ctx, row); err != nil {
				t.Fatalf("verify %s: %v", domain, err)
			}
		}
	}
	mk(a, gov, true)
	mk(b, pending, false)
	mk(b, plain, true)

	got, err := r.ListVerifiedGovernmentDomains(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]shared.ID{}
	for _, e := range got {
		seen[e.Name] = e.TenantID
	}
	if seen[gov] != a {
		t.Fatalf("verified government domain: listed for %v, want organization a", seen[gov])
	}
	if _, ok := seen[pending]; ok {
		t.Fatal("a pending domain was listed")
	}
	if _, ok := seen[plain]; ok {
		t.Fatal("a domain outside the rule was listed")
	}
}
