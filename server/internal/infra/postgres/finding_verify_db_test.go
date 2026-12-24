package postgres

// Verifying a resolved finding against a real database: only a resolved
// finding can be verified; the first verifier is kept; the person who resolved
// it is refused while another person who may verify has the finding in their
// data scope, and allowed (recorded as self-verified) when nobody else may;
// every verify writes a finding.verified audit row and a timeline entry;
// another organization's finding is not found. Skipped unless DATABASE_URL
// names a migrated test database.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// verifiers is the directory of people who may verify.
type verifiers []shared.ID

func (v verifiers) FindingVerifiers(context.Context, shared.ID) ([]finding.FindingApprover, error) {
	out := make([]finding.FindingApprover, 0, len(v))
	for _, id := range v {
		out = append(out, finding.FindingApprover{UserID: id.String()})
	}
	return out, nil
}

// createUnique makes a manual finding with its own message (the fingerprint
// follows the message, so two findings never collide).
func (fx *sevFixture) createUnique(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f, err := fx.svc("", "").CreateFinding(context.Background(), finding.CreateFindingInput{
		TenantID: fx.tenant.String(), AssetID: fx.asset.String(), Source: "manual", ToolName: "manual-entry",
		Message: "verify probe " + shared.NewID().String(), Severity: "high",
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	return f
}

// resolvedBy makes a finding resolved by user.
func (fx *sevFixture) resolvedBy(t *testing.T, user shared.ID) shared.ID {
	t.Helper()
	f := fx.createUnique(t)
	if _, err := fx.db.ExecContext(context.Background(), `
		UPDATE findings SET status = 'resolved', resolution = 'fixed', resolved_by = $3, resolved_at = NOW()
		WHERE tenant_id = $1 AND id = $2`, fx.tenant.String(), f.ID().String(), user.String()); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	return f.ID()
}

func (fx *sevFixture) giveScope(t *testing.T, users ...shared.ID) {
	t.Helper()
	for _, u := range users {
		if _, err := fx.db.ExecContext(context.Background(), `INSERT INTO tenant_members (user_id, tenant_id, role)
			SELECT $1::uuid, $2::uuid, 'member' WHERE NOT EXISTS (SELECT 1 FROM tenant_members WHERE user_id = $1::uuid AND tenant_id = $2::uuid)`, u.String(), fx.tenant.String()); err != nil {
			t.Fatalf("seed membership: %v", err)
		}
		if _, err := fx.db.ExecContext(context.Background(), `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			VALUES ($1, $2, $3, 'secondary') ON CONFLICT DO NOTHING`, u.String(), fx.tenant.String(), fx.asset.String()); err != nil {
			t.Fatalf("seed scope row: %v", err)
		}
	}
}

func TestVerifyFinding_FourEyes_DB(t *testing.T) {
	fx := newSevFixture(t)
	ctx := context.Background()
	fx.giveScope(t, fx.analyst, fx.other, fx.member)
	svc := fx.svc("", "")
	tid, resolver, second := fx.tenant.String(), fx.analyst, fx.other

	t.Run("a finding that is not resolved is refused", func(t *testing.T) {
		svc.SetVerifierDirectory(verifiers{second})
		open := fx.createUnique(t)
		if _, err := svc.VerifyFinding(ctx, open.ID().String(), tid, second.String()); !errors.Is(err, vulnerability.ErrVerifyNotResolved) {
			t.Fatalf("verify of an open finding = %v, want ErrVerifyNotResolved", err)
		}
		// A false positive and an accepted risk have no fix to verify.
		for _, st := range []string{"false_positive", "accepted"} {
			f := fx.createUnique(t)
			if _, err := fx.db.ExecContext(ctx, `UPDATE findings SET status = $3, resolved_by = $4, resolved_at = NOW()
				WHERE tenant_id = $1 AND id = $2`, tid, f.ID().String(), st, resolver.String()); err != nil {
				t.Fatalf("set %s: %v", st, err)
			}
			if _, err := svc.VerifyFinding(ctx, f.ID().String(), tid, second.String()); !errors.Is(err, vulnerability.ErrVerifyNotResolved) {
				t.Fatalf("verify of a %s finding = %v, want ErrVerifyNotResolved", st, err)
			}
			if got := fx.load(t, f.ID()); got.VerifiedBy() != nil {
				t.Fatalf("a %s finding was stamped verified", st)
			}
		}
	})

	t.Run("another person verifies; audit row and timeline entry are written", func(t *testing.T) {
		svc.SetVerifierDirectory(verifiers{second})
		id := fx.resolvedBy(t, resolver)
		f, err := svc.VerifyFinding(ctx, id.String(), tid, second.String())
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if f.VerifiedBy() == nil || *f.VerifiedBy() != second {
			t.Fatalf("verified_by = %v, want %s", f.VerifiedBy(), second)
		}
		if n := fx.count(t, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.verified' AND resource_id = $2
			AND actor_id = $3 AND metadata->>'self_verified' = 'false'`, tid, id.String(), second.String()); n != 1 {
			t.Fatalf("finding.verified audit rows = %d, want 1", n)
		}
		if n := fx.count(t, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2 AND activity_type = 'verified' AND actor_id = $3`,
			tid, id.String(), second.String()); n != 1 {
			t.Fatalf("verified timeline entries = %d, want 1", n)
		}

		// The first verifier stays: a second verify is refused and changes nothing.
		fx.giveScope(t, fx.member)
		svc.SetVerifierDirectory(verifiers{second, fx.member})
		if _, err := svc.VerifyFinding(ctx, id.String(), tid, fx.member.String()); !errors.Is(err, vulnerability.ErrAlreadyVerified) {
			t.Fatalf("second verify = %v, want ErrAlreadyVerified", err)
		}
		if got := fx.load(t, id); got.VerifiedBy() == nil || *got.VerifiedBy() != second {
			t.Fatalf("verified_by changed to %v", got.VerifiedBy())
		}
		if n := fx.count(t, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.verified' AND resource_id = $2`, tid, id.String()); n != 1 {
			t.Fatalf("a refused verify wrote an audit row (%d rows)", n)
		}
	})

	t.Run("the resolver is refused while another person may verify", func(t *testing.T) {
		svc.SetVerifierDirectory(verifiers{resolver, second})
		id := fx.resolvedBy(t, resolver)
		if _, err := svc.VerifyFinding(ctx, id.String(), tid, resolver.String()); !errors.Is(err, vulnerability.ErrVerifierIsResolver) {
			t.Fatalf("resolver verify = %v, want ErrVerifierIsResolver", err)
		}
		if got := fx.load(t, id); got.VerifiedBy() != nil {
			t.Fatal("a refused verify stamped the finding")
		}
	})

	t.Run("another verifier without the finding in their scope does not count", func(t *testing.T) {
		outsider := seedUser(ctx, t, &DB{DB: fx.db}) // no data scope rows
		svc.SetVerifierDirectory(verifiers{resolver, outsider})
		id := fx.resolvedBy(t, resolver)
		f, err := svc.VerifyFinding(ctx, id.String(), tid, resolver.String())
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if f.VerifiedBy() == nil || *f.VerifiedBy() != resolver {
			t.Fatalf("verified_by = %v, want the resolver", f.VerifiedBy())
		}
	})

	t.Run("the only verifier verifies their own fix, recorded as self-verified", func(t *testing.T) {
		svc.SetVerifierDirectory(verifiers{resolver})
		id := fx.resolvedBy(t, resolver)
		f, err := svc.VerifyFinding(ctx, id.String(), tid, resolver.String())
		if err != nil {
			t.Fatalf("self verify: %v", err)
		}
		if f.VerifiedBy() == nil || *f.VerifiedBy() != resolver {
			t.Fatalf("verified_by = %v, want the resolver", f.VerifiedBy())
		}
		if n := fx.count(t, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.verified' AND resource_id = $2
			AND metadata->>'self_verified' = 'true'`, tid, id.String()); n != 1 {
			t.Fatalf("self-verified audit rows = %d, want 1", n)
		}
		if n := fx.count(t, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2 AND activity_type = 'verified'
			AND changes->>'self_verified' = 'true'`, tid, id.String()); n != 1 {
			t.Fatalf("self-verified timeline entries = %d, want 1", n)
		}
	})

	t.Run("without a directory the resolver is refused (fail closed)", func(t *testing.T) {
		svc.SetVerifierDirectory(nil)
		id := fx.resolvedBy(t, resolver)
		if _, err := svc.VerifyFinding(ctx, id.String(), tid, resolver.String()); !errors.Is(err, vulnerability.ErrVerifierIsResolver) {
			t.Fatalf("verify with no directory = %v, want ErrVerifierIsResolver", err)
		}
	})

	t.Run("another organization's finding is not found", func(t *testing.T) {
		svc.SetVerifierDirectory(verifiers{second})
		id := fx.resolvedBy(t, resolver)
		other := seedTestTenant(ctx, t, fx.db)
		if _, err := svc.VerifyFinding(ctx, id.String(), other.String(), second.String()); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("cross-tenant verify = %v, want not found", err)
		}
		if got := fx.load(t, id); got.VerifiedBy() != nil {
			t.Fatal("a cross-tenant verify stamped the finding")
		}
	})
}
