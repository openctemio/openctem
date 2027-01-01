package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A code sent for one organization is not used or closed through another.
func TestCompanyFactor_ProofCodeStaysInItsOrganization(t *testing.T) {
	ctx := context.Background()
	f := newConnectionFixture(t, "factor-proof")
	owner := f.member(t, memberWays{role: "owner", password: true})
	other, session := shared.NewID(), shared.NewID()
	f.exec(t, `INSERT INTO sessions (id, user_id, access_token_hash, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')`,
		session.String(), owner.String(), session.String())

	repo := NewUserMFARepository(&DB{DB: f.db})
	code := &mfa.ProofCode{ID: shared.NewID(), UserID: owner, TenantID: f.tenant, Kind: mfa.ProofPlatform,
		CodeHash: "hash", ExpiresAt: time.Now().Add(time.Hour)}
	if err := repo.CreateProofCode(ctx, code); err != nil {
		t.Fatal(err)
	}

	open := func() (ok bool) {
		t.Helper()
		if err := f.db.QueryRowContext(ctx, `SELECT undelivered_at IS NULL AND used_at IS NULL AND attempts = 0 AND expires_at > NOW()
			FROM user_proof_codes WHERE id = $1`, code.ID.String()).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	attempt := mfa.ProofAttempt{UserID: owner, TenantID: other, SessionID: session, Kind: mfa.ProofPlatform, CodeHash: "hash"}

	if err := repo.MarkProofCodeUndelivered(ctx, owner, other, code.ID); err != nil {
		t.Fatal(err)
	}
	if !open() {
		t.Error("closed through another organization")
	}
	used, err := repo.ConsumeProofCode(ctx, attempt)
	if err != nil || used {
		t.Errorf("used through another organization = %v (%v)", used, err)
	}
	if !open() {
		t.Error("changed by a try through another organization")
	}

	attempt.TenantID = f.tenant
	if used, err = repo.ConsumeProofCode(ctx, attempt); err != nil || !used {
		t.Fatalf("used in its own organization = %v (%v)", used, err)
	}
}
