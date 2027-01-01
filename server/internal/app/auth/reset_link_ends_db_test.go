package auth

// A mailed reset link ends with the address it was sent to and with the
// account (docs/specs/sign-in-with-the-right-password.md, R20).

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A link mailed to an address stops working when the account's address changes.
func TestResetLink_EndsWhenTheAddressChanges_DB(t *testing.T) {
	h := newLockoutHarness(t)
	u := h.account()
	mailed := h.askReset(u, false)
	ctx := context.Background()

	same, err := h.svc.userRepo.GetByID(ctx, u.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.userRepo.Update(ctx, same); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := h.db.QueryRowContext(ctx, `SELECT mail_reset_token IS NOT NULL FROM users WHERE id = $1`, u.ID().String()).Scan(&kept); err != nil || !kept {
		t.Fatalf("an update that keeps the address ended the link (kept=%v, %v)", kept, err)
	}

	if err := same.UpdateEmail("moved-" + uniqueSuffix() + "@lock.example"); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.userRepo.Update(ctx, same); err != nil {
		t.Fatal(err)
	}
	if err := h.reset(mailed); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("mailed link after the address changed: %v, want it ended", err)
	}
	if h.askReset(same, false) == "" {
		t.Fatal("no link for the new address")
	}
}

func TestResetLink_EndsWhenTheAccountIsErased_DB(t *testing.T) {
	h := newLockoutHarness(t)
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}

	u := h.account()
	mailed := h.askReset(u, false)
	h.exec(`INSERT INTO account_deletions (user_id, erase_after, claimed_at) VALUES ($1, NOW(), NOW())`, u.ID().String())
	if err := postgres.NewAccountDeletionRepository(db).EraseAccount(ctx, u.ID(), "Erased user"); err != nil {
		t.Fatalf("erase account: %v", err)
	}
	if err := h.reset(mailed); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("mailed link after account deletion: %v, want it ended", err)
	}

	member := h.account()
	mailed = h.askReset(member, false)
	org := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Reset link', $2)`, org.String(), "reset-link-"+uniqueSuffix())
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, 'member', 'offboarded')`,
		member.ID().String(), org.String())
	if err := postgres.NewMemberLifecycleRepository(db).ErasePersonalData(ctx, org, member.ID(), "Erased user"); err != nil {
		t.Fatalf("erase personal data: %v", err)
	}
	if err := h.reset(mailed); !errors.Is(err, ErrInvalidResetToken) {
		t.Fatalf("mailed link after personal data was erased: %v, want it ended", err)
	}
}
