package unit

import (
	"context"
	"testing"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// writeWatchRepo notes when the new password is stored.
type writeWatchRepo struct {
	*mockAuthUserRepo
	stored bool
}

func (r *writeWatchRepo) UpdatePasswordHash(ctx context.Context, id shared.ID, hash string) error {
	r.stored = true
	return r.mockAuthUserRepo.UpdatePasswordHash(ctx, id, hash)
}

// A reset stores the new password first and signs out second. The other way
// round, whoever knows the old password could sign in between the two and
// keep that session.
func TestAuthService_ResetPassword_StoresBeforeSigningOut(t *testing.T) {
	cfg, log := defaultAuthTestConfig(), logger.NewNop()
	repo := &writeWatchRepo{mockAuthUserRepo: newMockAuthUserRepo()}
	svc := auth.NewAuthService(repo, newMockAuthSessionRepo(), newMockAuthRefreshTokenRepo(), newMockAuthTenantRepo(),
		auditsvc.NewAuditService(&recordingAuthAuditRepo{}, log), cfg, log)
	seedAuthUserWithResetToken(repo.mockAuthUserRepo, "order@example.com", "$2a$04$dummy", "tok-order")
	ran := false
	svc.AddSessionsRevokedHook(func(context.Context, shared.ID) {
		ran = true
		if !repo.stored {
			t.Error("sessions were ended while the old password still worked")
		}
	})
	if err := svc.ResetPassword(context.Background(), auth.ResetPasswordInput{Token: "tok-order", NewPassword: "NewStrongPassword123!"}); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("the hook did not run")
	}
}
