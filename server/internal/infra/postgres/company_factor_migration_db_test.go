package postgres

// Authenticators that were there before the migration keep working as they
// did: they count in every organization, their recovery codes stay, and
// sessions from before are not marked as limited.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCompanySignInFactorMigration_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "company_factor", dir)
	v := testdb.MigrationVersion(t, dir, "company_sign_in_factor")
	testdb.Migrate(t, db, dir, v, v, true)

	user, session := shared.NewID(), shared.NewID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'Before')`, user.String(), user.String()+"@it.test")
	exec(`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, enabled_at) VALUES ($1, 'sealed', TRUE, NOW())`, user.String())
	exec(`INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash) VALUES ($1, $2, 'hash')`, shared.NewID().String(), user.String())
	exec(`INSERT INTO sessions (id, user_id, access_token_hash, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')`,
		session.String(), user.String(), session.String())

	testdb.Migrate(t, db, dir, v, v, false)

	repo := NewUserMFARepository(&DB{DB: db})
	f, err := repo.GetFactor(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Enabled || f.OrganizationOnly || len(f.Organizations) != 0 || f.SecretEncrypted != "sealed" {
		t.Fatalf("authenticator from before = enabled %v, organization only %v, organizations %d", f.Enabled, f.OrganizationOnly, len(f.Organizations))
	}
	codes, err := repo.ListUnusedRecoveryCodes(context.Background(), user)
	if err != nil || len(codes) != 1 {
		t.Fatalf("recovery codes from before: %d (%v)", len(codes), err)
	}
	var counts, limited bool
	if err := db.QueryRowContext(context.Background(), `SELECT `+factorCountsSQL("m", "$2::uuid")+` FROM user_mfa m WHERE m.user_id = $1`,
		user.String(), shared.NewID().String()).Scan(&counts); err != nil || !counts {
		t.Fatalf("counts in any organization = %v (%v)", counts, err)
	}
	if err := db.QueryRowContext(context.Background(), `SELECT second_step_limited FROM sessions WHERE id = $1`, session.String()).Scan(&limited); err != nil || limited {
		t.Fatalf("session from before limited = %v (%v)", limited, err)
	}

	// Down removes a limited authenticator's limit together with the columns,
	// so the down migration must not leave it counting everywhere.
	exec(`UPDATE user_mfa SET organization_only = TRUE WHERE user_id = $1`, user.String())
	testdb.Migrate(t, db, dir, v, v, true)
	var enabled int
	if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM user_mfa WHERE user_id = $1 AND enabled`, user.String()).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("after down: a limited authenticator is still active (%d, %v)", enabled, err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
}
