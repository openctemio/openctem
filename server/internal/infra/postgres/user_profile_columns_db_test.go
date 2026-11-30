package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A profile or preferences save works on a snapshot read at the start of the
// request. Written back, it must touch only its own columns: a reset link
// consumed, an address verified or a reset requested in the meantime stays
// as it is.
func TestUserRepository_ProfileAndPreferencesWriteOnlyTheirColumns(t *testing.T) {
	ctx := context.Background()
	db := testdb.PrivateDatabase(t, "user_profile_columns", "../../../migrations")
	repo := NewUserRepository(&DB{DB: db})

	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, name, auth_provider, password_hash, email_verified, password_reset_token, password_reset_expires_at)
		VALUES ($1, $2, 'before', 'local', 'h', FALSE, 'reset-hash', NOW() + interval '1 hour')`, id.String(), id.String()+"@profile.test"); err != nil {
		t.Fatal(err)
	}

	// Both saves start from a snapshot taken while the reset link is pending
	// and the address is unverified.
	forProfile, err := repo.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	forPrefs, err := repo.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	// Meanwhile the link is used: the token is cleared and the address verified.
	ok, err := repo.ConsumePasswordResetToken(ctx, id, "reset-hash")
	if err != nil || !ok {
		t.Fatalf("consume: ok=%v err=%v", ok, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET email_verified = TRUE WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}

	forProfile.UpdateProfile("after", "+1 555", "")
	if err := repo.UpdateProfile(ctx, forProfile); err != nil {
		t.Fatalf("update profile: %v", err)
	}
	prefs := forPrefs.Preferences()
	prefs.Theme = "dark"
	forPrefs.UpdatePreferences(prefs)
	if err := repo.UpdatePreferences(ctx, forPrefs); err != nil {
		t.Fatalf("update preferences: %v", err)
	}

	var (
		name, phone string
		theme       sql.NullString
		resetToken  sql.NullString
		verified    bool
	)
	if err := db.QueryRowContext(ctx, `SELECT name, COALESCE(phone, ''), preferences->>'theme', password_reset_token, email_verified FROM users WHERE id = $1`,
		id.String()).Scan(&name, &phone, &theme, &resetToken, &verified); err != nil {
		t.Fatal(err)
	}
	if name != "after" || phone != "+1 555" {
		t.Fatalf("profile not saved: name=%q phone=%q", name, phone)
	}
	if theme.String != "dark" {
		t.Fatalf("preferences not saved: theme=%q", theme.String)
	}
	if resetToken.Valid {
		t.Fatal("a stale profile or preferences save put back a used reset token")
	}
	if !verified {
		t.Fatal("a stale profile or preferences save undid the address verification")
	}

	t.Run("a deleted user answers not found", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
		if err := repo.UpdateProfile(ctx, forProfile); !shared.IsNotFound(err) {
			t.Fatalf("profile: want not found, got %v", err)
		}
		if err := repo.UpdatePreferences(ctx, forPrefs); !shared.IsNotFound(err) {
			t.Fatalf("preferences: want not found, got %v", err)
		}
	})
}
