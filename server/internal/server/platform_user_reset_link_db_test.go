package server

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformemail"
	"github.com/openctemio/openctem/server/internal/app/platformuser"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The reset link an administrator can copy exists for installations without
// email. Turning email off does not open it: with the console's real wiring and
// stored settings it stays refused for 7 days, whatever is saved in between.
func TestResetLink_NotOpenedByTurningEmailOff_DB(t *testing.T) {
	if testdb.URL() == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw := testdb.PrivateDatabase(t, "reset_link_email_off", "../../migrations")
	ctx := t.Context()
	db := &postgres.DB{DB: raw}
	log := logger.NewNop()

	actor, err := admin.NewAdminUser("super@op.example", "Super", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewAdminRepository(db).Create(ctx, actor); err != nil {
		t.Fatal(err)
	}
	account := shared.MustIDFromString(uuid.NewString())
	if _, err := raw.ExecContext(ctx, `INSERT INTO users (id, email, name, status, auth_provider, password_hash)
		VALUES ($1, 'person@example.com', 'Person', 'active', 'local', 'x')`, account.String()); err != nil {
		t.Fatal(err)
	}

	repos := &Repositories{User: postgres.NewUserRepository(db), AdminAuditLog: postgres.NewAuditLogRepository(db)}
	settings := platformemail.NewService(postgres.NewPlatformSettingRepository(db), crypto.NewNoOpEncryptor(), repos.AdminAuditLog, log)
	cfg := &config.Config{}
	svc := &Services{PlatformEmail: settings, Email: auth.NewEmailService(settings.Sender(), cfg.SMTP, "OpenCTEM", log)}
	links := newPlatformUserService(repos, svc, cfg, db, log)

	version := 0
	save := func(enabled bool, host string) {
		t.Helper()
		got, err := settings.Update(ctx, actor, platformemail.Input{Enabled: enabled, Host: host, Port: 587,
			From: "noreply@example.com", StartTLS: true}, version, "", "")
		if err != nil {
			t.Fatalf("save email settings: %v", err)
		}
		version = got.Version
	}
	issue := func(when string, want error) {
		t.Helper()
		token, _, _, err := links.IssueResetLink(ctx, account)
		if want == nil {
			if err != nil || token == "" {
				t.Errorf("%s: err = %v, want a link", when, err)
			}
			return
		}
		if !errors.Is(err, want) || token != "" {
			t.Errorf("%s: link issued %v, err = %v, want %v", when, token != "", err, want)
		}
	}
	offFor := func(age string) {
		t.Helper()
		if _, err := raw.ExecContext(context.Background(), `UPDATE platform_settings
			SET value = jsonb_set(value, '{off_since}', to_jsonb(now() - $2::interval)) WHERE key = $1`, platformemail.SettingKey, age); err != nil {
			t.Fatal(err)
		}
	}

	issue("email never set up", nil)
	save(false, "smtp.example.com")
	issue("settings prepared, never turned on", nil)
	save(true, "smtp.example.com")
	issue("email on", platformuser.ErrEmailAvailable)
	save(false, "smtp.example.com")
	issue("just turned off", platformuser.ErrEmailOffRecently)
	offFor("6 days 23 hours")
	issue("off for nearly 7 days", platformuser.ErrEmailOffRecently)
	save(false, "smtp2.example.com")
	issue("saved again while off", platformuser.ErrEmailOffRecently)
	offFor("7 days 1 minute")
	issue("off for 7 days", nil)
	save(true, "smtp2.example.com")
	save(false, "smtp2.example.com")
	issue("on and off again", platformuser.ErrEmailOffRecently)
}
