package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// An upgrade gives organization owners nothing new: an installation in use
// keeps "only the platform administrator" until somebody answers. A new one
// starts with owners allowed, also once it has organizations.
func TestOwnerSetup_UpgradeKeepsOff(t *testing.T) {
	const dir = "../../../migrations"
	const seed = "organization_setup_upgrade_seed"
	ctx := context.Background()

	addOrganization := func(t *testing.T, db *sql.DB, slug string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Org', $2)`, shared.NewID().String(), slug); err != nil {
			t.Fatal(err)
		}
	}
	state := func(t *testing.T, db *sql.DB) organizationsetup.Settings {
		t.Helper()
		svc := organizationsetup.NewService(NewPlatformSettingRepository(&DB{DB: db}), consolesetting.NewRecorder(nil, nil, "", nil))
		got, err := svc.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	t.Run("an installation in use", func(t *testing.T) {
		db := testdb.PrivateDatabase(t, "org_setup_seed_used", dir)
		ver := testdb.MigrationVersion(t, dir, seed)
		testdb.Migrate(t, db, dir, ver, ver, true) // before the seed
		addOrganization(t, db, "in-use")
		testdb.Migrate(t, db, dir, ver, ver, false)
		if got := state(t, db); got.Owners || !got.NeedsAnswer {
			t.Fatalf("after the upgrade: %+v, want off and a question", got)
		}

		// Going back removes the seed; an administrator's answer stays.
		testdb.Migrate(t, db, dir, ver, ver, true)
		var stored string
		if err := db.QueryRowContext(ctx, `SELECT value FROM platform_settings WHERE key = $1`, organizationsetup.SettingKey).Scan(&stored); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("after down: %q %v, want no row", stored, err)
		}
		testdb.Migrate(t, db, dir, ver, ver, false)
		if _, err := db.ExecContext(ctx, `UPDATE platform_settings SET value = '{"owners": true, "asked": true}', source = 'console', version = 2
			WHERE key = $1`, organizationsetup.SettingKey); err != nil {
			t.Fatal(err)
		}
		testdb.Migrate(t, db, dir, ver, ver, true)
		testdb.Migrate(t, db, dir, ver, ver, false)
		if got := state(t, db); !got.Owners || got.NeedsAnswer {
			t.Fatalf("an answer was lost: %+v", got)
		}
	})

	t.Run("a new installation", func(t *testing.T) {
		db := testdb.PrivateDatabase(t, "org_setup_seed_new", dir)
		addOrganization(t, db, "first")
		if got := state(t, db); !got.Owners || got.NeedsAnswer {
			t.Fatalf("%+v, want on and no question", got)
		}
	})
}
