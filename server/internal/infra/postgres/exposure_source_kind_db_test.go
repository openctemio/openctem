package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func seedLeak(t *testing.T, db *DB, tenant shared.ID, title, source string, details map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	id := shared.NewID().String()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO exposure_events
		(id, tenant_id, event_type, severity, state, title, fingerprint, source, details)
		VALUES ($1, $2, 'credential_leaked', 'high', 'active', $3, $6, $4, $5)`,
		id, tenant.String(), title, source, raw, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A source is stored with its name ("data_breach - Example"): the filter by
// kind finds it, and never another organization's.
func TestExposureList_FiltersLeaksByKindOfSource(t *testing.T) {
	db := &DB{DB: openStatsTestDB(t)}
	ctx := context.Background()
	mine, other := seedTestTenant(ctx, t, db.DB), seedTestTenant(ctx, t, db.DB)
	seedLeak(t, db, mine, "named", "data_breach - Example", map[string]any{"source_type": "data_breach"})
	seedLeak(t, db, mine, "plain", "data_breach", map[string]any{})
	seedLeak(t, db, mine, "stealer", "stealer_log - data_breach", map[string]any{"source_type": "stealer_log"})
	seedLeak(t, db, other, "foreign", "data_breach - Example", map[string]any{"source_type": "data_breach"})

	repo := NewExposureRepository(db)
	for kinds, want := range map[string]int64{"data_breach": 2, "stealer_log": 1, "data_breach,stealer_log": 3, "phishing": 0, "data_breach - Example": 1} {
		f := exposure.NewFilter().WithTenantID(mine.String()).WithSourceKinds(strings.Split(kinds, ",")...)
		res, err := repo.List(ctx, f, exposure.NewListOptions(), pagination.New(1, 20))
		if err != nil {
			t.Fatal(err)
		}
		if res.Total != want {
			t.Errorf("%s: %d leaks, want %d", kinds, res.Total, want)
		}
		for _, e := range res.Data {
			if e.TenantID() != mine {
				t.Fatalf("%s: a leak of another organization", kinds)
			}
		}
	}
}

// Extra fields stored while no key was configured are encrypted once there is
// one. A row that holds them in clear from before is left alone: changing it
// is a decision of its own.
func TestBackfillLeakedSecrets_SealsExtraFieldsStoredWithoutAKey(t *testing.T) {
	db := &DB{DB: openStatsTestDB(t)}
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db.DB)

	noKey := map[string]any{"credential_type": "password"}
	if _, err := credential.NewSecretProtector(nil, nil).SealExtra(tenant, noKey, map[string]any{"pass": "extra-planted"}, true); err != nil {
		t.Fatal(err)
	}
	id := seedLeak(t, db, tenant, "a", "stealer_log", noKey)
	old := seedLeak(t, db, tenant, "b", "stealer_log", map[string]any{"extra_pass": "old-clear"})

	key := []byte(strings.Repeat("k", 32))
	enc, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BackfillLeakedCredentialSecrets(ctx, db.DB, credential.NewSecretProtector(enc, key)); err != nil {
		t.Fatal(err)
	}
	read := func(id, field string) string {
		var v string
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(details->>$2, '') FROM exposure_events WHERE id = $1`, id, field).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	ct := read(id, credential.DetailExtraCiphertext)
	if plain, err := enc.DecryptString(ct); err != nil || plain != `{"pass":"extra-planted"}` || read(id, credential.DetailExtraScheme) != credential.SecretSchemeAESGCM {
		t.Fatalf("not sealed: %v", err)
	}
	if read(old, "extra_pass") != "old-clear" {
		t.Fatal("a stored row was changed without a decision")
	}
}
