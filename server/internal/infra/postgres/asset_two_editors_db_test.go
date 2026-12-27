package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Two people edit one asset (docs/specs/asset-two-editors.md): the same field
// refuses the second one, another field does not, and a scan in between never
// refuses a person.
func TestAssetTwoEditors_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	id := seedPublicAsset(ctx, t, db, tenant)
	repo := NewAssetRepository(&DB{DB: db})
	load := func() *asset.Asset {
		t.Helper()
		a, err := repo.GetByID(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	set := func(sql string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, sql+` WHERE tenant_id = $1 AND id = $2`, tenant.String(), id.String()); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE assets SET criticality = 'medium', description = NULL, impact_integrity = NULL`)

	// The other person's change lands between this one's read and write.
	mine := load()
	if err := mine.ExpectStored(map[string]string{"criticality": "medium", "description": "", "impact_integrity": ""}); err != nil {
		t.Fatalf("nothing changed yet: %v", err)
	}
	set(`UPDATE assets SET criticality = 'low'`)
	if err := mine.UpdateCriticality(asset.CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	var changed *asset.ChangedError
	if err := repo.Update(ctx, mine); !errors.As(err, &changed) || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("the same field: %v, want a conflict", err)
	}
	if len(changed.Current) != 1 || changed.Current["criticality"] != "low" {
		t.Errorf("current %v, want the other person's low", changed.Current)
	}
	if got := load().Criticality(); got != asset.CriticalityLow {
		t.Errorf("stored %s, the other person's change is gone", got)
	}

	// Another field, and what a scan writes, do not get in the way.
	mine = load()
	if err := mine.ExpectStored(map[string]string{"criticality": "low"}); err != nil {
		t.Fatal(err)
	}
	set(`UPDATE assets SET last_seen = NOW(), updated_at = NOW()`)
	if err := mine.UpdateCriticality(asset.CriticalityHigh); err != nil {
		t.Fatal(err)
	}
	if err := repo.Update(ctx, mine); err != nil {
		t.Fatalf("after a scan: %v", err)
	}

	// A copy that is already old is refused at once; an unknown field is a
	// mistake of the caller, not a conflict.
	if err := load().ExpectStored(map[string]string{"criticality": "low"}); !errors.As(err, &changed) {
		t.Errorf("an old value: %v", err)
	}
	if err := load().ExpectStored(map[string]string{"risk_score": "1"}); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("an unknown field: %v", err)
	}
}
