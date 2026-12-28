package integration

// A new name of an asset and the history row that keeps its former name are
// one write: with a history that cannot be written there is no rename.

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/openctemio/ctis/v2"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// failRenameHistory makes every write of a rename to the history of the
// tenant fail until the returned function is called.
func failRenameHistory(t *testing.T, tenant shared.ID) (repair func()) {
	t.Helper()
	mdb, err := sql.Open("postgres", testdb.MigratorURL())
	if err != nil {
		t.Fatal(err)
	}
	fn := "test_fail_rename_" + tenant.String()[:8] + tenant.String()[24:]
	if _, err := mdb.ExecContext(context.Background(), `CREATE FUNCTION `+fn+`() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = '`+tenant.String()+`' AND NEW.change_type = 'renamed' THEN
				RAISE EXCEPTION 'injected failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	repaired := false
	repair = func() {
		if repaired {
			return
		}
		repaired = true
		_, _ = mdb.ExecContext(context.Background(), `DROP TRIGGER IF EXISTS `+fn+` ON asset_state_history`)
		_, _ = mdb.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS `+fn+`()`)
		_ = mdb.Close()
	}
	t.Cleanup(repair)
	if _, err := mdb.ExecContext(context.Background(), `CREATE TRIGGER `+fn+` BEFORE INSERT ON asset_state_history FOR EACH ROW EXECUTE FUNCTION `+fn+`()`); err != nil {
		t.Fatal(err)
	}
	return repair
}

// formerNames counts the history rows that say the asset was called old and is
// now called name.
func (f *identityFixture) formerNames(t *testing.T, id, old, name, source string) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM asset_state_history WHERE tenant_id = $1 AND asset_id = $2 AND change_type = 'renamed'
		AND field = 'name' AND old_value = $3 AND new_value = $4 AND source = $5`, f.tenant.String(), id, old, name, source)
}

func (f *identityFixture) idOf(t *testing.T, name string) string {
	t.Helper()
	var id string
	if err := f.db.QueryRowContext(context.Background(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = $2`, f.tenant.String(), name).Scan(&id); err != nil {
		t.Fatalf("asset %s: %v", name, err)
	}
	return id
}

func TestRenameHistory_Report(t *testing.T) {
	f := newIdentityFixture(t, "rename-report")
	report := func(name string) error {
		_, err := f.proc.ProcessBatch(context.Background(), f.tenant,
			&ctis.Report{Tool: &ctis.Tool{Name: "nessus"}, Assets: []ctis.Asset{host(name, ctis.Properties{},
				&ctis.AssetIdentifiers{MACAddresses: []string{"00:1a:2b:3c:4d:5e"}})}}, &ingest.Output{}, nil)
		return err
	}
	if err := report("old.example.com"); err != nil {
		t.Fatal(err)
	}
	id := f.idOf(t, "old.example.com")

	repair := failRenameHistory(t, f.tenant)
	if err := report("new.example.com"); err == nil {
		t.Error("the report was accepted without the history row")
	}
	if got := f.names(t); !slices.Equal(got, []string{"old.example.com"}) {
		t.Errorf("assets after the failed write: %v, want the former name", got)
	}

	repair()
	if err := report("new.example.com"); err != nil {
		t.Fatal(err)
	}
	if got := f.names(t); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("assets after the repeated report: %v", got)
	}
	if n := f.formerNames(t, id, "old.example.com", "new.example.com", "scan"); n != 1 {
		t.Errorf("history rows = %d, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM asset_state_history WHERE asset_id = $1 AND change_type = 'renamed' AND reason = 'matched by mac'`, id); n != 1 {
		t.Errorf("history rows with the reason = %d, want 1", n)
	}

	// The same report again is no rename.
	if err := report("new.example.com"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM asset_state_history WHERE asset_id = $1 AND change_type = 'renamed'`, id); n != 1 {
		t.Errorf("history rows after the same report = %d, want 1", n)
	}
}

func TestRenameHistory_ManualEdit(t *testing.T) {
	f := newIdentityFixture(t, "rename-manual")
	pdb := &postgres.DB{DB: f.db}
	svc := assetapp.NewAssetService(postgres.NewAssetRepository(pdb), logger.NewNop())
	svc.SetStateHistoryRepository(postgres.NewAssetStateHistoryRepository(pdb))
	f.ingest(t, "nessus", host("old.example.com", ctis.Properties{}, nil))
	id := f.idOf(t, "old.example.com")
	edit := func(name string, tags ...string) error {
		_, err := svc.UpdateAsset(context.Background(), id, f.tenant.String(), assetapp.UpdateAssetInput{Name: &name, TagsAdd: tags})
		return err
	}

	repair := failRenameHistory(t, f.tenant)
	for _, tags := range [][]string{nil, {"web"}} {
		if err := edit("new.example.com", tags...); err == nil {
			t.Errorf("tags %v: the edit was accepted without the history row", tags)
		}
		if got := f.names(t); !slices.Equal(got, []string{"old.example.com"}) {
			t.Errorf("tags %v: assets after the failed write: %v, want the former name", tags, got)
		}
	}

	repair()
	if err := edit("new.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := edit("newer.example.com", "web"); err != nil {
		t.Fatal(err)
	}
	if err := edit("newer.example.com", "db"); err != nil {
		t.Fatal(err)
	}
	if n := f.formerNames(t, id, "old.example.com", "new.example.com", "manual"); n != 1 {
		t.Errorf("history rows of the first name = %d, want 1", n)
	}
	if n := f.formerNames(t, id, "new.example.com", "newer.example.com", "manual"); n != 1 {
		t.Errorf("history rows of the second name = %d, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM asset_state_history WHERE asset_id = $1 AND change_type = 'renamed'`, id); n != 2 {
		t.Errorf("history rows = %d, want 2", n)
	}
	if n := f.count(t, `SELECT count(*) FROM assets WHERE id = $1 AND tags @> ARRAY['web','db']::text[]`, id); n != 1 {
		t.Error("the tags of the edits were not stored")
	}
}

// When another asset took the new name meanwhile, the report is stored there:
// that asset keeps the former name in its history.
func TestRenameHistory_NameTaken(t *testing.T) {
	f := newIdentityFixture(t, "rename-taken")
	repo := postgres.NewAssetRepository(&postgres.DB{DB: f.db})
	ctx := context.Background()
	f.ingest(t, "nessus", host("old.example.com", ctis.Properties{}, nil))
	oldID, err := shared.IDFromString(f.idOf(t, "old.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := repo.GetByID(ctx, f.tenant, oldID)
	if err != nil {
		t.Fatal(err)
	}
	f.ingest(t, "nessus", host("new.example.com", ctis.Properties{}, nil))
	holder := f.idOf(t, "new.example.com")

	if err := a.UpdateName("new.example.com"); err != nil {
		t.Fatal(err)
	}
	a.SetRenameCause(asset.ChangeSourceScan, "matched by mac")
	if _, _, _, err := repo.UpsertBatch(ctx, []*asset.Asset{a}); err != nil {
		t.Fatal(err)
	}
	if got := f.names(t); !slices.Equal(got, []string{"new.example.com", "old.example.com"}) {
		t.Fatalf("assets: %v", got)
	}
	if n := f.formerNames(t, holder, "old.example.com", "new.example.com", "scan"); n != 1 {
		t.Errorf("history rows of the asset that has the name = %d, want 1", n)
	}
}
