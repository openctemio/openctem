package integration

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func countAssets(t *testing.T, db *sql.DB, tenantID shared.ID) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM assets WHERE tenant_id = $1`, tenantID.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// storedAssetRow is an asset's row without what differs between any two rows.
func storedAssetRow(t *testing.T, db *sql.DB, tenantID shared.ID, name string) string {
	t.Helper()
	var row string
	if err := db.QueryRowContext(context.Background(), `
		SELECT (to_jsonb(a) - ARRAY['id','name','created_at','updated_at','first_seen','last_seen','discovered_at','search_vector'])::text
		FROM assets a WHERE tenant_id = $1 AND name = $2`, tenantID.String(), name).Scan(&row); err != nil {
		t.Fatalf("row of %s: %v", name, err)
	}
	return row
}

func TestAssetCSVImport_BatchedWrite(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	pg := &postgres.DB{DB: db}
	tenantA := seedLifecycleTenant(ctx, t, db)
	tenantB := seedLifecycleTenant(ctx, t, db)
	repo := postgres.NewAssetRepository(pg)
	imp, _ := wiredImporter(t, pg, repo)

	var b strings.Builder
	b.WriteString("name,type,description,tags\n")
	for i := range 1200 {
		fmt.Fprintf(&b, "h%05d.csv.example.com,subdomain,first,web;prod\n", i)
	}
	// The same name again, in a later batch: the first row's values are kept,
	// the later row adds its tag and reports the description that differs.
	b.WriteString("h00000.csv.example.com,subdomain,second,other\n")
	file := b.String()

	// Another organization holds one of the names; it is neither a duplicate
	// for tenant A nor changed by tenant A's import.
	if _, err := imp.ImportCSVAssets(ctx, tenantB.String(), strings.NewReader("name,type,description\nh00007.csv.example.com,subdomain,theirs\n")); err != nil {
		t.Fatal(err)
	}
	theirs := storedAssetRow(t, db, tenantB, "h00007.csv.example.com")

	res, err := imp.ImportCSVAssets(ctx, tenantA.String(), strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if res.RowsRead != 1201 || res.AssetsCreated != 1200 || res.AssetsUpdated != 1 || res.ConflictsTotal != 1 || len(res.Errors) != 0 || res.Unfinished {
		t.Fatalf("result = %+v", res)
	}
	if n := countAssets(t, db, tenantA); n != 1200 {
		t.Fatalf("stored = %d, want 1200", n)
	}
	if got := storedAssetRow(t, db, tenantB, "h00007.csv.example.com"); got != theirs || countAssets(t, db, tenantB) != 1 {
		t.Fatalf("the other organization's asset changed:\n%s\n%s", theirs, got)
	}

	// Sending it again creates and changes nothing.
	before := storedAssetRow(t, db, tenantA, "h00000.csv.example.com")
	again, err := imp.ImportCSVAssets(ctx, tenantA.String(), strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if again.AssetsCreated != 0 || again.AssetsSkipped != 1201 || len(again.Errors) != 0 {
		t.Fatalf("resend = %+v", again)
	}
	if got := storedAssetRow(t, db, tenantA, "h00000.csv.example.com"); got != before || countAssets(t, db, tenantA) != 1200 {
		t.Fatalf("resend changed a row:\n%s\n%s", before, got)
	}
	if !strings.Contains(before, `"first"`) {
		t.Fatalf("the first row of a repeated name is not the one kept: %s", before)
	}
}

// A batched row is stored like a row written one at a time.
func TestAssetCSVImport_BatchRowEqualsSingleWrite(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	pg := &postgres.DB{DB: db}
	tenantA := seedLifecycleTenant(ctx, t, db)
	repo := postgres.NewAssetRepository(pg)
	file := "name,type,sub_type,description,tags,properties\n" +
		`NAME,host,,a box,web;prod,"{""os"":""linux""}"` + "\n"

	batched := assetapp.NewAssetImportService(repo, logger.NewNop())
	if _, err := batched.ImportCSVAssets(ctx, tenantA.String(), strings.NewReader(strings.Replace(file, "NAME", "batched.example.com", 1))); err != nil {
		t.Fatal(err)
	}
	single := assetapp.NewAssetImportService(oneByOne{repo}, logger.NewNop())
	if _, err := single.ImportCSVAssets(ctx, tenantA.String(), strings.NewReader(strings.Replace(file, "NAME", "single.example.com", 1))); err != nil {
		t.Fatal(err)
	}
	got := storedAssetRow(t, db, tenantA, "batched.example.com")
	want := storedAssetRow(t, db, tenantA, "single.example.com")
	if got != want {
		t.Fatalf("batched row differs:\n batched %s\n single  %s", got, want)
	}
}

func TestAssetCSVImport_AssetLimit(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	pg := &postgres.DB{DB: db}
	tenantA := seedLifecycleTenant(ctx, t, db)
	lims := postgres.NewLimitsRepository(pg)
	if err := lims.SetLimit(ctx, limits.Limit{TenantID: tenantA, Key: limits.Assets, Value: 2,
		Origin: limits.OriginOperator, Reason: "test", SetAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewAssetRepository(pg)
	repo.SetLimits(entitlement.NewService(lims, nil, nil))
	imp := assetapp.NewAssetImportService(repo, logger.NewNop())

	file := "name,type\na.lim.example.com,subdomain\nb.lim.example.com,subdomain\nc.lim.example.com,subdomain\n"
	res, err := imp.ImportCSVAssets(ctx, tenantA.String(), strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if res.AssetsCreated != 2 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "c.lim.example.com") || countAssets(t, db, tenantA) != 2 {
		t.Fatalf("result = %+v, stored = %d", res, countAssets(t, db, tenantA))
	}
}

// oneByOne hides the batched write, so an import writes through Create.
type oneByOne struct{ assetdom.Repository }
