package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func seedSecretPlace(t *testing.T, db *sql.DB, tenant, asset shared.ID, path string, line int, source, status string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, file_path, start_line, end_line)
		 VALUES ($1, $2, $3, $4, 'tool', 'm', 'high', $8, $5, $6, $7, $7)`,
		shared.NewID().String(), tenant.String(), asset.String(), source, status, path, line, "place-"+shared.NewID().String()); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
}

// Another organization's secret in a file of the same name neither counts nor
// is revealed.
func TestCode_NeighbourOfAnotherOrganization_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	mine, other := seedBatchTenant(t, db), seedBatchTenant(t, db)
	asset, theirs := seedRefAsset(ctx, t, db, mine), seedRefAsset(ctx, t, db, other)
	seedSecretPlace(t, db, mine, asset, "app/sync.py", 7, "secret", "new")
	seedSecretPlace(t, db, other, theirs, "app/sync.py", 9, "secret", "new")
	seedSecretPlace(t, db, mine, asset, "app/sync.py", 11, "sast", "new")
	repo := NewFindingRepository(pdb)

	got, err := repo.SecretPlaces(ctx, mine, []codeview.File{{AssetID: asset, Path: "app/sync.py"}, {AssetID: theirs, Path: "app/sync.py"}})
	if err != nil {
		t.Fatal(err)
	}
	want := codeview.Place{AssetID: asset, Path: "app/sync.py", Start: 7, End: 7}
	if len(got) != 1 || got[0].FindingID.IsZero() {
		t.Fatalf("places = %+v, want one with its finding", got)
	}
	want.FindingID = got[0].FindingID
	if got[0] != want {
		t.Fatalf("places = %+v, want only %+v", got, want)
	}
}

// A closed secret may still be a working one: it hides like an open one.
func TestCode_ClosedSecretStillHides(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	tenant := seedBatchTenant(t, db)
	asset := seedRefAsset(ctx, t, db, tenant)
	var files []codeview.File
	for i, status := range []string{"resolved", "false_positive", "accepted"} {
		path := fmt.Sprintf("app/%d.py", i)
		seedSecretPlace(t, db, tenant, asset, path, 3, "secret", status)
		files = append(files, codeview.File{AssetID: asset, Path: path})
	}
	got, err := NewFindingRepository(pdb).SecretPlaces(ctx, tenant, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("places = %+v, want the three closed secrets", got)
	}
}

// A path can be longer than an index entry may be.
func TestCode_LongPathIsStoredAndRead_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	tenant := seedBatchTenant(t, db)
	asset := seedRefAsset(ctx, t, db, tenant)
	random := make([]byte, 8*1024) // does not compress
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	long := "app/" + hex.EncodeToString(random) + ".py"
	seedSecretPlace(t, db, tenant, asset, long, 7, "secret", "new")
	got, err := NewFindingRepository(pdb).SecretPlaces(ctx, tenant, []codeview.File{{AssetID: asset, Path: long}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != long {
		t.Fatalf("got %d places", len(got))
	}
}

// Two tools write one path in different forms; both sides are compared in one.
func TestCode_PathWrittenAnotherWayStillHides_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	tenant := seedBatchTenant(t, db)
	repo := NewFindingRepository(pdb)
	const line = `client.login("svc_report", "Winter-Rain-26")`
	for stored, asked := range map[string]string{
		`src\app.py`:         "src/app.py",
		"file:///src/app.py": "src/app.py",
		"src/my%20app.py":    "src/my app.py",
		"src//app.py":        "./src/app.py",
	} {
		asset := seedRefAsset(ctx, t, db, tenant)
		seedSecretPlace(t, db, tenant, asset, stored, 7, "secret", "new")
		h, err := codeview.LoadFiles(ctx, repo, tenant, []codeview.File{{AssetID: asset, Path: asked}})
		if err != nil {
			t.Fatal(err)
		}
		code := codeview.ForSubject(codeview.Subject{AssetID: asset, FilePath: asked}, h).Text(asked, 7, line)
		if code == "" || strings.Contains(code, "Winter-Rain-26") {
			t.Errorf("stored %q, asked %q: %q", stored, asked, code)
		}
	}
}
