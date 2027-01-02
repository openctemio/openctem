package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestControlLowering_ListsOwnControlledFindings_DB(t *testing.T) {
	db := controlLoweringDB(t)
	mine := seedControlled(t, db, 0.5, "pass", "vulnerability")
	theirs := seedControlled(t, db, 0.5, "pass", "vulnerability")
	repo := NewFindingRepository(&DB{DB: db})

	got, err := repo.ListOpenIDsOnControlledAssets(context.Background(), mine)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("ids = %v, want the one finding of the organization", got)
	}
	var owner string
	if err := db.QueryRowContext(context.Background(),
		`SELECT tenant_id FROM findings WHERE id = $1`, got[0].String()).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != mine.String() || owner == theirs.String() {
		t.Fatalf("finding of organization %s listed for %s", owner, mine)
	}

	none, err := repo.ListOpenIDsOnControlledAssets(context.Background(), shared.NewID())
	if err != nil || len(none) != 0 {
		t.Fatalf("an unknown organization got %v, %v", none, err)
	}
}
