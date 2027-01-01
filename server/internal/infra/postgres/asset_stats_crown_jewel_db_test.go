package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A crown jewel counts as critical whatever its own rating, so the stats say
// how many crown jewels sit under each own rating. Another organization's
// crown jewels are never counted.
func TestAssetAggregateStats_CrownJewelsByOwnCriticality(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB execution check")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}

	repo := NewAssetRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db).String()
	other := seedTestTenant(ctx, t, db).String()
	now := time.Now().UTC()

	add := func(tenantID, name, criticality string, crown bool) {
		id := insertCTEMAsset(t, db, tenantID, name, "", false, "", "", now)
		mustExec(t, db, `UPDATE assets SET criticality = $1, is_crown_jewel = $2 WHERE tenant_id = $3 AND id = $4`,
			criticality, crown, tenantID, id)
	}
	add(tenant, "jewel-medium", "medium", true)
	add(tenant, "jewel-critical", "critical", true)
	add(tenant, "plain-medium", "medium", false)
	add(other, "other-jewel", "low", true)

	stats, err := repo.GetAggregateStats(ctx, shared.MustIDFromString(tenant), asset.AccessScope{}, nil, nil, nil, "", nil, "")
	if err != nil {
		t.Fatalf("GetAggregateStats: %v", err)
	}
	checkCount(t, "medium", stats.ByCriticality["medium"], 2)
	checkCount(t, "crown jewels rated medium", stats.CrownJewelsByCriticality["medium"], 1)
	checkCount(t, "crown jewels rated critical", stats.CrownJewelsByCriticality["critical"], 1)
	checkCount(t, "other organization's", stats.CrownJewelsByCriticality["low"], 0)
}
