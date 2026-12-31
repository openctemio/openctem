package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A count stopped by its time limit is ErrExclusionMatchTimeout, not a bare
// database error. Requires DATABASE_URL.
func TestExclusionMatches_TimeoutIsNamed(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	items := make([]scopeapp.BulkExclusionItem, 20000)
	for i := range items {
		items[i] = scopeapp.BulkExclusionItem{ExclusionType: "domain", Pattern: fmt.Sprintf("*.n%d.example.com", i)}
	}
	repo := NewScopeCoverageRepository(&DB{DB: db})
	repo.matchTimeout = time.Millisecond
	_, err := repo.ExclusionMatches(ctx, tenant, nil, items)
	if !errors.Is(err, scopeapp.ErrExclusionMatchTimeout) || !errors.Is(err, shared.ErrQueryTimeout) {
		t.Fatalf("err = %v", err)
	}
}
