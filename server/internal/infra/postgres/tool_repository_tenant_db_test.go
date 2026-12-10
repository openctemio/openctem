package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tool"
)

// uniqueToolName returns a tool name no other test run uses.
func uniqueToolName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()%1_000_000_000)
}

// The tool repository reads and writes a tool by id only inside the caller's
// tenant: GetVisibleToTenant answers a platform tool or the tenant's own custom
// tool, and UpdateTenantTool writes only the tenant's own custom tool. Another
// tenant's tool, and a platform tool for a write, answer not found and stay
// unchanged.
func TestToolRepository_TenantIsolation(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	repo := NewToolRepository(&DB{DB: db})

	tenantA := seedTestTenant(ctx, t, db)
	tenantB := seedTestTenant(ctx, t, db)

	customA, err := tool.NewTenantCustomTool(tenantA, shared.ID{}, uniqueToolName("tia"), "Tool of A", nil, tool.InstallBinary)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := tool.NewTool(uniqueToolName("tip"), "Platform tool", nil, tool.InstallBinary)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range []*tool.Tool{customA, platform} {
		if err := repo.Create(ctx, tl); err != nil {
			t.Fatalf("create %s: %v", tl.Name, err)
		}
		id := tl.ID.String()
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tools WHERE id = $1`, id) })
	}

	// Reads.
	if got, err := repo.GetVisibleToTenant(ctx, tenantA, customA.ID); err != nil || got.ID != customA.ID {
		t.Fatalf("owner reads its own tool: got %v, %v", got, err)
	}
	if _, err := repo.GetVisibleToTenant(ctx, tenantB, customA.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("another tenant reads the tool: err = %v, want not found", err)
	}
	for _, tid := range []shared.ID{tenantA, tenantB} {
		if got, err := repo.GetVisibleToTenant(ctx, tid, platform.ID); err != nil || got.ID != platform.ID {
			t.Errorf("tenant %s reads the platform tool: got %v, %v", tid, got, err)
		}
	}

	// Writes.
	customA.DisplayName = "renamed by B"
	if err := repo.UpdateTenantTool(ctx, tenantB, customA); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("another tenant updates the tool: err = %v, want not found", err)
	}
	platform.DisplayName = "renamed by A"
	if err := repo.UpdateTenantTool(ctx, tenantA, platform); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("a tenant updates the platform tool: err = %v, want not found", err)
	}
	for id, want := range map[string]string{customA.ID.String(): "Tool of A", platform.ID.String(): "Platform tool"} {
		var name string
		if err := db.QueryRowContext(ctx, `SELECT display_name FROM tools WHERE id = $1`, id).Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name != want {
			t.Errorf("tool %s display_name = %q after a refused update, want %q", id, name, want)
		}
	}

	customA.DisplayName = "renamed by A"
	if err := repo.UpdateTenantTool(ctx, tenantA, customA); err != nil {
		t.Fatalf("owner updates its own tool: %v", err)
	}
	got, err := repo.GetVisibleToTenant(ctx, tenantA, customA.ID)
	if err != nil || got.DisplayName != "renamed by A" {
		t.Errorf("owner's update not stored: got %v, %v", got, err)
	}
}
