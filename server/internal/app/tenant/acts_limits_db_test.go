package tenant_test

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func (f *settingsFixture) dayLimit(t *testing.T) any {
	t.Helper()
	limits, _ := f.section(t, "mcp")["acts_limits"].(map[string]any)
	return limits["day"]
}

func TestSavingMCPPageKeepsTheLimits(t *testing.T) {
	f, ctx := newSettingsFixture(t), context.Background()
	if _, err := f.svc.UpdateAIActs(ctx, f.tenantID, "normal", nil, map[string]int{"day": 7}, noAudit()); err != nil {
		t.Fatal(err)
	}
	// Neither leaving the limits out nor sending others changes them here.
	for _, limits := range []map[string]int{nil, {"day": 0}} {
		if _, err := f.svc.UpdateMCPSettings(ctx, f.tenantID, tenantdom.MCPSettings{ActsLimits: limits}, noAudit()); err != nil {
			t.Fatal(err)
		}
		if got := f.dayLimit(t); got != float64(7) {
			t.Errorf("the page of the connections changed the limit to %v", got)
		}
	}
}

func TestOldClientKeepsTheLimits(t *testing.T) {
	f, ctx := newSettingsFixture(t), context.Background()
	save := func(limits map[string]int) error {
		_, err := f.svc.UpdateAIActs(ctx, f.tenantID, "ask_all", nil, limits, noAudit())
		return err
	}
	if err := save(map[string]int{"day": 7}); err != nil {
		t.Fatal(err)
	}
	if err := save(nil); err != nil || f.dayLimit(t) != float64(7) {
		t.Errorf("without limits: %v, stored %v", err, f.dayLimit(t))
	}
	if err := save(map[string]int{"day": -1}); !errors.Is(err, shared.ErrValidation) || f.dayLimit(t) != float64(7) {
		t.Errorf("a bad limit: %v, stored %v", err, f.dayLimit(t))
	}
	if err := save(map[string]int{}); err != nil || f.dayLimit(t) != nil {
		t.Errorf("every default: %v, stored %v", err, f.dayLimit(t))
	}
}
