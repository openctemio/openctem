package aitriage

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type aiTriageOff struct{}

func (aiTriageOff) TenantDisabledModules(context.Context, string) map[string]bool {
	return map[string]bool{"ai_triage": true}
}

func (aiTriageOff) TenantModuleStateSnapshot(context.Context, string) (map[string]string, time.Time, bool) {
	return map[string]string{"ai_triage": "off"}, time.Time{}, true
}

// With the ai_triage module off, auto-triage never starts: it answers no
// before reading the organization settings (a nil repository here).
func TestShouldAutoTriage_ModuleOff(t *testing.T) {
	s := &AITriageService{platformCfg: config.AITriageConfig{AnthropicAPIKey: "test-only"}}
	s.SetModuleGuard(aiTriageOff{})
	ok, err := s.ShouldAutoTriage(context.Background(), shared.NewID(), "critical")
	if err != nil || ok {
		t.Fatalf("ShouldAutoTriage = %v, %v; want false, nil", ok, err)
	}
}
