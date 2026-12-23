package llm

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type connSource struct{ c Connection }

func (s connSource) PlatformConnection(context.Context) (Connection, bool) { return s.c, true }

// The speed a plan may count on: the number of the connection goes before the
// environment, and one organization never gets more than the whole.
func TestFactory_Speed(t *testing.T) {
	own := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderAnthropicCompatible}
	fast := own
	fast.PerMinute, fast.MaxParallel = 300, 8
	platform := tenant.AISettings{Mode: tenant.AIModePlatform}
	gateway := Spec{Provider: ProviderOpenAICompatible}
	for name, c := range map[string]struct {
		set       tenant.AISettings
		conn      Connection
		perMinute int
		places    int
	}{
		"own, nothing chosen":         {own, Connection{}, 60, PlacesFor(0, ProviderAnthropicCompatible)},
		"own, chosen":                 {fast, Connection{}, 300, 8},
		"platform, only the whole":    {platform, Connection{Spec: gateway, PerMinute: 30}, 30, PlacesFor(0, ProviderOpenAICompatible)},
		"platform, a share":           {platform, Connection{Spec: gateway, PerMinute: 120, TenantPerMinute: 20, Parallel: 6}, 20, 6},
		"platform, share above whole": {platform, Connection{Spec: gateway, PerMinute: 10, TenantPerMinute: 20}, 10, PlacesFor(0, ProviderOpenAICompatible)},
	} {
		f := NewFactory(config.AITriageConfig{RateLimitRPM: 60, RateLimitTenantRPM: 1000})
		f.SetPlatformSource(connSource{c.conn})
		perMinute, places := f.Speed(context.Background(), c.set)
		if perMinute != c.perMinute || places != c.places {
			t.Errorf("%s: %d a minute, %d at a time; want %d and %d", name, perMinute, places, c.perMinute, c.places)
		}
	}
}
