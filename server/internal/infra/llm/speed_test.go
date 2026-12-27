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

// Scenarios 1, 7 and 8 of docs/specs/ai-speed-adjusts-itself.md: a default a minute
// holds nobody's queue back at a server of one's own, and is still each
// organization's fair share of everything else.
func TestFactory_MinuteLimitOfTheQueue(t *testing.T) {
	queue := context.WithValue(Background(t.Context(), 0), placeKey{}, "platform")
	other := Background(t.Context(), 0)
	defaults := config.AITriageConfig{RateLimitRPM: 60, RateLimitTenantRPM: 20}
	set, tenantSet := defaults, defaults
	set.RateLimitSet, tenantSet.RateLimitTenantSet = true, true
	for name, c := range map[string]struct {
		cfg  config.AITriageConfig
		conn Connection
		want int // calls of the queue in one minute, of 100
	}{
		"own server":                 {defaults, Connection{Spec: localSpec()}, 100},
		"hosted":                     {defaults, Connection{Spec: Spec{Provider: "claude"}}, 20},
		"own server, a chosen share": {defaults, Connection{Spec: localSpec(), TenantPerMinute: 30}, 30},
		"own server, a chosen whole": {defaults, Connection{Spec: localSpec(), PerMinute: 40}, 40},
		"own server, environment":    {set, Connection{Spec: localSpec()}, 60},
		"own server, its share":      {tenantSet, Connection{Spec: localSpec()}, 20},
	} {
		f := NewFactory(c.cfg)
		calls := func(ctx context.Context, tenantID string) (n int) {
			p, err := f.tenantShare(f.rateLimited(&countingProvider{}, nil, "platform", c.conn.PerMinute, c.conn.Provider))(tenantID, c.conn)
			for range 100 {
				if err == nil {
					_, err = p.Complete(ctx, question)
				}
				if err != nil {
					return n
				}
				n++
			}
			return n
		}
		if got := calls(queue, "a"); got != c.want {
			t.Errorf("%s: %d calls of the queue, want %d", name, got, c.want)
		}
		if name != "own server" {
			continue
		}
		if got := calls(other, "a"); got != 20 {
			t.Errorf("%s: %d other calls of one organization, want its share", name, got)
		}
		if got := calls(other, "b"); got != 20 {
			t.Errorf("%s: %d calls of the next organization, want its share", name, got)
		}
	}
}

// What the factory builds finds its number only when nobody chose one.
func TestFactory_FindsPlaces(t *testing.T) {
	for chosen, want := range map[int]int{0: Found(DefaultOwnServerPlaces), 7: 7} {
		f := NewFactory(config.AITriageConfig{RateLimitRPM: 60, RateLimitTenantRPM: 20})
		f.SetPlaces(NewMemoryPlaces())
		f.SetPlatformSource(connSource{Connection{Spec: localSpec(), Parallel: chosen}})
		p, err := f.CreateProviderForTenant("a", tenant.AISettings{Mode: tenant.AIModePlatform})
		if err != nil {
			t.Fatal(err)
		}
		if got := p.(*placedProvider).places; got != want {
			t.Errorf("chosen %d: %d, want %d", chosen, got, want)
		}
	}
}
