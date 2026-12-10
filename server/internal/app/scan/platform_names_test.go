package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The platform's own names (its container network answers "postgres",
// "redis", "api"; its search domain completes "x") must not tell a tenant
// anything: such a target, typed bare, as a URL or as host:port, gets the
// same answer as a name that does not exist, the resolver is never asked,
// and no refusal carries an address, not even for a public name whose
// record points at a private address.
func TestResolveDispatchTargets_PlatformNamesAreNoOracle(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	zones := &gateZones{zones: []*scanzone.Zone{mustZone(t, tenant, "office", []string{"192.0.2.0/24"}, shared.NewID())}}
	calls := 0
	inner := mapResolver{calls: &calls, addrs: map[string][]string{
		"postgres.": {"172.30.90.3"}, "redis.": {"172.30.90.2"}, "api.": {"172.30.90.4"}, "x.": {"192.168.1.124"},
		"rebind.example.com.": {"172.30.90.3", "fd00::3"},
	}}
	svc := &Service{
		scopeExclusions: &stubExclusions{}, attributionGate: &stubGate{}, zones: zones, logger: logger.NewNop(),
		zoneResolver: scanzone.PlatformResolver(inner, nil),
	}
	platform := []string{"https://postgres", "https://redis:6379", "http://api:8080", "https://x", "postgres", "redis:6379"}
	got, err := svc.ResolveDispatchTargets(ctx, DispatchTargetsInput{TenantID: tenant,
		Targets: append(append([]string{}, platform...), "rebind.example.com", "gone.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Allowed) != 0 {
		t.Fatalf("allowed %v", got.Allowed)
	}
	codes := refusalCodes(got)
	for _, target := range platform {
		if codes[target] == "" || codes[target] == scopedom.RefusalZoneNone {
			t.Errorf("%q refused as %q: must not look like a name that resolves", target, codes[target])
		}
	}
	if codes["rebind.example.com"] != scopedom.RefusalZoneNone || codes["gone.example.com"] != scopedom.RefusalUnresolved {
		t.Fatalf("codes %v", codes)
	}
	body, _ := json.Marshal(got.Refused)
	for _, addr := range []string{"172.30.90.", "192.168.1.124", "fd00::3", `"resolved"`} {
		if strings.Contains(string(body), addr) {
			t.Errorf("a refusal carries %s: %s", addr, body)
		}
	}
	// Only the two dotted public names were looked up.
	if calls != 2 {
		t.Errorf("resolver asked %d times, want 2", calls)
	}
}

// The shared-sensor check treats a name only a network resolves as
// internal, whether or not it exists, without asking the resolver: such a
// job never reaches a shared sensor, and the answer is the same for every
// such name.
func TestNamesResolvingInternal_PlatformNamesAreInternalWithoutLookup(t *testing.T) {
	calls := 0
	svc := &Service{zoneResolver: scanzone.PlatformResolver(mapResolver{calls: &calls, addrs: map[string][]string{}}, nil)}
	got, err := svc.namesResolvingInternal(context.Background(), []string{"https://postgres", "nosuchname", "db.internal", "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "db.internal,nosuchname,postgres" {
		t.Fatalf("internal %v", got)
	}
	if calls != 1 {
		t.Fatalf("resolver asked %d times, want 1 (www.example.com only)", calls)
	}
}
