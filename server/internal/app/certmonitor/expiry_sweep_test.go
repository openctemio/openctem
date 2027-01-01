package certmonitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeResolver struct{ fps []string }

func (r *fakeResolver) ResolveAuto(_ context.Context, _ shared.ID, _ string, fps []string, _ string) (int, error) {
	r.fps = append(r.fps, fps...)
	return len(fps), nil
}

// A sweep that sees a host's renewed certificate closes the host's stored
// expiry exposures, by the identity the earlier sweep gave them.
func TestMonitorTenant_RenewedCertificateClosesExpiry(t *testing.T) {
	tenant := shared.NewID()
	at := func(d time.Duration) string { return time.Now().UTC().Add(d).Format("2006-01-02T15:04:05") }
	payload := func(notAfter string) string {
		return fmt.Sprintf(`[{"common_name":"www.example.com","name_value":"www.example.com","not_after":"%s"}]`, notAfter)
	}
	run := func(body string) (*fakeExposureRepo, *fakeResolver) {
		srv := newCRTServer(t, body)
		defer srv.Close()
		repo, resolver := newFakeExposureRepo(), &fakeResolver{}
		svc := newTestService(&fakeAssetRepo{assets: []*assetdom.Asset{mustDomainAsset(t, tenant, "example.com")}}, repo, srv.URL)
		svc.setHTTPClient(srv.Client())
		svc.SetExpiryResolver(resolver)
		if _, err := svc.MonitorTenant(context.Background(), tenant); err != nil {
			t.Fatalf("MonitorTenant: %v", err)
		}
		return repo, resolver
	}

	before, quiet := run(payload(at(10 * 24 * time.Hour)))
	if len(quiet.fps) != 0 {
		t.Errorf("resolved %d exposures while the certificate is still expiring", len(quiet.fps))
	}
	_, renewed := run(payload(at(90 * 24 * time.Hour)))
	var found bool
	for _, ev := range before.byKey {
		if ev.EventType() != exposuredom.EventTypeCertificateExpiring {
			continue
		}
		found = true
		if !slices.Contains(renewed.fps, ev.Fingerprint()) {
			t.Errorf("the expiring exposure %q was not resolved after renewal", ev.Title())
		}
		if got := expiredTitle(ev.Title()); got != "TLS certificate expired: www.example.com" {
			t.Errorf("expired title %q", got)
		}
	}
	if !found {
		t.Fatal("the first sweep raised no expiring exposure")
	}
}

type fakeExpiryStore struct {
	tenants []shared.ID
	ids     []shared.ID
	listed  []shared.ID
}

func (s *fakeExpiryStore) ExpiringCertificateTenants(context.Context) ([]shared.ID, error) {
	return s.tenants, nil
}

func (s *fakeExpiryStore) ExpiringCertificates(_ context.Context, tenantID, after shared.ID, _ int) ([]shared.ID, error) {
	s.listed = append(s.listed, tenantID)
	if after.IsZero() {
		return s.ids, nil
	}
	return nil, nil
}

func (s *fakeExpiryStore) ServedCertificateNotAfters(context.Context, shared.ID, shared.ID) ([]string, error) {
	return nil, nil
}

func (s *fakeExpiryStore) LoggedCertificateNotAfters(context.Context, shared.ID, string) ([]string, error) {
	return []string{time.Now().UTC().Add(90 * 24 * time.Hour).Format("2006-01-02T15:04:05")}, nil
}

type fakeExpiryEvents struct {
	exposuredom.Repository
	byID map[shared.ID]*exposuredom.ExposureEvent
}

func (r fakeExpiryEvents) GetByTenantAndID(_ context.Context, _, id shared.ID) (*exposuredom.ExposureEvent, error) {
	if ev := r.byID[id]; ev != nil {
		return ev, nil
	}
	return nil, errors.New("unreadable exposure")
}

// One exposure that cannot be judged does not keep the later ones from being
// judged, and the failure is still reported.
func TestExpirySweep_AFailedExposureDoesNotStopTheRest(t *testing.T) {
	tenant, bad, good := shared.NewID(), shared.NewID(), shared.NewID()
	ev, err := exposuredom.NewExposureEvent(tenant, exposuredom.EventTypeCertificateExpiring, exposuredom.SeverityMedium,
		"TLS certificate expiring soon: www.example.com", Source,
		map[string]any{"domain": "www.example.com", "not_after": "2020-01-01T00:00:00"})
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeExpiryStore{tenants: []shared.ID{tenant}, ids: []shared.ID{bad, good}}
	resolver := &fakeResolver{}
	sweep := NewExpirySweep(store, fakeExpiryEvents{byID: map[shared.ID]*exposuredom.ExposureEvent{good: ev}}, nil, nil, resolver)

	n, err := sweep.Sweep(context.Background())
	if err == nil {
		t.Error("the failed exposure was not reported")
	}
	if n != 1 || !slices.Contains(resolver.fps, ev.Fingerprint()) {
		t.Errorf("the exposure after the failed one was not judged: resolved %d", n)
	}
}

type offForTenant struct{ tenant shared.ID }

func (o offForTenant) TenantDisabledModules(_ context.Context, id string) map[string]bool {
	return map[string]bool{moduledom.ModuleAttackSurface: id == o.tenant.String()}
}

func TestExpirySweep_SkipsTenantWithAttackSurfaceOff(t *testing.T) {
	on, off := shared.NewID(), shared.NewID()
	store := &fakeExpiryStore{tenants: []shared.ID{off, on}}
	sweep := NewExpirySweep(store, fakeExpiryEvents{}, nil, nil, &fakeResolver{})
	sweep.SetModuleGuard(offForTenant{tenant: off})
	if _, err := sweep.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(store.listed, []shared.ID{on}) {
		t.Errorf("read exposures of %v, want only the organization with the module on", store.listed)
	}
}
