package certmonitor

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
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
