package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type setRecorder struct{ obs []asset.SetObservation }

func (r *setRecorder) ReconcileSets(_ context.Context, _ shared.ID, obs []asset.SetObservation) ([]asset.SetChange, error) {
	r.obs = append(r.obs, obs...)
	return nil, nil
}

// An HTTP probe's technology list is the whole set only when it read the
// asset's page: a 2xx answer that is not a block or challenge page. Any
// other answer adds what it saw and removes nothing.
func TestTechnologyCoverage(t *testing.T) {
	page := func(status int, title, server string) *ctis.AssetTechnical {
		return &ctis.AssetTechnical{HTTP: &ctis.HTTPTechnical{StatusCode: status, Title: title, WebServer: server}}
	}
	full, sightings := asset.CoverageFull, asset.CoverageSightings
	tests := []struct {
		name string
		tech *ctis.AssetTechnical
		want asset.CoverageMode
	}{
		{"200", page(200, "Home", "nginx"), full},
		{"204", page(204, "", ""), full},
		{"301", page(301, "", "nginx"), sightings},
		{"401", page(401, "", "nginx"), sightings},
		{"403", page(403, "", "nginx"), sightings},
		{"404", page(404, "Not Found", "nginx"), sightings},
		{"429", page(429, "", ""), sightings},
		{"503", page(503, "", ""), sightings},
		{"no status", page(0, "", "nginx"), sightings},
		{"no HTTP answer", nil, sightings},
		{"200 block page", page(200, "Pardon Our Interruption", ""), sightings},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sets := &setRecorder{}
			s := &Service{logger: logger.NewNop(), sets: sets}
			report := &ctis.Report{Tool: &ctis.Tool{Name: "httpx"}, Assets: []ctis.Asset{{
				ID: "a", Type: ctis.AssetTypeWebOrigin, Value: "https://www.example.com",
				Technologies: []ctis.Technology{{Name: "nginx"}}, Technical: tc.tech,
			}}}
			s.recordSets(context.Background(), shared.NewID(), &alterScope{all: true},
				attributeSource{kind: asset.SourceKindScan, name: "httpx"}, time.Now(), report, Binding{},
				map[string]shared.ID{"a": shared.NewID()})
			if len(sets.obs) != 1 || sets.obs[0].Attribute != asset.SetAttrTechnologies {
				t.Fatalf("observations = %+v, want one technology set", sets.obs)
			}
			if got := sets.obs[0].Coverage.Mode; got != tc.want {
				t.Fatalf("coverage = %q, want %q", got, tc.want)
			}
		})
	}
}
