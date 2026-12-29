package handler

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fixedFigures answers with the figures it holds.
type fixedFigures struct {
	mcpFigureReader
	process module.ProcessMetrics
	quality module.DataQualityScorecard
}

func (f fixedFigures) GetProcessMetrics(context.Context, shared.ID, int) (*module.ProcessMetrics, error) {
	return &f.process, nil
}

func (f fixedFigures) GetDataQualityScorecard(context.Context, shared.ID) (*module.DataQualityScorecard, error) {
	return &f.quality, nil
}

// A figure taken over nothing is null under the page's own name, and a
// measured 0 stays 0.
func TestMCPFigures_NotMeasuredIsNull(t *testing.T) {
	n := func(v float64) *float64 { return &v }
	quality := []string{"asset_ownership_pct", "finding_evidence_pct", "median_last_seen_days", "deduplication_rate", "median_last_seen_age_hours", "stale_asset_pct"}
	process := []string{"approval_avg_hours", "retest_avg_hours", "stale_assets_pct", "avg_time_to_assign_hours"}
	zeros := module.DataQualityScorecard{AssetOwnershipPct: n(0), FindingEvidencePct: n(0), MedianLastSeenDays: n(0), DeduplicationRate: n(0),
		MedianLastSeenAgeHours: n(0), StaleAssetPct: n(0), TotalAssets: 3, TotalFindings: 2}
	for _, tc := range []struct {
		name    string
		section string
		reader  fixedFigures
		keys    []string
		want    any
	}{
		{"quality, nothing there", figuresDataQuality, fixedFigures{}, quality, nil},
		{"quality, measured zeros", figuresDataQuality, fixedFigures{quality: zeros}, quality, 0.0},
		{"quality, a rate without a finding", figuresDataQuality, fixedFigures{quality: module.DataQualityScorecard{DeduplicationRate: n(0), TotalAssets: 3}},
			[]string{"deduplication_rate"}, 0.0},
		{"process, nothing there", figuresProcess, fixedFigures{}, process, nil},
		{"process, measured zeros", figuresProcess, fixedFigures{process: module.ProcessMetrics{ApprovalAvgHours: n(0), ApprovalCount: 1,
			RetestAvgHours: n(0), RetestCount: 1, StaleAssetsPct: n(0), AvgTimeToAssignHours: n(0)}}, process, 0.0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &MCPHandler{reads: MCPReads{Figures: tc.reader}}
			v, err := h.figuresOf(context.Background(), shared.NewID(), tc.section, 30, true)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			for _, k := range tc.keys {
				if x, there := got[k]; !there || x != tc.want {
					t.Errorf("%s = %v (there %v), want %v", k, x, there, tc.want)
				}
			}
		})
	}
}
