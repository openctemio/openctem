package ingest

import (
	"testing"

	"github.com/openctemio/ctis/v2"
)

func TestShowsWholeFiles(t *testing.T) {
	sensor, ci, file := reportOrigin{sensorScan: true}, reportOrigin{ciRun: true}, reportOrigin{}
	for _, c := range []struct {
		name     string
		coverage ctis.CoverageType
		from     reportOrigin
		want     bool
	}{
		{"sensor, full", ctis.CoverageFull, sensor, true},
		{"sensor, partial", ctis.CoveragePartial, sensor, true},
		{"sensor, a change", ctis.CoverageIncremental, sensor, false},
		{"sensor, one part", ctis.CoverageFull, reportOrigin{part: true}, false},
		{"CI, full", ctis.CoverageFull, ci, true},
		{"CI, partial", ctis.CoveragePartial, ci, false},
		{"CI, a change", ctis.CoverageIncremental, ci, false},
		{"CI, not stated", "", ci, false},
		{"other, full", ctis.CoverageFull, file, true},
		{"other, partial", ctis.CoveragePartial, file, false},
		{"other, not stated", "", file, true},
		{"unknown value", "some", file, false},
	} {
		if got := showsWholeFiles(&ctis.Report{Metadata: ctis.ReportMetadata{CoverageType: c.coverage}}, c.from); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	for name, md := range map[string]ctis.ReportMetadata{
		"one document of several": {CoverageType: ctis.CoverageFull, Segment: &ctis.Segment{Count: 2}},
		"target not finished": {CoverageType: ctis.CoverageFull,
			Targets: []ctis.TargetOutcome{{Target: "repo", State: ctis.TargetUnfinished}}},
	} {
		if showsWholeFiles(&ctis.Report{Metadata: md}, sensor) {
			t.Errorf("%s: counted as whole", name)
		}
	}
}
