package ingest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestIsReportedFixed(t *testing.T) {
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	lifecycle := func(s ctis.SourceState, t *time.Time) *ctis.SourceLifecycle {
		return &ctis.SourceLifecycle{State: s, LastFixedAt: t}
	}
	for name, tc := range map[string]struct {
		f    ctis.Finding
		want bool
	}{
		"fixed":           {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle(ctis.SourceStateFixed, &at)}, true},
		"no time":         {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle(ctis.SourceStateFixed, nil)}, false},
		"empty time":      {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle(ctis.SourceStateFixed, &time.Time{})}, false},
		"no source state": {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle("", &at)}, false},
		"reopened":        {ctis.Finding{Status: ctis.FindingStatusOpen, SourceLifecycle: lifecycle(ctis.SourceStateReopened, &at)}, false},
		"open":            {ctis.Finding{Status: ctis.FindingStatusOpen, SourceLifecycle: lifecycle(ctis.SourceStateFixed, &at)}, false},
		"no lifecycle":    {ctis.Finding{Status: ctis.FindingStatusResolved}, false},
		"compliance pass": {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle(ctis.SourceStateFixed, &at),
			Type: ctis.FindingTypeCompliance, Kind: "pass"}, false},
		"compliance failure": {ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: lifecycle(ctis.SourceStateFixed, &at),
			Type: ctis.FindingTypeCompliance, Kind: "fail"}, true},
	} {
		assert.Equal(t, tc.want, isReportedFixed(&tc.f), name)
	}
}

// An informational match its source calls fixed is no exposure and no fact.
func TestReportedFixed_InfoMatch(t *testing.T) {
	at := time.Now().UTC()
	f := ctis.Finding{AssetRef: "a", Severity: ctis.SeverityInfo, Status: ctis.FindingStatusResolved, RuleID: "tech-detect",
		SourceLifecycle: &ctis.SourceLifecycle{State: ctis.SourceStateFixed, LastFixedAt: &at}}
	report := &ctis.Report{Tool: &ctis.Tool{Name: "nuclei"}, Findings: []ctis.Finding{f}}
	sp := splitInfoMatches(report, map[string]shared.ID{"a": shared.NewID()}, &Output{}, nil, nil, nil)
	assert.Empty(t, sp.leaves, "it stays a finding of the report")
	assert.Empty(t, sp.matches)
	assert.Zero(t, sp.facts)
	assert.False(t, factInfoMatch(&f))
}
