package ingest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// sourceResolveRepo records source-asserted resolve calls.
type sourceResolveRepo struct {
	stubFindingRepository
	// The proposal methods a test does not override panic if called.
	vulnerability.ClosureProposalRepository
	calls   int
	dryRuns []bool
	tool    string
	items   []vulnerability.SourceMitigation
	tenant  shared.ID
	match   []shared.ID
	only    [][]shared.ID
	// proposals are the Ready to close proposals the closing mode recorded.
	proposals []vulnerability.ClosureProposalRecord
}

func (r *sourceResolveRepo) ResolveSourceMitigated(_ context.Context, tenantID shared.ID, tool string,
	items []vulnerability.SourceMitigation, dryRun bool, only []shared.ID) ([]shared.ID, error) {
	r.calls++
	r.tenant, r.tool, r.items = tenantID, tool, items
	r.dryRuns = append(r.dryRuns, dryRun)
	r.only = append(r.only, only)
	if dryRun || only == nil {
		return r.match, nil
	}
	var out []shared.ID
	for _, id := range r.match {
		if slices.Contains(only, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

func (r *sourceResolveRepo) RecordClosureProposals(_ context.Context, _ shared.ID, recs []vulnerability.ClosureProposalRecord) (int, error) {
	r.proposals = append(r.proposals, recs...)
	return len(recs), nil
}

func tenableReport(mitigated bool) *ctis.Report {
	open := ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "OpenSSH", Severity: ctis.SeverityHigh,
		RuleID: "187201", AssetRef: "host-10.0.0.5",
		Vulnerability: &ctis.VulnerabilityDetails{IDs: cveIDs("CVE-2024-6387")},
		Network:       &ctis.NetworkLocation{Host: "10.0.0.5", Port: 22, Transport: "tcp"},
		Properties:    ctis.Properties{"tenable_state": "open"}}
	findings := []ctis.Finding{open}
	if mitigated {
		m := open
		m.RuleID = "11111"
		m.Vulnerability = &ctis.VulnerabilityDetails{IDs: cveIDs("CVE-2023-0001")}
		m.Status = ctis.FindingStatusResolved
		m.Properties = ctis.Properties{"tenable_state": "mitigated", "tenable_last_mitigated": "2026-10-01T08:00:00Z"}
		findings = append(findings, m)
	}
	return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "tenable_sc"}, Findings: findings}
}

// runTenable runs the report for an organization whose closing mode is auto.
func runTenable(t *testing.T, mode SourceResolveMode, scope *alterScope, report *ctis.Report, repo *sourceResolveRepo) *Output {
	t.Helper()
	return runTenableClosing(t, mode, fixedClosure{Mode: tenant.ClosingModeAuto}, scope, report, repo)
}

func runTenableClosing(t *testing.T, mode SourceResolveMode, closing ClosureSettingsReader, scope *alterScope, report *ctis.Report, repo *sourceResolveRepo) *Output {
	t.Helper()
	tenantID := shared.NewID()
	p := NewFindingProcessor(repo, nil, nil, logger.NewNop())
	p.sourceResolveMode = mode
	p.closureSettings = closing
	out := &Output{}
	err := p.processBatch(context.Background(), newTestSensor(t, tenantID), tenantID, report,
		map[string]shared.ID{"host-10.0.0.5": shared.NewID()}, branch.BranchTypeRules{}, out, map[string]shared.ID{}, false, scope,
		vulnerability.SourceIdentity{})
	require.NoError(t, err)
	return out
}

// boundScope is the scope of a report bound to the tenant's Tenable sync.
func boundScope() *alterScope {
	return newAlterScope(Binding{Kind: BindingCommand, Tool: "tenable_sc", CommandType: command.CommandTypeConnectorSync})
}

// A report may resolve on its source's say-so only for a connector command
// of the same tool, and a connector scan only on the assets it may change
// (sensor → platform review, M12).
func TestSourceResolve_OnlyTheCommandsConnectorTool(t *testing.T) {
	for name, scope := range map[string]*alterScope{
		"a command naming no tool (validate)": newAlterScope(Binding{Kind: BindingCommand, CommandType: command.CommandTypeValidate}),
		"a scan command of the same tool":     newAlterScope(Binding{Kind: BindingCommand, Tool: "tenable_sc", CommandType: command.CommandTypeScan}),
		"a connector command of another tool": newAlterScope(Binding{Kind: BindingCommand, Tool: "other_connector", CommandType: command.CommandTypeConnectorSync}),
	} {
		t.Run(name, func(t *testing.T) {
			repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
			out := runTenable(t, SourceResolveEnforce, scope, tenableReport(true), repo)
			assert.Equal(t, 0, repo.calls)
			assert.Equal(t, 0, out.FindingsSourceResolved)
		})
	}

	// A connector scan resolves only on assets inside its scope: the asset
	// of this report was neither created by it nor covered by a target.
	repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
	scanScope := newAlterScope(Binding{Kind: BindingCommand, Tool: "tenable_sc", CommandType: command.CommandTypeConnectorScan,
		Targets: []string{"203.0.113.0/24"}})
	runTenable(t, SourceResolveEnforce, scanScope, tenableReport(true), repo)
	assert.Equal(t, 0, repo.calls, "an asset outside the connector scan's scope is not resolved")
}

func TestSourceResolve_MitigatedRowIsNotASighting(t *testing.T) {
	repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
	out := runTenable(t, SourceResolveEnforce, boundScope(), tenableReport(true), repo)
	require.Len(t, repo.created, 1, "only the open row is stored; the mitigated row creates nothing")
	assert.Equal(t, "187201", repo.created[0].RuleID())
	assert.Equal(t, 1, out.FindingsSourceMitigated)
	assert.Equal(t, 1, out.FindingsSourceResolved)
	require.Equal(t, 2, repo.calls, "the candidates are read, then the ones the closing mode lets close are resolved")
	assert.Equal(t, []bool{true, false}, repo.dryRuns)
	assert.Equal(t, repo.match, repo.only[1], "only the findings the closing mode lets close are resolved")
	assert.Equal(t, "tenable_sc", repo.tool)
	require.Len(t, repo.items, 1)
	assert.Equal(t, time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC), repo.items[0].MitigatedAt)
	assert.NotEmpty(t, repo.items[0].Fingerprint, "matched by the server identity, not the sensor fingerprint")
}

// A processor the server did not configure only counts; the server's own
// default (INGEST_SOURCE_RESOLVE unset) is enforce (internal/config).
func TestSourceResolve_UnconfiguredProcessorOnlyCounts(t *testing.T) {
	repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
	out := runTenable(t, "", boundScope(), tenableReport(true), repo)
	assert.Equal(t, []bool{true}, repo.dryRuns)
	assert.Equal(t, 0, out.FindingsSourceResolved)
	assert.Equal(t, 1, out.FindingsSourceWouldResolve)
}

// Under enforce the organization's closing mode decides: review proposes
// every finding in Ready to close and closes none, off keeps them open and
// proposes nothing, and an organization whose mode cannot be read (or that
// is not wired) is review.
func TestSourceResolve_EnforceFollowsTheClosingMode(t *testing.T) {
	for name, closing := range map[string]ClosureSettingsReader{
		"review":     fixedClosure{Mode: tenant.ClosingModeReview},
		"unreadable": failingClosure{},
		"not wired":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			id := shared.NewID()
			repo := &sourceResolveRepo{match: []shared.ID{id}}
			out := runTenableClosing(t, SourceResolveEnforce, closing, boundScope(), tenableReport(true), repo)
			assert.Equal(t, []bool{true}, repo.dryRuns, "nothing is resolved")
			assert.Equal(t, 0, out.FindingsSourceResolved)
			assert.Equal(t, 1, out.FindingsSourceProposed)
			require.Len(t, repo.proposals, 1)
			assert.Equal(t, id, repo.proposals[0].FindingID)
			assert.Equal(t, vulnerability.ClosureMethodSourceReported, repo.proposals[0].Method)
			assert.Equal(t, "tenable_sc", repo.proposals[0].Evidence["tool"])
		})
	}

	repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
	out := runTenableClosing(t, SourceResolveEnforce, fixedClosure{Mode: tenant.ClosingModeOff}, boundScope(), tenableReport(true), repo)
	assert.Equal(t, []bool{true}, repo.dryRuns, "off resolves nothing")
	assert.Equal(t, 0, out.FindingsSourceResolved)
	assert.Equal(t, 0, out.FindingsSourceProposed)
	assert.Empty(t, repo.proposals, "off proposes nothing")
}

func TestSourceResolve_OffAndUnboundResolveNothing(t *testing.T) {
	repo := &sourceResolveRepo{}
	out := runTenable(t, SourceResolveOff, boundScope(), tenableReport(true), repo)
	assert.Equal(t, 0, repo.calls)
	assert.Equal(t, 1, out.FindingsSourceMitigated)
	assert.Len(t, repo.created, 1, "a mitigated row is never a sighting, even when resolve is off")

	repo = &sourceResolveRepo{}
	runTenable(t, SourceResolveEnforce, newAlterScope(Binding{Kind: BindingUnsolicited}), tenableReport(true), repo)
	assert.Equal(t, 0, repo.calls, "an unsolicited report never resolves on a source's say-so")

	repo = &sourceResolveRepo{}
	runTenable(t, SourceResolveEnforce, fullScope(), tenableReport(true), repo)
	assert.Equal(t, 0, repo.calls, "only command-bound reports resolve")
}

func TestSourceResolve_OtherToolsAreUnaffected(t *testing.T) {
	report := tenableReport(true)
	report.Tool.Name = "nuclei"
	repo := &sourceResolveRepo{}
	out := runTenable(t, SourceResolveEnforce, boundScope(), report, repo)
	assert.Equal(t, 0, repo.calls)
	assert.Equal(t, 0, out.FindingsSourceMitigated)
	assert.Len(t, repo.created, 2, "another tool's resolved-status finding is ingested as before")
}

func TestSourceResolve_OnlyMitigatedRows(t *testing.T) {
	repo := &sourceResolveRepo{}
	out := runTenable(t, SourceResolveEnforce, boundScope(), tenableReport(false), repo)
	assert.Equal(t, 0, repo.calls)
	assert.Equal(t, 0, out.FindingsSourceMitigated)
	assert.Len(t, repo.created, 1)
}

func TestParseSourceResolveMode(t *testing.T) {
	assert.Equal(t, SourceResolveOff, ParseSourceResolveMode("OFF"))
	assert.Equal(t, SourceResolveEnforce, ParseSourceResolveMode(" enforce "))
	assert.Equal(t, SourceResolveDryRun, ParseSourceResolveMode("yes please"))
	assert.Equal(t, SourceResolveDryRun, ParseSourceResolveMode(""))
}

func TestMitigatedAt(t *testing.T) {
	now := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
	f := &ctis.Finding{Properties: ctis.Properties{"tenable_last_mitigated": "2027-01-01T00:00:00Z"}}
	assert.Equal(t, now, mitigatedAt(f, now), "never in the future")
	seen := now.Add(-time.Hour)
	assert.Equal(t, seen, mitigatedAt(&ctis.Finding{LastSeenAt: &seen}, now))
	assert.Equal(t, now, mitigatedAt(&ctis.Finding{}, now))
}

// The connector's CTIS 2.0 mitigated row: status resolved and
// source_lifecycle.last_fixed_at, no tenable_state property. A resolved row
// with neither is not a mitigation statement, and another tool's row with a
// fix time is not either.
func TestIsSourceMitigated_CTIS2(t *testing.T) {
	fixed := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	report := &ctis.Report{Tool: &ctis.Tool{Name: "tenable_sc"}}
	ctis2 := &ctis.Finding{Status: ctis.FindingStatusResolved, SourceLifecycle: &ctis.SourceLifecycle{LastFixedAt: &fixed}}
	assert.True(t, isSourceMitigated(report, ctis2))
	assert.False(t, isSourceMitigated(report, &ctis.Finding{Status: ctis.FindingStatusResolved}), "no fix time, no state")
	assert.False(t, isSourceMitigated(report, &ctis.Finding{SourceLifecycle: &ctis.SourceLifecycle{LastFixedAt: &fixed}}),
		"an open row with a past fix time is a reopened vulnerability")
	assert.False(t, isSourceMitigated(&ctis.Report{Tool: &ctis.Tool{Name: "nuclei"}}, ctis2))

	now := fixed.Add(24 * time.Hour)
	seen := fixed.Add(-time.Hour)
	ctis2.LastSeenAt = &seen
	ctis2.Properties = ctis.Properties{"tenable_last_mitigated": "2026-10-01T00:00:00Z"}
	assert.Equal(t, fixed, mitigatedAt(ctis2, now), "last_fixed_at wins over the legacy property and the last sighting")
}
