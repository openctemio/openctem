package ingest

import (
	"context"
	"errors"
	"testing"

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

// A "fixed" row from a Tenable.sc license rotation repository never closes a
// finding: a purge may make Tenable.sc report a removed host's
// vulnerabilities as fixed.

type fakeRotationRepos struct {
	active bool
	repos  map[string]bool
	err    error
	asked  []shared.ID
	tenant shared.ID
}

func (f *fakeRotationRepos) RotationRepositories(_ context.Context, tenantID, commandID shared.ID) (bool, map[string]bool, error) {
	f.tenant = tenantID
	f.asked = append(f.asked, commandID)
	return f.active, f.repos, f.err
}

// rotationReport is the Tenable report with one mitigated row; repo is
// where the row says it came from: on the finding (newer connectors) or,
// with onAsset, only on its asset.
func rotationReport(repo string, onAsset bool) *ctis.Report {
	r := tenableReport(true)
	r.Assets = []ctis.Asset{{ID: "host-10.0.0.5", Type: ctis.AssetTypeIPAddress, Value: "10.0.0.5", Properties: ctis.Properties{}}}
	if repo == "" {
		return r
	}
	if onAsset {
		r.Assets[0].Properties[sourceRepositoryProperty] = repo
	} else {
		r.Findings[1].Properties[sourceRepositoryProperty] = repo
	}
	return r
}

func runRotation(t *testing.T, gate RotationRepositoryReader, scope *alterScope, report *ctis.Report, repo *sourceResolveRepo) *Output {
	t.Helper()
	tenantID := shared.NewID()
	p := NewFindingProcessor(repo, nil, nil, logger.NewNop())
	p.sourceResolveMode = SourceResolveEnforce
	p.closureSettings = fixedClosure{Mode: tenant.ClosingModeAuto}
	p.rotationRepos = gate
	out := &Output{}
	err := p.processBatch(context.Background(), newTestSensor(t, tenantID), tenantID, report,
		map[string]shared.ID{"host-10.0.0.5": shared.NewID()}, branch.BranchTypeRules{}, out, map[string]shared.ID{}, false, scope,
		vulnerability.SourceIdentity{})
	require.NoError(t, err)
	return out
}

func syncScope() (*alterScope, shared.ID) {
	id := shared.NewID()
	return newAlterScope(Binding{Kind: BindingCommand, CommandID: &id, Tool: "tenable_sc", CommandType: command.CommandTypeConnectorSync}), id
}

func TestRotationRows_NeverCloseFindings(t *testing.T) {
	cases := map[string]struct {
		gate   *fakeRotationRepos
		report *ctis.Report
	}{
		"row from the rotation repository":       {&fakeRotationRepos{active: true, repos: map[string]bool{"17": true}}, rotationReport("17", false)},
		"asset from the rotation repository":     {&fakeRotationRepos{active: true, repos: map[string]bool{"17": true}}, rotationReport("17", true)},
		"rotating, repositories not known yet":   {&fakeRotationRepos{active: true}, rotationReport("5", false)},
		"rotating, row names no repository":      {&fakeRotationRepos{active: true, repos: map[string]bool{"17": true}}, rotationReport("", false)},
		"rotation repositories cannot be read":   {&fakeRotationRepos{err: errors.New("db down")}, rotationReport("5", false)},
		"a recycled (older) rotation repository": {&fakeRotationRepos{active: true, repos: map[string]bool{"17": true, "18": true}}, rotationReport("18", false)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			scope, cmdID := syncScope()
			repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
			out := runRotation(t, c.gate, scope, c.report, repo)
			assert.Equal(t, 0, repo.calls, "nothing is resolved")
			assert.Equal(t, 0, out.FindingsSourceResolved)
			assert.Equal(t, 1, out.FindingsSourceRotationSkipped)
			assert.Equal(t, 1, out.FindingsSourceMitigated, "still counted, never stored as a sighting")
			require.Len(t, repo.created, 1, "the mitigated row creates nothing")
			require.Equal(t, []shared.ID{cmdID}, c.gate.asked)
		})
	}
}

func TestRotationRows_OtherRepositoriesStillResolve(t *testing.T) {
	for name, gate := range map[string]*fakeRotationRepos{
		"another repository of a rotating connector": {active: true, repos: map[string]bool{"17": true}},
		"a connector without rotation":               {active: false},
	} {
		t.Run(name, func(t *testing.T) {
			scope, _ := syncScope()
			repo := &sourceResolveRepo{match: []shared.ID{shared.NewID()}}
			out := runRotation(t, gate, scope, rotationReport("5", false), repo)
			assert.Equal(t, 1, out.FindingsSourceResolved)
			assert.Equal(t, 0, out.FindingsSourceRotationSkipped)
			require.Len(t, repo.items, 1)
			assert.Equal(t, "5", repo.items[0].Repository)
		})
	}
}

func TestSourceRepositoryLookup(t *testing.T) {
	r := rotationReport("", false)
	r.Assets[0].Properties[sourceRepositoryProperty] = "9"
	look := sourceRepositoryLookup(r)
	assert.Equal(t, "9", look(&r.Findings[1]), "from the asset")
	r.Findings[1].Properties[sourceRepositoryProperty] = float64(12)
	assert.Equal(t, "12", look(&r.Findings[1]), "the finding's own value wins")
	assert.Empty(t, look(&ctis.Finding{AssetRef: "unknown"}))
	assert.Empty(t, look(nil))
}
