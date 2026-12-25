package ingest

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// defaultResolvedRepo is a finding repository whose only behavior is the
// default-branch lookup (the rest of the interface is never called here).
type defaultResolvedRepo struct {
	stubFindingRepository
	resolved map[string]bool
	err      error
}

func (r *defaultResolvedRepo) DefaultBranchResolvedFingerprints(_ context.Context, _ shared.ID, fps []string) (map[string]bool, error) {
	if r.err != nil {
		return nil, r.err
	}
	out := map[string]bool{}
	for _, fp := range fps {
		if r.resolved[fp] {
			out[fp] = true
		}
	}
	return out, nil
}

func branchReportProcessor(t *testing.T, repo *defaultResolvedRepo, def *branch.Branch) *FindingProcessor {
	t.Helper()
	return &FindingProcessor{repo: repo, branchRepo: &defaultBranchStubRepo{defaultBranch: def}, logger: logger.NewNop()}
}

func TestBranchRunDoesNotReopenDefaultBranchResolved(t *testing.T) {
	ctx := context.Background()
	assetID := shared.NewID()
	mainBranch, err := branch.NewBranch(assetID, "main", branch.TypeMain)
	require.NoError(t, err)
	prBranch := shared.NewID()
	mainID := mainBranch.ID()
	report := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "feature/x"}}}
	findings := []branchSighting{{fingerprint: "resolved-on-main", assetID: assetID, branchID: &prBranch}, {fingerprint: "branch-only", assetID: assetID, branchID: &prBranch}}
	repo := &defaultResolvedRepo{resolved: map[string]bool{"resolved-on-main": true}}
	p := branchReportProcessor(t, repo, mainBranch)

	// PR/feature run: the default-branch finding is withheld, the branch-only one is not.
	out := &Output{}
	off := p.offDefaultBranchFingerprints(ctx, report, findings)
	kept := p.withoutDefaultBranchResolved(ctx, shared.NewID(), []string{"resolved-on-main", "branch-only"}, off, nil, out)
	assert.Equal(t, []string{"branch-only"}, kept)
	assert.Equal(t, 1, out.ReopensWithheld)

	// Default-branch run: nothing is withheld, so the reopen proceeds.
	mainReport := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}}}
	mainFindings := []branchSighting{{fingerprint: "resolved-on-main", assetID: assetID, branchID: &mainID}}
	out = &Output{}
	off = p.offDefaultBranchFingerprints(ctx, mainReport, mainFindings)
	assert.Empty(t, off)
	kept = p.withoutDefaultBranchResolved(ctx, shared.NewID(), []string{"resolved-on-main"}, off, nil, out)
	assert.Equal(t, []string{"resolved-on-main"}, kept)
	assert.Zero(t, out.ReopensWithheld)
}

func TestBranchRunWithholdsWhenLookupFails(t *testing.T) {
	assetID := shared.NewID()
	mainBranch, err := branch.NewBranch(assetID, "main", branch.TypeMain)
	require.NoError(t, err)
	pr := shared.NewID()
	repo := &defaultResolvedRepo{err: errors.New("db down")}
	p := branchReportProcessor(t, repo, mainBranch)
	report := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "pr-1"}}}
	off := p.offDefaultBranchFingerprints(context.Background(), report, []branchSighting{{fingerprint: "fp", assetID: assetID, branchID: &pr}})
	out := &Output{}
	assert.Empty(t, p.withoutDefaultBranchResolved(context.Background(), shared.NewID(), []string{"fp"}, off, nil, out))
}

func TestRunWithoutBranchInfoIsNotABranchSighting(t *testing.T) {
	p := branchReportProcessor(t, &defaultResolvedRepo{}, nil)
	report := &ctis.Report{}
	assert.Empty(t, p.offDefaultBranchFingerprints(context.Background(), report, []branchSighting{{fingerprint: "fp", assetID: shared.NewID()}}))
}

// Only "not found" falls back to the report's claim; a failing lookup treats
// the branch as off-default even when the report claims it is the default.
func TestOffDefaultBranchFingerprints_LookupErrorIsOffDefault(t *testing.T) {
	ctx := context.Background()
	assetID := shared.NewID()
	br := shared.NewID()
	claimsDefault := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "x", IsDefaultBranch: true}}}
	sightings := []branchSighting{{fingerprint: "fp", assetID: assetID, branchID: &br}}
	newP := func(err error) *FindingProcessor {
		return &FindingProcessor{repo: &defaultResolvedRepo{}, branchRepo: &defaultBranchStubRepo{getErr: err}, logger: logger.NewNop()}
	}

	assert.True(t, newP(errors.New("db down")).offDefaultBranchFingerprints(ctx, claimsDefault, sightings)["fp"], "db error must be off-default")
	assert.Empty(t, newP(shared.ErrNotFound).offDefaultBranchFingerprints(ctx, claimsDefault, sightings), "not found falls back to the claim")
}

// protectedReopenRepo adds the branch protection and scan-fixed lookups.
type protectedReopenRepo struct {
	defaultResolvedRepo
	protected map[shared.ID]bool
	scanFixed map[string]bool
	fixedErr  error
}

func (r *protectedReopenRepo) BranchCountsAsExposure(_ context.Context, _, branchID shared.ID) (bool, error) {
	return r.protected[branchID], nil
}

func (r *protectedReopenRepo) CountingBranchFixedFingerprints(_ context.Context, _ shared.ID, fps []string) (map[string]bool, error) {
	if r.fixedErr != nil {
		return nil, r.fixedErr
	}
	out := map[string]bool{}
	for _, fp := range fps {
		if r.scanFixed[fp] {
			out[fp] = true
		}
	}
	return out, nil
}

// A sighting on a protected branch reopens what a scan closed as fixed on
// the default branch; a person's closure and every feature-branch sighting
// stay withheld.
func TestProtectedBranchSightingReopensScanFixed(t *testing.T) {
	ctx := context.Background()
	assetID := shared.NewID()
	mainBranch, err := branch.NewBranch(assetID, "main", branch.TypeMain)
	require.NoError(t, err)
	release, feature := shared.NewID(), shared.NewID()
	repo := &protectedReopenRepo{
		defaultResolvedRepo: defaultResolvedRepo{resolved: map[string]bool{"scan-fixed": true, "person-fixed": true}},
		protected:           map[shared.ID]bool{release: true},
		scanFixed:           map[string]bool{"scan-fixed": true},
	}
	p := &FindingProcessor{repo: repo, branchRepo: &defaultBranchStubRepo{defaultBranch: mainBranch}, logger: logger.NewNop()}
	report := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "release/1.x"}}}

	sightings := []branchSighting{
		{fingerprint: "scan-fixed", assetID: assetID, branchID: &release},
		{fingerprint: "person-fixed", assetID: assetID, branchID: &release},
	}
	off := p.offDefaultBranchFingerprints(ctx, report, sightings)
	out := &Output{}
	kept := p.withoutDefaultBranchResolved(ctx, shared.NewID(), []string{"scan-fixed", "person-fixed"}, off,
		p.protectedOffDefault(ctx, shared.NewID(), sightings, off), out)
	assert.Equal(t, []string{"scan-fixed"}, kept)
	assert.Equal(t, 1, out.ReopensWithheld)

	// The same finding sighted on a feature branch stays withheld.
	featSightings := []branchSighting{{fingerprint: "scan-fixed", assetID: assetID, branchID: &feature}}
	off = p.offDefaultBranchFingerprints(ctx, report, featSightings)
	out = &Output{}
	assert.Empty(t, p.withoutDefaultBranchResolved(ctx, shared.NewID(), []string{"scan-fixed"}, off,
		p.protectedOffDefault(ctx, shared.NewID(), featSightings, off), out))
	assert.Equal(t, 1, out.ReopensWithheld)

	// A failing scan-fixed lookup withholds the protected sighting too.
	repo.fixedErr = errors.New("db down")
	off = p.offDefaultBranchFingerprints(ctx, report, sightings[:1])
	out = &Output{}
	assert.Empty(t, p.withoutDefaultBranchResolved(ctx, shared.NewID(), []string{"scan-fixed"}, off,
		p.protectedOffDefault(ctx, shared.NewID(), sightings[:1], off), out))
}

// While the default branch is not known, a branch may be it: a finding seen
// again there is open. A request, a fork or a tag never is the default, also
// when the report claims so.
func TestOffDefaultBranchFingerprints_DefaultNotKnown(t *testing.T) {
	br := shared.NewID()
	sightings := []branchSighting{{fingerprint: "fp", assetID: shared.NewID(), branchID: &br}}
	for _, tc := range []struct {
		info     ctis.BranchInfo
		withheld bool
	}{
		{ctis.BranchInfo{Name: "uat"}, false},
		{ctis.BranchInfo{Name: "main", IsDefaultBranch: true}, false},
		{ctis.BranchInfo{Name: "uat", PullRequestNumber: 7}, true},
		{ctis.BranchInfo{Name: "pull/7"}, true},
		{ctis.BranchInfo{Name: "merge-requests/7", IsDefaultBranch: true}, true},
		{ctis.BranchInfo{Name: "merge-requests/source/uat"}, true},
		{ctis.BranchInfo{Name: "fork/someone/main"}, true},
		{ctis.BranchInfo{Name: "tag:v1.0.0"}, true},
	} {
		p := &FindingProcessor{repo: &defaultResolvedRepo{}, branchRepo: &defaultBranchStubRepo{getErr: shared.ErrNotFound}, logger: logger.NewNop()}
		report := &ctis.Report{Metadata: ctis.ReportMetadata{Branch: &tc.info}}
		off := p.offDefaultBranchFingerprints(context.Background(), report, sightings)
		assert.Equal(t, tc.withheld, off["fp"], "%+v", tc.info)
	}
}
