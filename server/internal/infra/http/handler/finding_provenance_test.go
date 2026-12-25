package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeProvenance struct {
	runCalls int
	tenant   shared.ID
	scope    *shared.DataScope
}

func (f *fakeProvenance) ListFindingBranches(_ context.Context, tenantID, _ shared.ID, _ int) ([]vulnerability.BranchSighting, error) {
	f.tenant = tenantID
	now := time.Now().UTC()
	return []vulnerability.BranchSighting{
		{Name: "main", IsDefault: true, Status: "open", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now, FirstCommit: "67da69d", LastCommit: "0dacaf6"},
		{Name: "feat/bump-requests", Status: "open", FirstSeenAt: now, LastSeenAt: now, FirstCommit: "a481d52", LastCommit: "a481d52"},
	}, nil
}

func (f *fakeProvenance) ListFindingRuns(_ context.Context, _ shared.ID, _ string, scope *shared.DataScope, _ int) ([]vulnerability.RunSighting, *vulnerability.RunSighting, error) {
	f.runCalls++
	f.scope = scope
	r := vulnerability.RunSighting{ID: "r1", Provider: "gitlab", ExternalRunID: "2101", PipelineURL: "javascript:alert(1)", Branch: "main", CommitSHA: "67da69d", PullRequest: "12"}
	ok := r
	ok.PipelineURL = "https://gitlab.com/acme/app/-/pipelines/2101"
	return []vulnerability.RunSighting{r, ok}, &ok, nil
}

func provenanceDetail(t *testing.T, h *VulnerabilityHandler, tenant, id string, perms []string) FindingResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/findings/"+id, nil)
	req.SetPathValue("id", id)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenant)
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	rr := httptest.NewRecorder()
	h.GetFinding(rr, req.WithContext(ctx))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var resp FindingResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// Branches are finding data; CI runs are CI data and need scans:ci:read or
// scans:ci:runs:read.
// A run's URL is kept only when it is http(s).
func TestGetFinding_ProvenanceBranchesAndRunsByPermission(t *testing.T) {
	tenant := shared.NewID()
	f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
	if err != nil {
		t.Fatal(err)
	}
	f.SetFingerprint("fp-1")
	svc := findingapp.NewVulnerabilityService(&detailVulnRepo{}, &detailFindingRepo{f: f}, logger.NewNop())
	h := NewVulnerabilityHandler(svc, nil, logger.NewNop())
	prov := &fakeProvenance{}
	h.SetProvenanceLister(prov, denyScope{})

	resp := provenanceDetail(t, h, tenant.String(), f.ID().String(), []string{permission.FindingsRead.String()})
	if resp.Provenance == nil || len(resp.Provenance.Branches) != 2 || resp.Provenance.Branches[0].LastCommit != "0dacaf6" {
		t.Fatalf("branches = %+v", resp.Provenance)
	}
	if len(resp.Provenance.Runs) != 0 || resp.Provenance.FirstRun != nil || prov.runCalls != 0 {
		t.Fatalf("runs must not be read without scans:ci:read: %+v calls=%d", resp.Provenance, prov.runCalls)
	}
	if prov.tenant != tenant {
		t.Fatal("branches must be read for the caller's tenant")
	}

	resp = provenanceDetail(t, h, tenant.String(), f.ID().String(), []string{permission.FindingsRead.String(), permission.CIRead.String()})
	p := resp.Provenance
	if len(p.Runs) != 2 || p.FirstRun == nil || p.FirstRun.PullRequest != "12" {
		t.Fatalf("runs = %+v", p)
	}
	if prov.scope != nil {
		t.Error("scans:ci:read lists every run that reported the finding")
	}
	if p.Runs[0].PipelineURL != "" || p.Runs[1].PipelineURL != "https://gitlab.com/acme/app/-/pipelines/2101" {
		t.Errorf("pipeline URLs must be http(s) only: %q, %q", p.Runs[0].PipelineURL, p.Runs[1].PipelineURL)
	}

	resp = provenanceDetail(t, h, tenant.String(), f.ID().String(), []string{permission.FindingsRead.String(), permission.CIRunsRead.String()})
	if resp.Provenance == nil || len(resp.Provenance.Runs) != 2 {
		t.Fatalf("the narrow permission lists the finding's runs: %+v", resp.Provenance)
	}
	if prov.scope == nil {
		t.Error("the narrow permission lists only the runs in the data scope")
	}

	// Without a data scope to check against, the narrow permission gets no
	// run; an unlimited reader (a nil scope from the enforcer) gets them all.
	narrow := []string{permission.FindingsRead.String(), permission.CIRunsRead.String()}
	calls := prov.runCalls
	h.SetProvenanceLister(prov, nil)
	resp = provenanceDetail(t, h, tenant.String(), f.ID().String(), narrow)
	if len(resp.Provenance.Runs) != 0 || resp.Provenance.FirstRun != nil || prov.runCalls != calls {
		t.Errorf("runs without a data scope to check: %+v", resp.Provenance)
	}
	h.SetProvenanceLister(prov, allowScope{})
	resp = provenanceDetail(t, h, tenant.String(), f.ID().String(), narrow)
	if len(resp.Provenance.Runs) != 2 || prov.scope != nil {
		t.Errorf("a reader with the whole organization: %+v scope %v", resp.Provenance, prov.scope)
	}
}

// fixedStaleAfter is an organization's branch state setting.
type fixedStaleAfter int

func (f fixedStaleAfter) BranchStaleAfterDays(context.Context, shared.ID) int { return int(f) }

// staleProvenance has main fixed, a protected release branch open and seen
// today, and one open but last seen 40 days ago.
type staleProvenance struct{ fakeProvenance }

func (f *staleProvenance) ListFindingBranches(_ context.Context, _, _ shared.ID, _ int) ([]vulnerability.BranchSighting, error) {
	now := time.Now().UTC()
	fixedAt := now.Add(-48 * time.Hour)
	return []vulnerability.BranchSighting{
		{Name: "main", IsDefault: true, Status: "auto_fixed", FirstSeenAt: now.Add(-90 * 24 * time.Hour), LastSeenAt: fixedAt, ResolvedAt: &fixedAt},
		{Name: "release/1.x", IsProtected: true, Status: "open", FirstSeenAt: now.Add(-90 * 24 * time.Hour), LastSeenAt: now},
		{Name: "release/0.9", IsProtected: true, Status: "open", FirstSeenAt: now.Add(-90 * 24 * time.Hour), LastSeenAt: now.Add(-40 * 24 * time.Hour)},
	}, nil
}

// Each branch reads open, fixed or not scanned since, by the organization's
// setting (the default is 30 days).
func TestGetFinding_ProvenanceBranchStates(t *testing.T) {
	tenant := shared.NewID()
	f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
	if err != nil {
		t.Fatal(err)
	}
	svc := findingapp.NewVulnerabilityService(&detailVulnRepo{}, &detailFindingRepo{f: f}, logger.NewNop())
	h := NewVulnerabilityHandler(svc, nil, logger.NewNop())
	h.SetProvenanceLister(&staleProvenance{}, nil)

	p := provenanceDetail(t, h, tenant.String(), f.ID().String(), []string{permission.FindingsRead.String()}).Provenance
	if p == nil || p.StaleAfterDays != 30 || len(p.Branches) != 3 {
		t.Fatalf("provenance = %+v", p)
	}
	want := []string{"fixed", "open", "not_scanned"}
	for i, b := range p.Branches {
		if b.State != want[i] {
			t.Errorf("%s state = %s, want %s", b.Name, b.State, want[i])
		}
	}
	if !p.Branches[1].IsProtected || p.Branches[0].ResolvedAt == nil {
		t.Errorf("protection and fix date must be listed: %+v", p.Branches)
	}

	h.SetBranchStaleAfterReader(fixedStaleAfter(60))
	p = provenanceDetail(t, h, tenant.String(), f.ID().String(), []string{permission.FindingsRead.String()}).Provenance
	if p.StaleAfterDays != 60 || p.Branches[2].State != "open" {
		t.Fatalf("with 60 days: %+v", p)
	}
}
