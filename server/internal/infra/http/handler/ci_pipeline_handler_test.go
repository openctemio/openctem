package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakePipelineService serves one pipeline of one tenant on one asset.
type fakePipelineService struct {
	CIPipelineService
	view   cirunapp.PipelineView
	health *cirun.ScanHealth
}

func (f *fakePipelineService) GetPipeline(_ context.Context, tenantID, id shared.ID) (*cirunapp.PipelineView, error) {
	if f.view.TenantID != tenantID || f.view.ID != id {
		return nil, cirun.ErrPipelineNotFound
	}
	v := f.view
	return &v, nil
}

func (f *fakePipelineService) PipelineBranches(context.Context, shared.ID, shared.ID) ([]cirun.PipelineBranch, error) {
	return nil, nil
}

func (f *fakePipelineService) PipelineGateTrend(context.Context, shared.ID, shared.ID, int) ([]cirun.GatePoint, error) {
	return nil, nil
}

type denyAllScope struct{}

func (denyAllScope) Resolve(context.Context, shared.ID) (*shared.DataScope, error) { return nil, nil }
func (denyAllScope) AssertAsset(context.Context, shared.ID, shared.ID) error {
	return errors.New("out of scope")
}

// A pipeline of another tenant, or on a repository outside the caller's
// data scope, is not found.
func TestCIPipelineGetIsolation(t *testing.T) {
	tenant := shared.NewID()
	p := cirun.Pipeline{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: shared.NewID(), Provider: cirun.ProviderGitHub,
		RepositoryName: "github.com/acme/api", WorkflowPath: ".github/workflows/scan.yml"}
	svc := &fakePipelineService{view: cirunapp.PipelineView{Pipeline: p, Assessment: p.Assess(time.Now(), cirun.StatusPolicy{})}}
	get := func(h *CIAdminHandler, tid shared.ID) int {
		r := tenantRequest(http.MethodGet, "/api/v1/ci/pipelines/"+p.ID.String(), "", tid)
		r.SetPathValue("id", p.ID.String())
		w := httptest.NewRecorder()
		h.GetPipeline(w, r)
		return w.Code
	}
	h := NewCIAdminHandler(&fakeCIService{}, nil, logger.NewNop())
	h.SetPipelineService(svc)
	if code := get(h, tenant); code != http.StatusOK {
		t.Fatalf("own pipeline: %d", code)
	}
	if code := get(h, shared.NewID()); code != http.StatusNotFound {
		t.Fatalf("another tenant: %d", code)
	}
	scoped := NewCIAdminHandler(&fakeCIService{}, denyAllScope{}, logger.NewNop())
	scoped.SetPipelineService(svc)
	if code := get(scoped, tenant); code != http.StatusNotFound {
		t.Fatalf("out of data scope: %d", code)
	}
}

func TestTruncateQuery(t *testing.T) {
	if got := truncateQuery("  repo  ", 255); got != "repo" {
		t.Fatalf("trim = %q", got)
	}
	if got := truncateQuery("abcdef", 3); got != "abc" {
		t.Fatalf("cap = %q", got)
	}
	// A cut inside a multi-byte rune drops the partial rune.
	if got := truncateQuery("aé", 2); got != "a" {
		t.Fatalf("rune-safe = %q", got)
	}
}

func (f *fakePipelineService) PipelineScanHealth(_ context.Context, tenantID, id shared.ID) (*cirun.ScanHealth, error) {
	if f.health == nil || f.view.TenantID != tenantID || f.view.ID != id {
		return nil, nil
	}
	h := *f.health
	return &h, nil
}

// The pipeline detail explains a degraded pipeline: which scanner failed and
// why (scan_health) and the release line an outdated runner is judged
// against (min_version, latest_version).
func TestCIPipelineDetailExplainsDegraded(t *testing.T) {
	tenant := shared.NewID()
	at := time.Now().Add(-time.Hour)
	two := 2
	p := cirun.Pipeline{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: shared.NewID(), Provider: cirun.ProviderGitLab,
		RepositoryName: "gitlab.example.com/acme/api", WorkflowPath: ".gitlab-ci.yml", LastRunAt: &at, LastScanFailures: &two,
		SensorVersion: "0.4.0"}
	runID := shared.NewID()
	svc := &fakePipelineService{
		view: cirunapp.PipelineView{Pipeline: p, Assessment: p.Assess(time.Now(), cirun.StatusPolicy{LatestVersion: "0.9.0", MinVersion: "0.5.0"})},
		health: &cirun.ScanHealth{RunID: runID, ScanFailures: 2, Problems: []cirun.CapabilityState{
			{Name: "sca", Tool: "trivy", State: "failed", Reason: "timeout"},
			{Name: "secrets", Tool: "gitleaks", State: "missing"},
		}},
	}
	h := NewCIAdminHandler(&fakeCIService{}, nil, logger.NewNop())
	h.SetPipelineService(svc)
	get := func(tid shared.ID) *httptest.ResponseRecorder {
		r := tenantRequest(http.MethodGet, "/api/v1/ci/pipelines/"+p.ID.String(), "", tid)
		r.SetPathValue("id", p.ID.String())
		w := httptest.NewRecorder()
		h.GetPipeline(w, r)
		return w
	}
	w := get(tenant)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	var out CIPipelineDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != "degraded" || len(out.HealthReasons) != 2 {
		t.Fatalf("status %s reasons %v", out.Status, out.HealthReasons)
	}
	if out.MinVersion != "0.5.0" || out.LatestVersion != "0.9.0" || out.SensorVersion != "0.4.0" {
		t.Fatalf("versions %q %q %q", out.SensorVersion, out.MinVersion, out.LatestVersion)
	}
	sh := out.ScanHealth
	if sh == nil || sh.RunID != runID.String() || sh.ScanFailures != 2 || len(sh.Problems) != 2 ||
		sh.Problems[0].Name != "sca" || sh.Problems[0].Reason != "timeout" || sh.Problems[1].State != "missing" {
		t.Fatalf("scan health %+v", sh)
	}

	// Another tenant never sees it (404, nothing of the scanners leaks).
	if w := get(shared.NewID()); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "trivy") {
		t.Fatalf("other tenant: %d %s", w.Code, w.Body.String())
	}
	// Out of the caller's data scope: 404 too.
	scoped := NewCIAdminHandler(&fakeCIService{}, denyAllScope{}, logger.NewNop())
	scoped.SetPipelineService(svc)
	r := tenantRequest(http.MethodGet, "/api/v1/ci/pipelines/"+p.ID.String(), "", tenant)
	r.SetPathValue("id", p.ID.String())
	sw := httptest.NewRecorder()
	scoped.GetPipeline(sw, r)
	if sw.Code != http.StatusNotFound || strings.Contains(sw.Body.String(), "trivy") {
		t.Fatalf("out of scope: %d %s", sw.Code, sw.Body.String())
	}
}
