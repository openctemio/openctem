package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ciReader makes the request come from somebody who holds exactly perms.
func ciReader(r *http.Request, perms ...permission.Permission) *http.Request {
	held := make([]string, len(perms))
	for i, p := range perms {
		held[i] = p.String()
	}
	return r.WithContext(context.WithValue(r.Context(), middleware.FetchedPermissionsKey, held))
}

// listCIService answers the list the way the repository does: nothing when
// the data scope holds no repository.
type listCIService struct {
	fakeCIService
	filter cirun.RunFilter
}

func (f *listCIService) ListRuns(_ context.Context, tenant shared.ID, flt cirun.RunFilter) ([]cirun.Run, int, error) {
	f.filter = flt
	if flt.DataScope != nil || tenant != f.run.TenantID {
		return nil, 0, nil
	}
	return []cirun.Run{*f.run}, 1, nil
}

// fullCIRun has every field set, with words that must not reach a narrow
// reader.
func fullCIRun(tenant shared.ID) *cirun.Run {
	trust, pipeline, failures, now := shared.NewID(), shared.NewID(), 1, time.Now().UTC()
	return &cirun.Run{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: shared.NewID(), Status: cirun.StatusEvaluated,
		TrustConfigID: &trust, PipelineID: &pipeline, Provider: cirun.Provider("github"), Repository: "github.com/acme/shop",
		Ref: "refs/heads/fix", Branch: "fix", CommitSHA: strings.Repeat("a", 40), CommitVerified: true, PullRequest: "7",
		DefaultBranch: "main", Event: "pull_request", Environment: "HIDDEN-environment", Actor: "HIDDEN-actor",
		ExternalRunID: "11", RunAttempt: "2", ExternalJobID: "12", Workflow: "acme/shop/.github/workflows/ci.yml@refs/heads/fix", PipelineURL: "https://ci.example.com/11",
		SensorVersion: "HIDDEN-version", TemplateRef: "HIDDEN-template", ScanFailures: &failures,
		DecorationState: "HIDDEN-state", DecorationDetail: "HIDDEN-detail", Verdict: cirun.VerdictFail, EvaluatedAt: &now,
		Tools: []cirun.ToolLabel{{Name: "Trivy", Version: "0.58.1"}, {Name: "semgrep", Version: "HIDDEN.example.com"},
			{Name: "grype", Version: "10.0.0.5"}, {Name: "trivy on HIDDEN.example.com", Version: "1"}},
		ReportsCount: 1, FindingsCount: 3, CreatedAt: now, CloseRefusal: "coverage_gap",
		VerdictDetail: json.RawMessage(`{"run_id":"r","verdict":"fail","would_fail":true,
			"reasons":[
				{"code":"severity","message":"FINDING high","finding_id":"FINDING-id","fingerprint":"FINDING-fp","title":"FINDING title","severity":"high","rule_id":"FINDING-rule","file":"FINDING.go","line":4,"url":"https://console.example.com/FINDING"},
				{"code":"severity","message":"FINDING lib","package":"FINDING-lib","package_version":"1","fixed_version":"2","severity":"high","count":2},
				{"code":"secret","message":"FINDING key","secret_type":"FINDING-kind","severity":"critical"},
				{"code":"scan_failure","message":"1 scanner failed"},
				{"code":"override","message":"HIDDEN break-glass words"},
				{"code":"not_shown","message":"2 more: https://console.example.com/FINDINGS","url":"https://console.example.com/FINDINGS"},
				{"code":"capability_failed","message":"the sca scan did not fully reach the platform (failed: /srv/HIDDEN/work)"},
				{"code":"severity","message":"severity high is at or above HIDDEN-limit","finding_id":"FINDING-2","severity":"high"},
				{"code":"not_placed_yet","message":"FINDING of a new kind"}],
			"summary":{"evaluated":3,"new":3,"pre_existing":0,"accepted":0,"blocking":3},
			"policy":{"source":"HIDDEN-source","mode":"HIDDEN-mode","fail_on_severity":"HIDDEN-severity","new_findings_only":true,"fail_on_kev":true},
			"scan_problems":[{"name":"sca","tool":"trivy","state":"failed","reason":"timeout"},{"name":"HIDDEN.example.com","tool":"HIDDEN","state":"HIDDEN-state","reason":"/srv/HIDDEN/work"}],
			"baseline":{"branch":"main","known":true},
			"override":{"id":"HIDDEN-o","reason":"HIDDEN-reason","created_by":"HIDDEN-admin","expires_at":"2026-10-20T00:00:00Z"},
			"repo_file":"HIDDEN-file","links":{"run":"https://console.example.com/run","findings":"https://console.example.com/FINDINGS"},
			"revision":{"number":2,"cause":"decision","at":"2026-10-20T00:00:00Z","decided":{"HIDDEN-decided":1}},
			"decided_by":"HIDDEN-check"}`)}
}

func getCIRun(t *testing.T, h *CIAdminHandler, tenant shared.ID, run *cirun.Run, perms ...permission.Permission) (int, string) {
	t.Helper()
	r := ciReader(tenantRequest(http.MethodGet, "/", "", tenant), perms...)
	r.SetPathValue("id", run.ID.String())
	w := httptest.NewRecorder()
	h.GetRun(w, r)
	return w.Code, w.Body.String()
}

func jsonKeys(t *testing.T, body string) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// The keys are compared one by one: a field added to the run answer fails
// here until somebody decides who may see it.
func TestCIRunNarrow_OnlyAllowedFields(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	svc := &listCIService{fakeCIService: fakeCIService{run: run}}
	h := NewCIAdminHandler(svc, nil, logger.NewNop())

	list := []string{"branch", "close_refusal", "commit_sha", "commit_verified", "created_at", "default_branch", "evaluated_at", "event",
		"external_job_id", "external_run_id", "findings_count", "fork", "id", "is_default_branch", "override", "pipeline_url",
		"provider", "pull_request", "ref", "reports_count", "repository", "repository_asset_id", "run_attempt", "scan_failures",
		"status", "tools", "verdict", "workflow", "would_fail"}
	detail := append(slices.Clone(list), "verdict_detail")
	slices.Sort(detail)

	code, body := getCIRun(t, h, tenant, run, permission.CIRunsRead, permission.FindingsRead)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, body)
	}
	if got := jsonKeys(t, body); !slices.Equal(got, detail) {
		t.Errorf("detail keys\n got %v\nwant %v", got, detail)
	}
	if strings.Contains(body, "HIDDEN") {
		t.Errorf("the answer tells what the narrow permission leaves out: %s", body)
	}
	if !strings.Contains(body, "FINDING title") || !strings.Contains(body, "/FINDINGS") {
		t.Errorf("with findings:read the reasons keep their findings: %s", body)
	}

	w := httptest.NewRecorder()
	h.ListRuns(w, ciReader(tenantRequest(http.MethodGet, "/", "", tenant), permission.CIRunsRead))
	var page struct {
		Data []json.RawMessage `json:"data"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Data) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if got := jsonKeys(t, string(page.Data[0])); !slices.Equal(got, list) {
		t.Errorf("list keys\n got %v\nwant %v", got, list)
	}
	if strings.Contains(w.Body.String(), "HIDDEN") {
		t.Errorf("list tells too much: %s", w.Body.String())
	}

	// The wide permission is unchanged.
	if _, body := getCIRun(t, h, tenant, run, permission.CIRead); !strings.Contains(body, "HIDDEN-actor") || !strings.Contains(body, "HIDDEN-reason") {
		t.Errorf("wide reader lost fields: %s", body)
	}
}

func TestCIRunNarrow_FindingsNeedTheirPermission(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	h := NewCIAdminHandler(&fakeCIService{run: run}, nil, logger.NewNop())
	code, body := getCIRun(t, h, tenant, run, permission.CIRunsRead)
	if code != http.StatusOK || strings.Contains(body, "FINDING") || strings.Contains(body, "HIDDEN") {
		t.Fatalf("without findings:read: %d %s", code, body)
	}
	var got CIRunResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	v := got.VerdictDetail
	if got.Verdict != cirun.VerdictFail || got.FindingsCount != 3 || v == nil || v.Summary.Blocking != 3 || len(v.Reasons) != 9 {
		t.Fatalf("the verdict and the counts stay: %s", body)
	}
	if v.Reasons[1].Severity != "high" || v.Reasons[1].Count != 2 || v.Reasons[3].Message != "1 scanner failed" || v.Reasons[5].Message != "2 more" {
		t.Errorf("reasons = %+v", v.Reasons)
	}
}

// T2, T3 and T6: another organization and a repository outside the data scope
// answer the same 404; a list without a repository in scope is empty.
func TestCIRunNarrow_ScopeAndEmptyList(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	svc := &listCIService{fakeCIService: fakeCIService{run: run}}
	scoped := NewCIAdminHandler(svc, denyScope{}, logger.NewNop())
	code, hidden := getCIRun(t, scoped, tenant, run, permission.CIRunsRead)
	if code != http.StatusNotFound {
		t.Fatalf("outside the data scope: %d %s", code, hidden)
	}
	code, other := getCIRun(t, NewCIAdminHandler(svc, nil, logger.NewNop()), shared.NewID(), run, permission.CIRunsRead)
	if code != http.StatusNotFound || other != hidden {
		t.Fatalf("another organization: %d %s, want the same answer as a hidden run: %s", code, other, hidden)
	}
	for _, q := range []string{"/", "/?repository_asset_id=" + run.RepositoryAssetID.String()} {
		w := httptest.NewRecorder()
		scoped.ListRuns(w, ciReader(tenantRequest(http.MethodGet, q, "", tenant), permission.CIRunsRead))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"data":[]`) || svc.filter.DataScope == nil {
			t.Errorf("%s with nothing in scope: %d %s", q, w.Code, w.Body.String())
		}
	}
}

// Every text the job sends is matched with a fixed list; the rest is left out.
func TestCIRunNarrow_JobTextIsReduced(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	h := NewCIAdminHandler(&fakeCIService{run: run}, nil, logger.NewNop())
	_, body := getCIRun(t, h, tenant, run, permission.CIRunsRead, permission.FindingsRead)
	var got CIRunResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if want := []CIToolLabel{{Name: "trivy", Version: "0.58.1"}, {Name: "semgrep"}, {Name: "grype"}}; !slices.Equal(got.Tools, want) {
		t.Errorf("tools = %+v, want %+v", got.Tools, want)
	}
	if want := []cirun.CapabilityState{{Name: "sca", Tool: "trivy", State: "failed", Reason: "timeout"}, {Name: "unknown", State: "failed"}}; !slices.Equal(got.VerdictDetail.ScanProblems, want) {
		t.Errorf("scan problems = %+v, want %+v", got.VerdictDetail.ScanProblems, want)
	}
	if r := got.VerdictDetail.Reasons; r[6].Message != "a scan did not fully reach the platform: the run cannot be judged" || r[7].Message != "severity high" {
		t.Errorf("reasons = %+v", r)
	}
	for wf, want := range map[string]string{
		"acme/shop/.github/workflows/ci.yml@refs/heads/fix":         ".github/workflows/ci.yml@refs/heads/fix",
		"github.com/acme/shop//.gitlab-ci.yml@refs/heads/main":      ".gitlab-ci.yml@refs/heads/main",
		"acme/shop-secret/.github/workflows/ci.yml@refs/heads/main": "",
		"github.com/acme/ci-templates//scan.yml@refs/heads/main":    "",
	} {
		if got := ownWorkflow("github.com/acme/shop", wf); got != want {
			t.Errorf("workflow %q = %q, want %q", wf, got, want)
		}
	}
}

// A person who is not shown pipelines cannot filter by one.
func TestCIRunNarrow_NoPipelineFilter(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	h := NewCIAdminHandler(&listCIService{fakeCIService: fakeCIService{run: run}}, nil, logger.NewNop())
	q := "/?pipeline_id=" + run.PipelineID.String()
	for perm, want := range map[permission.Permission]int{permission.CIRunsRead: http.StatusBadRequest, permission.CIRead: http.StatusOK} {
		w := httptest.NewRecorder()
		h.ListRuns(w, ciReader(tenantRequest(http.MethodGet, q, "", tenant), perm))
		if w.Code != want {
			t.Errorf("%s: %d %s, want %d", perm, w.Code, w.Body.String(), want)
		}
	}
}

// namingCIService names the exception behind each reason that says one is short
// of approval, as the service does.
type namingCIService struct{ listCIService }

func (*namingCIService) NameShortExceptions(_ context.Context, _ *cirun.Run, v *cirunapp.Verdict) {
	for i := range v.Reasons {
		if v.Reasons[i].ExceptionShort {
			v.Reasons[i].Exception = "EXCEPTION name"
		}
	}
}

// The name of the exception that lacks an approval goes to a reader of
// exceptions, on a reason that says so to this reader.
func TestCIRunNarrow_ExceptionName(t *testing.T) {
	tenant := shared.NewID()
	run := fullCIRun(tenant)
	run.VerdictDetail = json.RawMessage(`{"run_id":"r","verdict":"fail","reasons":[
		{"code":"severity","message":"FINDING high","finding_id":"FINDING-id","fingerprint":"FINDING-fp","severity":"high","exception_short":true}]}`)
	h := NewCIAdminHandler(&namingCIService{listCIService{fakeCIService: fakeCIService{run: run}}}, nil, logger.NewNop())
	for name, c := range map[string]struct {
		perms []permission.Permission
		named bool
	}{
		"wide, exceptions":             {[]permission.Permission{permission.CIRead, permission.SuppressionsRead}, true},
		"wide":                         {[]permission.Permission{permission.CIRead}, false},
		"runs, findings, exceptions":   {[]permission.Permission{permission.CIRunsRead, permission.FindingsRead, permission.SuppressionsRead}, true},
		"runs, findings":               {[]permission.Permission{permission.CIRunsRead, permission.FindingsRead}, false},
		"runs, exceptions, no finding": {[]permission.Permission{permission.CIRunsRead, permission.SuppressionsRead}, false},
	} {
		code, body := getCIRun(t, h, tenant, run, c.perms...)
		if code != http.StatusOK || strings.Contains(body, "EXCEPTION name") != c.named {
			t.Errorf("%s: %d, want the name shown: %v: %s", name, code, c.named, body)
		}
	}
}
