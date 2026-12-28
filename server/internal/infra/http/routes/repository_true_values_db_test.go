package routes

// docs/specs/repository-page-true-values.md over the real routes: the branch
// list and the repository's detail show what a scan, a token, an import or a
// person said, and nothing the platform assumed.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type trueBranch struct {
	Name          string `json:"name"`
	IsDefault     bool   `json:"is_default"`
	ScanStatus    string `json:"scan_status"`
	LastScannedAt string `json:"last_scanned_at"`
}

func (h *cbsHarness) branches(query string) (map[string]trueBranch, []string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/v1/repositories/"+h.repoIn+"/branches?per_page=100"+query, nil) //nolint:noctx // test request
	req.Header.Set("X-Test-User", h.admin)
	req.Header.Set("X-Test-Admin", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Data  []trueBranch `json:"data"`
		Total int          `json:"total"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		h.t.Fatalf("branches%s: %d %v", query, resp.StatusCode, err)
	}
	if out.Total != len(out.Data) {
		h.t.Fatalf("branches%s: total %d, %d rows", query, out.Total, len(out.Data))
	}
	byName, names := map[string]trueBranch{}, []string{}
	for _, b := range out.Data {
		byName[b.Name] = b
		names = append(names, b.Name)
	}
	return byName, names
}

// run stores a judged CI run of a repository; over replaces columns.
func (h *cbsHarness) run(tenant, repo string, over map[string]any) {
	h.t.Helper()
	cols := map[string]any{
		"id": shared.NewID().String(), "tenant_id": tenant, "repository_asset_id": repo, "provider": "gitlab",
		"issuer": "https://gitlab.example.com", "repository": "gitlab.example.com/group/app", "event": "push",
		"status": "evaluated", "verdict": "pass", "verdict_detail": "{}", "reports_count": 1,
		"created_at": "2026-12-20T10:00:00Z", "evaluated_at": "2026-12-20T10:05:00Z",
	}
	for k, v := range over {
		cols[k] = v
	}
	names, marks, args := "", "", []any{}
	for k, v := range cols {
		if len(args) > 0 {
			names, marks = names+", ", marks+", "
		}
		args = append(args, v)
		names += k
		marks += fmt.Sprintf("$%d", len(args))
	}
	h.exec(`INSERT INTO ci_runs (`+names+`) VALUES (`+marks+`)`, args...)
}

func TestRepositoryBranchesShowTheirLastScan(t *testing.T) {
	h := newCBSHarness(t)
	h.exec(`DELETE FROM repository_branches WHERE repository_id = $1`, h.repoIn)
	branch := func(name string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO repository_branches (id, repository_id, name) VALUES ($1, $2, $3)`, id, h.repoIn, name)
		return id
	}
	for _, n := range []string{"uat", "red", "warned", "judging", "open", "never", "feature", "merge-requests/source/feature",
		"main", "asked", "tag:v1", "merge-requests/7", "imported-scan"} {
		branch(n)
	}
	sensor := branch("sensor")

	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "uat", "verdict": "fail", "created_at": "2026-12-01T00:00:00Z", "evaluated_at": "2026-12-01T00:05:00Z"})
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "uat"})
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "red", "verdict": "fail"})
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "warned", "verdict_detail": `{"would_fail": true}`})
	// Running now, and one that never asked for its verdict.
	h.exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, reports_count)
		VALUES ($1, $2, $3, 'gitlab', 'i', 'r', 'judging', 1)`, shared.NewID().String(), h.tenantA, h.repoIn)
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "open", "status": "running", "verdict": nil, "evaluated_at": nil})
	// A merge request's run belongs to its own scope.
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "feature", "event": "merge_request_event"})
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "merge-requests/7", "pull_request": "7"})
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "", "ref": "refs/tags/v1"})
	// A fork's main, and another organization's.
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "main", "fork": true})
	h.run(h.tenantB, h.repoB, map[string]any{"branch": "main"})
	// A job that only asked for a token.
	h.run(h.tenantA, h.repoIn, map[string]any{"branch": "asked", "reports_count": 0, "status": "running", "verdict": nil, "evaluated_at": nil})
	h.exec(`UPDATE repository_branches SET last_full_scan_at = '2026-12-19T00:00:00Z' WHERE repository_id = $1 AND name = 'imported-scan'`, h.repoIn)

	finding := shared.NewID().String()
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'sast', 'semgrep', 'm', 'high', $1::uuid::text, 'new')`, finding, h.tenantA, h.repoIn)
	h.exec(`INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, last_seen_at)
		VALUES ($1, $2, $3, '2026-12-18T00:00:00Z')`, h.tenantA, finding, sensor)

	got, _ := h.branches("")
	for name, want := range map[string][2]string{
		"uat": {"passed", "2026-12-20T10:05:00Z"}, "red": {"failed", "2026-12-20T10:05:00Z"},
		"warned": {"warning", "2026-12-20T10:05:00Z"}, "open": {"scanned", "2026-12-20T10:00:00Z"},
		"merge-requests/source/feature": {"passed", "2026-12-20T10:05:00Z"},
		"merge-requests/7":              {"passed", "2026-12-20T10:05:00Z"},
		"tag:v1":                        {"passed", "2026-12-20T10:05:00Z"},
		"imported-scan":                 {"scanned", "2026-12-19T00:00:00Z"},
		"sensor":                        {"scanned", "2026-12-18T00:00:00Z"},
		"never":                         {"not_scanned", ""}, "feature": {"not_scanned", ""}, "main": {"not_scanned", ""}, "asked": {"not_scanned", ""},
	} {
		b := got[name]
		if b.ScanStatus != want[0] || b.LastScannedAt != want[1] {
			t.Errorf("%s: %s at %q, want %s at %q", name, b.ScanStatus, b.LastScannedAt, want[0], want[1])
		}
	}
	if got["judging"].ScanStatus != "scanning" {
		t.Errorf("a running scan shows %s", got["judging"].ScanStatus)
	}

	// The filter and the sort read the same state as the rows.
	if failed, _ := h.branches("&scan_status=failed"); len(failed) != 1 || failed["red"].Name == "" {
		t.Errorf("scan_status=failed: %v", failed)
	}
	if never, _ := h.branches("&scan_status=not_scanned"); len(never) != 4 {
		t.Errorf("scan_status=not_scanned: %v", never)
	}
	if _, names := h.branches("&sort=-last_scanned_at"); names[0] != "judging" || names[len(names)-5] != "sensor" {
		t.Errorf("sort=-last_scanned_at: %v", names)
	}
	// Reading writes nothing on the branch.
	var stored int
	if err := h.db.QueryRow(`SELECT count(*) FROM repository_branches WHERE repository_id = $1 AND scan_status <> 'not_scanned'`, h.repoIn).Scan(&stored); err != nil || stored != 0 { //nolint:noctx // test read
		t.Errorf("%d branches carry a stored scan state (%v)", stored, err)
	}
}

func TestRepositoryDetailNamesOnlyWhatIsKnown(t *testing.T) {
	h := newDSHarness(t)
	repo := shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'gitlab.example.com/group/app', 'repository')`, repo.String(), h.tenant.String())
	// As ingest and the CI exchange make it: an id, no clone address.
	h.exec(`INSERT INTO asset_repositories (asset_id, full_name, repo_id, default_branch, visibility)
		VALUES ($1, 'gitlab.example.com/group/app', '42', 'main', 'private')`, repo.String())
	type repository struct {
		DefaultBranch string `json:"default_branch"`
		Visibility    string `json:"visibility"`
		LastScannedAt string `json:"last_scanned_at"`
	}
	read := func(want repository, why string) {
		t.Helper()
		var detail struct {
			Repository repository `json:"repository"`
		}
		_, body := h.do(h.owner, true, http.MethodGet, "/api/v1/assets/"+repo.String()+"/full", nil)
		if err := json.Unmarshal([]byte(body), &detail); err != nil || detail.Repository != want {
			t.Errorf("%s: detail %+v, want %+v (%v)", why, detail.Repository, want, err)
		}
		var own repository
		_, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets/"+repo.String()+"/repository", nil)
		if err := json.Unmarshal([]byte(body), &own); err != nil || own != want {
			t.Errorf("%s: extension %+v, want %+v (%v)", why, own, want, err)
		}
		var list struct {
			Data []struct {
				Repository repository `json:"repository"`
			} `json:"data"`
		}
		_, body = h.do(h.owner, true, http.MethodGet, "/api/v1/assets?type=repository", nil)
		if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Data) != 1 || list.Data[0].Repository != want {
			t.Errorf("%s: list %+v, want %+v (%v)", why, list.Data, want, err)
		}
	}
	read(repository{}, "made by ingest")
	// The risk score of 0 beside it: nobody scanned it yet, or a scan did.
	lastScan := func(want string) {
		t.Helper()
		var out struct {
			LastScan *struct {
				At string `json:"at"`
			} `json:"last_scan"`
		}
		for _, path := range []string{"", "/full"} {
			out.LastScan = nil
			_, body := h.do(h.owner, true, http.MethodGet, "/api/v1/assets/"+repo.String()+path, nil)
			if err := json.Unmarshal([]byte(body), &out); err != nil || out.LastScan == nil || out.LastScan.At != want {
				t.Errorf("last scan%s: %+v, want %q (%v)", path, out.LastScan, want, err)
			}
		}
	}
	lastScan("")

	h.exec(`INSERT INTO repository_branches (repository_id, name, last_full_scan_at) VALUES ($1, 'uat', '2026-12-19T00:00:00Z')`, repo.String())
	read(repository{LastScannedAt: "2026-12-19T00:00:00Z"}, "a scanned branch that is not the default")
	lastScan("2026-12-19T00:00:00Z")

	h.exec(`UPDATE repository_branches SET is_default = true, default_source = 'admin' WHERE repository_id = $1`, repo.String())
	h.exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, visibility)
		VALUES ($1, $2, $3, 'gitlab', 'i', 'r', 'uat', 'internal')`, shared.NewID().String(), h.tenant.String(), repo.String())
	read(repository{"uat", "internal", "2026-12-19T00:00:00Z"}, "a default an administrator set and a token's visibility")

	h.exec(`DELETE FROM repository_branches WHERE repository_id = $1`, repo.String())
	h.exec(`DELETE FROM ci_runs WHERE repository_asset_id = $1`, repo.String())
	h.exec(`UPDATE asset_repositories SET default_branch = 'trunk', visibility = 'public' WHERE asset_id = $1`, repo.String())
	read(repository{DefaultBranch: "trunk", Visibility: "public"}, "values the platform never fills in")

	h.exec(`UPDATE asset_repositories SET default_branch = 'main', visibility = 'private',
		clone_url = 'https://gitlab.example.com/group/app.git' WHERE asset_id = $1`, repo.String())
	read(repository{DefaultBranch: "main", Visibility: "private"}, "an import")
}
