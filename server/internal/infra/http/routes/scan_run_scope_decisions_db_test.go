package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Why a run was allowed to scan: counts are the true ones; a reader with a
// limited data scope reads no name of an asset outside it; exclusions are
// read with scope:read; a run of another organization is not found.
func TestRunScopeDecisions_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	mine, other := dsMarkerAssetA, dsMarkerAssetB
	_, run, _ := f.seedRun(f.owner, mine, other)
	_, unrecorded, _ := f.seedRun(f.owner, mine)
	_, marked, _ := f.seedRun(f.owner, mine)
	f.exec(`UPDATE scan_runs SET context = context || '{"scope_record": true}'::jsonb WHERE id = $1`, marked)

	b := scopedom.NewDecisionBuilder()
	b.Add(scopedom.DecisionInScopeEntry, "", "e1", 2, mine, other)
	b.Add(scopedom.DecisionExcluded, "excluded", "x1", 1, "https://"+other+"/admin")
	b.Add(scopedom.DecisionUndecided, "not_confirmed", "", 1, "typed.example.net")
	b.Rule(scopedom.DecisionRule{ID: "e1", TargetType: "domain", Pattern: "*.example.com", ApprovedBy: []string{f.owner.String(), f.memberA.String()}})
	// An approver without a name is counted, never shown by e-mail.
	f.exec(`UPDATE users SET name = '' WHERE id = $1`, f.memberA.String())
	b.Rule(scopedom.DecisionRule{ID: "x1", TargetType: "domain", Pattern: "private-rule.example.com"})
	body, err := json.Marshal(b.Build())
	if err != nil {
		t.Fatal(err)
	}
	runID, err := shared.IDFromString(run)
	if err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewScopeSnapshotRepository(&postgres.DB{DB: f.db})
	if err := repo.Record(context.Background(), f.tenant, runID, strings.Repeat("a", 64), []byte(`{"version":1}`), body, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	path := func(id string) string { return "/api/v1/scan-runs/" + id + "/scope-decisions" }
	read := func(u shared.ID, perms []string, id string) (int, string) {
		return f.doWithPerms(u, perms, http.MethodGet, path(id), nil)
	}
	all := []string{"scans:read", "attack_surface:scope:read"}

	code, got := read(f.memberA, all, run)
	if code != http.StatusOK || strings.Contains(got, other) || strings.Contains(got, "typed.example.net") {
		t.Fatalf("limited reader = %d %s", code, got)
	}
	var resp struct {
		Status  string `json:"status"`
		Targets int    `json:"targets"`
		Groups  []struct {
			Decision string   `json:"decision"`
			Count    int      `json:"count"`
			Names    []string `json:"names"`
			Hidden   int      `json:"hidden"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(got), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "recorded" || resp.Targets != 4 || len(resp.Groups) != 3 {
		t.Fatalf("record: %s", got)
	}
	for _, g := range resp.Groups {
		if g.Count != len(g.Names)+g.Hidden {
			t.Errorf("group %s: %d targets, %d named, %d hidden", g.Decision, g.Count, len(g.Names), g.Hidden)
		}
		if g.Decision == scopedom.DecisionInScopeEntry && (len(g.Names) != 1 || g.Names[0] != mine) {
			t.Errorf("in scope names: %v", g.Names)
		}
	}

	code, got = f.do(f.owner, true, http.MethodGet, path(run), nil)
	for _, want := range []string{mine, other, "typed.example.net", "private-rule.example.com"} {
		if code != http.StatusOK || !strings.Contains(got, want) {
			t.Fatalf("owner = %d, no %s: %s", code, want, got)
		}
	}

	if !strings.Contains(got, `"approved_by":["owner"]`) || !strings.Contains(got, `"unnamed_approvers":1`) || strings.Contains(got, "@ds.test") {
		t.Fatalf("approvers = %s", got)
	}

	// programs:read alone reads no exclusion.
	if code, got = read(f.memberFull, []string{"scans:read", "attack_surface:programs:read"}, run); code != http.StatusOK ||
		strings.Contains(got, "private-rule.example.com") || !strings.Contains(got, `"withheld":true`) {
		t.Fatalf("without scope:read = %d %s", code, got)
	}
	if code, _ = read(f.memberFull, []string{"scans:read"}, run); code != http.StatusForbidden {
		t.Fatalf("without scope:read or programs:read = %d", code)
	}

	for id, status := range map[string]string{unrecorded: "none", marked: "missing"} {
		if code, got = read(f.memberFull, all, id); code != http.StatusOK || !strings.Contains(got, `"status":"`+status+`"`) {
			t.Errorf("%s run = %d %s", status, code, got)
		}
	}

	// Another organization's run.
	tid, wf, foreign := shared.NewID(), shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tid.String(), "sd-"+tid.String())
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid.String())
	})
	f.exec(`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, 'wf')`, wf.String(), tid.String())
	f.exec(`INSERT INTO scan_runs (id, tenant_id, scan_workflow_id, trigger_type, status) VALUES ($1, $2, $3, 'manual', 'running')`, foreign.String(), tid.String(), wf.String())
	if err := repo.Record(context.Background(), tid, foreign, strings.Repeat("b", 64), []byte(`{"version":1}`), body, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if code, got = f.do(f.owner, true, http.MethodGet, path(foreign.String()), nil); code != http.StatusNotFound {
		t.Fatalf("another organization's run = %d %s", code, got)
	}
}
