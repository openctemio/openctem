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

// What a run recorded about a private program is read by the program's
// members who accepted its terms, as in the scope views; without scope:read a
// reader gets the entries of their own programs only.
func TestRunScopePrivateProgram_DB(t *testing.T) {
	f := newRunNamesFixture(t)
	_, run, _ := f.seedRun(f.owner, dsMarkerAssetA)
	tid, program, group := f.tenant.String(), shared.NewID().String(), shared.NewID().String()
	terms := strings.Repeat("c", 64)
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, $1::text, $1::text)`, group, tid)
	f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, group, f.memberFull.String())
	f.exec(`INSERT INTO bounty_programs (id, tenant_id, name, program_url, terms_sha256, visibility, group_id)
		VALUES ($1, $2, 'Hidden Program', 'https://example.com/hidden-program', $3, 'private', $4)`, program, tid, terms, group)

	snapshot := &scopedom.Snapshot{Targets: 1,
		Entries:  []scopedom.SnapshotEntry{{ID: "e1", TargetType: "domain", Pattern: "*.hidden.example.net", ProgramID: program}},
		Programs: []scopedom.SnapshotProgram{{ID: program, Name: "Hidden Program", ProgramURL: "https://example.com/hidden-program", TermsSHA256: terms}},
	}
	body, sum, err := snapshot.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	b := scopedom.NewDecisionBuilder()
	b.Add(scopedom.DecisionInScopeEntry, "", "e1", 1, dsMarkerAssetA)
	b.Rule(scopedom.DecisionRule{ID: "e1", TargetType: "domain", Pattern: "*.hidden.example.net", ProgramID: program})
	decided := encodeDecisions(t, b.Build())
	runID, err := shared.IDFromString(run)
	if err != nil {
		t.Fatal(err)
	}
	repo := postgres.NewScopeSnapshotRepository(&postgres.DB{DB: f.db})
	if err := repo.Record(context.Background(), f.tenant, runID, sum, body, decided, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	all := []string{"scans:read", "attack_surface:scope:read", "attack_surface:programs:read"}
	read := func(u shared.ID, perms []string, route string) (int, string) {
		return f.doWithPerms(u, perms, http.MethodGet, "/api/v1/scan-runs/"+run+"/"+route, nil)
	}
	withheld := func(who string, u shared.ID, perms []string) {
		t.Helper()
		if code, got := read(u, perms, "scope-snapshot"); code != http.StatusNotFound || strings.Contains(got, "hidden") {
			t.Errorf("%s: snapshot = %d %s", who, code, got)
		}
		code, got := read(u, perms, "scope-decisions")
		if code != http.StatusOK || strings.Contains(got, "hidden.example.net") || strings.Contains(got, program) ||
			!strings.Contains(got, `"withheld":true`) {
			t.Errorf("%s: decisions = %d %s", who, code, got)
		}
	}
	disclosed := func(who string, u shared.ID, perms []string) {
		t.Helper()
		for _, route := range []string{"scope-snapshot", "scope-decisions"} {
			if code, got := read(u, perms, route); code != http.StatusOK || !strings.Contains(got, "*.hidden.example.net") {
				t.Errorf("%s: %s = %d %s", who, route, code, got)
			}
		}
	}

	withheld("not a member", f.memberA, all)
	withheld("member before accepting the terms", f.memberFull, all)
	f.exec(`INSERT INTO bounty_program_attestations (tenant_id, program_id, user_id, terms_sha256) VALUES ($1, $2, $3, $4)`,
		tid, program, f.memberFull.String(), terms)
	disclosed("member", f.memberFull, all)
	disclosed("member with programs:read only", f.memberFull, []string{"scans:read", "attack_surface:programs:read"})

	// Without scope:read the organization's own entries are not read.
	_, own, _ := f.seedRun(f.owner, dsMarkerAssetA)
	ownID, err := shared.IDFromString(own)
	if err != nil {
		t.Fatal(err)
	}
	snapshot = &scopedom.Snapshot{Targets: 1, Entries: []scopedom.SnapshotEntry{{ID: "e2", TargetType: "domain", Pattern: "*.own.example.org"}}}
	if body, sum, err = snapshot.Canonical(); err != nil {
		t.Fatal(err)
	}
	b = scopedom.NewDecisionBuilder()
	b.Add(scopedom.DecisionInScopeEntry, "", "e2", 1, dsMarkerAssetA)
	b.Rule(scopedom.DecisionRule{ID: "e2", TargetType: "domain", Pattern: "*.own.example.org"})
	if err := repo.Record(context.Background(), f.tenant, ownID, sum, body, encodeDecisions(t, b.Build()), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	run = own
	for perms, want := range map[string]bool{"attack_surface:scope:read": true, "attack_surface:programs:read": false} {
		for _, route := range []string{"scope-snapshot", "scope-decisions"} {
			_, got := read(f.memberFull, []string{"scans:read", perms}, route)
			if strings.Contains(got, "*.own.example.org") != want {
				t.Errorf("%s %s = %s", perms, route, got)
			}
		}
	}
}

func encodeDecisions(t *testing.T, d *scopedom.RunDecisions) []byte {
	t.Helper()
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
