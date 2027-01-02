package integration

import (
	"database/sql"
	"fmt"
	"net/http"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// A scan that no longer reports a finding proves it fixed only when it ran
// the rules that found it.

const (
	rulesA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rulesB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func toolWith(version, rules string) *ctis.Tool {
	t := &ctis.Tool{Name: "semgrep", Version: version}
	if rules != "" {
		t.Content = []ctis.ToolContent{{Name: "sast-rules", SHA256: rules}}
	}
	return t
}

var ruleChanges = []struct {
	name          string
	first, second *ctis.Tool
	want          string
}{
	{"other rule content", toolWith("1.0.0", rulesA), toolWith("1.0.0", rulesB), "new"},
	{"other tool version, content not sent", toolWith("1.0.0", ""), toolWith("1.1.0", ""), "new"},
	{"the content is sent for the first time", toolWith("1.0.0", ""), toolWith("1.0.0", rulesA), "new"},
	{"the content is no longer sent", toolWith("1.0.0", rulesA), toolWith("1.0.0", ""), "new"},
	{"same rule content", toolWith("1.0.0", rulesA), toolWith("1.0.0", rulesA), "resolved"},
	{"same rule content, newer tool", toolWith("1.0.0", rulesA), toolWith("1.1.0", rulesA), "resolved"},
	{"same tool version, content not sent", toolWith("1.0.0", ""), toolWith("1.0.0", ""), "resolved"},
	{"nothing sent", toolWith("", ""), toolWith("", ""), "resolved"},
}

// ruleChangeState is the finding's status and observation, and how many
// timeline entries say the rules changed.
func ruleChangeState(t *testing.T, db interface {
	QueryRow(query string, args ...any) *sql.Row
}, tenant shared.ID, rule string) (status, observation string, notes int) {
	t.Helper()
	if err := db.QueryRow(`SELECT f.status, f.observation_state,
			(SELECT count(*) FROM finding_activities a WHERE a.finding_id = f.id AND a.tenant_id = f.tenant_id AND a.changes->>'reason' = 'rules_changed')
		FROM findings f WHERE f.tenant_id = $1 AND f.rule_id = $2`, tenant.String(), rule).Scan(&status, &observation, &notes); err != nil {
		t.Fatal(err)
	}
	return status, observation, notes
}

// assertRuleChange checks one case: a finding kept open says why, once,
// however often the scan with the other rules runs.
func assertRuleChange(t *testing.T, want, status, observation string, notes int) {
	t.Helper()
	wantObs, wantNotes := "present", 0
	if want == "new" {
		wantObs, wantNotes = "stale", 1
	}
	if status != want || observation != wantObs || notes != wantNotes {
		t.Fatalf("status %q observation %q notes %d, want %q %q %d", status, observation, notes, want, wantObs, wantNotes)
	}
}

// ciRuleRig sends full CI scans of a branch at one and the same commit, for
// an organization that closes automatically.
type ciRuleRig struct {
	*providerRig
	cfg *cirun.TrustConfig
	run int
	ing *ingest.Service
}

func newCIRuleRig(t *testing.T) *ciRuleRig {
	t.Helper()
	idp := newProviderIdP(t)
	var ing *ingest.Service
	r := &providerRig{idp: idp, ciRig: newCIRigWith(t, cirunapp.Config{WebBaseURL: "https://console.example"}, func(d *cirunapp.Deps) {
		d.Verifier = oidc.NewClient(idp.client(), nil)
		ing = d.Ingester.(*ingest.Service)
		ing.SetClosureSettings(autoClosing{})
	})}
	return &ciRuleRig{providerRig: r, ing: ing, cfg: r.trustFor(r.tenant, cirun.ProviderGitHub, cirun.GitHubIssuer, cirun.Rules{Owners: []string{"acme"}})}
}

func (r *ciRuleRig) scan(t *testing.T, branch string, tool *ctis.Tool, f ...ctis.Finding) {
	t.Helper()
	r.run++
	code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
		"iss": cirun.GitHubIssuer, "aud": r.cfg.Audience, "sub": "repo:acme/api:ref:refs/heads/main",
		"repository": "acme/api", "repository_id": "4242", "repository_owner": "acme", "repository_owner_id": "77",
		"actor": "dev", "run_attempt": "1", "workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
		"job_workflow_ref": "acme/api/.github/workflows/scan.yml@refs/heads/main",
	}, map[string]any{"jti": shared.NewID().String(), "ref": "refs/heads/" + branch, "event_name": "push",
		"sha": "4444444444444444444444444444444444444444", "run_id": fmt.Sprintf("%d", 300+r.run)}), nil)
	if code != http.StatusCreated {
		t.Fatalf("exchange: %d %v", code, ex)
	}
	id, tok := ex["run_id"].(string), ex["token"].(string)
	rep := ciReport("github.com/acme/api", f...)
	rep.Metadata.CoverageType, rep.Tool = ctis.CoverageFull, tool
	if resp, out := r.upload(id, tok, rep); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload: %d %v", resp.StatusCode, out)
	}
	if resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
}

// protect marks the tenant's branch as protected.
func protect(t *testing.T, db execer, tenant shared.ID, branch string) {
	t.Helper()
	res, err := db.Exec(`UPDATE repository_branches b SET is_protected = true
		FROM assets a WHERE a.id = b.repository_id AND a.tenant_id = $1 AND b.name = $2 AND NOT b.is_default`, tenant.String(), branch)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%d branches protected, want 1", n)
	}
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// occurrenceOf is the state of the rule's finding on a branch.
func occurrenceOf(t *testing.T, db interface {
	QueryRow(query string, args ...any) *sql.Row
}, tenant shared.ID, rule, branch string) string {
	t.Helper()
	var s string
	if err := db.QueryRow(`SELECT o.status FROM finding_branch_occurrences o
		JOIN repository_branches b ON b.id = o.branch_id JOIN findings f ON f.id = o.finding_id
		WHERE f.tenant_id = $1 AND f.rule_id = $2 AND b.name = $3`, tenant.String(), rule, branch).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func assertOccurrence(t *testing.T, want, got string) {
	t.Helper()
	state := "auto_fixed"
	if want == "new" {
		state = "open"
	}
	if got != state {
		t.Fatalf("the branch shows the finding as %q, want %q", got, state)
	}
}

func TestRuleChange_CI(t *testing.T) {
	kept := ciFinding("Path traversal", "go.path", "high", ctis.FindingTypeVulnerability, "file.go", 9)
	gone := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)
	for _, branch := range []string{"main", "release/1.x"} {
		for _, tc := range ruleChanges {
			t.Run(branch+"/"+tc.name, func(t *testing.T) {
				r := newCIRuleRig(t)
				if branch != "main" {
					// Fixed on the default branch, still on the protected one.
					r.scan(t, "main", tc.first, kept, gone)
					r.scan(t, branch, tc.first, kept, gone)
					protect(t, r.db, r.tenant, branch)
					r.scan(t, "main", tc.first, kept)
				} else {
					r.scan(t, branch, tc.first, kept, gone)
				}
				r.scan(t, branch, tc.second, kept) // the same commit: the code did not change
				r.scan(t, branch, tc.second, kept)
				status, observation, notes := ruleChangeState(t, r.db, r.tenant, "go.sqli")
				assertRuleChange(t, tc.want, status, observation, notes)
				assertOccurrence(t, tc.want, occurrenceOf(t, r.db, r.tenant, "go.sqli", branch))
				if tc.want != "new" {
					return
				}
				// The new rules report it once, then it is fixed: that closes.
				r.scan(t, branch, tc.second, kept, gone)
				if _, observation, _ = ruleChangeState(t, r.db, r.tenant, "go.sqli"); observation != "present" {
					t.Fatalf("observation %q after a new sighting, want present", observation)
				}
				r.scan(t, branch, tc.second, kept)
				if status, _, _ = ruleChangeState(t, r.db, r.tenant, "go.sqli"); status != "resolved" {
					t.Fatalf("status %q after a fix under the same rules, want resolved", status)
				}
			})
		}
	}
}

func TestRuleChange_Sensor(t *testing.T) {
	for _, branch := range []string{"main", "release/1.x"} {
		for _, tc := range ruleChanges {
			t.Run(branch+"/"+tc.name, func(t *testing.T) {
				rr := newRepoRun(t)
				scan := func(branch string, tool *ctis.Tool, rules ...string) {
					t.Helper()
					fs := make([]v2Finding, 0, len(rules))
					for _, rule := range rules {
						fs = append(fs, v2Finding{rule: rule, assetRef: "repo"})
					}
					cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
					seg := rr.tn.segment("semgrep", true, fs...)
					seg.Tool = tool
					seg.Metadata.Branch.Name, seg.Metadata.Branch.IsDefaultBranch = branch, branch == "main"
					rr.r.sendWhole(rr.tn, rr.r.openAs(rr.tn, shared.NewID().String(), "worker", &cmd, seg), seg)
				}
				if branch != "main" {
					scan("main", tc.first, "a", "gone")
					scan(branch, tc.first, "a", "gone")
					protect(t, rr.r.db, rr.tn.tenant, branch)
					scan("main", tc.first, "a")
				} else {
					scan(branch, tc.first, "a", "gone")
				}
				scan(branch, tc.second, "a")
				scan(branch, tc.second, "a")
				status, observation, notes := ruleChangeState(t, rr.r.db, rr.tn.tenant, "gone")
				assertRuleChange(t, tc.want, status, observation, notes)
				assertOccurrence(t, tc.want, occurrenceOf(t, rr.r.db, rr.tn.tenant, "gone", branch))
				if tc.want != "new" {
					return
				}
				scan(branch, tc.second, "a", "gone")
				scan(branch, tc.second, "a")
				if got := rr.goneStatus(); got != "resolved" {
					t.Fatalf("status %q after a fix under the same rules, want resolved", got)
				}
			})
		}
	}
}

// repoRules is the tool block of a scan whose rules are files of the scanned
// repository: their digest, or an empty one when it is not known.
func repoRules(digest string) *ctis.Tool {
	t := toolWith("1.0.0", "")
	t.Content = []ctis.ToolContent{{Name: "repository-rules", SHA256: digest}}
	return t
}

// Rules read from the repository are only the same rules when both scans name
// the same digest of them. A scan that cannot say which it ran closes nothing.
var repositoryRules = []struct {
	name                      string
	first, second             *ctis.Tool
	status, observation, note string
}{
	{"same digest", repoRules(rulesA), repoRules(rulesA), "resolved", "present", ""},
	{"other digest", repoRules(rulesA), repoRules(rulesB), "new", "stale", "rules_changed"},
	{"not known on both", repoRules(""), repoRules(""), "new", "stale", "rules_unknown"},
	{"not known now", repoRules(rulesA), repoRules(""), "new", "stale", "rules_unknown"},
	{"not known at the last sighting", repoRules(""), repoRules(rulesA), "new", "stale", "rules_unknown"},
}

func TestRuleChange_RepositoryRules_CI(t *testing.T) {
	kept := ciFinding("Path traversal", "go.path", "high", ctis.FindingTypeVulnerability, "file.go", 9)
	gone := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)
	for _, branch := range []string{"main", "release/1.x"} {
		for _, tc := range repositoryRules {
			t.Run(branch+"/"+tc.name, func(t *testing.T) {
				r := newCIRuleRig(t)
				if branch != "main" {
					r.scan(t, "main", tc.first, kept, gone)
					r.scan(t, branch, tc.first, kept, gone)
					protect(t, r.db, r.tenant, branch)
					r.scan(t, "main", tc.first, kept)
				} else {
					r.scan(t, branch, tc.first, kept, gone)
				}
				r.scan(t, branch, tc.second, kept)
				r.scan(t, branch, tc.second, kept)
				assertKeptFor(t, r.db, r.tenant, "go.sqli", tc.status, tc.observation, tc.note)
			})
		}
	}
}

func TestRuleChange_RepositoryRules_Sensor(t *testing.T) {
	for _, tc := range repositoryRules {
		t.Run(tc.name, func(t *testing.T) {
			rr := newRepoRun(t)
			sensorScan(rr, "main", tc.first, "a", "gone")
			sensorScan(rr, "main", tc.second, "a")
			sensorScan(rr, "main", tc.second, "a")
			assertKeptFor(t, rr.r.db, rr.tn.tenant, "gone", tc.status, tc.observation, tc.note)
		})
	}
}

// A scan that cannot name its repository rules closes nothing, also when the
// last sighting sent no tool block.
func TestRuleChange_RepositoryRules_LastSightingWithoutToolBlock(t *testing.T) {
	t.Run("ci", func(t *testing.T) {
		kept := ciFinding("Path traversal", "go.path", "high", ctis.FindingTypeVulnerability, "file.go", 9)
		gone := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)
		r := newCIRuleRig(t)
		r.scan(t, "main", toolWith("1.0.0", rulesA), kept, gone)
		if _, err := r.db.ExecContext(t.Context(), lastSightings[1].ci, r.tenant.String()); err != nil {
			t.Fatal(err)
		}
		r.scan(t, "main", repoRules(""), kept)
		assertKeptFor(t, r.db, r.tenant, "go.sqli", "new", "stale", "rules_unknown")
	})
	t.Run("sensor", func(t *testing.T) {
		rr := newRepoRun(t)
		sensorScan(rr, "main", toolWith("1.0.0", rulesA), "a", "gone")
		if _, err := rr.r.db.ExecContext(t.Context(), lastSightings[1].sensor, rr.tn.tenant.String()); err != nil {
			t.Fatal(err)
		}
		sensorScan(rr, "main", repoRules(""), "a")
		assertKeptFor(t, rr.r.db, rr.tn.tenant, "gone", "new", "stale", "rules_unknown")
	})
}

// Dependencies are found by an advisory database, not by rules: another
// scanner version closes a fixed one as before.
func TestRuleChange_DependencyClosesAsBefore(t *testing.T) {
	r := newCIRuleRig(t)
	dep := ciFinding("lodash", "CVE-2026-0001", "high", ctis.FindingTypeVulnerability, "package-lock.json", 1)
	first, second := toolWith("1.0.0", ""), toolWith("1.1.0", "")
	for _, tool := range []*ctis.Tool{first, second} {
		tool.Name, tool.Techniques = "trivy", []ctis.Technique{ctis.TechniqueSCA}
	}
	r.scan(t, "main", first, dep)
	r.scan(t, "main", second)
	var source, status string
	if err := r.db.QueryRowContext(t.Context(), `SELECT source, status FROM findings WHERE tenant_id = $1 AND rule_id = 'CVE-2026-0001'`, r.tenant.String()).Scan(&source, &status); err != nil {
		t.Fatal(err)
	}
	if source != "sca" || status != "resolved" {
		t.Fatalf("%s finding is %s, want a resolved sca finding", source, status)
	}
}

// lastSightings are what can have happened to the record of a finding's last
// sighting. Retention removes it: then nobody knows which rules ran. A
// runner or sensor that never sent a tool block closes findings as before.
var lastSightings = []struct {
	name                      string
	ci, sensor                string // $1: the tenant
	status, observation, note string
}{
	{"its record is gone",
		`DELETE FROM ci_run_findings WHERE tenant_id = $1 AND fingerprint IN (SELECT fingerprint FROM findings WHERE tenant_id = $1 AND rule_id = 'go.sqli')`,
		`DELETE FROM ingest_reports WHERE tenant_id = $1 AND report_id::text IN (SELECT o.last_seen_scan_id FROM finding_branch_occurrences o
			JOIN findings f ON f.id = o.finding_id WHERE f.tenant_id = $1 AND f.rule_id = 'gone')`,
		"new", "stale", "rules_unknown"},
	{"it sent no tool block",
		`UPDATE ci_runs SET tools = '[]' WHERE tenant_id = $1`,
		`UPDATE ingest_reports SET header = header - 'tool' WHERE tenant_id = $1`,
		"resolved", "present", ""},
}

func assertKeptFor(t *testing.T, db interface {
	QueryRow(query string, args ...any) *sql.Row
}, tenant shared.ID, rule, status, observation, note string) {
	t.Helper()
	var gotStatus, gotObservation, notes string
	if err := db.QueryRow(`SELECT f.status, f.observation_state, COALESCE((SELECT string_agg(a.source, ',') FROM finding_activities a
			WHERE a.finding_id = f.id AND a.tenant_id = f.tenant_id AND a.source LIKE 'rules_%'), '')
		FROM findings f WHERE f.tenant_id = $1 AND f.rule_id = $2`, tenant.String(), rule).Scan(&gotStatus, &gotObservation, &notes); err != nil {
		t.Fatal(err)
	}
	if gotStatus != status || gotObservation != observation || notes != note {
		t.Fatalf("status %q observation %q notes %q, want %q %q %q", gotStatus, gotObservation, notes, status, observation, note)
	}
}

func TestRuleChange_LastSighting_CI(t *testing.T) {
	kept := ciFinding("Path traversal", "go.path", "high", ctis.FindingTypeVulnerability, "file.go", 9)
	gone := ciFinding("SQL injection", "go.sqli", "high", ctis.FindingTypeVulnerability, "db.go", 7)
	tool := toolWith("1.0.0", rulesA)
	for _, tc := range lastSightings {
		t.Run(tc.name, func(t *testing.T) {
			r := newCIRuleRig(t)
			r.scan(t, "main", tool, kept, gone)
			r.scan(t, "release/1.x", tool, kept, gone)
			protect(t, r.db, r.tenant, "release/1.x")
			r.scan(t, "main", tool, kept)
			if _, err := r.db.ExecContext(t.Context(), tc.ci, r.tenant.String()); err != nil {
				t.Fatal(err)
			}
			r.scan(t, "release/1.x", tool, kept)
			r.scan(t, "release/1.x", tool, kept)
			assertKeptFor(t, r.db, r.tenant, "go.sqli", tc.status, tc.observation, tc.note)
		})
	}
}

// sensorScan is a completed Semgrep scan of the rig's repository.
func sensorScan(rr *repoRun, branch string, tool *ctis.Tool, rules ...string) {
	rr.r.t.Helper()
	fs := make([]v2Finding, 0, len(rules))
	for _, rule := range rules {
		fs = append(fs, v2Finding{rule: rule, assetRef: "repo"})
	}
	cmd := rr.r.runCommand(rr.tn, "semgrep", "", "completed", 0)
	seg := rr.tn.segment("semgrep", true, fs...)
	seg.Tool = tool
	seg.Metadata.Branch.Name, seg.Metadata.Branch.IsDefaultBranch = branch, branch == "main"
	rr.r.sendWhole(rr.tn, rr.r.openAs(rr.tn, shared.NewID().String(), "worker", &cmd, seg), seg)
}

func TestRuleChange_LastSighting_Sensor(t *testing.T) {
	tool := toolWith("1.0.0", rulesA)
	for _, tc := range lastSightings {
		t.Run(tc.name, func(t *testing.T) {
			rr := newRepoRun(t)
			sensorScan(rr, "main", tool, "a", "gone")
			sensorScan(rr, "release/1.x", tool, "a", "gone")
			protect(t, rr.r.db, rr.tn.tenant, "release/1.x")
			sensorScan(rr, "main", tool, "a")
			if _, err := rr.r.db.ExecContext(t.Context(), tc.sensor, rr.tn.tenant.String()); err != nil {
				t.Fatal(err)
			}
			sensorScan(rr, "release/1.x", tool, "a")
			sensorScan(rr, "release/1.x", tool, "a")
			assertKeptFor(t, rr.r.db, rr.tn.tenant, "gone", tc.status, tc.observation, tc.note)
		})
	}
}

// A finding held after a rule change gets one timeline entry, also when its
// last sighting's record is removed later and every scan judges it again.
func TestRuleChange_OneTimelineEntry(t *testing.T) {
	rr := newRepoRun(t)
	sensorScan(rr, "main", toolWith("1.0.0", rulesA), "a", "gone")
	sensorScan(rr, "main", toolWith("1.0.0", rulesB), "a")
	assertKeptFor(t, rr.r.db, rr.tn.tenant, "gone", "new", "stale", "rules_changed")
	if _, err := rr.r.db.ExecContext(t.Context(), lastSightings[0].sensor, rr.tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	sensorScan(rr, "main", toolWith("1.0.0", rulesB), "a")
	sensorScan(rr, "main", toolWith("1.0.0", rulesB), "a")
	assertKeptFor(t, rr.r.db, rr.tn.tenant, "gone", "new", "stale", "rules_changed")
}
