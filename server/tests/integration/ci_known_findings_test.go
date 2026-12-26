package integration

// Known false positives in CI: a decision made on the platform (false
// positive, accepted risk, an approved exception) holds on the next run of the
// same repository. The gate does not count the finding, the upload tells the
// job which of its own results are decided so it can leave them out of its
// console, SARIF and merge request report, and a material change to the
// flagged code makes it a new finding that is judged again.

import (
	"context"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/exposurebridge"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func sastWithCode(title, rule, path string, line int, code string) ctis.Finding {
	f := ciFinding(title, rule, "high", ctis.FindingTypeVulnerability, path, line)
	f.Location.Snippet = code
	return f
}

func knownIndexes(t *testing.T, out map[string]any) map[int]string {
	t.Helper()
	raw, ok := out["known"].([]any)
	if !ok {
		t.Fatalf("upload response has no known list: %v", out)
	}
	got := map[int]string{}
	for _, k := range raw {
		m := k.(map[string]any)
		if m["finding_id"] == "" {
			t.Fatalf("known entry without a finding id: %v", m)
		}
		got[int(m["index"].(float64))] = m["decision"].(string)
	}
	return got
}

func knownCount(t *testing.T, out map[string]any) int { return len(knownIndexes(t, out)) }

func TestCIKnownFindings_DecisionsHoldOnTheNextRun(t *testing.T) {
	r := newCIRig(t)
	r.svc.SetSuppressionRules(suppression.NewService(postgres.NewSuppressionRepository(r.db), logger.NewNop()))
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	host := strings.TrimPrefix(r.idp.url, "https://")
	repoName := strings.ToLower(host) + "/acme/api"

	run := func(tenant string, aud, ref, sha, job string, policy map[string]any, findings ...ctis.Finding) (map[string]any, map[string]any) {
		t.Helper()
		_, ex := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": tenant,
			"id_token": r.idp.token(t, aud, "acme/api", ref, sha, map[string]any{"job_id": job})})
		id, tok := ex["run_id"].(string), ex["token"].(string)
		if id == "" {
			t.Fatalf("exchange: %v", ex)
		}
		resp, up := r.upload(id, tok, ciReport(repoName, findings...))
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
		body := map[string]any{}
		if policy != nil {
			body["repo_policy"] = policy
		}
		resp, v := r.post("/api/v1/ci/runs/"+id+"/evaluate", tok, body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
		return up, v
	}
	summary := func(v map[string]any) (accepted, blocking int) {
		s := v["summary"].(map[string]any)
		return int(s["accepted"].(float64)), int(s["blocking"].(float64))
	}
	blocks := func(v map[string]any, rule string) bool {
		for _, x := range v["reasons"].([]any) {
			m := x.(map[string]any)
			if m["rule_id"] == rule && m["mode"] == nil {
				return true
			}
		}
		return false
	}

	cmdi := sastWithCode("Command injection", "py.cmdi", "app/run.py", 10, "    os.system(cmd)")
	md5 := sastWithCode("Weak hash", "py.md5", "app/hash.py", 4, "hashlib.md5(data)")

	// 1. The default branch reports both: its first run records them as the
	// gate baseline and passes.
	if _, v := run(r.tenant.String(), cfg.Audience, "main", strings.Repeat("1", 40), "1", nil, cmdi, md5); v["verdict"] != "pass" ||
		!hasReason(v, cirun.ReasonBaselineEstablished) {
		t.Fatalf("baseline verdict: %v", v)
	}

	// 2. AppSec marks the command injection a false positive (the console's
	// approval sets this status), and the developer asks for an exception for
	// the weak hash in .openctem.yml, which AppSec approves.
	if _, err := r.db.ExecContext(ctx, `UPDATE findings SET status = 'false_positive', resolution = 'false_positive'
		WHERE tenant_id = $1 AND rule_id = 'py.cmdi'`, r.tenant.String()); err != nil {
		t.Fatal(err)
	}
	exception := []map[string]string{{"rule_id": "py.md5", "path": "app/hash.py", "reason": "checksum of public files, not security", "expires": expiresSoon()}}
	run(r.tenant.String(), cfg.Audience, "main", strings.Repeat("2", 40), "2", map[string]any{"exceptions": exception}, cmdi, md5)
	if _, err := r.db.ExecContext(ctx, `UPDATE suppression_rules SET status = 'approved', approved_at = NOW()
		WHERE tenant_id = $1 AND rule_id = 'py.md5' AND status = 'pending'`, r.tenant.String()); err != nil {
		t.Fatal(err)
	}

	// 3. Next pull request: code was inserted above the flagged line (line
	// shift) and a new issue appears. The decided results are known to the
	// job and not counted; the false positive stays one.
	moved := cmdi
	moved.Location = &ctis.FindingLocation{Path: "app/run.py", StartLine: 25, Snippet: "\tos.system(cmd)"}
	sqli := sastWithCode("SQL injection", "py.sqli", "app/db.py", 7, "cur.execute(q % x)")
	up, v := run(r.tenant.String(), cfg.Audience, "feature/a", strings.Repeat("3", 40), "3", nil, moved, md5, sqli)
	known := knownIndexes(t, up)
	if len(known) != 2 || known[0] != cirun.DecisionFalsePositive || known[1] != cirun.DecisionSuppressed {
		t.Fatalf("known = %v, want index 0 false_positive and 1 suppressed (the exception covers a finding that existed before it)", known)
	}
	// Each decided result links its finding; a rule-covered one names the
	// rule. Nothing names a person.
	var ruleName string
	if err := r.db.QueryRowContext(ctx, `SELECT name FROM suppression_rules WHERE tenant_id = $1 AND rule_id = 'py.md5'`,
		r.tenant.String()).Scan(&ruleName); err != nil {
		t.Fatal(err)
	}
	for _, x := range up["known"].([]any) {
		m := x.(map[string]any)
		url, _ := m["url"].(string)
		if !strings.HasPrefix(url, "https://console.example/") || !strings.Contains(url, "/findings/"+m["finding_id"].(string)) {
			t.Fatalf("known entry without its finding link: %v", m)
		}
		switch m["decision"] {
		case cirun.DecisionSuppressed:
			if m["rule_name"] != ruleName || ruleName == "" {
				t.Fatalf("suppressed entry names %v, want the rule %q", m["rule_name"], ruleName)
			}
		default:
			if _, ok := m["rule_name"]; ok {
				t.Fatalf("a decision without a rule names one: %v", m)
			}
		}
	}
	acc, blk := summary(v)
	if acc != 2 || blk != 1 || blocks(v, "py.cmdi") || blocks(v, "py.md5") || !blocks(v, "py.sqli") {
		t.Fatalf("pull request verdict: accepted %d blocking %d %v", acc, blk, v["reasons"])
	}
	var status string
	if err := r.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE tenant_id = $1 AND rule_id = 'py.cmdi'`,
		r.tenant.String()).Scan(&status); err != nil || status != "false_positive" {
		t.Fatalf("the false positive became %q (%v)", status, err)
	}

	// 4. The flagged code changes materially: it is a new finding, judged
	// again, not hidden.
	edited := cmdi
	edited.Location = &ctis.FindingLocation{Path: "app/run.py", StartLine: 25, Snippet: "os.system(request.args['cmd'])"}
	up, v = run(r.tenant.String(), cfg.Audience, "feature/b", strings.Repeat("4", 40), "4", nil, edited)
	if k := knownIndexes(t, up); len(k) != 0 {
		t.Fatalf("a materially changed finding is reported as known: %v", k)
	}
	if !blocks(v, "py.cmdi") {
		t.Fatalf("the changed code did not block: %v", v["reasons"])
	}

	// 5. Another tenant reporting the same results learns nothing about this
	// tenant's decisions.
	ocfg := r.trust(r.other, cirun.Rules{Owners: []string{"acme"}})
	up, _ = run(r.other.String(), ocfg.Audience, "main", strings.Repeat("5", 40), "5", nil, cmdi, md5)
	if k := knownIndexes(t, up); len(k) != 0 {
		t.Fatalf("another tenant's decisions leaked: %v", k)
	}

	// 6. An exception that expired no longer hides or passes the finding.
	if _, err := r.db.ExecContext(ctx, `UPDATE suppression_rules SET expires_at = NOW() - interval '1 minute'
		WHERE tenant_id = $1 AND rule_id = 'py.md5'`, r.tenant.String()); err != nil {
		t.Fatal(err)
	}
	up, v = run(r.tenant.String(), cfg.Audience, "feature/c", strings.Repeat("6", 40), "6", nil, md5)
	// (It is pre-existing on the default branch, so the default policy, new
	// findings only, lists it as pre-existing rather than accepted.)
	if acc, _ := summary(v); acc != 0 || knownCount(t, up) != 0 {
		t.Fatalf("expired exception still honored: accepted %d known %v", acc, up["known"])
	}
}

// Info matches of a template scanner become exposures and leave the report
// before its findings are stored. The job is still told about its accepted
// result by the place that result has in the report it uploaded, never about
// the one next to it.
func TestCIKnownFindings_InfoMatchesKeepThePlaces(t *testing.T) {
	r := newCIRigWith(t, cirunapp.Config{WebBaseURL: "https://console.example"}, func(d *cirunapp.Deps) {
		db := &postgres.DB{DB: setupTestDB(t)}
		t.Cleanup(func() { _ = db.Close() })
		d.Ingester.(*ingest.Service).SetTemplateMatchProjector(exposurebridge.NewBridge(
			postgres.NewExposureRepository(db), postgres.NewExposureStateHistoryRepository(db), logger.NewNop()))
	})
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	repo := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"
	run := func(sha string, findings ...ctis.Finding) map[string]any {
		t.Helper()
		code, ex := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "acme/api", "main", strings.Repeat(sha, 40),
			map[string]any{"pipeline_id": sha}))
		if code != http.StatusCreated {
			t.Fatalf("exchange: %d %v", code, ex)
		}
		rep := ciReport(repo, findings...)
		rep.Tool.Name = "nuclei"
		resp, up := r.upload(ex["run_id"].(string), ex["token"].(string), rep)
		if resp.StatusCode != http.StatusAccepted || up["status"] != "applied" {
			t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
		return up
	}
	info := func(n string) ctis.Finding {
		f := ciFinding("Example panel "+n, "panel-"+n, "info", ctis.FindingTypeVulnerability, "deploy/"+n+".yaml", 1)
		f.Tags = []string{"panel"}
		return f
	}
	accepted := ciFinding("Accepted weakness", "weak.accepted", "high", ctis.FindingTypeVulnerability, "app/a.py", 10)
	open := ciFinding("Open weakness", "weak.open", "high", ctis.FindingTypeVulnerability, "app/b.py", 20)
	sent := []ctis.Finding{info("a"), open, info("b"), accepted, info("c"), ciFinding("Third weakness", "weak.third", "high",
		ctis.FindingTypeVulnerability, "app/c.py", 30)}

	if known := knownIndexes(t, run("1", sent...)); len(known) != 0 {
		t.Fatalf("known before a decision = %v", known)
	}
	res, err := r.db.ExecContext(t.Context(), `UPDATE findings SET status = 'accepted', acceptance_expires_at = NOW() + interval '30 days'
		WHERE tenant_id = $1 AND rule_id = 'weak.accepted'`, r.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("accepted %d findings, want 1", n)
	}
	var exposures int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM exposure_events WHERE tenant_id = $1`, r.tenant.String()).Scan(&exposures); err != nil {
		t.Fatal(err)
	}
	if exposures != 3 {
		t.Fatalf("exposures = %d, want the 3 info matches", exposures)
	}

	known := knownIndexes(t, run("2", sent...))
	got := map[string]string{}
	for i, d := range known {
		if i < 0 || i >= len(sent) {
			t.Fatalf("known names result %d of %d", i, len(sent))
		}
		got[sent[i].RuleID] = d
	}
	if want := map[string]string{"weak.accepted": cirun.DecisionAccepted}; !maps.Equal(got, want) {
		t.Fatalf("decided results = %v, want %v", got, want)
	}
}
