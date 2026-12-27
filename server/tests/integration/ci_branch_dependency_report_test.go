package integration

// A dependency report with a package graph (an npm lockfile) names each
// finding's package by dependency_ref. A run off the default branch does not
// write the repository's package list; its findings are stored and judged all
// the same, with the package facts the default branch's findings have.

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ciGraphReport is the npm fixture as the CI image sends it: every finding
// names its package in the report's list.
func ciGraphReport(t *testing.T, repo string) ctis.Report {
	t.Helper()
	rep := ciSCAFixture(t, repo)
	ids := map[string]string{}
	for _, d := range rep.Dependencies {
		ids[d.PURL] = d.ID
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.DependencyRef = ids[f.Vulnerability.PURL]; f.DependencyRef == "" {
			t.Fatalf("%s names no package of the fixture", f.RuleID)
		}
	}
	return rep
}

// packageFacts reads what each dependency finding of the tenant says about
// its package: the whole stored metadata, the place and the message.
func packageFacts(t *testing.T, r *ciRig, tenant shared.ID) map[string]string {
	t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT rule_id, jsonb_build_object('fixed', metadata->'fixed_versions',
			'dependency', metadata->'dependency', 'path', file_path, 'line', start_line, 'title', title, 'severity', severity)
		FROM findings WHERE tenant_id = $1 AND rule_id LIKE 'CVE-%'`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var rule string
		var facts json.RawMessage
		if err := rows.Scan(&rule, &facts); err != nil {
			t.Fatal(err)
		}
		out[rule] = string(facts)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCIBranchDependencyReportIsStored(t *testing.T) {
	const mainSHA, branchSHA = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	for name, c := range map[string]struct {
		ref  string
		over map[string]any
	}{
		"branch":        {"release/2.4", nil},
		"merge request": {"fix/qs", map[string]any{"pipeline_source": "merge_request_event"}},
		"tag":           {"v2.4.0", map[string]any{"ref_type": "tag"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCIRig(t)
			repo := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"
			scan := func(tenant shared.ID, cfg *cirun.TrustConfig, ref, sha string, over map[string]any, rep ctis.Report) {
				t.Helper()
				claims := map[string]any{"pipeline_id": sha[:6]}
				for k, v := range over {
					claims[k] = v
				}
				code, ex := r.exchange(tenant, r.idp.token(t, cfg.Audience, "acme/api", ref, sha, claims))
				if code != http.StatusCreated {
					t.Fatalf("exchange: %d %v", code, ex)
				}
				run, tok := ex["run_id"].(string), ex["token"].(string)
				if resp, out := r.upload(run, tok, rep); resp.StatusCode != http.StatusAccepted || out["status"] != "applied" {
					t.Fatalf("upload of %s: %d %v", ref, resp.StatusCode, out)
				}
				resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil)
				if resp.StatusCode != http.StatusOK || hasReason(v, cirun.ReasonUploadNotApplied) {
					t.Fatalf("verdict of %s: %d %v", ref, resp.StatusCode, v)
				}
			}
			// The same report from the default branch of another organization
			// is the measure: the same findings, the same package facts.
			scan(r.other, r.trust(r.other, cirun.Rules{Owners: []string{"acme"}}), "main", mainSHA, nil, ciGraphReport(t, repo))
			want := packageFacts(t, r, r.other)
			if len(want) != 3 {
				t.Fatalf("the default branch stored %d findings, want 3", len(want))
			}

			// Here main is scanned clean first, so the default branch is known.
			cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
			scan(r.tenant, cfg, "main", mainSHA, nil, ciReport(repo, ciFinding("Low", "go.low", "low", ctis.FindingTypeVulnerability, "a.go", 1)))
			scan(r.tenant, cfg, c.ref, branchSHA, c.over, ciGraphReport(t, repo))
			if got := packageFacts(t, r, r.tenant); !reflect.DeepEqual(got, want) {
				t.Errorf("package facts off the default branch:\n%v\nwant those of the default branch:\n%v", got, want)
			}
		})
	}
}

// The everyday case: the default branch is scanned first, then a branch and
// a merge request of the same repository send the same graph. Nothing is
// stored twice and nothing known is new; a package a branch adds is the only
// new one.
func TestCIBranchDependencyReportKnownFindings(t *testing.T) {
	r := newCIRig(t)
	repo := strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	mr := map[string]any{"pipeline_source": "merge_request_event"}
	added := func() ctis.Report {
		rep := ciGraphReport(t, repo)
		const id, purl = "minimist@1.2.0", "pkg:npm/minimist@1.2.0"
		rep.Dependencies = append(rep.Dependencies, ctis.Dependency{ID: id, Name: "minimist", Version: "1.2.0", PURL: purl,
			Relationship: rep.Dependencies[0].Relationship})
		f := rep.Findings[0]
		v := *f.Vulnerability
		v.PURL, v.PackageName, v.InstalledVersion, v.FixedVersions, v.DependencyPath = purl, "minimist", "1.2.0", []string{"1.2.6"}, []string{id}
		v.IDs = append(v.IDs[:0:0], v.IDs...)
		v.IDs[0].ID = "CVE-2021-44906"
		f.Vulnerability, f.DependencyRef, f.RuleID = &v, id, "CVE-2021-44906"
		f.Title, f.Fingerprint = "minimist: prototype pollution", strings.Repeat("ab", 32)
		rep.Findings = append(rep.Findings, f)
		return rep
	}
	for i, c := range []struct {
		name, ref   string
		over        map[string]any
		rep         ctis.Report
		isNew, rows int
	}{
		{"default branch", "main", nil, ciGraphReport(t, repo), -1, 3},
		{"branch", "release/2.4", nil, ciGraphReport(t, repo), 0, 3},
		{"merge request", "fix/qs", mr, ciGraphReport(t, repo), 0, 3},
		{"branch that adds a package", "feature/args", nil, added(), 1, 4},
		{"its merge request", "feature/args", mr, added(), 1, 4},
		{"default branch again", "main", nil, ciGraphReport(t, repo), 0, 4},
	} {
		sha := strings.Repeat(string(rune('1'+i)), 40)
		claims := map[string]any{"pipeline_id": sha[:6]}
		for k, v := range c.over {
			claims[k] = v
		}
		code, ex := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "acme/api", c.ref, sha, claims))
		if code != http.StatusCreated {
			t.Fatalf("%s: exchange: %d %v", c.name, code, ex)
		}
		run, tok := ex["run_id"].(string), ex["token"].(string)
		if resp, out := r.upload(run, tok, c.rep); resp.StatusCode != http.StatusAccepted || out["status"] != "applied" {
			t.Fatalf("%s: upload: %d %v", c.name, resp.StatusCode, out)
		}
		resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", tok, nil)
		sum, _ := v["summary"].(map[string]any)
		if resp.StatusCode != http.StatusOK || sum == nil {
			t.Fatalf("%s: verdict: %d %v", c.name, resp.StatusCode, v)
		}
		if c.isNew >= 0 && sum["new"].(float64) != float64(c.isNew) {
			t.Errorf("%s: %v new, want %d (%v)", c.name, sum["new"], c.isNew, sum)
		}
		if got := packageFacts(t, r, r.tenant); len(got) != c.rows {
			t.Errorf("%s: %d dependency findings by rule, want %d", c.name, len(got), c.rows)
		}
		var rows int
		if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE tenant_id = $1 AND rule_id LIKE 'CVE-%'`,
			r.tenant.String()).Scan(&rows); err != nil || rows != c.rows {
			t.Errorf("%s: %d dependency findings stored, want %d (%v)", c.name, rows, c.rows, err)
		}
	}
}
