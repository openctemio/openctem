package integration

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// storedAs puts a repository asset into the tenant as an import or an add
// left it.
func (r *ciRig) storedAs(name, fullName, webURL string) string {
	r.t.Helper()
	ctx, id := context.Background(), shared.NewID().String()
	if _, err := r.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status)
		VALUES ($1, $2, $3, 'repository', 'medium', 'active')`, id, r.tenant.String(), name); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.db.ExecContext(ctx, `INSERT INTO asset_repositories (asset_id, full_name, web_url, visibility)
		VALUES ($1, $2, NULLIF($3, ''), 'private') ON CONFLICT (asset_id) DO UPDATE
		SET full_name = EXCLUDED.full_name, web_url = EXCLUDED.web_url`, id, fullName, webURL); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// repositoryNames is the tenant's repositories, name by asset id.
func (r *ciRig) repositoryNames() map[string]string {
	r.t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT id, name FROM assets WHERE tenant_id = $1 AND asset_type = 'repository'`, r.tenant.String())
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			r.t.Fatal(err)
		}
		out[id] = name
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// A code host on a port of its own: a repository imported before, named
// without the port, stays the one asset of its jobs and keeps its name. The
// report, the verdict and a second exchange of the token work with that name.
func TestCIRepositoryPort_ImportedWithoutThePort(t *testing.T) {
	r := newCIRig(t)
	r.svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(r.db))
	r.idp.url = "https://example.com:8443"
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	const name = "example.com/acme/api"
	id := r.storedAs(name, "acme/api", "")
	for n := range 2 {
		tok := r.idp.token(t, cfg.Audience, "acme/api", "main", "5555555555555555555555555555555555555555",
			map[string]any{"job_id": fmt.Sprint(801 + n), "pipeline_id": fmt.Sprint(2001 + n)})
		code, ex := r.exchange(r.tenant, tok)
		if code != http.StatusCreated || ex["repository"] != name {
			t.Fatalf("exchange %d: %d %v", n, code, ex)
		}
		if code, again := r.exchange(r.tenant, tok); code != http.StatusCreated || again["run_id"] != ex["run_id"] {
			t.Fatalf("the same token again: %d %v", code, again)
		}
		run, _ := ex["run_id"].(string)
		token, _ := ex["token"].(string)
		if resp, out := r.upload(run, token, ciReport(name,
			ciFinding("Weak hash", "go.weak-hash", "medium", ctis.FindingTypeVulnerability, "hash.go", 10))); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("upload: %d %v", resp.StatusCode, out)
		}
		if resp, v := r.post("/api/v1/ci/runs/"+run+"/evaluate", token, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
	}
	if got := r.repositoryNames(); len(got) != 1 || got[id] != name {
		t.Fatalf("stored %v, want only %s with its name", got, id)
	}
	var findings int
	if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE tenant_id = $1 AND asset_id = $2`,
		r.tenant.String(), id).Scan(&findings); err != nil || findings != 1 {
		t.Fatalf("%d findings on the repository (%v), want 1", findings, err)
	}
}

// Jenkins names the repository by its address, port included.
func TestCIRepositoryPort_Jenkins(t *testing.T) {
	const at8443, at3000 = "https://git.example.com:8443/acme/api.git", "https://git.example.com:3000/acme/api.git"
	setup := func(t *testing.T) (*providerRig, func(job, address string) string) {
		t.Helper()
		r := newProviderRig(t)
		r.svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(r.db))
		issuer := r.idp.srv.URL + "/oidc"
		cfg := r.trustFor(r.tenant, cirun.ProviderJenkins, issuer, cirun.Rules{Owners: []string{"acme"}, Refs: []string{"main"}})
		return r, func(job, address string) string {
			t.Helper()
			code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
				"iss": issuer, "sub": "https://jenkins.example.com/job/acme/job/" + job + "/job/main/", "aud": cfg.Audience,
				"build_number": 42, "repository": address, "branch": "main", "sha": pSHA,
			}, map[string]any{"jti": shared.NewID().String()}), nil)
			if code != http.StatusCreated {
				t.Fatalf("exchange: %d %v", code, ex)
			}
			id, _ := ex["run_id"].(string)
			run, err := r.repo.GetRun(context.Background(), r.tenant, shared.MustIDFromString(id))
			if err != nil {
				t.Fatal(err)
			}
			return run.RepositoryAssetID.String()
		}
	}
	for _, c := range []struct{ name, stored, web, address string }{
		{"added or reported with the port", "git.example.com:8443/acme/api", "https://git.example.com:8443/acme/api", at8443},
		{"reported by Jenkins before, without the port", "git.example.com/acme/api", "", at8443},
		{"a host without a dot", "gitlab/acme/api", "", "https://gitlab:8443/acme/api.git"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, job := setup(t)
			id := r.storedAs(c.stored, "acme/api", c.web)
			if got := job("api", c.address); got != id {
				t.Errorf("the job reports on %s, want %s", got, id)
			}
			if got := r.repositoryNames(); len(got) != 1 || got[id] != c.stored {
				t.Errorf("stored %v", got)
			}
		})
	}
	t.Run("the only one with the path on the host, at another port", func(t *testing.T) {
		r, job := setup(t)
		id := r.storedAs("git.example.com:8443/acme/api", "acme/api", "https://git.example.com:8443/acme/api")
		if got := job("api", at3000); got != id {
			t.Errorf("the job reports on %s, want %s", got, id)
		}
		if got := r.repositoryNames(); len(got) != 1 || got[id] != "git.example.com:8443/acme/api" {
			t.Errorf("stored %v", got)
		}
	})
	t.Run("the only one was made by a job", func(t *testing.T) {
		r, job := setup(t)
		first := job("api", at8443)
		if got := job("api-two", at3000); got != first || len(r.repositoryNames()) != 1 {
			t.Errorf("the second job reports on %s, want %s; stored %v", got, first, r.repositoryNames())
		}
	})
	two := func(r *providerRig) (string, string) {
		return r.storedAs("git.example.com:8443/acme/api", "acme/api", "https://git.example.com:8443/acme/api"),
			r.storedAs("git.example.com:3000/acme/api", "acme/api", "https://git.example.com:3000/acme/api")
	}
	t.Run("two of them: the port decides", func(t *testing.T) {
		r, job := setup(t)
		first, second := two(r)
		if a, b := job("api", at8443), job("api-two", at3000); a != first || b != second || len(r.repositoryNames()) != 2 {
			t.Errorf("the jobs report on %s and %s, want %s and %s", a, b, first, second)
		}
	})
	t.Run("two of them, and the port is neither's", func(t *testing.T) {
		r, job := setup(t)
		first, second := two(r)
		got := job("api", "https://git.example.com:9000/acme/api.git")
		names := r.repositoryNames()
		if got == first || got == second || len(names) != 3 || names[got] != "git.example.com:9000/acme/api" {
			t.Errorf("the job reports on %s; stored %v", got, names)
		}
	})
	t.Run("a job that reports already stays on its asset", func(t *testing.T) {
		r, job := setup(t)
		id := job("api", at8443)
		r.storedAs("git.example.com:3000/acme/api", "acme/api", "https://git.example.com:3000/acme/api")
		if got := job("api", at3000); got != id || r.repositoryNames()[id] != reportedAPI {
			t.Errorf("the job reports on %s, want %s; stored %v", got, id, r.repositoryNames())
		}
	})
	t.Run("a row that names no server is not taken", func(t *testing.T) {
		r, job := setup(t)
		id := r.storedAs("acme/api", "acme/api", "")
		if job("api", at8443) == id {
			t.Error("the job reports on a repository of an unknown server")
		}
	})
}

// reportedAPI is how every report names acme/api on git.example.com, whatever
// the port of the server.
const reportedAPI = "git.example.com/acme/api"

// A report never names a port. The job's findings land on its repository on
// the server with its own port, not on the one of the same path beside it, and
// a report on that path elsewhere is refused.
func TestCIRepositoryPort_ReportWithoutThePort(t *testing.T) {
	const address, reported = "https://git.example.com:8443/acme/api", reportedAPI
	sarif := map[string]any{"version": "2.1.0", "runs": []any{map[string]any{
		"tool": map[string]any{"driver": map[string]any{"name": "semgrep"}},
		"results": []any{map[string]any{"ruleId": "go.weak-hash", "level": "error", "message": map[string]any{"text": "Weak hash"},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": "hash.go"}, "region": map[string]any{"startLine": 10}}}}}}}}}
	finding := ciFinding("Weak hash", "go.weak-hash", "medium", ctis.FindingTypeVulnerability, "hash.go", 10)
	for _, c := range []struct {
		name   string
		stored bool
		body   any
	}{
		{"a stored repository", true, ciReport(reported, finding)},
		{"a stored repository, tool file", true, sarif},
		{"a new repository", false, ciReport(reported, finding)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newProviderRig(t)
			r.svc.SetRepositoryIdentity(postgres.NewRepositoryIdentityRepository(r.db))
			want, name := 1, reported
			if c.stored {
				name = "git.example.com:8443/acme/api"
				r.storedAs("git.example.com:8443/acme/api", "acme/api", address)
				r.storedAs(reported, "acme/api", "https://"+reported)
				want = 2
			}
			issuer := r.idp.srv.URL + "/oidc"
			cfg := r.trustFor(r.tenant, cirun.ProviderJenkins, issuer, cirun.Rules{Owners: []string{"acme"}, Refs: []string{"main"}})
			code, ex := r.exchangeWith(r.tenant, r.idp.sign(t, map[string]any{
				"iss": issuer, "sub": "https://jenkins.example.com/job/acme/job/api/job/main/", "aud": cfg.Audience,
				"build_number": 42, "repository": address + ".git", "branch": "main", "sha": pSHA,
			}, map[string]any{"jti": shared.NewID().String()}), nil)
			if code != http.StatusCreated {
				t.Fatalf("exchange: %d %v", code, ex)
			}
			run, _ := ex["run_id"].(string)
			token, _ := ex["token"].(string)
			if resp, out := r.upload(run, token, ciReport("git.example.com/acme/other", finding)); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("a report on another repository: %d %v", resp.StatusCode, out)
			}
			if resp, out := r.upload(run, token, c.body); resp.StatusCode != http.StatusAccepted {
				t.Fatalf("upload: %d %v", resp.StatusCode, out)
			}
			var on string
			if err := r.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(a.name, ' '), '') FROM findings f
				JOIN assets a ON a.id = f.asset_id WHERE f.tenant_id = $1`, r.tenant.String()).Scan(&on); err != nil {
				t.Fatal(err)
			}
			if on != name {
				t.Errorf("the finding is on %q", on)
			}
			if got := r.repositoryNames(); len(got) != want {
				t.Errorf("stored %v, want %d", got, want)
			}
		})
	}
}
