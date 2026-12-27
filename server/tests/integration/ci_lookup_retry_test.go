package integration

// A report is applied only when the lookup that tells copies of the same
// code apart worked: until then the upload is retried, and after the last
// attempt the run has failed. Nothing of it is stored twice, nothing closes.

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// flakyTwinLookups fails the reads of stored copies while states is above zero.
type flakyTwinLookups struct {
	*postgres.FindingRepository
	states atomic.Int32
	err    error
}

func (f *flakyTwinLookups) StoredFindingStates(ctx context.Context, tenantID shared.ID, fps []string) (map[string]vulnerability.StoredKeyState, error) {
	if f.states.Add(-1) >= 0 {
		return nil, f.err
	}
	return f.FindingRepository.StoredFindingStates(ctx, tenantID, fps)
}

func newFlakyTwinScans(t *testing.T) (*twinScans, *flakyTwinLookups) {
	t.Helper()
	ff := &flakyTwinLookups{}
	r := newCIRigWith(t, cirunapp.Config{WebBaseURL: "https://console.example"}, func(d *cirunapp.Deps) {
		sqldb := setupTestDB(t)
		t.Cleanup(func() { _ = sqldb.Close() })
		db := &postgres.DB{DB: sqldb}
		ff.FindingRepository = postgres.NewFindingRepository(db)
		ing := ingest.NewService(postgres.NewAssetRepository(db), ff,
			postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
			postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
			postgres.NewAuditRepository(db), logger.NewNop())
		ing.SetSecretFingerprinter(ciSecretFingerprinter)
		d.Ingester = ing
	})
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	return &twinScans{ciRig: r, aud: cfg.Audience, repo: strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"}, ff
}

// stored is what a scan leaves behind: findings, timeline entries, branch
// sightings and notifications.
func (s *twinScans) stored() (out [4]int) {
	s.t.Helper()
	for i, q := range []string{
		`SELECT count(*) FROM findings WHERE tenant_id = $1`,
		`SELECT count(*) FROM finding_activities WHERE tenant_id = $1`,
		`SELECT count(*) FROM finding_branch_occurrences WHERE tenant_id = $1`,
		`SELECT count(*) FROM notification_outbox WHERE tenant_id = $1`,
	} {
		out[i] = s.count(q, s.tenant.String())
	}
	return out
}

func (s *twinScans) retryNow() {
	s.t.Helper()
	if _, err := s.db.ExecContext(context.Background(), `UPDATE ingest_jobs SET available_at = now() WHERE tenant_id = $1 AND status = 'pending'`, s.tenant.String()); err != nil {
		s.t.Fatal(err)
	}
	s.drain()
}

func (s *twinScans) uploadState(id, tok, upload string) string {
	s.t.Helper()
	resp, st := s.get("/api/v1/ci/runs/"+id+"/results/"+upload, tok)
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("upload status: %d %v", resp.StatusCode, st)
	}
	out, _ := st["status"].(string)
	return out
}

var twinLookupErrors = map[string]error{
	"a lost connection":        &pq.Error{Code: "08006", Message: "connection failure"},
	"a value it never accepts": &pq.Error{Code: "22021", Message: "invalid byte sequence"},
}

// The first report of a run is stored; the lookup of the second one fails
// once. After the retry there is what a run without the failure leaves.
func TestCILookupFails_ThenTheRetryStoresTheSame(t *testing.T) {
	other := func(line int) ctis.Finding {
		return sastWithCode("Exec", "py.exec", "app/exec.py", line, "exec(x)")
	}
	run := func(fail error) [4]int {
		s, ff := newFlakyTwinScans(t)
		s.scan("main", twinCommit(1), s.report(ctis.CoverageFull, evalAt(10), other(3)))
		s.exec(`UPDATE findings SET status = 'accepted' WHERE tenant_id = $1 AND rule_id = 'py.eval'`, s.tenant.String())
		id, tok := s.exchange("feature/copy", twinCommit(2))
		if resp, up := s.upload(id, tok, s.report(ctis.CoveragePartial, other(3), other(9))); resp.StatusCode != http.StatusAccepted || up["status"] != "applied" {
			t.Fatalf("first report: %d %v", resp.StatusCode, up)
		}
		before := s.stored()
		if fail != nil {
			ff.err = fail
			ff.states.Store(1)
		}
		_, up := s.upload(id, tok, s.report(ctis.CoverageIncremental, evalAt(4)))
		if fail != nil {
			if up["status"] == "applied" || up["status"] == "failed" {
				t.Fatalf("the upload is %v after a failed lookup, want it to wait for the retry", up["status"])
			}
			if got := s.stored(); got != before {
				t.Fatalf("stored although the lookup failed: %v, before %v", got, before)
			}
			s.retryNow()
			if got := s.uploadState(id, tok, up["upload_id"].(string)); got != "applied" {
				t.Fatalf("after the retry the upload is %q", got)
			}
		}
		if resp, v := s.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{}); resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
		}
		s.want("the added copy is new, the accepted one keeps its place", "py.eval", "4:new 10:accepted")
		return s.stored()
	}
	want := run(nil)
	for name, err := range twinLookupErrors {
		if got := run(err); got != want {
			t.Errorf("%s: findings, timeline entries, sightings, notifications %v; without the failure %v", name, got, want)
		}
	}
}

// A lookup that always fails ends the run as failed after the last attempt:
// no finding opens or closes. The uploads behind it are applied meanwhile.
func TestCILookupAlwaysFails_TheRunHasFailed(t *testing.T) {
	for name, fail := range twinLookupErrors {
		t.Run(name, func(t *testing.T) {
			s, ff := newFlakyTwinScans(t)
			s.scan("main", twinCommit(1), s.report(ctis.CoverageFull, evalAt(10), evalAt(20)))
			s.exec(`UPDATE findings SET status = 'accepted' WHERE tenant_id = $1 AND start_line = 10`, s.tenant.String())
			before, lines := s.stored(), s.lines("py.eval")

			id, tok := s.exchange("feature/copy", twinCommit(2))
			_, up := s.post("/api/v1/ci/runs/"+id+"/results", tok, s.report(ctis.CoverageIncremental, evalAt(4)))
			upload := up["upload_id"].(string)
			behind, behindTok := s.exchange("feature/other", twinCommit(3))
			_, up = s.post("/api/v1/ci/runs/"+behind+"/results", behindTok, ciReport(s.repo, ciFinding("Dep", "dep", "low", ctis.FindingTypeVulnerability, "go.mod", 1)))
			behindUpload := up["upload_id"].(string)

			ff.err = fail
			ff.states.Store(1 << 30)
			s.drain()
			if got := s.uploadState(behind, behindTok, behindUpload); got != "applied" {
				t.Fatalf("the upload behind the failing one is %q", got)
			}
			after := s.stored()
			for n := 1; n < ingestjob.DefaultMaxAttempts; n++ {
				if got := s.uploadState(id, tok, upload); got == "failed" || got == "applied" {
					t.Fatalf("after %d attempts the upload is %q", n, got)
				}
				s.retryNow()
			}
			if got := s.uploadState(id, tok, upload); got != "failed" {
				t.Fatalf("after the last attempt the upload is %q", got)
			}
			if got := s.stored(); got != after {
				t.Errorf("the attempts stored something: %v, before %v", got, after)
			}
			resp, v := s.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
			if resp.StatusCode != http.StatusOK || v["verdict"] != "fail" || !hasReason(v, cirun.ReasonUploadNotApplied) {
				t.Errorf("the run: %d %v", resp.StatusCode, v)
			}
			if got := s.lines("py.eval"); got != lines {
				t.Errorf("findings %q, before %q", got, lines)
			}
			if n := s.count(`SELECT count(*) FROM finding_closure_proposals WHERE tenant_id = $1`, s.tenant.String()); n != 0 || after[0] != before[0]+1 {
				t.Errorf("%d proposals to close, %d findings, want 0 and %d", n, after[0], before[0]+1)
			}
		})
	}
}
