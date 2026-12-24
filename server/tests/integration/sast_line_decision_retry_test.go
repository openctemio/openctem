package integration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A lookup that always fails ends at the retry limit of every report: the
// upload has failed, the run says why, and nothing was stored.
func TestLineDecision_LookupAlwaysFailsEndsAtTheRetryLimit(t *testing.T) {
	ff := &flakyDecisions{}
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
	s := &twinScans{ciRig: r, aud: cfg.Audience, repo: strings.ToLower(strings.TrimPrefix(r.idp.url, "https://")) + "/acme/api"}
	s.scan("main", twinCommit(1), s.report(ctis.CoverageFull, sastWithCode("Eval", "py.eval", "app/eval.py", 10, "")))
	s.exec(`UPDATE findings SET status = 'false_positive', resolution = 'false_positive' WHERE tenant_id = $1`, s.tenant.String())
	before := s.stored()

	id, tok := s.exchange("feature/copy", twinCommit(2))
	ff.fails.Store(1 << 30)
	_, up := s.post("/api/v1/ci/runs/"+id+"/results", tok, s.report(ctis.CoveragePartial, evalAt(10)))
	upload := up["upload_id"].(string)
	s.drain()
	for n := 1; n < ingestjob.DefaultMaxAttempts; n++ {
		if got := s.uploadState(id, tok, upload); got == "failed" || got == "applied" {
			t.Fatalf("after %d attempts the upload is %q", n, got)
		}
		s.retryNow()
	}
	if got := s.uploadState(id, tok, upload); got != "failed" {
		t.Fatalf("after the last attempt the upload is %q", got)
	}
	if n := s.count(`SELECT count(*) FROM ingest_jobs WHERE tenant_id = $1 AND status = 'dead' AND attempts = max_attempts
		AND error LIKE '%findings step%' AND public_error <> ''`, s.tenant.String()); n != 1 {
		t.Errorf("%d jobs ended with their attempts used up and a reason, want 1", n)
	}
	calls := ff.fails.Load()
	s.retryNow()
	if ff.fails.Load() != calls {
		t.Error("the report ran again after its last attempt")
	}
	if got := s.stored(); got != before {
		t.Errorf("the attempts stored something: %v, before %v", got, before)
	}
	resp, v := s.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{})
	if resp.StatusCode != http.StatusOK || v["verdict"] != "fail" || !hasReason(v, cirun.ReasonUploadNotApplied) {
		t.Errorf("the run: %d %v", resp.StatusCode, v)
	}
}
