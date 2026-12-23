package integration

// The CI scans of one repository, for the tests of repeated snippets.

import (
	"context"
	"fmt"
	"net/http"

	"github.com/openctemio/ctis/v2"
)

// twinScans runs CI scans of one repository.
type twinScans struct {
	*ciRig
	aud, repo string
	jobs      int
}

func (s *twinScans) exchange(ref, commit string) (id, token string) {
	s.t.Helper()
	s.jobs++
	_, ex := s.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": s.tenant.String(),
		"id_token": s.idp.token(s.t, s.aud, "acme/api", ref, commit, map[string]any{"job_id": fmt.Sprint(s.jobs)})})
	id, _ = ex["run_id"].(string)
	token, _ = ex["token"].(string)
	if id == "" {
		s.t.Fatalf("exchange: %v", ex)
	}
	return id, token
}

func (s *twinScans) report(coverage ctis.CoverageType, findings ...ctis.Finding) *ctis.Report {
	rep := ciReport(s.repo, findings...)
	rep.Metadata.CoverageType = coverage
	return &rep
}

// scan is one run that uploads the reports one after the other.
func (s *twinScans) scan(ref, commit string, reports ...*ctis.Report) {
	s.t.Helper()
	id, tok := s.exchange(ref, commit)
	for _, rep := range reports {
		if resp, up := s.upload(id, tok, rep); resp.StatusCode != http.StatusAccepted {
			s.t.Fatalf("upload: %d %v", resp.StatusCode, up)
		}
	}
	if resp, v := s.post("/api/v1/ci/runs/"+id+"/evaluate", tok, map[string]any{}); resp.StatusCode != http.StatusOK {
		s.t.Fatalf("evaluate: %d %v", resp.StatusCode, v)
	}
}

// lines is "line:status" of the rule's findings, by line ("+rule": covered
// by a suppression rule).
func (s *twinScans) lines(rule string) string {
	s.t.Helper()
	var out string
	if err := s.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(start_line || ':' || status ||
			CASE WHEN EXISTS (SELECT 1 FROM finding_suppressions x WHERE x.finding_id = findings.id) THEN '+rule' ELSE '' END,
			' ' ORDER BY start_line, status), '')
		FROM findings WHERE tenant_id = $1 AND rule_id = $2`, s.tenant.String(), rule).Scan(&out); err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *twinScans) want(what, rule, lines string) {
	s.t.Helper()
	if got := s.lines(rule); got != lines {
		s.t.Errorf("%s: findings %q, want %q", what, got, lines)
	}
}

func (s *twinScans) exec(q string, args ...any) {
	s.t.Helper()
	res, err := s.db.ExecContext(context.Background(), q, args...)
	if err != nil {
		s.t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		s.t.Fatalf("%d rows changed, want 1", n)
	}
}

func twinCommit(n int) string { return fmt.Sprintf("%040x", n) }

func evalAt(line int) ctis.Finding {
	return sastWithCode("Eval", "py.eval", "app/eval.py", line, "eval(x)")
}
