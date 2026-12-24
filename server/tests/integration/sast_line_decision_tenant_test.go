package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Another organization's keys are neither read nor written.
func TestLineDecision_StaysInsideTheOrganization(t *testing.T) {
	s := newLineScans(t)
	s.ingest(s.whole(evalLine(10, "")))
	s.decide()
	fp := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
	id, err := shared.IDFromString(s.text(`SELECT id::text FROM findings WHERE tenant_id = $1`))
	if err != nil {
		t.Fatal(err)
	}
	other := s.newTenant("semgrep")
	repo := postgres.NewFindingRepository(&postgres.DB{DB: s.db})
	own, err := repo.StoredEvidence(context.Background(), s.tn.tenant, []string{fp})
	if e, ok := own[fp]; err != nil || !ok || !e.Decided || !e.Keyed || e.On != "" {
		t.Fatalf("own = %+v, %v", own, err)
	}
	got, err := repo.StoredEvidence(context.Background(), other.tenant, []string{fp})
	if err != nil || len(got) != 0 {
		t.Fatalf("another organization reads %+v, %v", got, err)
	}
	if err := repo.LinkSeparateFindings(context.Background(), other.tenant, []vulnerability.SeparateFinding{{FindingID: id, StoredFingerprint: fp}}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_activities WHERE activity_type = 'linked' AND (finding_id = $1 OR tenant_id = $2)`,
		id.String(), other.tenant.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d entries, %v", n, err)
	}
}
