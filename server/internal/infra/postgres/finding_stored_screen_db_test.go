package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneTenant []shared.ID

func (o oneTenant) ListActiveTenantIDs(context.Context) ([]shared.ID, error) { return o, nil }

func (f *coverageFixture) answered(t *testing.T, statuses ...int) shared.ID {
	t.Helper()
	id := f.finding(t, f.host, "nuclei", shared.NewID().String(), nil)
	for _, status := range statuses {
		f.exec(t, `INSERT INTO finding_evidence (tenant_id, finding_id, origin, kind, content, content_sha256)
			VALUES ($1, $2, 'detection', 'http_exchange', $3::jsonb, 'x')`, f.tenant, id,
			fmt.Sprintf(`{"kind":"http_exchange","http":{"response":{"status":%d,"body":"Access denied"}}}`, status))
	}
	return id
}

func (f *coverageFixture) held(t *testing.T, id shared.ID) (string, int) {
	t.Helper()
	var state string
	var rows int
	if err := f.db.QueryRowContext(t.Context(), `SELECT f.verification_state, (SELECT count(*) FROM finding_activities a
		WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.source = 'held_for_a_check')
		FROM findings f WHERE f.id = $1`, id.String()).Scan(&state, &rows); err != nil {
		t.Fatal(err)
	}
	return state, rows
}

// A finding stored before the refusal rule is held from its evidence, once;
// one a person confirmed, one with a clean answer and another organization's
// are left alone, and a held finding is no longer closed by a platform rule.
func TestRescreenStoredEvidence_DB(t *testing.T) {
	f := newCoverageFixture(t)
	other := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx := context.Background()

	old := f.answered(t, 403, 401)
	clean := f.answered(t, 403, 200)
	confirmed := f.answered(t, 403)
	f.exec(t, `INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes, source)
		VALUES ($1, $2, 'status_changed', 'user', '{"new_status":"confirmed"}', 'ui')`, f.tenant, confirmed)
	theirs := other.answered(t, 403)

	sweep := ingest.NewStoredScreen(repo, oneTenant{f.tenant}, logger.NewNop())
	n, err := sweep.Sweep(ctx)
	if err != nil || n != 1 {
		t.Fatalf("sweep held %d, %v; want 1", n, err)
	}
	if s, rows := f.held(t, old); s != "held" || rows != 1 {
		t.Fatalf("old finding: %s, %d timeline rows", s, rows)
	}
	for name, id := range map[string]shared.ID{"clean answer": clean, "confirmed": confirmed} {
		if s, rows := f.held(t, id); s != "unchecked" || rows != 0 {
			t.Errorf("%s: %s, %d timeline rows", name, s, rows)
		}
	}
	if s, _ := other.held(t, theirs); s != "unchecked" {
		t.Errorf("another organization's finding: %s", s)
	}
	if n, err := sweep.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("second run held %d, %v", n, err)
	}
	// A person releases it: the sweep does not hold it again.
	f.exec(t, `UPDATE findings SET verification_state = 'unchecked', hold_reasons = '{}' WHERE id = $1`, old)
	if n, err := sweep.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("after a release: held %d, %v", n, err)
	}

	var closeable int
	f.exec(t, `UPDATE findings SET verification_state = 'held', hold_reasons = '{refused_response}' WHERE id = $1`, old)
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM findings f WHERE f.id = $1 AND `+autoCloseableSQL("f"), old.String()).Scan(&closeable); err != nil {
		t.Fatal(err)
	}
	if closeable != 0 {
		t.Error("a held finding must not be closed by a platform rule")
	}
}

// A finding of an out-of-scope asset is not screened; it is once the asset is
// back in scope.
func TestRescreenLeavesOutOfScopeAssets_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx := context.Background()

	id := f.answered(t, 403)
	f.exec(t, `UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1 AND tenant_id = $2`, f.host, f.tenant)
	// The scope reconciler copies it to the asset's findings.
	f.exec(t, `UPDATE findings SET asset_out_of_scope = true WHERE tenant_id = $1 AND asset_id = $2`, f.tenant, f.host)

	sweep := ingest.NewStoredScreen(repo, oneTenant{f.tenant}, logger.NewNop())
	if n, err := sweep.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("out of scope: held %d, %v; want 0", n, err)
	}
	f.exec(t, `UPDATE assets SET out_of_scope_kind = NULL, out_of_scope_since = NULL WHERE id = $1 AND tenant_id = $2`, f.host, f.tenant)
	f.exec(t, `UPDATE findings SET asset_out_of_scope = false WHERE tenant_id = $1 AND asset_id = $2`, f.tenant, f.host)
	if n, err := sweep.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("back in scope: held %d, %v; want 1", n, err)
	}
	if s, rows := f.held(t, id); s != "held" || rows != 1 {
		t.Fatalf("finding: %s, %d timeline rows", s, rows)
	}
}
