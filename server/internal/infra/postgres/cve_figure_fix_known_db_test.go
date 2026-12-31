package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func (f markFixture) storedFixKnown(ctx context.Context, t *testing.T, id shared.ID) sql.NullBool {
	t.Helper()
	var v sql.NullBool
	if err := f.db.QueryRowContext(ctx, `SELECT fix_known FROM findings WHERE tenant_id = $1 AND id = $2`,
		f.tenant.String(), id.String()).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The database computes findings.fix_known when a write names the documents it
// comes from, and leaves it alone otherwise.
func TestFixKnownColumn_FollowsTheDocuments_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	want := func(when string, w sql.NullBool) {
		t.Helper()
		if got := f.storedFixKnown(ctx, t, f.finding); got != w {
			t.Errorf("%s: fix_known %+v, want %+v", when, got, w)
		}
	}
	yes, no := sql.NullBool{Bool: true, Valid: true}, sql.NullBool{Valid: true}
	want("a new finding without a fix", no)

	f.updateFinding(ctx, t, f.finding, `remediation = '{"fix_available": true}'`)
	want("remediation says a fix is available", yes)
	f.updateFinding(ctx, t, f.finding, `remediation = NULL, metadata = '{"fixed_versions": []}'`)
	want("an empty list of fixed versions", no)
	f.updateFinding(ctx, t, f.finding, `metadata = '{"fixed_versions": ["1.2"]}'`)
	want("a fixed version", yes)

	// Not computed yet (a row from before the column): only a write of the
	// documents fills it.
	f.updateFinding(ctx, t, f.finding, `fix_known = NULL`)
	f.updateFinding(ctx, t, f.finding, `last_seen_at = now(), status = 'confirmed'`)
	want("a write that does not name the documents", sql.NullBool{})
}

// Readers take the stored value; a row without one is read from its documents,
// and a fixed_versions that is not a list is no fix and no error.
func TestFixKnown_ReadersPreferTheColumn_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	read := func(when string, want bool) {
		t.Helper()
		var view, list bool
		if err := f.db.QueryRowContext(ctx, `SELECT v.fix_known, `+vulnerability.FindingFixKnownSQL("findings")+`
			FROM findings JOIN cve_figure_inputs v ON v.id = findings.id
			WHERE findings.tenant_id = $1 AND findings.id = $2`, f.tenant.String(), f.finding.String()).Scan(&view, &list); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if view != want || list != want {
			t.Errorf("%s: view %v, list %v, want %v", when, view, list, want)
		}
	}
	// Written without naming the documents, so the trigger does not run.
	f.updateFinding(ctx, t, f.finding, `fix_known = true`)
	read("stored yes, documents say nothing", true)

	f.updateFinding(ctx, t, f.finding, `metadata = '{"fixed_versions": ["1.2"]}'`)
	f.updateFinding(ctx, t, f.finding, `fix_known = NULL`)
	read("not computed, a fixed version", true)

	for _, doc := range []string{`"1.2"`, `{"a": "1.2"}`, `12`, `null`} {
		f.updateFinding(ctx, t, f.finding, `metadata = '{"fixed_versions": `+doc+`}'`)
		f.updateFinding(ctx, t, f.finding, `fix_known = NULL`)
		read("not computed, fixed_versions "+doc, false)
	}
}
