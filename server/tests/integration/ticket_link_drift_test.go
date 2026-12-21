package integration

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
)

// The daily check of linked issues reads active links only, never-checked
// first, and records a check only on the named tenant's links.
func TestTicketLinks_DriftCheck(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping ticket link DB test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "database not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	type ten struct{ id, intg, asset, finding shared.ID }
	mk := func() ten {
		x := ten{shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'TL', $2)`, []any{x.id.String(), "tl-" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")}},
			{`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url) VALUES ($1, $2, 'j', 'ticketing', 'jira', 'connected', 'https://acme.atlassian.net')`, []any{x.intg.String(), x.id.String()}},
			{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'a', 'repository')`, []any{x.asset.String(), x.id.String()}},
			{`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint) VALUES ($1, $2, $3, 'manual', 'm', 'x', 'high', $4)`, []any{x.finding.String(), x.id.String(), x.asset.String(), uuid.NewString()}},
		} {
			if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			bg := context.Background()
			_, _ = db.ExecContext(bg, `DELETE FROM ticket_links WHERE tenant_id = $1`, x.id.String())
			_, _ = db.ExecContext(bg, `DELETE FROM findings WHERE tenant_id = $1`, x.id.String())
			_, _ = db.ExecContext(bg, `DELETE FROM assets WHERE tenant_id = $1`, x.id.String())
			_, _ = db.ExecContext(bg, `DELETE FROM integrations WHERE tenant_id = $1`, x.id.String())
			_, _ = db.ExecContext(bg, `DELETE FROM tenants WHERE id = $1`, x.id.String())
		})
		return x
	}
	a, b := mk(), mk()
	repo := postgres.NewTicketLinkRepository(&postgres.DB{DB: db})

	link := func(x ten, key string) *ticketlink.Link {
		l, err := ticketlink.New(x.id, x.intg, ticketlink.ForFinding(x.finding), key, "", "https://acme.atlassian.net", "https://acme.atlassian.net/browse/"+key, ticketlink.RoleOwn, ticketlink.SourcePerson, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Create(ctx, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	la, lb, gone := link(a, "SEC-1"), link(b, "SEC-2"), link(a, "SEC-3")
	if err := repo.SetState(ctx, a.id, gone.ID, ticketlink.StateDeleted); err != nil {
		t.Fatal(err)
	}
	due := func() map[shared.ID]bool {
		ls, err := repo.LinksForDriftCheck(ctx, time.Now().Add(-24*time.Hour), 1000)
		if err != nil {
			t.Fatal(err)
		}
		out := map[shared.ID]bool{}
		for _, l := range ls {
			out[l.ID] = true
		}
		return out
	}
	got := due()
	if !got[la.ID] || !got[lb.ID] || got[gone.ID] {
		t.Fatalf("due: a=%v b=%v deleted=%v", got[la.ID], got[lb.ID], got[gone.ID])
	}
	// Tenant B's id with tenant A's link: nothing recorded.
	if err := repo.MarkDriftChecked(ctx, b.id, []shared.ID{la.ID}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !due()[la.ID] {
		t.Fatal("another tenant's call recorded a check on tenant A's link")
	}
	if err := repo.MarkDriftChecked(ctx, a.id, []shared.ID{la.ID}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := due(); got[la.ID] || !got[lb.ID] {
		t.Fatalf("after the check: a=%v b=%v", got[la.ID], got[lb.ID])
	}
}
