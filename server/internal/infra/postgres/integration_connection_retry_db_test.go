package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Only a Jira connection that waits for an answer is due, never a refused,
// disabled or working one, nor one of a suspended organization. A result is
// written only by the test that holds the claim: not over an address, an
// account or a token saved while it ran, nor after another replica took over.
func TestConnectionRetries_DB(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping connection retry DB test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	active, suspended := shared.NewID(), shared.NewID()
	for id, status := range map[shared.ID]string{active: "active", suspended: "suspended"} {
		exec(`INSERT INTO tenants (id, name, slug, status) VALUES ($1::uuid, 'Retry', 'rt-' || $1::text, $2)`, id.String(), status)
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String()) })
	}
	add := func(tenant shared.ID, name, status, next string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url, credentials_encrypted, metadata, next_sync_at)
			VALUES ($1, $2, $3, 'ticketing', 'jira', $4, 'https://jira.example.com', 'old', '{"keep":"me"}', now() + $5::interval)`,
			id.String(), tenant.String(), name, status, next)
		return id
	}
	due := add(active, "waits", "pending", "-1 minute")
	outage := add(active, "outage", "error", "-1 minute")
	account := add(active, "account", "pending", "-1 minute")
	taken := add(active, "taken", "pending", "-1 minute")
	add(active, "later", "pending", "10 minutes")
	add(active, "works", "connected", "-1 minute")
	add(active, "off", "disabled", "-1 minute")
	refused := add(active, "refused", "error", "0")
	exec(`UPDATE integrations SET next_sync_at = NULL WHERE id = $1`, refused.String())
	add(suspended, "suspended", "pending", "-1 minute")

	repo := NewIntegrationRepository(&DB{DB: db})
	list, err := repo.ListConnectionRetries(ctx, time.Now(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*integration.Integration{}
	for _, i := range list {
		if i.TenantID() == active || i.TenantID() == suspended {
			got[i.Name()] = i
		}
	}
	if len(got) != 4 || got["waits"] == nil || got["outage"] == nil || got["account"] == nil || got["taken"] == nil {
		t.Fatalf("due: %v", got)
	}

	read := func(id shared.ID) (status, creds, meta string, next sql.NullTime) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT status, credentials_encrypted, metadata::text, next_sync_at FROM integrations WHERE id = $1`, id.String()).
			Scan(&status, &creds, &meta, &next); err != nil {
			t.Fatal(err)
		}
		return status, creds, meta, next
	}
	claim := func(i *integration.Integration, expected *time.Time, in time.Duration) time.Time {
		t.Helper()
		at := time.Now().Add(in)
		if won, err := repo.ClaimSyncDue(ctx, active, i.ID(), expected, at); !won || err != nil {
			t.Fatalf("claim: %v %v", won, err)
		}
		return at
	}
	i := got["waits"]
	claimed := claim(i, i.NextSyncAt(), 5*time.Minute)
	next := time.Now().Add(4 * time.Minute)
	i.SetNextSyncAt(&next)
	if ok, err := repo.RecordConnectionCheck(ctx, i, claimed, 3); !ok || err != nil {
		t.Fatalf("record: %v %v", ok, err)
	}
	if status, _, meta, at := read(due); status != "pending" || meta != `{"keep": "me", "connection_retries": 3}` || !at.Valid {
		t.Fatalf("waiting: %s %s %v", status, meta, at)
	}
	claimed = claim(i, &next, 5*time.Minute)
	i.SetConnected()
	i.SetNextSyncAt(nil)
	if ok, err := repo.RecordConnectionCheck(ctx, i, claimed, 0); !ok || err != nil {
		t.Fatalf("record: %v %v", ok, err)
	}
	if status, _, meta, at := read(due); status != "connected" || meta != `{"keep": "me"}` || at.Valid {
		t.Fatalf("answered: %s %s %v", status, meta, at)
	}

	late := func(what string, i *integration.Integration, claimed time.Time, want string) {
		t.Helper()
		i.SetConnected()
		i.SetNextSyncAt(nil)
		if ok, err := repo.RecordConnectionCheck(ctx, i, claimed, 0); ok || err != nil {
			t.Errorf("%s: the late result was stored: %v %v", what, ok, err)
		}
		if status, _, _, at := read(i.ID()); status != want || !at.Valid {
			t.Errorf("%s: %s, next test %v; want %s and a next test", what, status, at, want)
		}
	}
	// The credentials and the address are compared as well as the claim.
	o := got["outage"]
	claimed = claim(o, o.NextSyncAt(), 5*time.Minute)
	exec(`UPDATE integrations SET credentials_encrypted = 'new' WHERE id = $1`, outage.String())
	late("a new token", o, claimed, "error")

	// The account is in the config: neither the credentials nor the address
	// change with it.
	a := got["account"]
	claimed = claim(a, a.NextSyncAt(), 5*time.Minute)
	saved, err := repo.GetByID(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	saved.SetConfig(map[string]any{"email": "other@example.com"})
	saved.EndProof()
	again := time.Now().Add(5 * time.Minute)
	saved.SetNextSyncAt(&again)
	if err := repo.Update(ctx, saved); err != nil {
		t.Fatal(err)
	}
	late("a new account", a, claimed, "pending")

	// The test took longer than its claim and another replica took it over.
	k := got["taken"]
	claimed = claim(k, k.NextSyncAt(), -time.Second)
	second := claim(k, &claimed, 5*time.Minute)
	late("taken over", k, claimed, "pending")
	if ok, err := repo.RecordConnectionCheck(ctx, k, second, 0); !ok || err != nil {
		t.Errorf("the replica that holds the claim: %v %v", ok, err)
	}
	if status, _, _, _ := read(taken); status != "connected" {
		t.Errorf("after the holder's result: %s", status)
	}
}
