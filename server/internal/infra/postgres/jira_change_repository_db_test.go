package postgres

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
)

// jiraChangesDB is a migrated private database with two organizations, each
// with one Jira connection on the same site and one linked ticket.
type jiraChangesDB struct {
	t                *testing.T
	db               *DB
	repo             *JiraChangeRepository
	sw               *TicketingSyncSettingsRepository
	tenantA, tenantB shared.ID
	jiraA, jiraB     shared.ID
	ctx              context.Context
}

func newJiraChangesDB(t *testing.T) *jiraChangesDB {
	t.Helper()
	sqlDB := testdb.PrivateDatabase(t, "jira_changes", "../../../migrations")
	h := &jiraChangesDB{t: t, db: &DB{DB: sqlDB}, ctx: context.Background()}
	h.repo, h.sw = NewJiraChangeRepository(h.db), NewTicketingSyncSettingsRepository(h.db)
	h.tenantA, h.jiraA = h.organization("SEC-7", "10007")
	h.tenantB, h.jiraB = h.organization("SEC-8", "10008")
	return h
}

func (h *jiraChangesDB) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.db.ExecContext(h.ctx, q, args...); err != nil {
		h.t.Fatalf("%v\n%s", err, q)
	}
}

func (h *jiraChangesDB) organization(key, issueID string) (tenant, intg shared.ID) {
	tenant, intg = shared.NewID(), shared.NewID()
	asset, finding := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "jc-"+tenant.String())
	h.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url)
		VALUES ($1, $2, 'jira', 'ticketing', 'jira', 'connected', 'https://jira.example.com/')`, intg.String(), tenant.String())
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'h', 'host')`, asset.String(), tenant.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'sca', 't', 'm', 'high', $1::text, 'new')`, finding.String(), tenant.String(), asset.String())
	h.exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_id, external_key, project_key, url, source)
		VALUES ($1, $2, $3, $4, $5, 'SEC', $6, 'platform')`, tenant.String(), intg.String(), finding.String(), issueID, key,
		"https://jira.example.com/browse/"+key)
	return tenant, intg
}

func (h *jiraChangesDB) on(tenant, intg shared.ID) {
	h.t.Helper()
	if err := h.sw.SetFindingFollowsTicket(h.ctx, tenant, intg, true, nil); err != nil {
		h.t.Fatal(err)
	}
}

func (h *jiraChangesDB) claim() []appjira.ChangeRead {
	h.t.Helper()
	got, err := h.repo.ClaimDue(h.ctx, 10, time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	return got
}

func (h *jiraChangesDB) state(tenant, intg shared.ID) *appjira.ReadState {
	h.t.Helper()
	st, err := h.repo.State(h.ctx, tenant, intg)
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func TestJiraChanges_OnlyDueConnectionsAreClaimed_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	if got := h.claim(); len(got) != 0 {
		t.Fatalf("switch off: claimed %d", len(got))
	}
	h.on(h.tenantA, h.jiraA)
	h.on(h.tenantB, h.jiraB)
	h.exec(`UPDATE ticket_links SET state = 'unlinked' WHERE tenant_id = $1`, h.tenantB.String())
	got := h.claim()
	if len(got) != 1 || got[0].TenantID != h.tenantA || got[0].IntegrationID != h.jiraA || got[0].WebhookWorks {
		t.Fatalf("claimed %+v, want only A's (B links no ticket)", got)
	}
	if again := h.claim(); len(again) != 0 {
		t.Fatal("a second replica got the same connection")
	}
	place := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	if err := h.repo.FinishRead(h.ctx, got[0], appjira.ReadResult{ReadFrom: map[string]time.Time{"SEC": place}, OwnAccount: "acct-1", Read: true, NextIn: 2 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if len(h.claim()) != 0 {
		t.Fatal("claimed before it was due")
	}
	if a, err := h.repo.OwnAccount(h.ctx, h.tenantA, h.jiraA); err != nil || a != "acct-1" {
		t.Fatalf("account %q %v", a, err)
	}
	// When it is due again, a disabled connection is not read.
	h.exec(`UPDATE jira_change_reads SET next_run_at = now() WHERE tenant_id = $1`, h.tenantA.String())
	h.exec(`UPDATE integrations SET status = 'disabled' WHERE id = $1`, h.jiraA.String())
	if len(h.claim()) != 0 {
		t.Fatal("a disabled connection was claimed")
	}
	h.exec(`UPDATE integrations SET status = 'connected' WHERE id = $1`, h.jiraA.String())
	got = h.claim()
	if len(got) != 1 || !got[0].ReadFrom["SEC"].Equal(place) {
		t.Fatalf("after it is on again: %+v", got)
	}
	// The tracker asked to wait: a save does not shorten it, and the place stays.
	if err := h.repo.FinishRead(h.ctx, got[0], appjira.ReadResult{ReadFrom: got[0].ReadFrom, Problem: appjira.ReadProblemRateLimit, NextIn: time.Hour, Wait: true}); err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE jira_change_reads SET last_run_at = now() - interval '10 minutes' WHERE tenant_id = $1`, h.tenantA.String())
	h.exec(`UPDATE integrations SET status = 'connected' WHERE id = $1`, h.jiraA.String())
	if len(h.claim()) != 0 {
		t.Fatal("the wait time was not honored")
	}
	if st := h.state(h.tenantA, h.jiraA); st.Failures != 1 || st.Problem != appjira.ReadProblemRateLimit || st.LastSuccessAt == nil {
		t.Fatalf("state = %+v", st)
	}
}

// A lease that ran out goes to another replica; the late one stores nothing.
func TestJiraChanges_LostLeaseStoresNothing_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	h.on(h.tenantA, h.jiraA)
	first := h.claim()[0]
	h.exec(`UPDATE jira_change_reads SET lease_until = now() - interval '1 second' WHERE tenant_id = $1`, h.tenantA.String())
	second := h.claim()
	if len(second) != 1 {
		t.Fatal("an ended lease was not taken over")
	}
	late := map[string]time.Time{"SEC": time.Now()}
	if err := h.repo.FinishRead(h.ctx, first, appjira.ReadResult{ReadFrom: late, NextIn: time.Minute}); err != nil {
		t.Fatal(err)
	}
	var from string
	if err := h.db.QueryRowContext(h.ctx, `SELECT read_from::text FROM jira_change_reads WHERE integration_id = $1`, h.jiraA.String()).Scan(&from); err != nil || from != "{}" {
		t.Fatalf("the late replica moved the place: %s %v", from, err)
	}
	// Off and on again starts over, also for a round still running.
	if err := h.sw.SetFindingFollowsTicket(h.ctx, h.tenantA, h.jiraA, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(h.claim()) != 0 {
		t.Fatal("claimed although off")
	}
	h.on(h.tenantA, h.jiraA)
	if err := h.repo.FinishRead(h.ctx, second[0], appjira.ReadResult{ReadFrom: late, NextIn: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if got := h.claim(); len(got) != 1 || len(got[0].ReadFrom) != 0 || !got[0].StartedAt.After(first.StartedAt) {
		t.Fatalf("after on again: %+v", got)
	}
}

// Everything that writes to a connection (a health check, a connection test, a
// note about a refused ticket) moves its updated_at. None of it may bring a
// round forward: the interval is a promise to the Jira site.
func TestJiraChanges_WritesToTheConnectionKeepTheInterval_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	h.on(h.tenantA, h.jiraA)
	finish := func(res appjira.ReadResult) {
		t.Helper()
		got := h.claim()
		if len(got) != 1 {
			t.Fatalf("claimed %d, want 1", len(got))
		}
		if err := h.repo.FinishRead(h.ctx, got[0], res); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewIntegrationRepository(h.db)
	updatedAt := func() (at time.Time) {
		t.Helper()
		if err := h.db.QueryRowContext(h.ctx, `SELECT updated_at FROM integrations WHERE id = $1`, h.jiraA.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	writes := func() {
		t.Helper()
		before := updatedAt()
		intg, err := repo.GetByTenantAndID(h.ctx, h.tenantA, h.jiraA)
		if err != nil {
			t.Fatal(err)
		}
		// What a connection test and a last sync store.
		if err := repo.Update(h.ctx, intg); err != nil {
			t.Fatal(err)
		}
		// What every refused ticket stores.
		if err := repo.RecordTicketingHealth(h.ctx, h.tenantA, h.jiraA, "finding", map[string]string{"code": "x"}); err != nil {
			t.Fatal(err)
		}
		if !updatedAt().After(before) {
			t.Fatal("the writes no longer move updated_at: this test proves nothing")
		}
	}

	finish(appjira.ReadResult{Read: true, NextIn: 15 * time.Minute})
	for range 5 {
		writes()
		h.exec(`UPDATE jira_change_reads SET last_run_at = now() - interval '10 minutes' WHERE tenant_id = $1`, h.tenantA.String())
		if len(h.claim()) != 0 {
			t.Fatal("a write to a healthy connection started a round before its turn")
		}
	}

	// With a problem, a write may be the repair (a new token): the round comes
	// before the back-off ends, but not sooner than the normal interval.
	h.exec(`UPDATE jira_change_reads SET next_run_at = now() WHERE tenant_id = $1`, h.tenantA.String())
	finish(appjira.ReadResult{Problem: appjira.ReadProblemLogin, NextIn: time.Hour})
	for range 5 {
		writes()
		if len(h.claim()) != 0 {
			t.Fatal("writes made a refused connection ask again at once")
		}
	}
	h.exec(`UPDATE jira_change_reads SET last_run_at = now() - interval '121 seconds' WHERE tenant_id = $1`, h.tenantA.String())
	if len(h.claim()) != 1 {
		t.Fatal("a repaired connection waits for the end of its hour")
	}
}

func TestJiraChanges_ManyReplicasClaimOnce_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	h.on(h.tenantA, h.jiraA)
	h.on(h.tenantB, h.jiraB)
	var mu sync.Mutex
	var wg sync.WaitGroup
	seen := map[shared.ID]int{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := h.repo.ClaimDue(h.ctx, 1, time.Minute)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			for _, r := range got {
				seen[r.IntegrationID]++
			}
		}()
	}
	wg.Wait()
	if len(seen) == 0 {
		t.Fatal("nobody claimed")
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("%s claimed %d times", id, n)
		}
	}
}

// Everything is kept apart by organization and connection, also on one site
// and project.
func TestJiraChanges_Isolation_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	found := []appjira.ChangedIssue{{ID: "10007", Key: "SEC-7"}, {ID: "10008", Key: "SEC-8"}, {ID: "10009", Key: "SEC-9"}}
	for _, c := range []struct {
		tenant, intg shared.ID
		want         string
	}{{h.tenantA, h.jiraA, "10007"}, {h.tenantB, h.jiraB, "10008"}, {h.tenantA, h.jiraB, ""}, {h.tenantB, h.jiraA, ""}} {
		got, err := h.repo.LinkedIssues(h.ctx, c.tenant, c.intg, "https://jira.example.com", found)
		if err != nil {
			t.Fatal(err)
		}
		if (c.want == "" && len(got) != 0) || (c.want != "" && (len(got) != 1 || got[0].ID != c.want || !got[0].ByPlatform)) {
			t.Fatalf("linked = %+v, want %q", got, c.want)
		}
	}
	at := time.UnixMilli(1766394000123).UTC()
	entry := appjira.HandledChange{Kind: appjira.ChangeMove, ID: "5001", At: at}
	for i := 0; i < 2; i++ {
		if err := h.repo.MarkHandled(h.ctx, h.tenantA, h.jiraA, "10007", entry); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := h.repo.Handled(h.ctx, h.tenantA, h.jiraA, "10007"); err != nil || len(got) != 1 || !got[0].At.Equal(at) || got[0].ID != "5001" {
		t.Fatalf("handled = %+v %v", got, err)
	}
	if got, _ := h.repo.Handled(h.ctx, h.tenantB, h.jiraB, "10007"); len(got) != 0 {
		t.Fatal("another organization's entry counts as handled")
	}
	if _, err := h.repo.State(h.ctx, h.tenantB, h.jiraA); err == nil {
		t.Fatal("another organization's connection was readable")
	}
	if err := h.sw.SetFindingFollowsTicket(h.ctx, h.tenantB, h.jiraA, true, nil); err == nil {
		t.Fatal("the switch of another organization's connection was stored")
	}
}

func TestJiraChanges_EpicOfACampaignCounts_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	h.exec(`UPDATE ticket_links SET state = 'unlinked' WHERE tenant_id = $1`, h.tenantA.String())
	h.on(h.tenantA, h.jiraA)
	if len(h.claim()) != 0 {
		t.Fatal("claimed without a ticket")
	}
	campaign := shared.NewID()
	h.exec(`INSERT INTO remediation_campaigns (id, tenant_id, name) VALUES ($1, $2, 'c')`, campaign.String(), h.tenantA.String())
	h.exec(`INSERT INTO remediation_campaign_tickets (id, tenant_id, campaign_id, provider, issue_key, issue_url)
		VALUES (uuid_generate_v7(), $1, $2, 'jira', 'SEC-50', 'https://jira.example.com/browse/SEC-50')`, h.tenantA.String(), campaign.String())
	if len(h.claim()) != 1 {
		t.Fatal("a campaign's epic does not count as a linked ticket")
	}
	epic := []appjira.ChangedIssue{{ID: "1", Key: "SEC-50"}}
	if got, err := h.repo.LinkedIssues(h.ctx, h.tenantA, h.jiraA, "https://jira.example.com", epic); err != nil || len(got) != 1 {
		t.Fatalf("epic: %+v %v", got, err)
	}
	if got, _ := h.repo.LinkedIssues(h.ctx, h.tenantA, h.jiraA, "https://other.example.com", epic); len(got) != 0 {
		t.Fatal("an epic on another site matched")
	}
}

func TestJiraChanges_OwnMoves_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	st := func(id, name string) ticketmap.WorkflowStatus { return ticketmap.WorkflowStatus{ID: id, Name: name} }
	mv := func(from, to ticketmap.WorkflowStatus) appjira.OwnMove {
		return appjira.OwnMove{TenantID: h.tenantA, IntegrationID: h.jiraA, IssueKey: "SEC-7", From: from, To: to}
	}
	match := func(m appjira.OwnMove, entry string) bool {
		t.Helper()
		ok, err := h.repo.MatchMove(h.ctx, m, entry)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	record := func(m appjira.OwnMove) shared.ID {
		t.Helper()
		id, err := h.repo.RecordMove(h.ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// By name, as a move without a mapping is recorded.
	record(mv(st("", "To Do"), st("", "in progress")))
	seen := mv(st("1", "To Do"), st("3", "In Progress"))
	if match(mv(st("9", "Blocked"), st("3", "In Progress")), "1") {
		t.Fatal("matched from another status")
	}
	other := seen
	other.TenantID, other.IntegrationID = h.tenantB, h.jiraB
	if match(other, "1") {
		t.Fatal("matched for another organization")
	}
	for range 2 {
		if !match(seen, "1") {
			t.Fatal("the same entry must match, also when asked again")
		}
	}
	if match(seen, "2") {
		t.Fatal("a record was used twice")
	}
	// Ids win over names.
	record(mv(st("3", "Old name"), st("5", "Old name")))
	if !match(mv(st("3", "In Progress"), st("5", "Ready")), "3") {
		t.Fatal("not matched by id")
	}
	// A refused move is gone; an open one ends after an hour, a completed one
	// after a day.
	if err := h.repo.DropMove(h.ctx, h.tenantA, record(seen)); err != nil || match(seen, "4") {
		t.Fatalf("a refused move matched (%v)", err)
	}
	open := record(seen)
	h.exec(`UPDATE jira_own_moves SET created_at = now() - interval '61 minutes' WHERE id = $1`, open.String())
	if match(seen, "5") {
		t.Fatal("an open record outlived its hour")
	}
	if err := h.repo.ConfirmMove(h.ctx, h.tenantA, open); err != nil || !match(seen, "5") {
		t.Fatalf("a completed record is good for a day (%v)", err)
	}
	old := record(seen)
	if err := h.repo.ConfirmMove(h.ctx, h.tenantA, old); err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE jira_own_moves SET created_at = now() - interval '25 hours' WHERE id = $1`, old.String())
	if match(seen, "6") {
		t.Fatal("a completed record outlived its day")
	}
}

func TestJiraChanges_LockIsPerTicket_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	unlock, err := h.repo.LockIssue(h.ctx, h.tenantA, h.jiraA, "10007")
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.repo.LockIssue(h.ctx, h.tenantA, h.jiraA, "10099")
	if err != nil {
		t.Fatal(err)
	}
	other()
	short, cancel := context.WithTimeout(h.ctx, 300*time.Millisecond)
	defer cancel()
	// Another replica has its own repository.
	if _, err := NewJiraChangeRepository(h.db).LockIssue(short, h.tenantA, h.jiraA, "10007"); err == nil {
		t.Fatal("two replicas hold one ticket")
	}
	unlock()
	again, err := h.repo.LockIssue(h.ctx, h.tenantA, h.jiraA, "10007")
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestJiraChanges_WebhookMessagesAndInterval_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	record := func(applied bool) {
		t.Helper()
		if err := h.repo.RecordMessage(h.ctx, h.tenantA, h.jiraA, applied); err != nil {
			t.Fatal(err)
		}
	}
	record(false) // off: remembered, before any row exists
	if st := h.state(h.tenantA, h.jiraA); st.FollowsTicket || st.LastIgnoredMessageAt == nil || st.LastMessageAt != nil {
		t.Fatalf("ignored message: %+v", st)
	}
	h.exec(`UPDATE integrations SET metadata = '{"webhook_secret_encrypted":"x"}' WHERE id = $1`, h.jiraA.String())
	h.on(h.tenantA, h.jiraA)
	record(true)
	if st := h.state(h.tenantA, h.jiraA); !st.FollowsTicket || st.LastIgnoredMessageAt != nil || !st.WebhookWorks {
		t.Fatalf("after on: %+v", st)
	}
	if got := h.claim(); len(got) != 1 || !got[0].WebhookWorks {
		t.Fatalf("claim = %+v", got)
	}
	// Silent for a day.
	h.exec(`UPDATE jira_change_reads SET last_message_at = now() - interval '25 hours' WHERE tenant_id = $1`, h.tenantA.String())
	if h.state(h.tenantA, h.jiraA).WebhookWorks {
		t.Fatal("a silent webhook counts as working")
	}
	// A new secret: the messages signed with the old one say nothing.
	record(true)
	if err := h.sw.WebhookSecretSaved(h.ctx, h.tenantA, h.jiraA); err != nil {
		t.Fatal(err)
	}
	if h.state(h.tenantA, h.jiraA).WebhookWorks {
		t.Fatal("a replaced secret counts as working")
	}
	record(true)
	h.exec(`UPDATE integrations SET metadata = '{}' WHERE id = $1`, h.jiraA.String())
	if h.state(h.tenantA, h.jiraA).WebhookWorks {
		t.Fatal("a removed secret counts as working")
	}
}

func TestJiraChanges_Purge_DB(t *testing.T) {
	h := newJiraChangesDB(t)
	if err := h.repo.MarkHandled(h.ctx, h.tenantA, h.jiraA, "10007",
		appjira.HandledChange{Kind: appjira.ChangeMove, ID: "old", At: time.Now()},
		appjira.HandledChange{Kind: appjira.ChangeMove, ID: "new", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h.exec(`UPDATE jira_change_entries SET handled_at = now() - interval '31 days' WHERE entry_id = 'old'`)
	if n, err := h.repo.Purge(h.ctx); err != nil || n != 1 {
		t.Fatalf("purged %d %v", n, err)
	}
	if got, _ := h.repo.Handled(h.ctx, h.tenantA, h.jiraA, "10007"); len(got) != 1 || got[0].ID != "new" {
		t.Fatalf("left %+v", got)
	}
}

// Upgrade: a connection with a webhook secret starts on, one without off, and
// no stored row changes. Down and up again.
func TestJiraChangesMigration_Upgrade_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "jira_changes_up", dir)
	ver := testdb.MigrationVersion(t, dir, "jira_changes_without_webhook")
	testdb.Migrate(t, db, dir, ver, ver, true)
	h := &jiraChangesDB{t: t, db: &DB{DB: db}, ctx: context.Background()}
	h.repo, h.sw = NewJiraChangeRepository(h.db), NewTicketingSyncSettingsRepository(h.db)
	h.tenantA, h.jiraA = h.organization("SEC-7", "10007")
	h.tenantB, h.jiraB = h.organization("SEC-8", "10008")
	h.exec(`UPDATE integrations SET metadata = '{"webhook_secret_encrypted":"x","a":1}' WHERE id = $1`, h.jiraA.String())
	rows := func() (s string) {
		t.Helper()
		if err := db.QueryRowContext(h.ctx, `SELECT string_agg(i::text, '|' ORDER BY id) FROM integrations i`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := rows()
	for round := 0; round < 2; round++ {
		testdb.Migrate(t, db, dir, ver, ver, false)
		if rows() != before {
			t.Fatal("the migration changed a connection")
		}
		if !h.state(h.tenantA, h.jiraA).FollowsTicket || h.state(h.tenantB, h.jiraB).FollowsTicket {
			t.Fatal("want on with a webhook secret, off without")
		}
		h.exec(`UPDATE jira_change_reads SET next_run_at = now() WHERE next_run_at <= now() + interval '2 minutes'`)
		if got := h.claim(); len(got) != 1 || got[0].IntegrationID != h.jiraA {
			t.Fatalf("read after the upgrade: %+v", got)
		}
		testdb.Migrate(t, db, dir, ver, ver, true)
	}
	var n sql.NullString
	if err := db.QueryRowContext(h.ctx, `SELECT to_regclass('jira_change_reads')::text`).Scan(&n); err != nil || n.Valid {
		t.Fatalf("down left a table: %v %v", n, err)
	}
}
