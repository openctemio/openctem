package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/jira"
	appticketmap "github.com/openctemio/openctem/server/internal/app/ticketmap"
	infrajira "github.com/openctemio/openctem/server/internal/infra/jira"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What OpenCTEM writes to Jira for an existing ticket, for every kind of
// connection an organization may have stored: the old switch on, off or never
// saved; no field mapping, a draft, a published one, a published one that only
// logs; the comment choice of the mapping on and off. The expected calls were
// recorded before the switches were separated, so an upgrade that starts or
// stops anything by itself fails here.

// syncCalls records every write to the tracker as "KEY what".
type syncCalls struct {
	jira.Client
	jira.ProfileClient
	intg  shared.ID
	calls []string
	at    map[string]string // ticket key → the status id a button led to
}

func (c *syncCalls) IntegrationID() shared.ID { return c.intg }
func (c *syncCalls) SiteURL() string          { return "https://jira.example.com" }
func (c *syncCalls) IssueIdentity(context.Context, string) (string, string, error) {
	return "", "", jira.ErrIssueNotVisible
}
func (c *syncCalls) GetIssueStatus(context.Context, string) (string, error) { return "To Do", nil }
func (c *syncCalls) TransitionToStatus(_ context.Context, key, target, _ string) error {
	c.calls = append(c.calls, key+" status "+target)
	return nil
}
func (c *syncCalls) AddComment(_ context.Context, key, _ string) (string, error) {
	c.calls = append(c.calls, key+" comment")
	return "", nil
}
func (c *syncCalls) CurrentStatus(_ context.Context, key string) (ticketmap.WorkflowStatus, error) {
	if id := c.at[key]; id != "" {
		return ticketmap.WorkflowStatus{ID: id}, nil
	}
	return ticketmap.WorkflowStatus{ID: "1", Name: "To Do"}, nil
}
func (c *syncCalls) AvailableTransitions(context.Context, string) ([]ticketmap.WorkflowTransition, error) {
	return []ticketmap.WorkflowTransition{{ID: "11", Name: "Start", To: "3"}, {ID: "21", Name: "Finish", To: "10"}}, nil
}
func (c *syncCalls) Transition(_ context.Context, key, id string, _ map[string]string, _ string) error {
	c.calls = append(c.calls, key+" button "+id)
	c.at[key] = map[string]string{"11": "3", "21": "10"}[id]
	return nil
}
func (c *syncCalls) IssueTypeOf(context.Context, string) (string, error) { return "10001", nil }

type syncClients map[shared.ID]*syncCalls

func (r syncClients) Resolve(context.Context, shared.ID) (jira.Client, error) {
	return nil, jira.ErrNoTicketingIntegration
}
func (r syncClients) ResolveByID(_ context.Context, _, id shared.ID) (jira.Client, error) {
	if c, ok := r[id]; ok {
		return c, nil
	}
	return nil, jira.ErrNoTicketingIntegration
}

// syncFindings loads findings for the mapping engine from the database.
type syncFindings struct {
	appticketmap.ObjectSource
	repo *postgres.FindingRepository
}

func (s syncFindings) Finding(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error) {
	return s.repo.GetByID(ctx, tenantID, id)
}

// syncWorld is one stored connection, with a ticket in project MAP (the one a
// mapping may exist for) and one in project RAW (never mapped).
type syncWorld struct {
	oldSwitch string // "on", "off", "unset"
	mapping   string // "none", "draft", "published", "logonly", "task"
	comments  bool   // comments_out of the mapping
}

func (w syncWorld) String() string {
	return fmt.Sprintf("switch %s, mapping %s, mapping comments %v", w.oldSwitch, w.mapping, w.comments)
}

func syncWorlds() []syncWorld {
	var out []syncWorld
	for _, sw := range []string{"on", "off", "unset"} {
		out = append(out, syncWorld{sw, "none", false})
		for _, m := range []string{"draft", "published", "logonly", "task"} {
			out = append(out, syncWorld{sw, m, false}, syncWorld{sw, m, true})
		}
	}
	return out
}

// today is what the connection wrote before the switches were separated.
func (w syncWorld) today() []string {
	on := w.oldSwitch == "on"
	var want []string
	switch {
	case w.mapping == "published":
		// The published mapping moves its tickets whatever the old switch says.
		want = append(want, "MAP-1 button 11")
	case w.mapping == "logonly":
	case on:
		want = append(want, "MAP-1 status In Progress")
	}
	if on {
		// Result comments and the note on a finding closed because its asset
		// left the scope follow the old switch, mapped or not. The mapping's
		// own comment choice was never read.
		want = append(want, "RAW-1 status In Progress",
			"MAP-1 comment", "RAW-1 comment", "MAP-2 comment", "RAW-2 comment")
	}
	slices.Sort(want)
	return want
}

type syncSeeded struct {
	world    syncWorld
	tenant   shared.ID
	intg     shared.ID
	findings map[string]shared.ID // ticket key → finding
}

func seedSyncWorld(t *testing.T, db *sql.DB, w syncWorld) syncSeeded {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("seed %s: %v", w, err)
		}
	}
	s := syncSeeded{world: w, tenant: shared.NewID(), intg: shared.NewID(), findings: map[string]shared.ID{}}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Switches', $2)`, s.tenant.String(), "sw-"+s.tenant.String())
	config := `{}`
	switch w.oldSwitch {
	case "on":
		config = `{"ticketing":{"sync_enabled":true,"project_key":"RAW"}}`
	case "off":
		config = `{"ticketing":{"sync_enabled":false,"project_key":"RAW"}}`
	}
	exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url, config)
		VALUES ($1, $2, 'jira', 'ticketing', 'jira', 'connected', 'https://jira.example.com', $3)`,
		s.intg.String(), s.tenant.String(), config)

	if w.mapping != "none" {
		kind, published, draft, state := "finding", 1, 0, "published"
		if w.mapping == "task" {
			kind = "task"
		}
		if w.mapping == "draft" {
			published, draft, state = 0, 1, "draft"
		}
		profile := shared.NewID()
		exec(`INSERT INTO ticket_mapping_profiles (id, tenant_id, integration_id, object_kind, project_key, issue_type_id, issue_type, name, published_version, draft_version, dry_run)
			VALUES ($1, $2, $3, $4, 'MAP', '10001', 'Bug', 'm', $5, $6, $7)`,
			profile.String(), s.tenant.String(), s.intg.String(), kind, published, draft, w.mapping == "logonly")
		spec, err := json.Marshal(ticketmap.Spec{Minimization: ticketmap.MinSummary, CommentsOut: w.comments,
			Status: ticketmap.StatusMap{Outbound: map[string]ticketmap.StatusTarget{
				"in_progress":           {StatusID: "3", Name: "In Progress"},
				ticketmap.StateVerified: {StatusID: "10", Name: "Done"},
			}}})
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO ticket_mapping_versions (profile_id, tenant_id, version, state, spec) VALUES ($1, $2, 1, $3, $4)`,
			profile.String(), s.tenant.String(), state, spec)
	}

	asset := shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'a.example.com', 'domain', 'active')`,
		asset.String(), s.tenant.String())
	for _, key := range []string{"MAP-1", "RAW-1", "MAP-2", "RAW-2"} {
		id := shared.NewID()
		s.findings[key] = id
		status, closure := "in_progress", sql.NullString{}
		if strings.HasSuffix(key, "-2") {
			status, closure = "resolved", sql.NullString{String: "out_of_scope", Valid: true}
		}
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status, closure_reason)
			VALUES ($1::uuid, $2, $3, 'dast', 'nuclei', 'exposed-panel', 'hit', 'high', $1::text, $4, $5)`,
			id.String(), s.tenant.String(), asset.String(), status, closure)
		exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, project_key, url, source)
			VALUES ($1, $2, $3, $4, $5, $6, 'platform')`,
			s.tenant.String(), s.intg.String(), id.String(), key, key[:3], "https://jira.example.com/browse/"+key)
	}
	return s
}

// syncWrites runs the same finding changes on every ticket of the connection
// through the shipped service and returns what reached the tracker.
func syncWrites(t *testing.T, db *sql.DB, s syncSeeded) []string {
	t.Helper()
	ctx := context.Background()
	pg := &postgres.DB{DB: db}
	log := logger.NewNop()
	findings := postgres.NewFindingRepository(pg)
	client := &syncCalls{intg: s.intg, at: map[string]string{}}
	svc := jira.NewSyncService(findings, nil, log)
	svc.SetClientResolver(syncClients{s.intg: client})
	resolver := infrajira.NewIntegrationClientResolver(postgres.NewIntegrationRepository(pg), nil, log)
	resolver.SetSwitches(postgres.NewTicketingSyncSettingsRepository(pg))
	svc.SetMappingResolver(resolver)
	svc.SetLinkStore(postgres.NewTicketLinkRepository(pg))
	svc.SetProfileSource(appticketmap.NewService(postgres.NewTicketMappingRepository(pg), nil, nil,
		syncFindings{repo: findings}, "", log))
	for _, key := range []string{"MAP-1", "RAW-1", "MAP-2", "RAW-2"} {
		if err := svc.SyncFindingStatus(ctx, s.tenant, s.findings[key]); err != nil {
			t.Fatalf("%s: status of %s: %v", s.world, key, err)
		}
	}
	for _, key := range []string{"MAP-1", "RAW-1"} {
		if err := svc.CommentOnFinding(ctx, s.tenant, s.findings[key], "The retest found it fixed."); err != nil {
			t.Fatalf("%s: comment on %s: %v", s.world, key, err)
		}
	}
	slices.Sort(client.calls)
	return client.calls
}

const switchesMigration = "ticketing_sync_outbound_switches"

// The connections are stored as they are before the upgrade, the migration
// runs, and the same finding changes must give the recorded calls.
func TestTicketSyncSwitches_UpgradeChangesNothing(t *testing.T) {
	const dir = "../../migrations"
	db := testdb.PrivateDatabase(t, "ticketswitch", dir)
	v := testdb.MigrationVersion(t, dir, switchesMigration)
	testdb.Migrate(t, db, dir, v, v, true)

	var seeded []syncSeeded
	for i, w := range syncWorlds() {
		s := seedSyncWorld(t, db, w)
		seeded = append(seeded, s)
		if i%2 == 0 { // a connection that takes changes from Jira already has a row
			if _, err := db.ExecContext(context.Background(), `INSERT INTO ticketing_sync_settings (tenant_id, integration_id, finding_follows_ticket) VALUES ($1, $2, true)`,
				s.tenant.String(), s.intg.String()); err != nil {
				t.Fatal(err)
			}
		}
	}
	untouched := func() (sum string) {
		t.Helper()
		if err := db.QueryRowContext(context.Background(), `SELECT md5(
			(SELECT string_agg(i::text, ',' ORDER BY id) FROM integrations i) ||
			(SELECT string_agg(p::text, ',' ORDER BY id) FROM ticket_mapping_profiles p) ||
			(SELECT string_agg(m::text, ',' ORDER BY profile_id, version) FROM ticket_mapping_versions m))`).Scan(&sum); err != nil {
			t.Fatal(err)
		}
		return sum
	}
	before := untouched()
	testdb.Migrate(t, db, dir, v, v, false)
	if untouched() != before {
		t.Error("the migration changed a connection or a mapping")
	}

	for i, s := range seeded {
		t.Run(s.world.String(), func(t *testing.T) {
			on, mapped := s.world.oldSwitch == "on", s.world.mapping == "published" || s.world.mapping == "logonly"
			var follows, unmapped, comments, fromJira bool
			err := db.QueryRowContext(context.Background(), `SELECT ticket_follows_finding, ticket_follows_unmapped, check_result_comments, finding_follows_ticket
				FROM ticketing_sync_settings WHERE tenant_id = $1 AND integration_id = $2`, s.tenant.String(), s.intg.String()).
				Scan(&follows, &unmapped, &comments, &fromJira)
			if errors.Is(err, sql.ErrNoRows) {
				if on || mapped || i%2 == 0 {
					t.Fatal("no stored row")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if follows != (on || mapped) || unmapped != on || comments != on || fromJira != (i%2 == 0) {
				t.Errorf("stored %v/%v/%v and from Jira %v, want %v/%v/%v and %v",
					follows, unmapped, comments, fromJira, on || mapped, on, on, i%2 == 0)
			}
			if got, want := syncWrites(t, db, s), s.world.today(); !slices.Equal(got, want) {
				t.Errorf("wrote %q\nwant  %q", got, want)
			}
		})
	}
}

// Each switch does what it says, for a connection with one mapped and one
// unmapped project.
func TestTicketSyncSwitches_EachDoesWhatItSays(t *testing.T) {
	db := testdb.PrivateDatabase(t, "ticketswitchset", "../../migrations")
	// The old setting on, and the mapping's comment choice on: neither counts.
	s := seedSyncWorld(t, db, syncWorld{"on", "published", true})
	repo := postgres.NewTicketingSyncSettingsRepository(&postgres.DB{DB: db})
	moveMapped, moveOther := "MAP-1 button 11", "RAW-1 status In Progress"
	results := []string{"MAP-1 comment", "RAW-1 comment"}
	leftScope := []string{"MAP-2 comment", "RAW-2 comment"}
	for _, c := range []struct {
		follows, unmapped, comments bool
		want                        []string
	}{
		{false, false, false, nil},
		{false, true, false, nil},
		{false, true, true, results},
		{true, false, false, []string{moveMapped}},
		{true, true, false, []string{moveMapped, moveOther}},
		{true, false, true, slices.Concat([]string{moveMapped}, results, leftScope)},
		{true, true, true, slices.Concat([]string{moveMapped, moveOther}, results, leftScope)},
	} {
		if err := repo.SetOutbound(context.Background(), s.tenant, s.intg, ticketsync.OutboundChange{
			TicketFollowsFinding: &c.follows, TicketFollowsUnmapped: &c.unmapped, CheckResultComments: &c.comments}, nil); err != nil {
			t.Fatal(err)
		}
		want := slices.Clone(c.want)
		slices.Sort(want)
		if got := syncWrites(t, db, s); !slices.Equal(got, want) {
			t.Errorf("follows %v, unmapped %v, comments %v: wrote %q, want %q", c.follows, c.unmapped, c.comments, got, want)
		}
	}
}

// A change sets only what it names, turning the first switch also turns the
// projects without a mapping, and another organization's connection is out of
// reach.
func TestTicketSyncSwitches_Store(t *testing.T) {
	db := testdb.PrivateDatabase(t, "ticketswitchstore", "../../migrations")
	ctx := context.Background()
	s, other := seedSyncWorld(t, db, syncWorld{"unset", "none", false}), seedSyncWorld(t, db, syncWorld{"unset", "none", false})
	repo := postgres.NewTicketingSyncSettingsRepository(&postgres.DB{DB: db})
	if err := repo.SetFindingFollowsTicket(ctx, s.tenant, s.intg, true, nil); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	step := func(name string, ch ticketsync.OutboundChange, follows, unmapped, comments bool) {
		t.Helper()
		if err := repo.SetOutbound(ctx, s.tenant, s.intg, ch, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := repo.Get(ctx, s.tenant, s.intg)
		if err != nil {
			t.Fatal(err)
		}
		if got.TicketFollowsFinding != follows || got.TicketFollowsUnmapped != unmapped || got.CheckResultComments != comments || !got.FindingFollowsTicket {
			t.Errorf("%s: %+v", name, got)
		}
	}
	step("comments only", ticketsync.OutboundChange{CheckResultComments: &on}, false, false, true)
	step("turned on", ticketsync.OutboundChange{TicketFollowsFinding: &on}, true, true, true)
	step("unmapped alone", ticketsync.OutboundChange{TicketFollowsUnmapped: &off}, true, false, true)
	step("on again starts nothing", ticketsync.OutboundChange{TicketFollowsFinding: &on}, true, false, true)
	step("nothing named", ticketsync.OutboundChange{}, true, false, true)
	step("turned off", ticketsync.OutboundChange{TicketFollowsFinding: &off}, false, false, true)

	if err := repo.SetOutbound(ctx, s.tenant, other.intg, ticketsync.OutboundChange{TicketFollowsFinding: &on}, nil); err == nil {
		t.Error("stored a switch on another organization's connection")
	}
	if got, err := repo.Get(ctx, other.tenant, other.intg); err != nil || got.TicketFollowsFinding {
		t.Errorf("another organization's connection changed: %+v (%v)", got, err)
	}
}
