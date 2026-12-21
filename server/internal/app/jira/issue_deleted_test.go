package jira

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// deletedClient answers issues and lists the projects it sees.
type deletedClient struct {
	linkClient
	projects []string
}

func (c *deletedClient) ListProjects(context.Context) ([]ProjectRef, error) {
	out := make([]ProjectRef, 0, len(c.projects))
	for _, p := range c.projects {
		out = append(out, ProjectRef{Key: p})
	}
	return out, nil
}

type deletedRecorderStub struct{ refs []string }

func (r *deletedRecorderStub) RecordTicketIssueDeleted(_ context.Context, _, _ shared.ID, _, ref, how string) error {
	r.refs = append(r.refs, ref+"/"+how)
	return nil
}

type notifierStub struct {
	got []notificationdom.NotificationParams
}

func (n *notifierStub) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	n.got = append(n.got, p)
	return nil
}

type driftRec struct{ ids []shared.ID }

func (d *driftRec) MarkDriftChecked(_ context.Context, _ shared.ID, ids []shared.ID, _ time.Time) error {
	d.ids = append(d.ids, ids...)
	return nil
}

type deletedRig struct {
	s       *SyncService
	client  *deletedClient
	links   *memLinks
	repo    *stubFindingRepo
	rec     *deletedRecorderStub
	notify  *notifierStub
	tenant  shared.ID
	finding shared.ID
}

func newDeletedRig(t *testing.T, issues map[string][2]string) *deletedRig {
	t.Helper()
	c := &deletedClient{linkClient: linkClient{intg: shared.NewID(), issues: issues}, projects: []string{"SEC"}}
	repo := &stubFindingRepo{finding: buildFinding(t, "https://acme.atlassian.net/browse/SEC-12", "https://other.example/x")}
	r := &deletedRig{s: newSync(repo, c), client: c, links: &memLinks{}, repo: repo,
		rec: &deletedRecorderStub{}, notify: &notifierStub{}, tenant: shared.NewID(), finding: shared.NewID()}
	r.s.SetLinkStore(r.links)
	r.s.SetIssueDeletedNotices(r.rec, r.notify)
	return r
}

func (r *deletedRig) link(t *testing.T, key, id string, by *shared.ID) *ticketlink.Link {
	t.Helper()
	l, err := ticketlink.New(r.tenant, r.client.intg, ticketlink.ForFinding(r.finding), key, id,
		"https://acme.atlassian.net", "https://acme.atlassian.net/browse/"+key, ticketlink.RoleOwn, ticketlink.SourcePlatform, by)
	if err != nil {
		t.Fatal(err)
	}
	r.links.rows = append(r.links.rows, l)
	return l
}

func deletedPayload(id, key string) WebhookPayload {
	return WebhookPayload{WebhookEvent: WebhookIssueDeleted, Issue: WebhookIssue{ID: id, Key: key}}
}

// A deleted issue unlinks (state deleted, the row kept), drops the URL from
// the finding, records the timeline and notifies; the finding's status is
// never touched.
func TestIssueDeletedWebhook_UnlinksAndKeepsTheFindingOpen(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{})
	by := shared.NewID()
	l := r.link(t, "SEC-12", "10012", &by)
	before := r.repo.finding.Status()

	if err := r.s.HandleJiraWebhook(context.Background(), r.tenant, r.client.intg, deletedPayload("10012", "SEC-12")); err != nil {
		t.Fatal(err)
	}
	if l.State != ticketlink.StateDeleted || len(r.links.rows) != 1 {
		t.Fatalf("link state %s, rows %d", l.State, len(r.links.rows))
	}
	if strings.Join(r.repo.updatedURIs, ",") != "https://other.example/x" {
		t.Fatalf("display list: %v", r.repo.updatedURIs)
	}
	if r.repo.finding.Status() != before || before == vulnerability.FindingStatusResolved {
		t.Fatalf("finding status changed: %s -> %s", before, r.repo.finding.Status())
	}
	if len(r.rec.refs) != 1 || r.rec.refs[0] != "SEC-12/webhook" {
		t.Fatalf("timeline: %v", r.rec.refs)
	}
	if len(r.notify.got) != 1 || *r.notify.got[0].AudienceID != by || r.notify.got[0].Audience != notificationdom.AudienceUser {
		t.Fatalf("notice: %+v", r.notify.got)
	}
}

// The tracker still shows the issue: a forged or misrouted event changes
// nothing.
func TestIssueDeletedWebhook_IssueStillThere(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{"10012": {"10012", "SEC-12"}})
	l := r.link(t, "SEC-12", "10012", nil)
	if err := r.s.HandleJiraWebhook(context.Background(), r.tenant, r.client.intg, deletedPayload("10012", "SEC-12")); err != nil {
		t.Fatal(err)
	}
	if l.State != ticketlink.StateActive || len(r.rec.refs) != 0 {
		t.Fatalf("a live issue was unlinked: %s", l.State)
	}
}

// Another tenant's or another integration's delivery never touches the link.
func TestIssueDeletedWebhook_OtherTenantOrIntegration(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{})
	l := r.link(t, "SEC-12", "10012", nil)
	ctx := context.Background()
	if err := r.s.HandleJiraWebhook(ctx, shared.NewID(), r.client.intg, deletedPayload("10012", "SEC-12")); err != nil {
		t.Fatal(err)
	}
	if err := r.s.HandleJiraWebhook(ctx, r.tenant, shared.NewID(), deletedPayload("10012", "SEC-12")); err != nil {
		t.Fatal(err)
	}
	if l.State != ticketlink.StateActive {
		t.Fatalf("cross-tenant or cross-integration delivery changed the link: %s", l.State)
	}
}

// The daily check: a missing issue in a visible project is deleted; one in a
// project the integration cannot see gets a sync error and stays linked.
func TestCheckLinkedIssues(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{"1": {"1", "SEC-1"}})
	live := r.link(t, "SEC-1", "1", nil)
	gone := r.link(t, "SEC-12", "12", nil)
	hidden := r.link(t, "OPS-3", "3", nil)
	rec := &driftRec{}

	n, err := r.s.CheckLinkedIssues(context.Background(), r.tenant, r.client.intg, r.links.rows, rec)
	if err != nil || n != 1 {
		t.Fatalf("deleted %d, err %v", n, err)
	}
	if live.State != ticketlink.StateActive || gone.State != ticketlink.StateDeleted || hidden.State != ticketlink.StateActive {
		t.Fatalf("states: live %s gone %s hidden %s", live.State, gone.State, hidden.State)
	}
	if !strings.Contains(r.links.syncNote, "OPS") {
		t.Fatalf("sync note: %q", r.links.syncNote)
	}
	if len(rec.ids) != 3 {
		t.Fatalf("checked %d links", len(rec.ids))
	}
	if len(r.rec.refs) != 1 || r.rec.refs[0] != "SEC-12/daily_check" {
		t.Fatalf("timeline: %v", r.rec.refs)
	}
}

// A mass "not found" is lost access, not mass deletion: nothing changes.
func TestCheckLinkedIssues_SuspectMassDeletion(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{})
	for i := 0; i < 6; i++ {
		r.link(t, "SEC-"+string(rune('1'+i)), "", nil)
	}
	n, err := r.s.CheckLinkedIssues(context.Background(), r.tenant, r.client.intg, r.links.rows, &driftRec{})
	if !errors.Is(err, ErrDriftSuspect) || n != 0 {
		t.Fatalf("deleted %d, err %v", n, err)
	}
	for _, l := range r.links.rows {
		if l.State != ticketlink.StateActive {
			t.Fatalf("%s moved to %s", l.ExternalKey, l.State)
		}
	}
}

// Links of another tenant handed to the check are left alone.
func TestCheckLinkedIssues_OnlyTheTenantsLinks(t *testing.T) {
	r := newDeletedRig(t, map[string][2]string{})
	l := r.link(t, "SEC-12", "12", nil)
	if n, _ := r.s.CheckLinkedIssues(context.Background(), shared.NewID(), r.client.intg, r.links.rows, &driftRec{}); n != 0 || l.State != ticketlink.StateActive {
		t.Fatalf("another tenant's check moved the link: %d %s", n, l.State)
	}
}
