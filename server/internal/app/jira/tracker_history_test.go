package jira

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// memHistory is an in-memory TrackerHistoryStore with the table's key.
type memHistory struct {
	keys    map[string]int // key -> index in entries
	entries []TrackerHistoryEntry
}

func (m *memHistory) Import(_ context.Context, e TrackerHistoryEntry) (bool, error) {
	if m.keys == nil {
		m.keys = map[string]int{}
	}
	k := strings.Join([]string{e.TenantID.String(), e.FindingID.String(), e.IntegrationID.String(), e.Kind, e.ExternalID}, "|")
	if i, ok := m.keys[k]; ok {
		old := m.entries[i].SourceUpdatedAt
		if e.ReplaceNewer && e.SourceUpdatedAt != nil && (old == nil || e.SourceUpdatedAt.After(*old)) {
			m.entries[i] = e
			return true, nil
		}
		return false, nil
	}
	m.keys[k] = len(m.entries)
	m.entries = append(m.entries, e)
	return true, nil
}

// commentsProfiles is a profile source whose published profile turns
// comment import on or off.
type commentsProfiles struct {
	stubProfiles
	on bool
}

func (p *commentsProfiles) CommentsIn(context.Context, shared.ID, shared.ID, ticketmap.ObjectKind, string, string) (bool, error) {
	return p.on, nil
}

type historyFixture struct {
	s        *SyncService
	hist     *memHistory
	links    *memLinks
	tenant   shared.ID
	intg     shared.ID
	finding  shared.ID
	profiles *commentsProfiles
}

func newHistoryFixture(t *testing.T, commentsOn bool) *historyFixture {
	t.Helper()
	f := &historyFixture{hist: &memHistory{}, links: &memLinks{}, tenant: shared.NewID(), intg: shared.NewID(), finding: shared.NewID()}
	f.s = newSync(&stubFindingRepo{}, nil)
	f.s.SetLinkStore(f.links)
	f.s.SetTrackerHistoryStore(f.hist)
	f.profiles = &commentsProfiles{on: commentsOn}
	f.s.SetProfileSource(f.profiles)
	l, err := ticketlink.New(f.tenant, f.intg, ticketlink.ForFinding(f.finding), "SEC-7", "10007",
		"https://jira.example.com", "https://jira.example.com/browse/SEC-7", ticketlink.RoleOwn, ticketlink.SourcePerson, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.links.rows = append(f.links.rows, l)
	return f
}

func commentPayload(event, id, body string) WebhookPayload {
	raw, _ := json.Marshal(body)
	return WebhookPayload{
		WebhookEvent: event,
		Timestamp:    1766224800000,
		Issue:        WebhookIssue{ID: "10007", Key: "SEC-7"},
		Comment: &WebhookComment{ID: id, Author: WebhookUser{AccountID: "acc-1", DisplayName: "Dev One"},
			Body: raw, Created: "2026-12-20T10:00:00.000+0000", Updated: "2026-12-20T11:00:00.000+0000"},
	}
}

func TestRecordTrackerHistory_CommentMaskedTaggedOnce(t *testing.T) {
	f := newHistoryFixture(t, true)
	ctx := context.Background()
	body := "Fixed on prod. token: ghp_abcdefghijklmnopqrstuvwxyz0123456789 ask jane.doe@example.com"
	p := commentPayload("comment_created", "5001", body)

	res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p)
	if err != nil || res.Comments != 1 {
		t.Fatalf("first delivery: %+v %v", res, err)
	}
	// A redelivery adds nothing.
	if res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p); err != nil || res.Comments != 0 || res.Skipped != 1 {
		t.Fatalf("redelivery: %+v %v", res, err)
	}
	if len(f.hist.entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(f.hist.entries))
	}
	e := f.hist.entries[0]
	a := e.Activity
	if a.ActivityType() != vulnerability.ActivityTrackerComment || a.ActorType() != vulnerability.ActorTypeIntegration ||
		e.FindingID != f.finding || e.Kind != TrackerHistoryComment || e.ExternalID != "c:5001" {
		t.Fatalf("entry = %+v type %s", e, a.ActivityType())
	}
	content, _ := a.Changes()["content"].(string)
	if strings.Contains(content, "ghp_abcdef") || strings.Contains(content, "jane.doe@") || !strings.Contains(content, "Fixed on prod.") {
		t.Fatalf("content not masked: %q", content)
	}
	if a.Changes()["provider"] != "jira" || a.Changes()["author_name"] != "Dev One" || a.Changes()["issue_key"] != "SEC-7" {
		t.Fatalf("changes = %v", a.Changes())
	}

	// An edit is one "edited" entry, recorded once.
	ed := commentPayload("comment_updated", "5001", "Fixed on prod and UAT.")
	if res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, ed); err != nil || res.Comments != 1 {
		t.Fatalf("edit: %+v %v", res, err)
	}
	if res, _ := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, ed); res.Comments != 0 {
		t.Fatalf("edit redelivered: %+v", res)
	}
}

// Many edits of one comment keep one "edited" entry with the latest text; a
// late, older edit changes nothing.
func TestRecordTrackerHistory_EditsKeepOneLatestEntry(t *testing.T) {
	f := newHistoryFixture(t, true)
	ctx := context.Background()
	edit := func(updated, body string) WebhookPayload {
		p := commentPayload("comment_updated", "77", body)
		p.Comment.Updated = updated
		return p
	}
	for i, e := range []WebhookPayload{
		edit("2026-12-20T11:00:00.000+0000", "second"),
		edit("2026-12-20T12:00:00.000+0000", "third"),
		edit("2026-12-20T11:30:00.000+0000", "late older edit"),
	} {
		if _, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, e); err != nil {
			t.Fatalf("edit %d: %v", i, err)
		}
	}
	if len(f.hist.entries) != 1 {
		t.Fatalf("entries = %d, want 1 edited entry", len(f.hist.entries))
	}
	e := f.hist.entries[0]
	if e.ExternalID != "c:77@edit" || e.Activity.Changes()["content"] != "third" {
		t.Fatalf("edited entry = %s %v", e.ExternalID, e.Activity.Changes()["content"])
	}
}

// A comment restricted to a role or group, or an internal service-desk note,
// is never copied: finding viewers are not its audience.
func TestRecordTrackerHistory_RestrictedCommentsNeverCopied(t *testing.T) {
	f := newHistoryFixture(t, true)
	ctx := context.Background()
	no, yes := false, true

	roleOnly := commentPayload("comment_created", "1", "admins only")
	roleOnly.Comment.Visibility = &WebhookCommentVisibility{Type: "role", Value: "Administrators"}
	groupOnly := commentPayload("comment_created", "2", "group only")
	groupOnly.Comment.Visibility = &WebhookCommentVisibility{Type: "group", Value: "jira-admins"}
	internal := commentPayload("comment_created", "3", "internal note")
	internal.Comment.JSDPublic = &no
	internalEdit := commentPayload("comment_updated", "3", "internal note edited")
	internalEdit.Comment.JSDPublic = &no
	for _, p := range []WebhookPayload{roleOnly, groupOnly, internal, internalEdit} {
		res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p)
		if err != nil || res.Comments != 0 {
			t.Fatalf("restricted comment %s copied: %+v %v", p.Comment.ID, res, err)
		}
	}
	public := commentPayload("comment_created", "4", "public reply")
	public.Comment.JSDPublic = &yes
	if res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, public); err != nil || res.Comments != 1 {
		t.Fatalf("public service-desk comment: %+v %v", res, err)
	}
	if len(f.hist.entries) != 1 || f.hist.entries[0].ExternalID != "c:4" {
		t.Fatalf("entries = %+v", f.hist.entries)
	}
}

// Names copied from Jira never carry an e-mail address in clear.
func TestRecordTrackerHistory_NamesMasked(t *testing.T) {
	f := newHistoryFixture(t, true)
	ctx := context.Background()
	p := commentPayload("comment_created", "8", "hello")
	p.Comment.Author.DisplayName = "dev.one@example.com"
	if _, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p); err != nil {
		t.Fatal(err)
	}
	st := WebhookPayload{
		WebhookEvent: "jira:issue_updated", Timestamp: 1766224800000,
		User:      WebhookUser{AccountID: "acc-3", DisplayName: "lead.two@example.com"},
		Issue:     WebhookIssue{ID: "10007", Key: "SEC-7"},
		Changelog: &Changelog{ID: "99", Items: []ChangeItem{{Field: "status", FromString: "A", ToString: "B"}}},
	}
	if _, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, st); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.hist.entries {
		for _, k := range []string{"author_name", "tracker_user"} {
			if v, _ := e.Activity.Changes()[k].(string); strings.Contains(v, "dev.one@") || strings.Contains(v, "lead.two@") {
				t.Fatalf("%s not masked: %q", k, v)
			}
		}
	}
}

func TestRecordTrackerHistory_CommentsOnlyWhenTheProfileImportsThem(t *testing.T) {
	f := newHistoryFixture(t, false)
	res, err := f.s.RecordTrackerHistory(context.Background(), f.tenant, f.intg, commentPayload("comment_created", "1", "hello"))
	if err != nil || res.Comments != 0 || len(f.hist.entries) != 0 {
		t.Fatalf("setting off: %+v %v, %d entries", res, err, len(f.hist.entries))
	}
}

func TestRecordTrackerHistory_StatusAlwaysRecordedOnce(t *testing.T) {
	f := newHistoryFixture(t, false)
	p := WebhookPayload{
		WebhookEvent: "jira:issue_updated", Timestamp: 1766224800000,
		User:      WebhookUser{AccountID: "acc-2", DisplayName: "Lead Two"},
		Issue:     WebhookIssue{ID: "10007", Key: "SEC-7"},
		Changelog: &Changelog{ID: "88001", Items: []ChangeItem{{Field: "status", FromString: "To Do", ToString: "In Progress"}}},
	}
	ctx := context.Background()
	if res, err := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p); err != nil || res.Statuses != 1 {
		t.Fatalf("status: %+v %v", res, err)
	}
	if res, _ := f.s.RecordTrackerHistory(ctx, f.tenant, f.intg, p); res.Statuses != 0 {
		t.Fatalf("redelivered status: %+v", res)
	}
	a := f.hist.entries[0].Activity
	if a.ActivityType() != vulnerability.ActivityTrackerStatusChanged || a.Changes()["to_status"] != "In Progress" ||
		a.Changes()["tracker_user"] != "Lead Two" || f.hist.entries[0].ExternalID != "s:88001" {
		t.Fatalf("status entry: %v %v", a.ActivityType(), a.Changes())
	}
}

// Only the delivering tenant's and integration's links receive history.
func TestRecordTrackerHistory_OtherTenantOrIntegrationGetsNothing(t *testing.T) {
	f := newHistoryFixture(t, true)
	ctx := context.Background()
	p := commentPayload("comment_created", "9", "hello")
	if res, err := f.s.RecordTrackerHistory(ctx, shared.NewID(), f.intg, p); err != nil || res.Comments != 0 {
		t.Fatalf("other tenant: %+v %v", res, err)
	}
	if res, err := f.s.RecordTrackerHistory(ctx, f.tenant, shared.NewID(), p); err != nil || res.Comments != 0 {
		t.Fatalf("other integration: %+v %v", res, err)
	}
	if len(f.hist.entries) != 0 {
		t.Fatalf("entries = %d, want 0", len(f.hist.entries))
	}
}

func TestCommentText_DocumentFlattened(t *testing.T) {
	doc := `{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"Patched "},{"type":"mention","attrs":{"text":"@Ops"}}]},{"type":"paragraph","content":[{"type":"text","text":"second"}]}]}`
	if got := commentText(json.RawMessage(doc)); got != "Patched @Ops\nsecond" {
		t.Fatalf("got %q", got)
	}
	if got := commentText(json.RawMessage(`"plain"`)); got != "plain" {
		t.Fatalf("got %q", got)
	}
}
