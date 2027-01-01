package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

type lastChangeFixture struct {
	*labelFixture
	repo *FindingRepository
}

func newLastChangeFixture(t *testing.T) *lastChangeFixture {
	t.Helper()
	f := newLabelFixture(t)
	return &lastChangeFixture{labelFixture: f, repo: NewFindingRepository(f.db)}
}

// entry adds a timeline entry of the fixture's finding, by actorType, at minute
// minutes after a fixed time.
func (f *lastChangeFixture) entry(ctx context.Context, what, actorType string, actor *shared.ID, name, changes string, minute int) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	var actorID sql.NullString
	if actor != nil {
		actorID = sql.NullString{String: actor.String(), Valid: true}
	}
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(minute) * time.Minute)
	if _, err := f.db.ExecContext(ctx, `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, actor_name, changes, source, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'api', $9)`,
		id.String(), f.tenant.String(), f.finding.String(), what, actorID, actorType, name, changes, at); err != nil {
		f.t.Fatalf("add %s: %v", what, err)
	}
	return id
}

func (f *lastChangeFixture) of(tenant shared.ID) *vulnerability.FindingLastChange {
	f.t.Helper()
	people, err := f.repo.FindingPeople(context.Background(), tenant, []shared.ID{f.finding})
	if err != nil {
		f.t.Fatal(err)
	}
	return people[f.finding].LastChange
}

func (f *lastChangeFixture) last() vulnerability.FindingLastChange {
	f.t.Helper()
	x := f.of(f.tenant)
	if x == nil {
		f.t.Fatal("no last change")
	}
	return *x
}

// A rescan writes the row and moves updated_at; nobody changed the finding.
func TestFindingLastChange_ARescanIsNoChange_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "status_changed", "user", &f.person, "", `{"old_status":"new","new_status":"confirmed"}`, 0)
	f.exec(`UPDATE findings SET updated_at = '2026-01-01T10:00:00Z' WHERE id = $1`, f.finding.String())
	updatedAt := func() (at time.Time) {
		t.Helper()
		if err := f.db.QueryRowContext(context.Background(), `SELECT updated_at FROM findings WHERE id = $1`, f.finding.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	before, written := f.last(), updatedAt()

	n, err := f.repo.UpdateScanIDBatchByFingerprints(context.Background(), f.tenant, []string{f.finding.String()}, "scan-2", "nuclei")
	if err != nil || n != 1 {
		t.Fatalf("rescan: %d findings, %v", n, err)
	}
	f.entry(context.Background(), "scan_detected", "scanner", nil, "", `{}`, 5)

	if !updatedAt().After(written) {
		t.Fatal("the rescan did not move updated_at: the test proves nothing")
	}
	after := f.last()
	if after.What != before.What || !after.At.Equal(before.At) {
		t.Errorf("last change after a rescan = %s at %s, want %s at %s", after.What, after.At, before.What, before.At)
	}
}

func TestFindingLastChange_ThroughAnAI_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	ctx := f.run(shared.NewID(), &f.person, f.owner(aianalysis.OwnerUser))
	f.entry(ctx, "status_changed", "user", &f.person, "", `{"old_status":"new","new_status":"confirmed"}`, 0)
	got := f.last()
	if got.What != vulnerability.ActivityStatusChanged || got.From != "new" || got.To != "confirmed" {
		t.Errorf("what = %s %q -> %q, want status_changed new -> confirmed", got.What, got.From, got.To)
	}
	if got.By.Kind != vulnerability.ActorPerson || got.By.UserID == nil || *got.By.UserID != f.person || got.By.Name != "Example Person" {
		t.Errorf("by = %+v, want the person", got.By)
	}
	if got.By.Via == nil || got.By.Via.Person == nil || got.By.Via.Person.Name != "Example Person" {
		t.Errorf("by.via = %+v, want the label of the person's AI", got.By.Via)
	}

	f.entry(context.Background(), "severity_changed", "user", &f.person, "", `{"old_severity":"low","new_severity":"high"}`, 1)
	if got := f.last(); got.From != "low" || got.To != "high" {
		t.Errorf("severity change = %q -> %q, want low -> high", got.From, got.To)
	}
}

func TestFindingLastChange_ByThePlatform_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "auto_resolved", "system", nil, "system", `{"old_status":"new","new_status":"resolved"}`, 0)
	if got := f.last(); got.What != vulnerability.ActivityAutoResolved || got.By.Kind != vulnerability.ActorAutomatic || got.By.UserID != nil {
		t.Errorf("last change = %+v, want an automatic auto_resolved", got)
	}
}

// Somebody whose account is gone keeps the name the entry recorded, and never
// an address.
func TestFindingLastChange_AFormerMember_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "assigned", "user", nil, "Former Person", `{}`, 0)
	if got := f.last(); got.By.Kind != vulnerability.ActorFormer || got.By.Name != "Former Person" || got.By.UserID != nil {
		t.Errorf("by = %+v, want the former member by the recorded name", got.By)
	}
	f.entry(context.Background(), "assigned", "user", nil, "former@example.com", `{}`, 1)
	if got := f.last(); got.By.Kind != vulnerability.ActorFormer || got.By.Name != "" {
		t.Errorf("by = %+v, want a former member with no address", got.By)
	}
}

// The platform works out a priority again for many findings at once: that is
// no change of theirs. Only the priority's own log records it.
func TestFindingLastChange_APriorityRecalculationIsNoChange_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "status_changed", "user", &f.person, "", `{"old_status":"new","new_status":"confirmed"}`, 0)
	before := f.last()
	f.exec(`UPDATE findings SET priority_class = 'P0' WHERE id = $1`, f.finding.String())
	f.exec(`INSERT INTO priority_class_audit_log (tenant_id, finding_id, previous_class, new_class, reason, source)
		VALUES ($1, $2, 'P2', 'P0', 'recalculated', 'rule')`, f.tenant.String(), f.finding.String())
	if after := f.last(); after.What != before.What || !after.At.Equal(before.At) {
		t.Errorf("last change after a recalculation = %s at %s, want %s at %s", after.What, after.At, before.What, before.At)
	}
}

// Looking at evidence, a passed deadline and an AI request change nothing.
func TestFindingLastChange_WhatDoesNotCount_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "status_changed", "user", &f.person, "", `{"old_status":"new","new_status":"confirmed"}`, 0)
	for i, what := range []string{"evidence_revealed", "sla_warning", "sla_breach", "ai_triage_requested", "ai_triage_failed", "scan_detected", "created"} {
		f.entry(context.Background(), what, "user", &f.person, "", `{}`, i+1)
		if got := f.last(); got.What != vulnerability.ActivityStatusChanged {
			t.Fatalf("after %s the last change is %s, want status_changed", what, got.What)
		}
	}
}

// Two entries of one moment: always the same one.
func TestFindingLastChange_SameMoment_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	first := f.entry(context.Background(), "assigned", "user", &f.person, "", `{}`, 0)
	second := f.entry(context.Background(), "comment_added", "user", &f.person, "", `{}`, 0)
	want := vulnerability.ActivityAssigned
	if second.String() > first.String() {
		want = vulnerability.ActivityCommentAdded
	}
	for range 5 {
		if got := f.last(); got.What != want {
			t.Fatalf("last change = %s, want %s (the larger id)", got.What, want)
		}
	}
}

// A campaign's finding says nothing of its timeline: a client of the campaign
// must not learn of an internal comment.
func TestFindingLastChange_NotOfACampaignFinding_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "comment_added", "user", &f.person, "", `{}`, 0)
	f.last()
	f.exec(`UPDATE findings SET source = 'pentest' WHERE id = $1`, f.finding.String())
	if got := f.of(f.tenant); got != nil {
		t.Errorf("a campaign finding has a last change: %+v", got)
	}
}

func TestFindingLastChange_NotOfAnotherOrganization_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "comment_added", "user", &f.person, "", `{}`, 0)
	f.last()
	if got := f.of(f.other); got != nil {
		t.Errorf("another organization reads the last change: %+v", got)
	}
}

// The list reads the last change with its other facts: one statement, whatever
// the page holds.
func TestFindingLastChange_NoStatementMoreForTheList_DB(t *testing.T) {
	f := newLastChangeFixture(t)
	f.entry(context.Background(), "comment_added", "user", &f.person, "", `{}`, 0)
	where, err := filterspec.Compile(&filterspec.Spec{}, vulnerability.FindingFields, filterspec.SystemActor(f.tenant, "last change test"))
	if err != nil {
		t.Fatal(err)
	}
	read, err := f.repo.FindingPageFactsWhere(context.Background(), where, f.tenant, []shared.ID{f.finding}, false)
	if err != nil {
		t.Fatal(err)
	}
	if read[f.finding].LastChange == nil {
		t.Fatal("the list facts hold no last change")
	}
	statement, _ := pageFactsSQL(where, f.tenant, []shared.ID{f.finding}, false)
	if strings.Contains(statement, ";") || !strings.Contains(statement, "finding_activities") {
		t.Errorf("the last change is no part of the one page statement:\n%s", statement)
	}
}
