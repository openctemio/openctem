package unit

import (
	"context"
	"errors"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type holdRepo struct {
	*memPolicyRepo
	holds  map[shared.ID]*scanpolicy.Hold
	broken bool
	// readOnly: what was sent cannot be stored.
	readOnly bool
	saved    *bool
}

func (r *holdRepo) GetHold(_ context.Context, id shared.ID) (*time.Time, error) {
	if r.broken {
		return nil, errors.New("db down")
	}
	if h := r.holds[id]; h != nil {
		until := h.Until
		return &until, nil
	}
	return nil, nil
}

func (r *holdRepo) ListHolds(context.Context) ([]scanpolicy.Hold, error) {
	var out []scanpolicy.Hold
	for _, h := range r.holds {
		out = append(out, *h)
	}
	return out, nil
}

func (r *holdRepo) SaveHoldNotices(ctx context.Context, id shared.ID, n int, told []string) error {
	if r.readOnly || ctx.Err() != nil {
		return errors.New("db read-only")
	}
	r.holds[id].Notices, r.holds[id].Told = n, told
	return nil
}

func (r *holdRepo) ClearHold(_ context.Context, id shared.ID) error {
	*r.saved = true
	delete(r.holds, id)
	return nil
}

type holdPeople struct {
	owners map[shared.ID][]ssochange.OwnerContact
	notes  []notificationdom.NotificationParams
	mails  []string
	events []auditapp.AuditEvent
	down   bool
	noApp  shared.ID // the owner whose in-app notice fails
	noMail string    // the address whose e-mail cannot be started
}

func (p *holdPeople) ListActiveOwners(_ context.Context, id shared.ID) ([]ssochange.OwnerContact, error) {
	return p.owners[id], nil
}

func (p *holdPeople) Notify(_ context.Context, n notificationdom.NotificationParams) error {
	if p.down || (n.AudienceID != nil && *n.AudienceID == p.noApp) {
		return errors.New("notifications down")
	}
	p.notes = append(p.notes, n)
	return nil
}

func (p *holdPeople) NotifyScanApprovalHold(_ context.Context, _ shared.ID, to, _ string, _ scangov.Mode, _ time.Time, last bool) error {
	if to == p.noMail {
		return errors.New("no mail")
	}
	if last {
		to += " last"
	}
	p.mails = append(p.mails, to)
	return nil
}

// told counts the in-app notices of one owner.
func (p *holdPeople) told(id shared.ID) int {
	n := 0
	for _, note := range p.notes {
		if *note.AudienceID == id {
			n++
		}
	}
	return n
}

func (p *holdPeople) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	if p.down {
		return errors.New("audit down")
	}
	p.events = append(p.events, e)
	return nil
}

type holdRig struct {
	svc    *scanpolicy.Service
	repo   *holdRepo
	people *holdPeople
	signer *recordedCeilings
	org    shared.ID
}

// newHoldRig: one organization whose owner chose mode and that is held for
// left more.
func newHoldRig(t *testing.T, mode scangov.Mode, left time.Duration) *holdRig {
	t.Helper()
	saved := false
	r := &holdRig{org: shared.NewID()}
	r.repo = &holdRepo{memPolicyRepo: &memPolicyRepo{override: map[shared.ID]*scangov.PlatformPolicy{}}, saved: &saved,
		holds: map[shared.ID]*scanpolicy.Hold{r.org: {TenantID: r.org, Until: time.Now().Add(left)}}}
	r.people = &holdPeople{owners: map[shared.ID][]ssochange.OwnerContact{r.org: {
		{UserID: shared.NewID(), Email: "one@example.com"}, {UserID: shared.NewID(), Email: "two@example.com"}}}}
	r.signer = &recordedCeilings{refuse: map[shared.ID]bool{}, saved: &saved}
	r.svc = scanpolicy.NewService(r.repo, &adminAuditLog{}, nil, nil, &tenantNotes{}, logger.NewNop())
	r.svc.SetSettings(govSettings{r.org.String(): {Mode: mode}})
	r.svc.SetTierCeilings(r.signer)
	r.svc.SetHoldNotices(r.people, r.people, r.people, r.people)
	return r
}

func (r *holdRig) mode(t *testing.T) scangov.Mode {
	t.Helper()
	m, _, _, err := r.svc.EffectiveMode(context.Background(), r.org)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (r *holdRig) settle(t *testing.T) {
	t.Helper()
	if _, err := r.svc.HandleHolds(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// An organization the platform kept off stays off until its hold ends; every
// owner is told at the start and again near the end, each once, and only then
// does the owner's choice apply.
func TestScanApprovalUpgrade_TellsBeforeItChanges(t *testing.T) {
	r := newHoldRig(t, scangov.ModeStrict, 14*24*time.Hour)
	if m := r.mode(t); m != scangov.ModeOff {
		t.Fatalf("day 1: %s, want off", m)
	}
	r.settle(t)
	r.settle(t)
	if len(r.people.notes) != 2 || len(r.people.mails) != 2 {
		t.Fatalf("day 1: %d notices, mails %v, want one of each per owner", len(r.people.notes), r.people.mails)
	}
	n := r.people.notes[0]
	if n.TenantID != r.org || n.Message == nil || n.Message.Code != "scanpolicy.hold_started" || n.Message.Params["applies_at"] == "" {
		t.Fatalf("day 1 notice: %+v", n)
	}

	r.repo.holds[r.org].Until = time.Now().Add(3*24*time.Hour - time.Minute)
	r.settle(t)
	r.settle(t)
	if len(r.people.notes) != 4 || r.people.notes[3].Message.Code != "scanpolicy.hold_ends_soon" || len(r.people.mails) != 4 || r.people.mails[3] != "two@example.com last" {
		t.Fatalf("day 11: %d notices, mails %v", len(r.people.notes), r.people.mails)
	}
	if m := r.mode(t); m != scangov.ModeOff || len(r.signer.calls) != 0 || len(r.people.events) != 0 {
		t.Fatalf("day 11: mode %s, signer %v, records %d", m, r.signer.calls, len(r.people.events))
	}

	// The end counts on every read, not only once the controller ran.
	r.repo.holds[r.org].Until = time.Now().Add(-time.Second)
	if m := r.mode(t); m != scangov.ModeStrict {
		t.Fatalf("after the hold: %s, want strict", m)
	}
	r.settle(t)
	if len(r.repo.holds) != 0 || len(r.people.events) != 1 {
		t.Fatalf("after the hold: %d left, %d records", len(r.repo.holds), len(r.people.events))
	}
	if len(r.signer.calls) != 1 || r.signer.calls[0] != (ceilingCall{r.org, true, true}) {
		t.Fatalf("the job signer was told %+v, want the limits on, once saved", r.signer.calls)
	}
	r.settle(t)
	if len(r.people.notes) != 4 || len(r.people.events) != 1 {
		t.Fatal("a closed hold was handled again")
	}
}

// A notice or a record that could not be written is tried again, and nothing
// is marked as told meanwhile.
func TestScanApprovalHold_RetriesWhatFailed(t *testing.T) {
	r := newHoldRig(t, scangov.ModeOn, 14*24*time.Hour)
	r.people.down = true
	r.settle(t)
	if r.repo.holds[r.org].Notices != 0 {
		t.Fatalf("marked as told: %+v", r.repo.holds[r.org])
	}
	r.repo.holds[r.org].Until = time.Now().Add(-time.Second)
	r.settle(t)
	if len(r.repo.holds) != 1 {
		t.Fatal("the hold was closed without a record")
	}
	r.people.down = false
	r.settle(t)
	if len(r.repo.holds) != 0 || len(r.people.events) != 1 {
		t.Fatalf("%d holds, %d records", len(r.repo.holds), len(r.people.events))
	}
}

// One owner's in-app notice keeps failing: every owner still gets the e-mail,
// the other owners get one notice, and only what failed is sent again.
func TestScanApprovalHold_OneFailingOwnerStopsNobody(t *testing.T) {
	for _, left := range []time.Duration{14 * 24 * time.Hour, 2 * 24 * time.Hour} {
		r := newHoldRig(t, scangov.ModeOn, left)
		first, second := r.people.owners[r.org][0].UserID, r.people.owners[r.org][1].UserID
		r.people.noApp = first
		for run := 1; run <= 3; run++ {
			r.settle(t)
			if r.people.told(first) != 0 || r.people.told(second) != 1 || len(r.people.mails) != 2 {
				t.Fatalf("%s left, run %d: in the app %d and %d, want 0 and 1; mails %v, want one per owner",
					left, run, r.people.told(first), r.people.told(second), r.people.mails)
			}
		}
		r.people.noApp = shared.ID{}
		r.settle(t)
		r.settle(t)
		if r.people.told(first) != 1 || r.people.told(second) != 1 || len(r.people.mails) != 2 {
			t.Fatalf("%s left, once it works: in the app %d and %d, mails %v, want one of each per owner",
				left, r.people.told(first), r.people.told(second), r.people.mails)
		}
	}
}

// The other way round: an e-mail that cannot be started is tried again alone.
func TestScanApprovalHold_OnlyTheFailedMailAgain(t *testing.T) {
	r := newHoldRig(t, scangov.ModeOn, 14*24*time.Hour)
	r.people.noMail = "one@example.com"
	r.settle(t)
	r.settle(t)
	if len(r.people.notes) != 2 || len(r.people.mails) != 1 || r.repo.holds[r.org].Notices != 0 {
		t.Fatalf("%d notices, mails %v, done %d", len(r.people.notes), r.people.mails, r.repo.holds[r.org].Notices)
	}
	r.people.noMail = ""
	r.settle(t)
	r.settle(t)
	if len(r.people.notes) != 2 || len(r.people.mails) != 2 || r.repo.holds[r.org].Notices != 1 || len(r.repo.holds[r.org].Told) != 0 {
		t.Fatalf("%d notices, mails %v, hold %+v", len(r.people.notes), r.people.mails, r.repo.holds[r.org])
	}
}

// A first notice that one owner never got does not use up the last one.
func TestScanApprovalHold_TheLastNoticeStandsAlone(t *testing.T) {
	r := newHoldRig(t, scangov.ModeOn, 14*24*time.Hour)
	first, second := r.people.owners[r.org][0].UserID, r.people.owners[r.org][1].UserID
	r.people.noApp = first
	r.settle(t)
	r.people.noApp = shared.ID{}
	r.repo.holds[r.org].Until = time.Now().Add(2 * 24 * time.Hour)
	r.settle(t)
	r.settle(t)
	if r.people.told(first) != 1 || r.people.told(second) != 2 || len(r.people.mails) != 4 || r.repo.holds[r.org].Notices != 2 {
		t.Fatalf("in the app %d and %d, mails %v, done %d", r.people.told(first), r.people.told(second), r.people.mails, r.repo.holds[r.org].Notices)
	}
}

// Who was told cannot be stored: nobody gets the same notice at every run.
func TestScanApprovalHold_NoRecordNoNotice(t *testing.T) {
	r := newHoldRig(t, scangov.ModeOn, 14*24*time.Hour)
	r.repo.readOnly = true
	r.settle(t)
	r.settle(t)
	if len(r.people.notes) != 0 || len(r.people.mails) != 0 {
		t.Fatalf("%d notices, mails %v", len(r.people.notes), r.people.mails)
	}
	r.repo.readOnly = false
	r.settle(t)
	if len(r.people.notes) != 2 || len(r.people.mails) != 2 {
		t.Fatalf("once it works: %d notices, mails %v", len(r.people.notes), r.people.mails)
	}
}

// The least mode the platform sets counts during a hold, and an unreadable
// hold is an error, never Off.
func TestScanApprovalHold_NeverBelowTheLeastMode(t *testing.T) {
	ctx := context.Background()
	r := newHoldRig(t, scangov.ModeStrict, 14*24*time.Hour)
	actor, _ := admin.NewAdminUser("root@platform.test", "Root", admin.AdminRoleSuperAdmin, nil)
	on := scangov.PolicyOn
	if err := r.svc.UpdateOverride(ctx, r.org, &on, scanpolicy.Change{Actor: actor, Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if m := r.mode(t); m != scangov.ModeOn {
		t.Fatalf("least mode On during a hold: %s", m)
	}
	strict := scangov.PolicyStrict
	if err := r.svc.UpdateOverride(ctx, r.org, &strict, scanpolicy.Change{Actor: actor, Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if m := r.mode(t); m != scangov.ModeStrict || len(r.signer.calls) != 1 {
		t.Fatalf("least mode Strict during a hold: %s, signer %v", m, r.signer.calls)
	}
	r.settle(t)
	if len(r.repo.holds) != 0 || len(r.people.notes) != 0 {
		t.Fatalf("a hold that changes nothing: %d left, %d notices", len(r.repo.holds), len(r.people.notes))
	}

	r = newHoldRig(t, scangov.ModeOn, time.Hour)
	r.repo.broken = true
	if _, _, _, err := r.svc.EffectiveMode(ctx, r.org); err == nil {
		t.Fatal("an unreadable hold must be an error")
	}
	if m, _ := r.svc.ScanGovernanceMode(ctx, r.org); m != scangov.ModeStrict {
		t.Fatalf("scope entries fail closed to Strict: %s", m)
	}
}
