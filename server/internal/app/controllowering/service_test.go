package controllowering

import (
	"context"
	"testing"
	"time"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// memRepo claims like the database does: once per organization.
type memRepo struct {
	ends              time.Time
	tenant            shared.ID
	admins            []shared.ID
	noticed, reminded bool
	applied           *time.Time
}

func (r *memRepo) State(_ context.Context, id shared.ID) (State, error) {
	if id != r.tenant {
		return State{}, nil
	}
	return State{EndsAt: &r.ends, AppliedAt: r.applied}, nil
}

func (r *memRepo) ListToNotify(context.Context, time.Time, time.Duration, int) ([]shared.ID, error) {
	// A second server that read the list before the first one claimed.
	return []shared.ID{r.tenant}, nil
}

func (r *memRepo) ClaimNotice(context.Context, shared.ID, time.Time) (bool, error) {
	claimed := !r.noticed
	r.noticed = true
	return claimed, nil
}

func (r *memRepo) ClaimReminder(_ context.Context, _ shared.ID, now time.Time, lead time.Duration) (bool, error) {
	if r.reminded || r.ends.Sub(now) > lead {
		return false, nil
	}
	r.reminded = true
	return true, nil
}

func (r *memRepo) ListDue(_ context.Context, now time.Time, _ int) ([]shared.ID, error) {
	if r.ends.After(now) || r.applied != nil {
		return nil, nil
	}
	return []shared.ID{r.tenant}, nil
}

func (r *memRepo) Apply(_ context.Context, _ shared.ID, now time.Time, _ bool) (bool, error) {
	if r.applied != nil {
		return false, nil
	}
	r.applied = &now
	return true, nil
}

func (r *memRepo) Admins(context.Context, shared.ID) ([]shared.ID, error) { return r.admins, nil }

type fixedImpact struct{}

func (fixedImpact) PreviewControlLowering(context.Context, shared.ID, findingapp.DeadlineFor) (*findingapp.ControlLoweringImpact, error) {
	return &findingapp.ControlLoweringImpact{Raised: 412, ToP1: 38}, nil
}

type sent struct {
	params []notificationdom.NotificationParams
}

func (s *sent) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	s.params = append(s.params, p)
	return nil
}

func TestNotice_OncePerOrganization(t *testing.T) {
	start := time.Now().UTC()
	repo := &memRepo{tenant: shared.NewID(), ends: start.Add(30 * 24 * time.Hour), admins: []shared.ID{shared.NewID(), shared.NewID()}}
	out := &sent{}
	svc := NewService(repo, fixedImpact{}, nil, out, nil)
	run := func(at time.Time) {
		t.Helper()
		if _, err := svc.Run(context.Background(), at); err != nil {
			t.Fatal(err)
		}
	}
	run(start)
	run(start.Add(time.Hour))
	if len(out.params) != 2 {
		t.Fatalf("notices = %d, want one per owner or administrator", len(out.params))
	}
	p := out.params[0]
	if p.TenantID != repo.tenant || p.URL != "/controls" || p.Message.Params["count"] != 412 || p.Message.Params["to_p1"] != 38 {
		t.Fatalf("notice %+v", p)
	}
	// One reminder, 7 days before the end.
	run(start.Add(24 * 24 * time.Hour))
	run(start.Add(25 * 24 * time.Hour))
	if len(out.params) != 4 {
		t.Fatalf("notices after the reminder = %d, want 4", len(out.params))
	}
	// At the end date the change is applied once and nothing more is sent.
	run(start.Add(31 * 24 * time.Hour))
	if repo.applied == nil || len(out.params) != 4 {
		t.Fatalf("applied %v, notices %d", repo.applied, len(out.params))
	}
}
