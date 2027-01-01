package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type storedNotices struct {
	notificationdom.Repository
	got []*notificationdom.Notification
}

func (r *storedNotices) Create(_ context.Context, n *notificationdom.Notification) error {
	r.got = append(r.got, n)
	return nil
}

// Moves made one by one for one list tell each person once, not once a finding.
func TestGatherStatusNotices_OnePerPerson(t *testing.T) {
	repo := &storedNotices{}
	s := &VulnerabilityService{logger: logger.NewNop(),
		userNotificationService: integration.NewNotificationService(repo, nil, logger.NewNop())}
	tenant, assignee := shared.NewID(), shared.NewID()

	ctx, send := GatherStatusNotices(context.Background())
	for range 3 {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Assign(assignee, assignee); err != nil {
			t.Fatal(err)
		}
		s.afterStatusChange(ctx, tenant, shared.NewID().String(),
			[]statusChange{{f: f, old: vulnerability.FindingStatusNew, new: vulnerability.FindingStatusConfirmed}})
	}
	if len(repo.got) != 0 {
		t.Fatalf("%d notices before the list ended", len(repo.got))
	}
	send()
	if len(repo.got) != 1 {
		t.Fatalf("want one notice for the list, got %d", len(repo.got))
	}
}

// Findings given to people in one act: one notice a person, with everything
// that happened to them in it, and never a second one about the start.
func TestAssignedNotices_OnePerPerson(t *testing.T) {
	repo := &storedNotices{}
	s := &VulnerabilityService{logger: logger.NewNop(),
		userNotificationService: integration.NewNotificationService(repo, nil, logger.NewNop())}
	tenant, me := shared.NewID(), shared.NewID()
	many, one, mixed, moved := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	of := func(to shared.ID) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Assign(to, me); err != nil {
			t.Fatal(err)
		}
		return f
	}
	starts := func(ctx context.Context, f *vulnerability.Finding) {
		s.afterStatusChange(ctx, tenant, me.String(),
			[]statusChange{{f: f, old: vulnerability.FindingStatusConfirmed, new: vulnerability.FindingStatusInProgress}})
	}

	ctx, send := GatherStatusNotices(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	for range 3 {
		f := of(many)
		starts(ctx, f)
		s.AfterAssigned(ctx, me.String(), []*vulnerability.Finding{f})
	}
	single := of(one)
	starts(ctx, single)
	s.AfterAssigned(ctx, me.String(), []*vulnerability.Finding{single, of(mixed), of(me)})
	starts(ctx, of(mixed))
	starts(ctx, of(moved))
	if len(repo.got) != 0 {
		t.Fatalf("%d notices before the list ended", len(repo.got))
	}
	cancel()
	send()

	want := map[shared.ID][2]string{
		many:  {notificationdom.TypeFindingAssigned, "finding.assigned_many"},
		one:   {notificationdom.TypeFindingAssigned, "finding.assigned"},
		mixed: {notificationdom.TypeFindingAssigned, "finding.assigned_many_moved"},
		moved: {notificationdom.TypeFindingStatusChange, "finding.status_digest_moved"},
	}
	if len(repo.got) != len(want) {
		t.Errorf("%d notices, want one for each of %d people", len(repo.got), len(want))
	}
	for _, n := range repo.got {
		w, ok := want[*n.AudienceID()]
		if !ok || n.NotificationType() != w[0] || n.Message() == nil || n.Message().Code != w[1] {
			t.Errorf("notice %q (%s, %+v), want %v", n.Title(), n.NotificationType(), n.Message(), w)
		}
		delete(want, *n.AudienceID())
	}
}

// One finding alone names it, and the person who gives it to themselves is
// not told.
func TestAssignedNotices_OneFinding(t *testing.T) {
	repo := &storedNotices{}
	s := &VulnerabilityService{logger: logger.NewNop(),
		userNotificationService: integration.NewNotificationService(repo, nil, logger.NewNop())}
	tenant, me, owner := shared.NewID(), shared.NewID(), shared.NewID()
	for _, to := range []shared.ID{owner, me} {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityHigh, "x")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Assign(to, me); err != nil {
			t.Fatal(err)
		}
		s.AfterAssigned(context.Background(), me.String(), []*vulnerability.Finding{f})
	}
	if len(repo.got) != 1 || *repo.got[0].AudienceID() != owner || repo.got[0].ResourceID() == nil {
		t.Fatalf("notices = %+v, want one to the owner about the finding", repo.got)
	}
}

// Severity requests filed for one list tell each approver once, about the
// requests this approver may decide, and never the one who asked.
func TestSeverityAsks_OneNoticeForEachApprover(t *testing.T) {
	inApp := &capturedInApp{}
	s := &VulnerabilityService{logger: logger.NewNop(), approvalInApp: inApp}
	tenant, me, all, one := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()

	ctx, send := GatherStatusNotices(context.Background())
	for i := range 3 {
		f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityCritical, "x")
		if err != nil {
			t.Fatal(err)
		}
		eligible := []shared.ID{me, all}
		if i == 1 {
			eligible = append(eligible, one)
		}
		s.notifySeverityApprovers(ctx, f, &vulnerability.SeverityRequest{RequestedBy: &me,
			PreviousSeverity: vulnerability.SeverityCritical, RequestedSeverity: vulnerability.SeverityLow}, eligible)
	}
	if len(inApp.got) != 0 {
		t.Fatalf("%d notices before the list ended", len(inApp.got))
	}
	send()

	if len(inApp.got) != 2 {
		t.Fatalf("%d notices, want one for each of 2 approvers", len(inApp.got))
	}
	for _, n := range inApp.got {
		code := "finding.severity_request.requested"
		if *n.AudienceID == all {
			code += "_many"
			if n.Message.Params["count"] != 3 || n.URL != severityInboxURL {
				t.Errorf("gathered notice: %+v to %s", n.Message.Params, n.URL)
			}
		} else if *n.AudienceID != one {
			t.Errorf("told %s", n.AudienceID)
		}
		if n.Message.Code != code {
			t.Errorf("notice %s, want %s", n.Message.Code, code)
		}
	}
}
