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
