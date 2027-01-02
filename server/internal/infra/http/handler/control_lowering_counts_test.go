package handler

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/controllowering"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type slowCounts struct {
	slow    shared.ID
	started chan struct{}
	release chan struct{}
}

func (s *slowCounts) State(context.Context, shared.ID) (controllowering.State, error) {
	return controllowering.State{}, nil
}

func (s *slowCounts) ApplyNow(context.Context, shared.ID) (bool, error) { return false, nil }

func (s *slowCounts) Impact(_ context.Context, tenantID shared.ID) (*findingapp.ControlLoweringImpact, error) {
	if tenantID == s.slow {
		close(s.started)
		<-s.release
	}
	return &findingapp.ControlLoweringImpact{}, nil
}

// One organization's long count must not hold up another organization.
func TestControlLoweringCounts_OneOrganizationDoesNotBlockAnother(t *testing.T) {
	svc := &slowCounts{slow: shared.NewID(), started: make(chan struct{}), release: make(chan struct{})}
	h := NewControlLoweringHandler(svc, logger.NewNop())
	defer close(svc.release)
	go func() { _, _ = h.impact(context.Background(), svc.slow) }()
	<-svc.started

	done := make(chan error, 1)
	go func() {
		_, err := h.impact(context.Background(), shared.NewID())
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the count of one organization waits for another's")
	}
}
