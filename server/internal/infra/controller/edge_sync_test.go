package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type edgeLinksStub struct{ links []*edgelink.Link }

func (s edgeLinksStub) ListDue(context.Context, time.Time, int) ([]*edgelink.Link, error) {
	return s.links, nil
}

type edgeSyncerStub struct {
	seen []shared.ID
	fail shared.ID
}

func (s *edgeSyncerStub) ScheduledSync(_ context.Context, l *edgelink.Link) (bool, error) {
	s.seen = append(s.seen, l.ID)
	if l.ID == s.fail {
		return false, errors.New("boom")
	}
	return true, nil
}

func TestEdgeSyncController_PassesEveryDueLinkAndIsExclusive(t *testing.T) {
	a, b, c := &edgelink.Link{ID: shared.NewID()}, &edgelink.Link{ID: shared.NewID()}, &edgelink.Link{ID: shared.NewID()}
	syncer := &edgeSyncerStub{fail: b.ID}
	ctl := NewEdgeSyncController(edgeLinksStub{links: []*edgelink.Link{a, b, c}}, syncer, logger.NewNop())
	n, err := ctl.Reconcile(context.Background())
	if err == nil || n != 2 || len(syncer.seen) != 3 {
		t.Fatalf("queued %d, err %v, seen %d: one failing link must not stop the others", n, err, len(syncer.seen))
	}
	if !ctl.Exclusive() {
		t.Fatal("the edge sync controller must run on one replica at a time")
	}
}
