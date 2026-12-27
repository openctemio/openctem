package participation

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memberStub struct {
	ok  bool
	err error
}

func (m memberStub) IsActiveTenantMember(context.Context, shared.ID, shared.ID) (bool, error) {
	return m.ok, m.err
}

type accessStub struct {
	ok  bool
	err error
}

func (a accessStub) CallerAccess(context.Context, shared.ID, shared.ID) (Access, error) {
	return Access{}, nil
}
func (a accessStub) UserAccess(context.Context, shared.ID, shared.ID, shared.ID) (Access, bool, error) {
	return Access{}, a.ok, a.err
}

// A lookup that failed is an error, so an e-mail is checked again and not
// lost; an item that is gone, or not theirs to see, is a no.
func TestCanOpen_AnErrorIsNotANo(t *testing.T) {
	down := errors.New("db down")
	for name, c := range map[string]struct {
		member memberStub
		access accessStub
		open   bool
		fails  bool
	}{
		"may open it":             {memberStub{ok: true}, accessStub{ok: true}, true, false},
		"may not":                 {memberStub{ok: true}, accessStub{}, false, false},
		"no member any more":      {memberStub{}, accessStub{ok: true}, false, false},
		"the item is gone":        {memberStub{ok: true}, accessStub{err: fmt.Errorf("finding %w", shared.ErrNotFound)}, false, false},
		"the member check failed": {memberStub{err: down}, accessStub{ok: true}, false, true},
		"the access check failed": {memberStub{ok: true}, accessStub{ok: true, err: down}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewService(nil, c.member, logger.NewNop())
			s.SetItemAccess(participation.ItemFinding, c.access)
			open, err := s.CanOpen(context.Background(), shared.NewID(), participation.Item{Kind: participation.ItemFinding, ID: shared.NewID()}, shared.NewID())
			if open != c.open || (err != nil) != c.fails {
				t.Errorf("open %v, error %v, want %v and error %v", open, err, c.open, c.fails)
			}
		})
	}
	if _, err := NewService(nil, memberStub{ok: true}, logger.NewNop()).CanOpen(context.Background(), shared.NewID(),
		participation.Item{Kind: participation.ItemTask, ID: shared.NewID()}, shared.NewID()); err == nil {
		t.Error("an item kind that is not wired is not known, want an error")
	}
}
