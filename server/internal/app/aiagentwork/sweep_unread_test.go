package aiagentwork

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type endsCounted struct {
	*slowParts
	ends int
}

func (p *endsCounted) EndWork(context.Context, shared.ID, shared.ID, shared.ID, []shared.ID, aiagentwork.StopReason) (int, error) {
	p.ends++
	return 1, nil
}

type people struct {
	Connections
	err error
}

func (p people) MayHaveWorkTaken(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, p.err
}

// What a person may do cannot be read: their work waits for the next sweep.
// Only a clear no ends it.
func TestSweep_WhatCannotBeReadEndsNothing(t *testing.T) {
	unread := errors.New("unread")
	for _, c := range []struct {
		name string
		err  error
		ends int
	}{{"cannot be read", unread, 0}, {"a clear no", nil, 3}} {
		t.Run(c.name, func(t *testing.T) {
			slow, _ := newSlowParts(t)
			p := &endsCounted{slowParts: slow}
			s, err := NewService(p, people{err: c.err}, struct{ Scope }{}, slow, slow, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.endRightsLost(context.Background()); !errors.Is(err, c.err) {
				t.Errorf("the sweep says %v, want %v", err, c.err)
			}
			if p.ends != c.ends {
				t.Errorf("work of %d connections ended, want %d", p.ends, c.ends)
			}
		})
	}
}
