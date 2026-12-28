package mcpoauth

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type listOf struct {
	level aiaccess.Level
	err   error
}

func (l listOf) LevelOf(context.Context, shared.ID, shared.ID) (aiaccess.Level, error) {
	return l.level, l.err
}

// holdsAll is an owner: every permission.
type holdsAll struct{}

func (holdsAll) HeldPermissions(context.Context, shared.ID, shared.ID) (bool, []string, error) {
	return true, nil, nil
}

func TestMayHaveWorkTaken_AsksTheListOfWhoCanUseAI(t *testing.T) {
	unread := errors.New("unread")
	for _, c := range []struct {
		name string
		list AIAccess
		may  bool
		err  error
	}{
		{"on the list", listOf{level: aiaccess.Use}, true, nil},
		{"the higher level", listOf{level: aiaccess.Work}, true, nil},
		{"an owner not on the list", listOf{}, false, nil},
		{"a list that cannot be read", listOf{level: aiaccess.Use, err: unread}, false, unread},
		{"no list", nil, false, errNoAIAccess},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &Service{permissions: holdsAll{}, aiAccess: c.list}
			may, err := s.MayHaveWorkTaken(context.Background(), shared.NewID(), shared.NewID())
			if may != c.may || !errors.Is(err, c.err) {
				t.Errorf("%v, %v; want %v, %v", may, err, c.may, c.err)
			}
		})
	}
}
