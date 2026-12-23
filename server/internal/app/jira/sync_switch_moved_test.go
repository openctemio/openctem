package jira

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The earlier setting is no longer read: a request that would change it is
// refused with the new place, one that carries it unchanged is not.
func TestCheckSyncSwitchMoved(t *testing.T) {
	cfg := func(v any) map[string]any { return map[string]any{"ticketing": map[string]any{"sync_enabled": v}} }
	for name, c := range map[string]struct {
		before, after map[string]any
		refused       bool
	}{
		"turned on":           {cfg(false), cfg(true), true},
		"turned off":          {cfg(true), cfg(false), true},
		"on when connecting":  {nil, cfg(true), true},
		"unchanged on":        {cfg(true), cfg(true), false},
		"off, never saved":    {nil, cfg(false), false},
		"left out":            {cfg(true), map[string]any{"ticketing": map[string]any{}}, false},
		"no ticketing at all": {cfg(true), nil, false},
	} {
		err := CheckSyncSwitchMoved(c.before, c.after)
		if c.refused != errors.Is(err, shared.ErrValidation) || (!c.refused && err != nil) {
			t.Errorf("%s: %v, refused = %v wanted", name, err, c.refused)
		}
	}
}
