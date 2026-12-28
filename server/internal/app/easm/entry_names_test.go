package easm

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type hiddenIDs struct {
	ids   []shared.ID
	err   error
	reads int
}

func (h *hiddenIDs) HiddenProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	h.reads++
	return h.ids, h.err
}

// An entry of a private program is not named to people who may not see the
// program, nor when that cannot be told. That something covers a name stays.
func TestEntryNames(t *testing.T) {
	private, open := shared.NewID(), shared.NewID()
	h := &hiddenIDs{ids: []shared.ID{private}}
	for name, c := range map[string]struct {
		names   EntryNames
		program *shared.ID
		named   bool
	}{
		"an entry of no program": {NewEntryNames(h), nil, true},
		"a program they see":     {NewEntryNames(h), &open, true},
		"a private program":      {NewEntryNames(h), &private, false},
		"the read fails":         {NewEntryNames(&hiddenIDs{err: errors.New("db down")}), &open, false},
		"not wired":              {EntryNames{}, &open, false},
		"not wired, no program":  {EntryNames{}, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			v := &scopeauth.Via{Kind: scopeauth.KindScopeTarget, ID: "id", Pattern: "*.reach.example", Program: c.program}
			got := c.names.Via(t.Context(), shared.NewID(), "", v)
			if (got.ID != "") != c.named || (got.Pattern != "") != c.named || got.Kind != v.Kind {
				t.Errorf("via = %+v; named %v", got, c.named)
			}
			sees := c.names.For(t.Context(), shared.NewID(), "")
			id, status := namedExisting(scopedom.Existing{ID: shared.NewID(), Status: scopedom.StatusActive, ProgramID: c.program}, sees)
			if (id != "") != c.named || (status != "") != c.named {
				t.Errorf("existing = %q %q; named %v", id, status, c.named)
			}
			if v.ID != "id" {
				t.Error("the shared value changed")
			}
		})
	}
	h.reads = 0
	sees := NewEntryNames(h).For(t.Context(), shared.NewID(), "")
	for range 10 {
		sees(&private)
	}
	if h.reads != 1 {
		t.Errorf("programs read %d times for one answer", h.reads)
	}
}
