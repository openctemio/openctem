package easm

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// HiddenPrograms lists the private programs whose scope entries a person may
// not see (*bountyprogram.Service, RFC-065 §15.3).
type HiddenPrograms interface {
	HiddenProgramIDs(ctx context.Context, tenantID, actor shared.ID) ([]shared.ID, error)
}

// EntryNames decides whether an answer may name a scope entry. An answer
// still says that an entry covers a name or exists; which one is left out
// when it belongs to a program the caller may not see, or when that cannot be
// told. The zero value names no program's entry.
type EntryNames struct {
	programs HiddenPrograms
}

// NewEntryNames creates it.
func NewEntryNames(p HiddenPrograms) EntryNames { return EntryNames{programs: p} }

// For answers for one person: whether they may see the entries of a program
// (nil: an entry of no program, always). The programs are read at most once.
func (n EntryNames) For(ctx context.Context, tenantID shared.ID, userID string) func(program *shared.ID) bool {
	var read, known bool
	hidden := map[shared.ID]bool{}
	return func(program *shared.ID) bool {
		if program == nil {
			return true
		}
		if !read {
			read = true
			if n.programs != nil {
				uid, _ := shared.IDFromString(userID)
				ids, err := n.programs.HiddenProgramIDs(ctx, tenantID, uid)
				known = err == nil
				for _, id := range ids {
					hidden[id] = true
				}
			}
		}
		return known && !hidden[*program]
	}
}

// Via is v as a person sees it.
func (n EntryNames) Via(ctx context.Context, tenantID shared.ID, userID string, v *scopeauth.Via) *scopeauth.Via {
	if v == nil {
		return nil
	}
	out := namedVia(*v, n.For(ctx, tenantID, userID))
	return &out
}

func namedVia(v scopeauth.Via, sees func(*shared.ID) bool) scopeauth.Via {
	if !sees(v.Program) {
		v.ID, v.Pattern = "", ""
	}
	return v
}

// namedExisting is the id and status of an existing entry, both empty when
// the person may not see it.
func namedExisting(e scopedom.Existing, sees func(*shared.ID) bool) (id, status string) {
	if e.ID.IsZero() || !sees(e.ProgramID) {
		return "", ""
	}
	return e.ID.String(), e.Status.String()
}
