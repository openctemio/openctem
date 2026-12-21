package scope

// The impact of a change to several scope entries at once, before it is
// made: how many of the caller's visible inventory assets start being
// tested (putting entries into effect) or stop being tested (taking them out
// of effect or deleting them). Read-only, tenant-scoped, narrowed to the
// caller's data scope; refused when the data scope cannot be resolved.

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Directions of an entry change's impact.
const (
	// ImpactEntering: the entries go into effect (activate).
	ImpactEntering = "entering"
	// ImpactLeaving: the entries leave effect (deactivate, delete, put out
	// of scope).
	ImpactLeaving = "leaving"
)

// ErrImpactNotCounted: the count did not finish within its time bound (a
// very large inventory or scope); the preview says it is unknown.
var ErrImpactNotCounted = errors.New("entry change impact not counted in time")

// MaxImpactEntries bounds the entries one impact preview takes.
const MaxImpactEntries = 500

// EntryImpactCounter counts, in SQL, the visible inventory assets a change
// to these entries moves in or out of scope.
type EntryImpactCounter interface {
	// EntryChangeImpact: direction ImpactEntering counts the assets no
	// entry in effect covers today that one of ids would cover; ImpactLeaving
	// counts the assets that only ids (those in effect) cover today. Ids that
	// are not the tenant's count for nothing.
	EntryChangeImpact(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, ids []string, direction string) (int, error)
}

// SetEntryImpact wires the bulk change preview.
func (s *Service) SetEntryImpact(c EntryImpactCounter) { s.entryImpact = c }

// EntryChangeImpact answers how many of the caller's visible assets the
// change moves (see EntryImpactCounter). Fail closed: without a counter or a
// data scope resolver it is refused.
func (s *Service) EntryChangeImpact(ctx context.Context, tenantID string, ids []string, direction string) (int, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if direction != ImpactEntering && direction != ImpactLeaving {
		return 0, fmt.Errorf("%w: unknown impact direction", shared.ErrValidation)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if len(ids) > MaxImpactEntries {
		return 0, fmt.Errorf("%w: at most %d entries per preview", shared.ErrValidation, MaxImpactEntries)
	}
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, err := shared.IDFromString(id); err == nil {
			valid = append(valid, id)
		}
	}
	if s.entryImpact == nil || s.dataScope == nil {
		return 0, fmt.Errorf("entry impact preview is not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return 0, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.entryImpact.EntryChangeImpact(ctx, tid, ds, valid, direction)
}
