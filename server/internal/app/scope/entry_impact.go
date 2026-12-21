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

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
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

// VisibleTargetIDs keeps, of ids, the tenant's entries that are not entries
// of the programs in excludePrograms (the private programs the caller may not
// see), in one bounded read. Unknown and other tenants' ids drop out. A
// preview counts only these, so it says nothing about entries the caller
// cannot see.
func (s *Service) VisibleTargetIDs(ctx context.Context, tenantID string, ids, excludePrograms []string) ([]string, error) {
	if _, err := shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if len(ids) > MaxImpactEntries {
		return nil, fmt.Errorf("%w: at most %d entries", shared.ErrValidation, MaxImpactEntries)
	}
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, err := shared.IDFromString(id); err == nil {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return []string{}, nil
	}
	const size = 100
	filter := scopedom.TargetFilter{TenantID: &tenantID, IDs: valid, ExcludeProgramIDs: excludePrograms}
	out := make([]string, 0, len(valid))
	for page := 1; (page-1)*size < len(valid); page++ {
		res, err := s.targetRepo.List(ctx, filter, pagination.New(page, size))
		if err != nil {
			return nil, fmt.Errorf("list scope targets: %w", err)
		}
		for _, t := range res.Data {
			if t != nil {
				out = append(out, t.ID().String())
			}
		}
		if len(res.Data) < size {
			break
		}
	}
	return out, nil
}

// PatternImpactCounter counts, in SQL, the visible inventory assets one new
// permanent entry would bring into scope once in effect: no entry in effect
// covers them today, the entry would, and they are neither excluded nor
// internal (the asset list's scope status).
type PatternImpactCounter interface {
	PatternImpact(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, targetType, pattern string) (int, error)
}

// EntryPatternImpact answers how many of the caller's visible assets a new
// entry (targetType, pattern) would bring into scope. The pattern is checked
// and normalised as a new entry would be. Fail closed: without a counter or
// a data scope resolver it is refused, and a restricted caller counts only
// what they may see.
func (s *Service) EntryPatternImpact(ctx context.Context, tenantID, targetType, pattern string) (int, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	tt, err := scopedom.ParseTargetType(targetType)
	if err != nil {
		return 0, err // wraps shared.ErrValidation
	}
	candidate, err := scopedom.NewTarget(tid, tt, pattern, "", "")
	if err != nil {
		return 0, err
	}
	counter, ok := s.entryImpact.(PatternImpactCounter)
	if !ok || s.dataScope == nil {
		return 0, fmt.Errorf("entry impact preview is not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return 0, fmt.Errorf("resolve data scope: %w", err)
	}
	return counter.PatternImpact(ctx, tid, ds, candidate.TargetType().String(), candidate.Pattern())
}
