package scope

// The out-of-scope list (docs/specs/out-of-scope-list.md): its filters, what
// it asks a person to look at, and how many assets each exclusion takes out.

import (
	"context"
	"fmt"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const (
	// maxEndsWithinDays bounds the "ends within N days" filter.
	maxEndsWithinDays = 366
	// endingSoonDays is the window of ExclusionOverview.EndingSoon.
	endingSoonDays = 30
	// MaxExclusionAssetCounts is how many exclusions one count request takes.
	MaxExclusionAssetCounts = 100
)

// ExclusionOverview is what the list asks a person to look at.
type ExclusionOverview struct {
	// EndingSoon: exclusions in effect that end within 30 days.
	EndingSoon int64
	// Covered: exclusions another one in effect makes redundant.
	Covered int
}

// ExclusionAssets is how many of the caller's visible assets an exclusion
// takes out, with their findings.
type ExclusionAssets struct {
	ExclusionID    string
	Assets         int
	Sample         []string
	OpenFindings   int
	ClosedFindings int
}

// exclusionAssetCounter counts the assets of exclusions with their open and
// closed findings (*postgres.ScopeCoverageRepository).
type exclusionAssetCounter interface {
	ExclusionAssetCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []BulkExclusionItem) ([]ExclusionMatch, error)
}

func daysFromNow(days int) time.Time { return time.Now().UTC().AddDate(0, 0, days) }

// listFilter adds the reason, end, redundancy and order of in to filter.
func (s *Service) listFilter(ctx context.Context, in ListExclusionsInput, filter *scopedom.ExclusionFilter) error {
	filter.Sort = scopedom.ExclusionSort(in.Sort)
	if !filter.Sort.Valid() {
		return fmt.Errorf("%w: sort must be created_at, expires_at or pattern, with - for descending", shared.ErrValidation)
	}
	for _, k := range in.Kinds {
		kind, err := scopedom.ParseExclusionKind(k)
		if err != nil {
			return err
		}
		filter.Kinds = append(filter.Kinds, kind)
	}
	if in.EndsWithinDays < 0 || in.EndsWithinDays > maxEndsWithinDays {
		return fmt.Errorf("%w: ends_within_days must be between 1 and %d", shared.ErrValidation, maxEndsWithinDays)
	}
	if in.EndsWithinDays > 0 {
		t := daysFromNow(in.EndsWithinDays)
		filter.EndsBy = &t
	}
	if in.CoveredOnly {
		covered, err := s.CoveredExclusions(ctx, in.TenantID)
		if err != nil {
			return err
		}
		filter.IDs = make([]string, 0, len(covered))
		for id := range covered {
			filter.IDs = append(filter.IDs, id.String())
		}
	}
	return nil
}

// CoveredExclusions answers the tenant's exclusions that another one in
// effect makes redundant, each with the one that does.
func (s *Service) CoveredExclusions(ctx context.Context, tenantID string) (map[shared.ID]*scopedom.Exclusion, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	active, err := s.effectiveExclusions(ctx, tid)
	if err != nil {
		return nil, err
	}
	return scopedom.CoveredExclusions(active), nil
}

// ExclusionOverview answers the figures above the list. covered is what
// CoveredExclusions answered.
func (s *Service) ExclusionOverview(ctx context.Context, tenantID string, covered map[shared.ID]*scopedom.Exclusion) (ExclusionOverview, error) {
	by := daysFromNow(endingSoonDays)
	n, err := s.exclusionRepo.Count(ctx, scopedom.ExclusionFilter{
		TenantID: &tenantID, Statuses: []scopedom.Status{scopedom.StatusActive}, EndsBy: &by,
	})
	if err != nil {
		return ExclusionOverview{}, err
	}
	return ExclusionOverview{EndingSoon: n, Covered: len(covered)}, nil
}

// CountExclusionAssets counts, for each of the tenant's exclusions among ids
// that names assets, the assets it matches within the caller's data scope. An
// id that is not the tenant's, or whose exclusion names no assets (a path, a
// finding type, a scanner), is left out.
func (s *Service) CountExclusionAssets(ctx context.Context, tenantID string, ids []string) ([]ExclusionAssets, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if len(ids) == 0 || len(ids) > MaxExclusionAssetCounts {
		return nil, fmt.Errorf("%w: between 1 and %d ids", shared.ErrValidation, MaxExclusionAssetCounts)
	}
	for _, id := range ids {
		if _, err := shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("%w: invalid exclusion id", shared.ErrValidation)
		}
	}
	counter, ok := s.exclusionMatches.(exclusionAssetCounter)
	if !ok || s.dataScope == nil {
		return nil, fmt.Errorf("exclusion asset counts are not configured")
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	found, err := s.exclusionRepo.List(ctx, scopedom.ExclusionFilter{TenantID: &tenantID, IDs: ids}, pagination.New(1, len(ids)))
	if err != nil {
		return nil, err
	}
	items, out := make([]BulkExclusionItem, 0, len(found.Data)), make([]ExclusionAssets, 0, len(found.Data))
	for _, e := range found.Data {
		if !scopedom.ExclusionTypeNamesAssets(e.ExclusionType()) {
			continue
		}
		items = append(items, BulkExclusionItem{ExclusionType: e.ExclusionType().String(), Pattern: e.Pattern()})
		out = append(out, ExclusionAssets{ExclusionID: e.ID().String()})
	}
	matches, err := counter.ExclusionAssetCounts(ctx, tid, ds, items)
	if err != nil {
		return nil, readOnly(err)
	}
	for i, m := range matches {
		out[i].Assets, out[i].Sample, out[i].OpenFindings, out[i].ClosedFindings = m.Matched, m.Sample, m.OpenFindings, m.ClosedFindings
	}
	return out, nil
}
