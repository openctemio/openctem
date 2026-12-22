// Package assetselection resolves a rule that chooses assets
// (pkg/domain/assetselection): a preview for the person writing it, and the
// members of a run as the person it belongs to
// (docs/specs/scan-asset-selection.md).
package assetselection

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Limits of a selection.
const (
	// MaxMatches is the most assets one resolution returns; with more it
	// returns none.
	MaxMatches = 20000
	// MaxTargets is the most of them one scan run sends.
	MaxTargets = 10000
	// SampleSize is how many matches a preview names.
	SampleSize = 20
)

// Refusal codes.
const (
	CodeTooLarge = "SELECTION_TOO_LARGE"
	CodeInvalid  = "SELECTION_INVALID"
)

// SampleAsset is one match a preview names.
type SampleAsset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Preview is what a rule matches now, for the caller.
type Preview struct {
	// Matched counts the caller's assets the rule matches, out of scope ones
	// included. With MatchedCapped there are more than this number.
	Matched       int  `json:"matched"`
	MatchedCapped bool `json:"matched_capped"`
	// OutOfScope of them are archived, excluded or not the organization's own.
	OutOfScope int `json:"out_of_scope"`
	// NotCovered of them have no scope entry.
	NotCovered int `json:"not_covered"`
	// Limit is the most targets one run sends; OverLimit: more would remain.
	Limit     int           `json:"limit"`
	OverLimit bool          `json:"over_limit"`
	Sample    []SampleAsset `json:"sample"`
}

// Counts is what a Store counts for a preview.
type Counts struct {
	Matched, OutOfScope, NotCovered int
	Sample                          []SampleAsset
}

// Members is a resolved rule.
type Members struct {
	Assets []*assetgroup.ScanMember
	// Archived matches are never returned, only counted.
	Archived int
}

// Store reads the inventory (*postgres.AssetRepository). A Where comes from
// filterspec.Compile, so it starts with the tenant and the data scope.
type Store interface {
	SelectionCounts(ctx context.Context, tenantID shared.ID, w *filterspec.Where, limit, sample int) (Counts, error)
	SelectionMembers(ctx context.Context, w *filterspec.Where, limit int) (Members, error)
	// SelectionReferencesExist reports whether every record is the tenant's.
	SelectionReferencesExist(ctx context.Context, tenantID shared.ID, refs selection.References) (bool, error)
}

// Service previews and resolves selections.
type Service struct {
	store Store
	scope *datascope.Enforcer
}

// NewService creates the service.
func NewService(store Store, scope *datascope.Enforcer) *Service {
	return &Service{store: store, scope: scope}
}

var errNotImplemented = errors.New("asset selection: not implemented")

// Preview answers what raw matches now for the caller.
func (s *Service) Preview(_ context.Context, _ datascope.ListCaller, _ []byte, _ selection.Purpose) (*Preview, error) {
	return nil, errNotImplemented
}

// ResolveAs returns the members of sel inside the data scope userID holds now.
func (s *Service) ResolveAs(_ context.Context, _, _ shared.ID, _ *selection.Selection) (Members, error) {
	return Members{}, errNotImplemented
}
