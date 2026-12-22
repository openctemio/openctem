// Package assetselection resolves a rule that chooses assets
// (pkg/domain/assetselection): a preview for the person writing it, and the
// members of a run as the person it belongs to
// (docs/specs/scan-asset-selection.md).
package assetselection

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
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
	// CodeNoAccess: the person a rule is resolved as may not read assets now.
	CodeNoAccess = "SELECTION_OWNER_NO_ACCESS"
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

// refusals of a resolution. They name no asset and no record.
var (
	errTooLarge = shared.NewDomainError(CodeTooLarge,
		fmt.Sprintf("The selection matches more than %d assets. Narrow it.", MaxMatches), shared.ErrValidation)
	errNoAccess = shared.NewDomainError(CodeNoAccess,
		"The person this selection belongs to no longer has access to assets. Someone else must take it over.", shared.ErrValidation)
	errInvalid = shared.NewDomainError(CodeInvalid,
		"The selection names a business unit or an owner that no longer exists. Edit it.", shared.ErrValidation)
)

// Preview answers what raw matches now for the caller, inside their data
// scope. It stores nothing. A bad rule, and one that names a record the
// organization does not have, is a *filterspec.Error.
func (s *Service) Preview(ctx context.Context, c datascope.ListCaller, raw []byte, purpose selection.Purpose) (*Preview, error) {
	sel, err := assetlist.ParseSelection(raw, purpose)
	if err != nil {
		return nil, err
	}
	actor, tenantID, err := datascope.ListActor(ctx, s.scope, c)
	if err != nil {
		return nil, err
	}
	ok, err := s.referencesExist(ctx, tenantID, sel)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &filterspec.Error{Details: []filterspec.Detail{{Path: "filter", Reason: "names a business unit or an owner that does not exist"}}}
	}
	w, err := compile(sel, actor)
	if err != nil {
		return nil, err
	}
	n, err := s.store.SelectionCounts(ctx, tenantID, w, MaxMatches, SampleSize)
	if err != nil {
		return nil, err
	}
	p := &Preview{Matched: min(n.Matched, MaxMatches), MatchedCapped: n.Matched > MaxMatches,
		OutOfScope: n.OutOfScope, NotCovered: n.NotCovered, Limit: MaxTargets, Sample: n.Sample}
	p.OverLimit = p.MatchedCapped || p.Matched-p.OutOfScope > MaxTargets
	if p.Sample == nil {
		p.Sample = []SampleAsset{}
	}
	return p, nil
}

// ResolveAs returns the members of sel inside the data scope userID holds now,
// whoever makes the request. Every one still has to pass the caller's gates.
// It returns all of them or none: CodeNoAccess when that person may not read
// assets now, CodeTooLarge over MaxMatches, CodeInvalid when a record the rule
// names is gone.
func (s *Service) ResolveAs(ctx context.Context, tenantID, userID shared.ID, sel *selection.Selection) (Members, error) {
	actor, err := datascope.StoredListActor(ctx, s.scope, tenantID, userID)
	if errors.Is(err, datascope.ErrInactivePrincipal) {
		return Members{}, errNoAccess
	}
	if err != nil {
		return Members{}, err
	}
	ok, err := s.referencesExist(ctx, tenantID, sel)
	if err != nil {
		return Members{}, err
	}
	if !ok {
		return Members{}, errInvalid
	}
	w, err := compile(sel, actor)
	if err != nil {
		return Members{}, err
	}
	m, err := s.store.SelectionMembers(ctx, w, MaxMatches+1)
	if err != nil {
		return Members{}, err
	}
	if len(m.Assets) > MaxMatches {
		return Members{}, errTooLarge
	}
	return m, nil
}

func (s *Service) referencesExist(ctx context.Context, tenantID shared.ID, sel *selection.Selection) (bool, error) {
	refs := sel.References()
	if refs.Empty() {
		return true, nil
	}
	return s.store.SelectionReferencesExist(ctx, tenantID, refs)
}

func compile(sel *selection.Selection, actor filterspec.Actor) (*filterspec.Where, error) {
	return filterspec.Compile(sel.Spec(), assetlist.Fields, actor)
}
