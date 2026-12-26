package asset

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Two people editing the same field of one asset
// (docs/specs/asset-two-editors.md). An edit may name the value it was made on,
// per field: another person's edit of that field refuses it, while a scan or
// an edit of another field does not.

const (
	editName  = "name"
	editScope = "scope"
)

// EditValues returns the fields a person edits, as the API writes them. Tags are
// not here: they are edited as additions and removals, which do not collide.
func EditValues(a *Asset) map[string]string {
	return map[string]string{
		editName:                 a.Name(),
		"description":            a.Description(),
		string(AttrCriticality):  a.Criticality().String(),
		editScope:                a.Scope().String(),
		string(AttrExposure):     a.Exposure().String(),
		"owner_ref":              a.OwnerRef(),
		"impact_confidentiality": string(a.ImpactConfidentiality()),
		"impact_integrity":       string(a.ImpactIntegrity()),
		"impact_availability":    string(a.ImpactAvailability()),
	}
}

// ChangedError refuses an edit made on a value that is no longer stored.
type ChangedError struct {
	AssetID shared.ID
	// Current holds the stored value of each field that differs.
	Current map[string]string
}

func (e *ChangedError) Error() string {
	return fmt.Sprintf("asset %s changed: %s", e.AssetID, strings.Join(slices.Sorted(maps.Keys(e.Current)), ", "))
}

// Unwrap makes it a conflict.
func (e *ChangedError) Unwrap() error { return shared.ErrConflict }

// ExpectStored makes the next store of the asset conditional: each field must
// still hold the value given. It answers at once when this copy already
// differs. An unknown field is a validation error.
func (a *Asset) ExpectStored(expected map[string]string) error {
	now, differs := EditValues(a), map[string]string{}
	for field, want := range expected {
		v, known := now[field]
		if !known {
			return fmt.Errorf("%w: %q cannot be compared", shared.ErrValidation, field)
		}
		if v != want {
			differs[field] = v
		}
	}
	if len(differs) > 0 {
		return &ChangedError{AssetID: a.ID(), Current: differs}
	}
	a.expected = expected
	return nil
}

// ExpectedStored is what ExpectStored asked for.
func (a *Asset) ExpectedStored() map[string]string { return a.expected }
