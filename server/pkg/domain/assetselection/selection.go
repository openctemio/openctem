// Package assetselection is a rule that chooses assets: a filter of the asset
// inventory, stored as written and resolved again each time it is used
// (docs/specs/scan-asset-selection.md). A scan is the first user; each purpose
// allows its own fields.
//
// A rule is untrusted input and authorizes nothing: who it is resolved as
// decides what it can match, and the caller's own gates decide what happens to
// the matches.
package assetselection

import (
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Purpose is what the chosen assets are for.
type Purpose string

// PurposeScan chooses the targets of a scan.
const PurposeScan Purpose = "scan"

// MaxBytes bounds a rule, as sent and as stored.
const MaxBytes = filterspec.MaxBodyBytes

// Selection is a checked rule.
type Selection struct {
	spec *filterspec.Spec
}

var errNotImplemented = errors.New("asset selection: not implemented")

// Parse reads and checks a rule for a purpose.
func Parse(_ []byte, _ Purpose) (*Selection, error) { return nil, errNotImplemented }

// Spec is the filter to compile.
func (s *Selection) Spec() *filterspec.Spec { return s.spec }

// JSON is the stored form.
func (s *Selection) JSON() ([]byte, error) { return nil, errNotImplemented }

// Digest names the content of the rule.
func (s *Selection) Digest() string { return "" }

// Tags are the tags whose presence decides a match.
type Tags struct {
	Includes []string
	Excludes []string
}

// TagsRead returns the tags the rule reads.
func (s *Selection) TagsRead() Tags { return Tags{} }

// References are the ids of other records a rule names.
type References struct {
	BusinessUnits []shared.ID
	Owners        []shared.ID
}

// References returns the records the rule names by id.
func (s *Selection) References() References { return References{} }
