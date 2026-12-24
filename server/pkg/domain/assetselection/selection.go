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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Purpose is what the chosen assets are for.
type Purpose string

// PurposeScan chooses the targets of a scan.
const PurposeScan Purpose = "scan"

// MaxBytes bounds a rule, as sent and as stored.
const MaxBytes = filterspec.MaxBodyBytes

// Inventory fields this package reads by name.
const (
	fieldTag          = "tag"
	fieldTagAll       = "tag_all"
	fieldBusinessUnit = "business_unit"
	fieldOwner        = "owner"
)

// purposeFields are the inventory fields each purpose allows. A scan's rule
// has no field a scan itself changes (last seen, coverage), and no asset
// group: a scan names its groups next to the rule.
var purposeFields = map[Purpose][]string{
	PurposeScan: {
		fieldTag, fieldTagAll, "type", "name", "criticality", "exposure", "environment", "internet_facing",
		"crown_jewel", fieldBusinessUnit, fieldOwner, "technology", "provider", "domain", "ip",
	},
}

// Selection is a checked rule.
type Selection struct {
	spec *filterspec.Spec
	json []byte
}

func refuse(path, reason string) error {
	return &filterspec.Error{Details: []filterspec.Detail{{Path: path, Reason: reason}}}
}

// Parse reads and checks a rule for a purpose with the inventory's field
// registry; use assetlist.ParseSelection, which names it. (This package does
// not import it: the scan entity holds a Selection, and the registry's package
// depends on scans.) A rule is {"v":1,"filter":{...}}, the
// filter of POST /assets/search with the fields the purpose allows and at
// least one condition. Every refusal is a *filterspec.Error, which names the
// place and never repeats a value.
func Parse(raw []byte, purpose Purpose, inventory *filterspec.Registry) (*Selection, error) {
	allowed, ok := purposeFields[purpose]
	if !ok {
		return nil, refuse("purpose", "unknown purpose")
	}
	if err := checkEnvelope(raw); err != nil {
		return nil, err
	}
	spec, err := filterspec.ParseDocument(raw, inventory, filterspec.Options{})
	if err != nil {
		return nil, withoutValues(err)
	}
	leaves := spec.Leaves()
	if len(leaves) == 0 {
		return nil, refuse("filter", "needs at least one condition")
	}
	for _, l := range leaves {
		if !slices.Contains(allowed, l.Field) {
			return nil, refuse("filter", l.Field+" cannot be used to choose assets here")
		}
	}
	// The stored form is longer than the shorthand a caller may send; one that
	// would not be readable again is refused now.
	stored, err := spec.DocumentJSON()
	if err != nil {
		return nil, err
	}
	if len(stored) > MaxBytes {
		return nil, tooLarge()
	}
	return &Selection{spec: spec, json: stored}, nil
}

// withoutValues drops the values a filter error may repeat (an enum's).
func withoutValues(err error) error {
	if fe, ok := filterspec.AsError(err); ok {
		for i := range fe.Details {
			fe.Details[i].Value = ""
		}
	}
	return err
}

func tooLarge() error {
	return refuse("$", "the rule is larger than "+strconv.Itoa(MaxBytes>>10)+" KB")
}

// checkEnvelope admits a JSON object with v and filter and nothing else.
func checkEnvelope(raw []byte) error {
	if len(raw) > MaxBytes {
		return tooLarge()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil || top == nil {
		return refuse("$", "must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return refuse("$", "trailing data after the rule")
	}
	for k := range top {
		if k != "v" && k != "filter" {
			return refuse(filterspec.SafeName(k), "not part of a rule that chooses assets")
		}
	}
	if _, ok := top["v"]; !ok {
		return refuse("v", "is required")
	}
	// A view of a rule is refused by what it is, not as a missing value, and
	// never read as the rule without that condition: that would match more.
	if hasHidden(decode(top["filter"])) {
		return refuse("filter", "a name was left out of this rule because it is outside your data access; leave the rule as it is, or choose that condition again")
	}
	return nil
}

// Spec is the filter to compile.
func (s *Selection) Spec() *filterspec.Spec { return s.spec }

// JSON is the stored form; Parse reads it back as the same rule.
func (s *Selection) JSON() ([]byte, error) { return slices.Clone(s.json), nil }

// Digest names the content of the rule ("sha256:<hex>" of the stored form).
func (s *Selection) Digest() string {
	sum := sha256.Sum256(s.json)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Tags are the tags whose presence decides a match. A rule may read one tag
// both ways.
type Tags struct {
	// Includes bring an asset in, Excludes keep it out.
	Includes []string
	Excludes []string
}

// TagsRead returns the tags the rule reads, each once.
func (s *Selection) TagsRead() Tags {
	var out Tags
	walk(s.spec.Root, false, func(l *filterspec.Leaf, negated bool) {
		if l.Field != fieldTag && l.Field != fieldTagAll {
			return
		}
		if l.Op == filterspec.OpNotIn {
			negated = !negated
		}
		list := &out.Includes
		if negated {
			list = &out.Excludes
		}
		for _, v := range l.Values {
			if t, ok := v.(string); ok && !slices.Contains(*list, t) {
				*list = append(*list, t)
			}
		}
	})
	return out
}

// References are the ids of other records a rule names.
type References struct {
	BusinessUnits []shared.ID
	// Owners are people or teams.
	Owners []shared.ID
}

// Empty reports whether the rule names no record.
func (r References) Empty() bool { return len(r.BusinessUnits)+len(r.Owners) == 0 }

// References returns the records the rule names by id, each once. A rule is
// only meaningful while they exist: "not in unit X" would match every asset
// once X is gone.
func (s *Selection) References() References {
	var out References
	walk(s.spec.Root, false, func(l *filterspec.Leaf, _ bool) {
		var list *[]shared.ID
		switch l.Field {
		case fieldBusinessUnit:
			list = &out.BusinessUnits
		case fieldOwner:
			list = &out.Owners
		default:
			return
		}
		for _, v := range l.Values {
			raw, _ := v.(string)
			if id, err := shared.IDFromString(strings.TrimSpace(raw)); err == nil && !slices.Contains(*list, id) {
				*list = append(*list, id)
			}
		}
	})
	return out
}

// walk visits every leaf with whether it stands under an odd number of nots.
func walk(n *filterspec.Node, negated bool, visit func(l *filterspec.Leaf, negated bool)) {
	if n == nil {
		return
	}
	if n.Leaf != nil {
		visit(n.Leaf, negated)
	}
	for _, c := range n.All {
		walk(c, negated, visit)
	}
	for _, c := range n.Any {
		walk(c, negated, visit)
	}
	walk(n.Not, !negated, visit)
}
