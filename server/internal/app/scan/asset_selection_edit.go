package scan

// Saving a scan's rule that chooses assets (docs/specs/scan-asset-selection.md):
// what a create, an edit, a clone and an import have in common.
//
// A rule widens what the scan's owner scans, and it runs with the owner's data
// scope. So it is checked as the person it will be resolved as, never as
// whoever sends it, and a scan that has one is edited by its owner or by
// someone who sees the whole organization: a member with a narrow data scope
// could otherwise reach assets they cannot see through another person's scan.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OrganizationAccess tells whether the request's caller sees every asset of
// the organization (*datascope.Enforcer).
type OrganizationAccess interface {
	FullDataCaller(ctx context.Context, tenantID shared.ID) (bool, error)
}

// SetOrganizationAccess wires who may edit another person's scan that has a
// rule. Without it only the owner may.
func (s *Service) SetOrganizationAccess(a OrganizationAccess) { s.orgAccess = a }

// TagRulesInvalidator is told when a rule that reads tags was saved, so the
// set of governed tags is not stale (*taggov.Governor).
type TagRulesInvalidator interface{ Invalidate(tenantID shared.ID) }

// SetTagRulesInvalidator wires it.
func (s *Service) SetTagRulesInvalidator(i TagRulesInvalidator) { s.tagRules = i }

func (s *Service) tagRulesChanged(tenantID shared.ID) {
	if s.tagRules != nil {
		s.tagRules.Invalidate(tenantID)
	}
}

var (
	// ErrSelectionNotEditable refuses an edit of someone else's scan that has
	// (or would get) a rule.
	ErrSelectionNotEditable = shared.NewDomainError("SELECTION_EDIT_REFUSED",
		"This scan chooses its targets by tag or filter, with what its owner can see. Only the owner, or someone who sees the whole organization, may edit it. Clone it to get your own.",
		shared.ErrForbidden)
	// ErrSelectionNeedsOwner refuses to save a rule on a scan that belongs to
	// no person.
	ErrSelectionNeedsOwner = shared.NewDomainError("SCAN_OWNER_REQUIRED",
		"A scan that chooses its targets by tag or filter needs an owner: it scans what that person can see. Create it as a member, or with an API key that belongs to a user.",
		shared.ErrValidation)
)

// ParseAssetSelection reads the asset_selection of a request. given is false
// when the field is absent; a null field is given and nil. A bad rule is a
// *filterspec.Error.
func ParseAssetSelection(raw json.RawMessage) (sel *assetselection.Selection, given bool, err error) {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0:
		return nil, false, nil
	case bytes.Equal(raw, []byte("null")):
		return nil, true, nil
	}
	sel, err = assetlist.ParseSelection(raw, assetselection.PurposeScan)
	return sel, true, err
}

// NamesSelection reports whether raw, an asset_selection of a request, holds a
// rule: what decides whether the caller needs to read assets.
func NamesSelection(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

// NamesOf returns what a scan names: its direct targets and the values of its
// rule that can name an asset.
func NamesOf(sc *scan.Scan) []string {
	names := append([]string(nil), sc.Targets...)
	if sc.AssetSelection != nil {
		if rule, err := sc.AssetSelection.JSON(); err == nil {
			assetselection.HideValuesJSON(rule, func(v string) bool { names = append(names, v); return true })
		}
	}
	return names
}

// admitSelection checks a rule that is about to be saved, as the person every
// run will resolve it as, and returns how many assets it matches now, the
// number a preview shows (archived ones included).
func (s *Service) admitSelection(ctx context.Context, tenantID shared.ID, owner *shared.ID, sel *assetselection.Selection) (int, error) {
	if owner == nil || owner.IsZero() {
		return 0, ErrSelectionNeedsOwner
	}
	if s.selections == nil {
		return 0, errSelectionUnavailable
	}
	m, err := s.selections.ResolveAs(ctx, tenantID, *owner, sel)
	if err != nil {
		return 0, err
	}
	return len(m.Assets) + m.Archived, nil
}

// requireSelectionEditor refuses an edit of a scan with a rule, or one that
// adds a rule, to anyone but its owner and people who see the whole
// organization.
func (s *Service) requireSelectionEditor(ctx context.Context, sc *scan.Scan, actorID string, adds bool) error {
	if sc.AssetSelection == nil && !sc.SettingUnreadable("asset_selection") && !adds {
		return nil
	}
	if actor := userIDPtr(actorID); actor != nil && sc.CreatedBy != nil && *actor == *sc.CreatedBy {
		return nil
	}
	if s.orgAccess == nil {
		return ErrSelectionNotEditable
	}
	all, err := s.orgAccess.FullDataCaller(ctx, sc.TenantID)
	if err != nil {
		return err
	}
	if !all {
		return ErrSelectionNotEditable
	}
	return nil
}

// applySelectionEdit replaces sc's rule with the one an update gives. A rule
// sent back unchanged with other edits is not refused for what became of it
// since (its owner left, a record it names is gone): every run says so.
func (s *Service) applySelectionEdit(ctx context.Context, sc *scan.Scan, sel *assetselection.Selection) error {
	if sel == nil {
		sc.SetAssetSelection(nil)
		sc.AssetSelectionMatched = nil
		return nil
	}
	same := sc.AssetSelection != nil && sc.AssetSelection.Digest() == sel.Digest()
	n, err := s.admitSelection(ctx, sc.TenantID, sc.CreatedBy, sel)
	if err != nil && (!same || !errors.Is(err, shared.ErrValidation)) {
		return err
	}
	sc.SetAssetSelection(sel)
	if err == nil {
		sc.AssetSelectionMatched = &n
	}
	return nil
}

// selectionText is a rule as audit entries keep it ("": none).
func selectionText(sel *assetselection.Selection) string {
	if sel == nil {
		return ""
	}
	b, err := sel.JSON()
	if err != nil {
		return ""
	}
	return string(b)
}

// auditSelectionChange adds the rule before and after to the entry of a create
// or an edit, when it changed.
func auditSelectionChange(ev AuditEvent, before, after string) AuditEvent {
	if before == after {
		return ev
	}
	return ev.WithMetadata("asset_selection_before", before).WithMetadata("asset_selection", after)
}
