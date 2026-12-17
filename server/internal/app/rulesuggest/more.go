package rulesuggest

// Suggestions for scan windows, SLA policies and finding assignment rules
// (server/docs/architecture/rule-suggestions.md).

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/scanwindow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sla"
)

// More rule kinds.
const (
	KindScanWindow Kind = "scan-window"
	KindSLAPolicy  Kind = "sla-policy"
	KindAssignment Kind = "assignment"
)

// FindingStore counts the organization's open findings and asset types,
// within the caller's data scope.
type FindingStore interface {
	// OpenFindingCount counts open findings (pentest findings left out) of
	// these severities (all when empty); kevOnly keeps known exploited ones.
	OpenFindingCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, severities []string, kevOnly bool) (int, error)
	AssetTypeCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]Count, error)
}

// ScanWindowLister lists the organization's scan window policies.
type ScanWindowLister interface {
	List(ctx context.Context, tenantID shared.ID, f scanwindow.Filter) ([]*scanwindow.Policy, error)
}

// SLALister lists the organization's SLA policies.
type SLALister interface {
	ListByTenant(ctx context.Context, tenantID shared.ID) ([]*sla.Policy, error)
}

// AssignmentLister lists the organization's finding assignment rules.
type AssignmentLister interface {
	ListAssignmentRules(ctx context.Context, tenantID shared.ID, filter accesscontrol.AssignmentRuleFilter) ([]*accesscontrol.AssignmentRule, error)
}

// SetMoreKinds wires the scan window, SLA and assignment rule kinds; a kind
// whose reader is nil answers with an error.
func (s *Service) SetMoreKinds(findings FindingStore, windows ScanWindowLister, slas SLALister, assignments AssignmentLister) {
	s.findings, s.windows, s.slas, s.assignments = findings, windows, slas, assignments
}

// Values the suggestions repeat: severities, an asset type and the
// assignment condition keys.
const (
	sevCritical     = "critical"
	sevHigh         = "high"
	assetRepository = "repository"
	condSeverity    = "finding_severity"
	condAssetType   = "asset_type"
)

var (
	errKindNotWired   = fmt.Errorf("%w: rule kind not available", shared.ErrValidation)
	errObjectRequired = fmt.Errorf("%w: the rule list's id is required", shared.ErrValidation)
)

// ---------------------------------------------------------------------------
// Scan windows
// ---------------------------------------------------------------------------

// ScanWindowDraft is the new-policy form: a blackout over business hours.
type ScanWindowDraft struct {
	Name          string            `json:"name"`
	Kind          string            `json:"kind" enums:"allow,blackout"`
	MinTier       int               `json:"min_tier"`
	Tags          []string          `json:"tags,omitempty"`
	Criticalities []string          `json:"criticalities,omitempty"`
	Slots         []scanwindow.Slot `json:"slots"`
}

// businessHours: weekdays 08:00 to 18:00 (ISO days, Monday 1).
func businessHours() []scanwindow.Slot {
	return []scanwindow.Slot{{Days: []int{1, 2, 3, 4, 5}, Start: "08:00", End: "18:00"}}
}

func blackout(name string, tier int, tags, crit []string) ScanWindowDraft {
	return ScanWindowDraft{Name: name, Kind: string(scanwindow.KindBlackout), MinTier: tier,
		Tags: tags, Criticalities: crit, Slots: businessHours()}
}

// coversWindow: an enabled blackout at the same or a lower tier whose
// selector is the same or wider already keeps those scans out at some time.
func coversWindow(p *scanwindow.Policy, d ScanWindowDraft) bool {
	if !p.Enabled || p.Kind != scanwindow.KindBlackout || p.MinTier > d.MinTier {
		return false
	}
	sel := p.Selector
	if len(sel.AssetGroupIDs)+len(sel.AssetTypes)+len(sel.BusinessUnitIDs)+len(sel.ScopeTargetIDs)+len(sel.ScanZoneIDs)+len(sel.ProgramIDs) > 0 {
		return false
	}
	within := func(have, want []string) bool {
		if len(have) == 0 {
			return true
		}
		if len(want) == 0 {
			return false
		}
		for _, w := range want {
			if !slices.ContainsFunc(have, func(h string) bool { return strings.EqualFold(h, w) }) {
				return false
			}
		}
		return true
	}
	return within(sel.Tags, d.Tags) && within(sel.Criticalities, d.Criticalities)
}

func (s *Service) scanWindow(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.windows == nil {
		return nil, errKindNotWired
	}
	existing, err := s.windows.List(ctx, tenantID, scanwindow.Filter{})
	if err != nil {
		return nil, err
	}
	covered := func(d ScanWindowDraft) bool {
		return slices.ContainsFunc(existing, func(p *scanwindow.Policy) bool { return coversWindow(p, d) })
	}
	var out []Suggestion
	add := func(id string, src Source, text string, params map[string]string, d ScanWindowDraft) {
		if !covered(d) {
			out = append(out, Suggestion{ID: id, Source: src, Tighten: true, Text: text, Params: params, Rule: d})
		}
	}
	if req.WithData {
		tags, err := s.store.TagCounts(ctx, tenantID, req.Scope, SensitiveTags, 3)
		if err != nil {
			return nil, err
		}
		for _, tc := range tags {
			add("data.tag."+tc.Value, SourceData, "scanWindow.tag", map[string]string{paramTag: tc.Value, paramCount: n(tc.N)},
				blackout("No active scans of "+tc.Value+" in business hours", scanwindow.TierActive, []string{tc.Value}, nil))
		}
		crit, err := s.store.CriticalityCount(ctx, tenantID, req.Scope, []string{sevCritical})
		if err != nil {
			return nil, err
		}
		if crit > 0 {
			add("data.critical", SourceData, "scanWindow.criticalData", map[string]string{paramCount: n(crit)},
				blackout("No active scans of critical assets in business hours", scanwindow.TierActive, nil, []string{sevCritical}))
		}
	}
	add("template.intrusiveBusinessHours", SourceTemplate, "scanWindow.intrusiveBusinessHours", nil,
		blackout("No intrusive scans in business hours", scanwindow.TierIntrusive, nil, nil))
	add("template.production", SourceTemplate, "scanWindow.production", nil,
		blackout("No active scans of production in business hours", scanwindow.TierActive, []string{"production", "prod"}, nil))
	return out, nil
}

// ---------------------------------------------------------------------------
// SLA policies
// ---------------------------------------------------------------------------

// SLADraft is the new-policy form's windows in days (0 = unchanged).
type SLADraft struct {
	Name         string `json:"name"`
	CriticalDays int    `json:"critical_days,omitempty"`
	HighDays     int    `json:"high_days,omitempty"`
	MediumDays   int    `json:"medium_days,omitempty"`
	LowDays      int    `json:"low_days,omitempty"`
	KEVCapDays   int    `json:"kev_cap_days,omitempty"`
}

// The windows SLA suggestions offer: a common compliance baseline and a
// cap for known exploited vulnerabilities.
var (
	slaCompliance = SLADraft{Name: "Compliance baseline", CriticalDays: 30, HighDays: 30, MediumDays: 90, LowDays: 180}
	slaFast       = SLADraft{Name: "Fast track", CriticalDays: 7, HighDays: 30, MediumDays: 90, LowDays: 180}
	slaKEV        = SLADraft{Name: "Known exploited within 14 days", KEVCapDays: 14}
)

// coversSLA: a policy whose windows are all as short or shorter.
func coversSLA(p *sla.Policy, d SLADraft) bool {
	le := func(have, want int) bool { return want == 0 || (have > 0 && have <= want) }
	return le(p.CriticalDays(), d.CriticalDays) && le(p.HighDays(), d.HighDays) && le(p.MediumDays(), d.MediumDays) &&
		le(p.LowDays(), d.LowDays) && le(p.KEVCapDays(), d.KEVCapDays)
}

func (s *Service) slaPolicy(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.slas == nil {
		return nil, errKindNotWired
	}
	existing, err := s.slas.ListByTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	covered := func(d SLADraft) bool {
		return slices.ContainsFunc(existing, func(p *sla.Policy) bool { return p.IsActive() && coversSLA(p, d) })
	}
	var out []Suggestion
	if req.WithData && s.findings != nil {
		kev, err := s.findings.OpenFindingCount(ctx, tenantID, req.Scope, nil, true)
		if err != nil {
			return nil, err
		}
		if kev > 0 && !covered(slaKEV) {
			out = append(out, Suggestion{ID: "data.kev", Source: SourceData, Tighten: true, Text: "slaPolicy.kevData",
				Params: map[string]string{paramCount: n(kev)}, Rule: slaKEV})
		}
		crit, err := s.findings.OpenFindingCount(ctx, tenantID, req.Scope, []string{sevCritical}, false)
		if err != nil {
			return nil, err
		}
		if crit > 0 && !covered(slaFast) {
			out = append(out, Suggestion{ID: "data.critical", Source: SourceData, Tighten: true, Text: "slaPolicy.criticalData",
				Params: map[string]string{paramCount: n(crit)}, Rule: slaFast})
		}
	}
	for _, t := range []struct {
		key string
		d   SLADraft
	}{{"compliance", slaCompliance}, {"kev", slaKEV}} {
		if !covered(t.d) {
			out = append(out, Suggestion{ID: "template." + t.key, Source: SourceTemplate, Tighten: true,
				Text: "slaPolicy." + t.key, Rule: t.d})
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Finding assignment rules
// ---------------------------------------------------------------------------

// AssignmentDraft is the new-rule form; the person picks the team.
type AssignmentDraft struct {
	Name       string              `json:"name"`
	Conditions map[string][]string `json:"conditions"`
}

// assetTypeOptions are the asset types the rule form offers.
var assetTypeOptions = []string{"host", "website", "domain", "ip_address", "network", "cloud_resource", assetRepository, "container", "api_endpoint"}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y string) bool { return strings.EqualFold(x, y) }) {
			return false
		}
	}
	return true
}

func (s *Service) assignment(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.assignments == nil {
		return nil, errKindNotWired
	}
	rules, err := s.assignments.ListAssignmentRules(ctx, tenantID, accesscontrol.AssignmentRuleFilter{})
	if err != nil {
		return nil, err
	}
	covered := func(key string, vals []string) bool {
		return slices.ContainsFunc(rules, func(r *accesscontrol.AssignmentRule) bool {
			c := r.Conditions()
			switch key {
			case condSeverity:
				return sameSet(c.FindingSeverity, vals)
			case condAssetType:
				return sameSet(c.AssetTypes, vals)
			}
			return false
		})
	}
	var out []Suggestion
	urgent := []string{sevCritical, sevHigh}
	if req.WithData && s.findings != nil {
		nUrgent, err := s.findings.OpenFindingCount(ctx, tenantID, req.Scope, urgent, false)
		if err != nil {
			return nil, err
		}
		if nUrgent > 0 && !covered(condSeverity, urgent) {
			out = append(out, Suggestion{ID: "data.urgent", Source: SourceData, Text: "assignment.urgentData",
				Params: map[string]string{paramCount: n(nUrgent)},
				Rule:   AssignmentDraft{Name: "Critical and high findings", Conditions: map[string][]string{condSeverity: urgent}}})
		}
		types, err := s.findings.AssetTypeCounts(ctx, tenantID, req.Scope, 10)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, tc := range types {
			if added == 3 || !slices.Contains(assetTypeOptions, tc.Value) || covered(condAssetType, []string{tc.Value}) {
				continue
			}
			added++
			out = append(out, Suggestion{ID: "data.assetType." + tc.Value, Source: SourceData, Text: "assignment.assetType." + tc.Value,
				Params: map[string]string{paramCount: n(tc.N)},
				Rule:   AssignmentDraft{Name: "Findings on " + strings.ReplaceAll(tc.Value, "_", " ") + " assets", Conditions: map[string][]string{condAssetType: {tc.Value}}}})
		}
	}
	if !covered(condSeverity, urgent) {
		out = append(out, Suggestion{ID: "template.urgent", Source: SourceTemplate, Text: "assignment.urgent",
			Rule: AssignmentDraft{Name: "Critical and high findings", Conditions: map[string][]string{condSeverity: urgent}}})
	}
	if !covered(condAssetType, []string{assetRepository}) {
		out = append(out, Suggestion{ID: "template.code", Source: SourceTemplate, Text: "assignment.code",
			Rule: AssignmentDraft{Name: "Code findings", Conditions: map[string][]string{condAssetType: {assetRepository}}}})
	}
	return out, nil
}
