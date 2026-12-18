// Package rulesuggest offers ready rules when a person adds a rule: a few
// templates that fit most organizations and suggestions read from the
// organization's own data (its tags, crown jewels, asset groups, the
// licenses its packages declare), minus what an existing rule already
// covers. Nothing here writes: a suggestion only fills the add-rule form,
// the person reviews it and saves it through the rule kind's own route.
//
// Design: server/docs/architecture/rule-suggestions.md.
package rulesuggest

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/licensepolicy"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Kind names one rule list a person adds rules to.
type Kind string

// The rule kinds with suggestions.
const (
	KindScanApproval  Kind = "scan-approval"
	KindGroupScope    Kind = "group-scope"
	KindLicensePolicy Kind = "license-policy"
)

// Source says where a suggestion comes from.
type Source string

// Sources.
const (
	// SourceTemplate: a rule that fits most organizations.
	SourceTemplate Source = "template"
	// SourceData: read from this organization's own data.
	SourceData Source = "data"
)

// Bounds: a short list on top of the form, never a catalog.
const (
	MaxSuggestions = 8
	maxDataRows    = 20
)

// Suggestion is one ready rule. Text is a message key the web turns into
// one plain line (with Params); Rule holds the form values in the rule
// kind's own shape.
type Suggestion struct {
	// ID is stable for the same suggestion ("template.intrusive",
	// "data.tag.prod").
	ID     string `json:"id"`
	Source Source `json:"source" enums:"template,data"`
	// Tighten: the rule holds, blocks or flags something that is not held
	// today. Shown as "Tighten: ..."; such rules are never presented as
	// required.
	Tighten bool              `json:"tighten"`
	Text    string            `json:"text"`
	Params  map[string]string `json:"params,omitempty"`
	Rule    any               `json:"rule"`
}

// Result is the list for one rule kind.
type Result struct {
	Kind        Kind         `json:"kind"`
	Suggestions []Suggestion `json:"suggestions"`
}

// Count is a value and how many assets or packages carry it.
type Count struct {
	Value string
	N     int
}

// LicenseCount is a license, its catalog category ("" when the catalog does
// not know it) and how many package links declare it.
type LicenseCount struct {
	License  string
	Category string
	N        int
}

// NamedCount is a named object (an asset group) and its asset count.
type NamedCount struct {
	ID   string
	Name string
	N    int
}

// Store reads the organization's data. Every read is tenant-scoped and
// read-only; scope (nil = the whole organization) narrows asset-bound
// counts to the assets the caller may list.
type Store interface {
	TagCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, only []string, limit int) ([]Count, error)
	CrownJewelCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (int, error)
	CriticalityCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, levels []string) (int, error)
	LicenseCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]LicenseCount, error)
	AssetGroupCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]NamedCount, error)
	// GroupName returns the team's name, shared.ErrNotFound when the team
	// is not the tenant's.
	GroupName(ctx context.Context, tenantID, groupID shared.ID) (string, error)
}

// Settings reads the organization's rule settings.
type Settings interface {
	GetScanGovernanceSettings(ctx context.Context, tenantID string) (*tenant.ScanGovernanceSettings, error)
	GetLicensePolicySettings(ctx context.Context, tenantID string) (*licensepolicy.Policy, error)
}

// GroupRules lists a team's scope rules.
type GroupRules interface {
	ListScopeRules(ctx context.Context, tenantID, groupID shared.ID, filter accesscontrol.ScopeRuleFilter) ([]*accesscontrol.ScopeRule, error)
}

// Service builds the suggestions.
type Service struct {
	store    Store
	settings Settings
	groups   GroupRules
	// Set by SetMoreKinds (more.go).
	findings    FindingStore
	windows     ScanWindowLister
	slas        SLALister
	assignments AssignmentLister
	// Set by SetDecisionKinds (decisions.go).
	decisions    DecisionStore
	suppressions SuppressionLister
	exclusions   ExclusionLister
	// Set by SetPipelineKinds (pipelines.go).
	pipelines    PipelineStore
	gates        GatePolicyReader
	integrations IntegrationReader
	// Set by SetContentKinds (content.go).
	content      ContentStore
	contentRules ContentRuleLister
	// Set by SetTicketingKinds (ticketing.go).
	ticketing TicketingStore
}

// NewService creates the service.
func NewService(store Store, settings Settings, groups GroupRules) *Service {
	return &Service{store: store, settings: settings, groups: groups}
}

// Request is one call: the kind, the team for group-scope, the caller's
// data scope and whether data suggestions may be read at all (false when
// the caller's data scope could not be resolved: templates only).
type Request struct {
	Kind    Kind
	GroupID shared.ID
	// ObjectID is the rule list's owner for kinds that need one (the
	// ticketing integration of ticket-routing); one of another organization
	// answers not found.
	ObjectID shared.ID
	Scope    *shared.DataScope
	WithData bool
}

// Suggest returns the suggestions for one rule kind, data first.
func (s *Service) Suggest(ctx context.Context, tenantID shared.ID, req Request) (*Result, error) {
	if tenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant required", shared.ErrValidation)
	}
	var (
		list []Suggestion
		err  error
	)
	switch req.Kind {
	case KindScanApproval:
		list, err = s.scanApproval(ctx, tenantID, req)
	case KindGroupScope:
		list, err = s.groupScope(ctx, tenantID, req)
	case KindLicensePolicy:
		list, err = s.licensePolicy(ctx, tenantID, req)
	case KindScanWindow:
		list, err = s.scanWindow(ctx, tenantID, req)
	case KindSLAPolicy:
		list, err = s.slaPolicy(ctx, tenantID, req)
	case KindAssignment:
		list, err = s.assignment(ctx, tenantID, req)
	case KindSuppression:
		list, err = s.suppressionRules(ctx, tenantID, req)
	case KindPriority:
		list, err = s.priorityRules(ctx, tenantID, req)
	case KindScopeExclusion:
		list, err = s.scopeExclusions(ctx, tenantID, req)
	case KindCIGate:
		list, err = s.ciGate(ctx, tenantID, req)
	case KindTicketRouting:
		list, err = s.ticketRouting(ctx, tenantID, req)
	case KindContentRule:
		list, err = s.contentRule(ctx, tenantID, req)
	case KindTicketMapping:
		list, err = s.ticketMapping(ctx, tenantID, req)
	default:
		return nil, fmt.Errorf("%w: unknown rule kind", shared.ErrValidation)
	}
	if err != nil {
		return nil, err
	}
	return &Result{Kind: req.Kind, Suggestions: finish(list)}, nil
}

// finish puts data suggestions first, drops repeated ids and any template
// whose rule (its name aside) a data suggestion already offers, and caps the
// list.
func finish(list []Suggestion) []Suggestion {
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].Source == SourceData && list[j].Source != SourceData
	})
	out := make([]Suggestion, 0, len(list))
	seen := map[string]bool{}
	offered := map[string]bool{}
	for _, sg := range list {
		key := ruleKey(sg.Rule)
		if seen[sg.ID] || (sg.Source == SourceTemplate && offered[key]) {
			continue
		}
		seen[sg.ID] = true
		offered[key] = true
		out = append(out, sg)
		if len(out) == MaxSuggestions {
			break
		}
	}
	return out
}

func n(v int) string { return strconv.Itoa(v) }

// ruleKey identifies what a rule does: its JSON without the name.
func ruleKey(rule any) string {
	raw, err := json.Marshal(rule)
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return string(raw)
	}
	delete(m, "name")
	out, _ := json.Marshal(m) // map keys marshal sorted
	return string(out)
}

// Repeated values: the count parameter, the intrusive intensity and the
// team-tag message.
const (
	paramCount     = "count"
	paramTag       = "tag"
	intrusive      = "intrusive"
	textTeamTag    = "groupScope.teamTag"
	keyProduction  = "production"
	keyHighCrit    = "highCriticality"
	keyCrownJewels = "crownJewels"
)

// ---------------------------------------------------------------------------
// Scan approval rules
// ---------------------------------------------------------------------------

// SensitiveTags are tag values that usually mark production or regulated
// systems; the ones the organization uses become suggestions.
var SensitiveTags = []string{"prod", keyProduction, "prd", "live", "pci", "pii", "sox", "hipaa", "dmz"}

// scanTemplates are the rules of the Standard preset, one suggestion each:
// the same rules the settings page offers as a whole preset.
func scanTemplates() map[string]scangov.Rule {
	out := map[string]scangov.Rule{}
	for _, r := range scangov.Preset(scangov.PresetStandard) {
		r.ID = ""
		c := r.Conditions
		switch {
		case c.MinIntensity == intrusive:
			out[intrusive] = r
		case len(c.AssetTags) > 0:
			out[keyProduction] = r
		case c.MinCriticality != "":
			out[keyHighCrit] = r
		case c.CrownJewel:
			out[keyCrownJewels] = r
		case c.TargetsOver > 0:
			out["wide"] = r
		}
	}
	return out
}

func (s *Service) scanApproval(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	st, err := s.settings.GetScanGovernanceSettings(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	existing := []scangov.Rule{}
	if st != nil {
		existing = st.Rules
	}
	covered := func(c scangov.Conditions) bool {
		for _, r := range existing {
			if coversScan(r.Conditions, c) {
				return true
			}
		}
		return false
	}
	tpl := scanTemplates()
	var out []Suggestion

	if req.WithData {
		tags, err := s.store.TagCounts(ctx, tenantID, req.Scope, SensitiveTags, len(SensitiveTags))
		if err != nil {
			return nil, err
		}
		for _, tc := range tags {
			r := tpl[keyProduction]
			r.Name = "Active scans on assets tagged " + tc.Value
			r.Conditions.AssetTags = []string{tc.Value}
			if covered(r.Conditions) {
				continue
			}
			out = append(out, Suggestion{ID: "data.tag." + tc.Value, Source: SourceData, Tighten: true,
				Text: "scanApproval.tag", Params: map[string]string{paramTag: tc.Value, paramCount: n(tc.N)}, Rule: r})
		}
		jewels, err := s.store.CrownJewelCount(ctx, tenantID, req.Scope)
		if err != nil {
			return nil, err
		}
		if r := tpl[keyCrownJewels]; jewels > 0 && !covered(r.Conditions) {
			out = append(out, Suggestion{ID: "data.crownJewels", Source: SourceData, Tighten: true,
				Text: "scanApproval.crownJewelsData", Params: map[string]string{paramCount: n(jewels)}, Rule: r})
		}
		high, err := s.store.CriticalityCount(ctx, tenantID, req.Scope, []string{"high", "critical"})
		if err != nil {
			return nil, err
		}
		if r := tpl[keyHighCrit]; high > 0 && !covered(r.Conditions) {
			out = append(out, Suggestion{ID: "data.highCriticality", Source: SourceData, Tighten: true,
				Text: "scanApproval.highCriticalityData", Params: map[string]string{paramCount: n(high)}, Rule: r})
		}
	}
	for _, key := range []string{intrusive, keyProduction, keyHighCrit, keyCrownJewels, "wide"} {
		r, ok := tpl[key]
		if !ok || covered(r.Conditions) {
			continue
		}
		out = append(out, Suggestion{ID: "template." + key, Source: SourceTemplate, Tighten: true,
			Text: "scanApproval." + key, Rule: r})
	}
	return out, nil
}

// coversScan reports whether an existing rule's conditions already catch
// every scan the suggested conditions catch, for the conditions templates
// use: intensity, tags, criticality, crown jewels and target count.
func coversScan(have, want scangov.Conditions) bool {
	if !intensityAtMost(have.MinIntensity, want.MinIntensity) {
		return false
	}
	if len(have.AssetTags) > 0 {
		if len(want.AssetTags) == 0 {
			return false
		}
		for _, t := range want.AssetTags {
			if !slices.ContainsFunc(have.AssetTags, func(h string) bool { return strings.EqualFold(h, t) }) {
				return false
			}
		}
	}
	if have.MinCriticality != "" && !critAtMost(have.MinCriticality, want.MinCriticality) {
		return false
	}
	if have.CrownJewel && !want.CrownJewel {
		return false
	}
	if have.TargetsOver > 0 && (want.TargetsOver == 0 || want.TargetsOver < have.TargetsOver) {
		return false
	}
	// Any other condition narrows the existing rule: it covers less.
	return !have.DynamicSelectors && have.CIDRWiderThan == 0 && !have.Recurring && have.SensorPlacement == "" &&
		len(have.Tools) == 0 && len(have.ZoneIDs) == 0 && len(have.RequesterRoles) == 0 &&
		len(have.RequesterGroupIDs) == 0 && len(have.Origins) == 0 && len(have.TrustedServiceAccountIDs) == 0 && have.Hours == nil
}

var intensityRank = map[string]int{"": 0, "passive": 1, "active": 2, intrusive: 3}

func intensityAtMost(have, want string) bool { return intensityRank[have] <= intensityRank[want] }

var critRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

func critAtMost(have, want string) bool {
	return want != "" && critRank[have] <= critRank[want]
}

// ---------------------------------------------------------------------------
// Team scope rules (which assets a team owns)
// ---------------------------------------------------------------------------

// ScopeRuleDraft is the add-scope-rule form.
type ScopeRuleDraft struct {
	Name               string   `json:"name"`
	RuleType           string   `json:"rule_type" enums:"tag_match,asset_group_match"`
	MatchTags          []string `json:"match_tags,omitempty"`
	MatchLogic         string   `json:"match_logic,omitempty"`
	MatchAssetGroupIDs []string `json:"match_asset_group_ids,omitempty"`
	OwnershipType      string   `json:"ownership_type"`
}

func (s *Service) groupScope(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if req.GroupID.IsZero() {
		return nil, fmt.Errorf("%w: group_id required", shared.ErrValidation)
	}
	name, err := s.store.GroupName(ctx, tenantID, req.GroupID)
	if err != nil {
		return nil, err
	}
	rules, err := s.groups.ListScopeRules(ctx, tenantID, req.GroupID, accesscontrol.ScopeRuleFilter{})
	if err != nil {
		return nil, err
	}
	haveTag := map[string]bool{}
	haveGroup := map[string]bool{}
	for _, r := range rules {
		for _, t := range r.MatchTags() {
			haveTag[strings.ToLower(t)] = true
		}
		for _, g := range r.MatchAssetGroupIDs() {
			haveGroup[g.String()] = true
		}
	}
	var out []Suggestion
	tagRule := func(tag string) ScopeRuleDraft {
		return ScopeRuleDraft{Name: "Assets tagged " + tag, RuleType: string(accesscontrol.ScopeRuleTagMatch),
			MatchTags: []string{tag}, MatchLogic: string(accesscontrol.MatchLogicAny),
			OwnershipType: string(accesscontrol.OwnershipSecondary)}
	}
	own := teamTag(name)
	if req.WithData {
		tags, err := s.store.TagCounts(ctx, tenantID, req.Scope, nil, maxDataRows)
		if err != nil {
			return nil, err
		}
		for _, tc := range tags {
			if haveTag[strings.ToLower(tc.Value)] {
				continue
			}
			text := "groupScope.tag"
			if own != "" && strings.EqualFold(teamTag(tc.Value), own) {
				// A tag that names the team comes first.
				text = textTeamTag
			}
			out = append(out, Suggestion{ID: "data.tag." + tc.Value, Source: SourceData, Text: text,
				Params: map[string]string{paramTag: tc.Value, paramCount: n(tc.N), "team": name}, Rule: tagRule(tc.Value)})
		}
		sort.SliceStable(out, func(i, j int) bool {
			return out[i].Text == textTeamTag && out[j].Text != textTeamTag
		})
		if len(out) > 5 {
			out = out[:5]
		}
		// Asset groups with members the caller may list, counted over
		// those members only.
		groups, err := s.store.AssetGroupCounts(ctx, tenantID, req.Scope, maxDataRows)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, g := range groups {
			if haveGroup[g.ID] || added == 3 {
				continue
			}
			added++
			out = append(out, Suggestion{ID: "data.assetGroup." + g.ID, Source: SourceData, Text: "groupScope.assetGroup",
				Params: map[string]string{"group": g.Name, paramCount: n(g.N)},
				Rule: ScopeRuleDraft{Name: "Asset group " + g.Name, RuleType: string(accesscontrol.ScopeRuleAssetGroupMatch),
					MatchAssetGroupIDs: []string{g.ID}, OwnershipType: string(accesscontrol.OwnershipSecondary)}})
		}
	}
	// The team-name template only when no rule and no data line has it.
	offered := func(tag string) bool {
		for _, sg := range out {
			if r, ok := sg.Rule.(ScopeRuleDraft); ok && slices.ContainsFunc(r.MatchTags, func(t string) bool { return strings.EqualFold(t, tag) }) {
				return true
			}
		}
		return false
	}
	if own != "" && !haveTag[own] && !offered(own) {
		out = append(out, Suggestion{ID: "template.teamTag", Source: SourceTemplate, Text: "groupScope.teamTagTemplate",
			Params: map[string]string{paramTag: own, "team": name}, Rule: tagRule(own)})
	}
	return out, nil
}

// teamTag turns a team name into a tag value ("Payments Team" ->
// "payments-team"); "" when nothing usable is left.
func teamTag(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if len(out) > 50 {
		out = strings.TrimRight(out[:50], "-")
	}
	return out
}

// ---------------------------------------------------------------------------
// License policy rules
// ---------------------------------------------------------------------------

// licenseCategoryOrder: the categories worth a rule, most restrictive first.
var licenseCategoryOrder = []string{"copyleft", "weak_copyleft", "proprietary"}

func (s *Service) licensePolicy(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	p, err := s.settings.GetLicensePolicySettings(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	if p == nil {
		p = &licensepolicy.Policy{}
	}
	matched := func(m string) bool {
		for _, r := range p.Rules {
			if strings.EqualFold(strings.Join(strings.Fields(r.Match), " "), m) {
				return true
			}
		}
		return false
	}
	var out []Suggestion
	if req.WithData {
		lics, err := s.store.LicenseCounts(ctx, tenantID, req.Scope, maxDataRows)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, lc := range lics {
			if added == 5 {
				break
			}
			if !slices.Contains(licenseCategoryOrder, lc.Category) || matched(lc.License) || matched("category:"+lc.Category) {
				continue
			}
			added++
			out = append(out, Suggestion{ID: "data.license." + strings.ToLower(lc.License), Source: SourceData,
				Text:   "licensePolicy.reviewLicense",
				Params: map[string]string{"license": lc.License, paramCount: n(lc.N), "category": lc.Category},
				Rule:   licensepolicy.Rule{Match: lc.License, Action: licensepolicy.ActionReview}})
		}
	}
	templates := []struct {
		key  string
		rule licensepolicy.Rule
	}{
		{"reviewCopyleftRuntime", licensepolicy.Rule{Match: "category:copyleft", Action: licensepolicy.ActionReview, Scopes: []string{"runtime"}}},
		{"reviewWeakCopyleft", licensepolicy.Rule{Match: "category:weak_copyleft", Action: licensepolicy.ActionReview}},
		{"reviewProprietary", licensepolicy.Rule{Match: "category:proprietary", Action: licensepolicy.ActionReview}},
		{"denyCopyleftRuntime", licensepolicy.Rule{Match: "category:copyleft", Action: licensepolicy.ActionDeny, Scopes: []string{"runtime"}}},
	}
	for _, tp := range templates {
		if matched(tp.rule.Match) {
			continue
		}
		out = append(out, Suggestion{ID: "template." + tp.key, Source: SourceTemplate,
			Tighten: tp.rule.Action == licensepolicy.ActionDeny, Text: "licensePolicy." + tp.key, Rule: tp.rule})
	}
	return out, nil
}
