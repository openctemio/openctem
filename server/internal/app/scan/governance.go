package scan

// Scan approval governance (docs/rfcs/RFC-073-scan-approval-governance.md):
// the definition an approval covers, the facts the approval rules read, and
// the gate every run passes. The gate sits in triggerLoadedScan, so manual,
// scheduled, quick and retried runs and a run started after an approval all
// pass it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// ApprovalGate decides whether a run may start (*scangov.Service).
type ApprovalGate interface {
	CheckRun(ctx context.Context, sc *scan.Scan, def scangov.Definition, facts scangov.Facts, actor string) error
	// GovernsRuns reports whether the organization's mode in force is On
	// or Strict.
	GovernsRuns(ctx context.Context, tenantID shared.ID) (bool, error)
}

// GovernanceAssets reads the inventory facts of a scan's targets
// (*postgres.ScanApprovalRepository). Tenant-scoped.
type GovernanceAssets interface {
	TargetAssetFacts(ctx context.Context, tenantID shared.ID, names []string, groupIDs []shared.ID, wildcardRoots []string) (scangov.AssetFacts, error)
	// SelectedAssetFacts reads the same facts of the assets a rule matched.
	SelectedAssetFacts(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (scangov.AssetFacts, error)
	// GroupRuleDigests returns, for each of the tenant's listed groups that
	// has a rule, the digest of the rule and its editor.
	GroupRuleDigests(ctx context.Context, tenantID shared.ID, groupIDs []shared.ID) (map[shared.ID]string, error)
}

// SetApprovalGate wires scan approval. Without a gate every run is allowed
// (installations that do not wire governance); without assets the target
// facts are empty.
func (s *Service) SetApprovalGate(g ApprovalGate, assets GovernanceAssets) {
	s.approvalGate, s.governanceAssets = g, assets
}

// requireApproval runs the approval gate for sc.
func (s *Service) requireApproval(ctx context.Context, sc *scan.Scan, actor string) error {
	if s.approvalGate == nil {
		return nil
	}
	def, facts, err := s.GovernanceSubjectOf(ctx, sc)
	if err != nil {
		return fmt.Errorf("scan approval could not be checked, run refused: %w", err)
	}
	return s.approvalGate.CheckRun(ctx, sc, def, facts, actor)
}

// GovernanceSubject loads the tenant's scan and its definition and facts.
func (s *Service) GovernanceSubject(ctx context.Context, tenantID, scanID shared.ID) (*scan.Scan, scangov.Definition, scangov.Facts, error) {
	sc, err := s.scanRepo.GetByTenantAndID(ctx, tenantID, scanID)
	if err != nil {
		return nil, scangov.Definition{}, scangov.Facts{}, err
	}
	def, facts, err := s.GovernanceSubjectOf(ctx, sc)
	return sc, def, facts, err
}

// GovernanceSubjectOf is the definition an approval of sc covers and the
// facts the rules read. sc may be unsaved (the New Scan preview).
func (s *Service) GovernanceSubjectOf(ctx context.Context, sc *scan.Scan) (scangov.Definition, scangov.Facts, error) {
	tools, steps, toolTier, err := s.governanceTools(ctx, sc)
	if err != nil {
		return scangov.Definition{}, scangov.Facts{}, err
	}
	// The intensity rules read and approvers approve is the scan's declared
	// intensity (RFC-071), never below what its tools probe (a run above the
	// declared intensity is refused anyway).
	tier := max(sc.EffectiveIntensity().MaxTier(), toolTier)
	def := scangov.Definition{
		Targets:           append([]string(nil), sc.Targets...),
		ScanType:          string(sc.ScanType),
		ScannerName:       sc.ScannerName,
		ScannerConfig:     sc.ScannerConfig,
		WorkflowSteps:     steps,
		StepParams:        map[string]map[string]any(sc.StepParams),
		Intensity:         scangov.IntensityName(tier),
		ScheduleType:      string(sc.ScheduleType),
		ScheduleCron:      sc.ScheduleCron,
		ScheduleRRule:     sc.ScheduleRRule,
		ScheduleDay:       sc.ScheduleDay,
		ScheduleTimezone:  sc.ScheduleTimezone,
		SensorPreference:  string(sc.SensorPreference),
		Tags:              append([]string(nil), sc.Tags...),
		RunOnTenantRunner: sc.RunOnTenantRunner,
	}
	// The rule sources a run would use (the scan's, else its profile's), so
	// neither a scan edit nor a profile edit widens an approved scan to the
	// organization's templates (or narrows it) without a new approval. Both,
	// what every scan ran before rule sources existed, is left out so
	// existing approvals keep matching.
	rs, err := s.effectiveRuleSources(ctx, sc)
	if err != nil {
		return scangov.Definition{}, scangov.Facts{}, err
	}
	if rs != scannertemplate.RuleSourcesBoth {
		def.RuleSources = string(rs)
	}
	if o := sc.TargetOptions; o != (scan.TargetOptions{}) {
		def.TargetOptions = map[string]any{"cidr_mode": string(o.CIDRMode), "seen_within_days": o.SeenWithinDays, "include_stale": o.IncludeStale}
	}
	groups := scanGroupIDs(sc)
	for _, g := range groups {
		def.AssetGroupIDs = append(def.AssetGroupIDs, g.String())
	}
	// A group's members follow its rule at run time, so the approval binds
	// the rule's content, not only the group id.
	if s.governanceAssets != nil && len(groups) > 0 {
		digests, err := s.governanceAssets.GroupRuleDigests(ctx, sc.TenantID, groups)
		if err != nil {
			return scangov.Definition{}, scangov.Facts{}, err
		}
		for g, d := range digests {
			if def.AssetGroupRules == nil {
				def.AssetGroupRules = map[string]string{}
			}
			def.AssetGroupRules[g.String()] = d
		}
	}
	selected, err := s.governanceSelection(ctx, sc, &def)
	if err != nil {
		return scangov.Definition{}, scangov.Facts{}, err
	}
	if sc.ScanWorkflowID != nil {
		def.WorkflowID = sc.ScanWorkflowID.String()
	}
	if sc.ProfileID != nil {
		def.ProfileID = sc.ProfileID.String()
	}
	if sc.ScanZoneID != nil {
		def.ScanZoneID = sc.ScanZoneID.String()
	}
	if sc.ScheduleTime != nil {
		def.ScheduleTime = sc.ScheduleTime.UTC().Format("15:04")
	}
	if sc.ScheduleRunAt != nil {
		def.ScheduleRunAt = sc.ScheduleRunAt.UTC().Format(time.RFC3339)
	}

	facts := scangov.Facts{
		IntensityTier:    tier,
		Tools:            tools,
		WidestCIDRPrefix: -1,
		Recurring:        sc.ScheduleType != scan.ScheduleManual && sc.ScheduleType != scan.ScheduleOnce && sc.ScheduleType != "",
		SensorPlacement:  placement(sc),
		ZoneID:           def.ScanZoneID,
	}
	var names, roots []string
	for _, t := range sc.Targets {
		t = strings.ToLower(strings.TrimSpace(t))
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, "*."):
			facts.DynamicSelectors = true
			roots = append(roots, strings.TrimPrefix(t, "*."))
		default:
			if p, err := netip.ParsePrefix(t); err == nil && p.Bits() < p.Addr().BitLen() {
				facts.DynamicSelectors = true
				if facts.WidestCIDRPrefix < 0 || p.Bits() < facts.WidestCIDRPrefix {
					facts.WidestCIDRPrefix = p.Bits()
				}
				continue
			}
			names = append(names, t)
		}
		facts.TargetCount++
	}
	if s.governanceAssets != nil && (len(names) > 0 || len(groups) > 0 || len(roots) > 0) {
		af, err := s.governanceAssets.TargetAssetFacts(ctx, sc.TenantID, names, groups, roots)
		if err != nil {
			return scangov.Definition{}, scangov.Facts{}, err
		}
		facts.TargetCount += af.Expanded
		facts.AssetTags, facts.MaxCriticality, facts.CrownJewel = af.Tags, af.MaxCriticality, af.CrownJewel
	}
	if err := s.addSelectionFacts(ctx, sc.TenantID, selected, names, &facts); err != nil {
		return scangov.Definition{}, scangov.Facts{}, err
	}
	return def, facts, nil
}

// addSelectionFacts adds the assets a rule matched to the facts, without the
// ones the scan also names (lower case): those are counted and read already.
func (s *Service) addSelectionFacts(ctx context.Context, tenantID shared.ID, selected []groupScanMember, names []string, facts *scangov.Facts) error {
	named := make(map[string]bool, len(names))
	for _, n := range names {
		named[n] = true
	}
	ids := make([]shared.ID, 0, len(selected))
	for _, m := range selected {
		if !named[strings.ToLower(m.Name)] {
			ids = append(ids, m.ID)
		}
	}
	if s.governanceAssets == nil || len(ids) == 0 {
		return nil
	}
	af, err := s.governanceAssets.SelectedAssetFacts(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	facts.TargetCount += af.Expanded
	for _, t := range af.Tags {
		if !slices.Contains(facts.AssetTags, t) {
			facts.AssetTags = append(facts.AssetTags, t)
		}
	}
	if scangov.CriticalityRank(af.MaxCriticality) > scangov.CriticalityRank(facts.MaxCriticality) {
		facts.MaxCriticality = af.MaxCriticality
	}
	facts.CrownJewel = facts.CrownJewel || af.CrownJewel
	return nil
}

// governanceSelection adds the scan's rule and the person it is resolved as to
// the definition, and returns the assets it matches: for a run the same ones
// the run sends (withSelection), otherwise a resolution now. A rule no run
// could be resolved for (its owner left, too many matches) has no assets here:
// every run of it is refused before the approval is read.
func (s *Service) governanceSelection(ctx context.Context, sc *scan.Scan, def *scangov.Definition) ([]groupScanMember, error) {
	if sc.AssetSelection == nil {
		return nil, nil
	}
	raw, err := sc.AssetSelection.JSON()
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &def.AssetSelection); err != nil {
		return nil, fmt.Errorf("read the scan's selection: %w", err)
	}
	if sc.CreatedBy != nil {
		def.AssetSelectionOwner = sc.CreatedBy.String()
	}
	r := selectionOfRun(ctx, sc)
	if r == nil {
		if r, err = s.resolveSelection(ctx, sc); err != nil {
			if _, _, refused := refusal(err); refused {
				return nil, nil
			}
			return nil, err
		}
	}
	return r.members, nil
}

func scanGroupIDs(sc *scan.Scan) []shared.ID {
	out := make([]shared.ID, 0, len(sc.AssetGroupIDs)+1)
	seen := map[shared.ID]bool{}
	for _, g := range append([]shared.ID{sc.AssetGroupID}, sc.AssetGroupIDs...) {
		if !g.IsZero() && !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

func placement(sc *scan.Scan) string {
	if sc.RunOnTenantRunner || sc.SensorPreference == scan.SensorPreferenceTenant {
		return scangov.PlacementTenant
	}
	if sc.SensorPreference == scan.SensorPreferencePlatform {
		return scangov.PlacementPlatform
	}
	return "auto"
}

// governanceTools returns the scan's tools (lower case), the workflow steps
// as "tool" or "capability" entries for the definition, and the highest
// tier they probe at (an unknown tool counts as active).
func (s *Service) governanceTools(ctx context.Context, sc *scan.Scan) ([]string, []string, int, error) {
	if sc.ScanType != scan.ScanTypeWorkflow {
		name := strings.ToLower(strings.TrimSpace(sc.ScannerName))
		if name == "" {
			return nil, nil, int(stage.TierActive), nil
		}
		return []string{name}, nil, int(stage.ProbeTier(name)), nil
	}
	if sc.ScanWorkflowID == nil || s.stepRepo == nil {
		return nil, nil, int(stage.TierActive), nil
	}
	steps, err := s.governanceWorkflowSteps(ctx, sc)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(steps) == 0 {
		return nil, nil, int(stage.TierActive), nil
	}
	var tools, defs []string
	top := -1
	for _, st := range steps {
		tier := stepTier(st)
		if tier > top {
			top = tier
		}
		if t := strings.ToLower(strings.TrimSpace(st.Tool)); t != "" {
			tools = append(tools, t)
			defs = append(defs, "tool:"+t)
		}
		for _, p := range st.PreferTools {
			tools = append(tools, strings.ToLower(strings.TrimSpace(p)))
		}
		if st.Tool == "" {
			defs = append(defs, "capabilities:"+strings.Join(st.Capabilities, "+"))
		}
	}
	return tools, defs, top, nil
}

// governanceWorkflowSteps returns the steps of sc's workflow when the
// workflow is one sc's organization may use: its own, or a shared system
// template. sc may be unsaved (the New Scan preview), so its workflow id comes
// from the request: an unknown id and a workflow the organization may not use
// both give no steps, and the answers built from them are identical.
// Retired or inactive workflows still give their steps: a saved scan keeps
// the definition it was approved with.
func (s *Service) governanceWorkflowSteps(ctx context.Context, sc *scan.Scan) ([]*scanworkflow.Step, error) {
	if s.templateRepo == nil || sc.TenantID.IsZero() {
		return nil, nil
	}
	wf, err := s.templateRepo.GetByTenantAndID(ctx, sc.TenantID, *sc.ScanWorkflowID)
	if errors.Is(err, shared.ErrNotFound) {
		wf, err = s.templateRepo.GetSystemTemplateByID(ctx, *sc.ScanWorkflowID)
	}
	if errors.Is(err, shared.ErrNotFound) || (err == nil && wf == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load the scan workflow: %w", err)
	}
	steps, err := s.stepRepo.GetByScanWorkflowID(ctx, wf.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get scan workflow steps: %w", err)
	}
	return steps, nil
}

// stepTier is the tier a workflow step probes at: its pinned tool's, else
// its capability stage's, else active.
func stepTier(st *scanworkflow.Step) int {
	if st == nil {
		return int(stage.TierActive)
	}
	if st.Tool != "" {
		return int(stage.ProbeTier(st.Tool))
	}
	if sg, ok := stage.ForStep("", st.Capabilities); ok {
		return int(sg.Tier)
	}
	return int(stage.TierActive)
}

// RunApproved starts a run of the tenant's scan as userID (the requester of
// an approval that asked to run once approved, or an emergency run). The
// run passes every gate again, the approval included.
func (s *Service) RunApproved(ctx context.Context, tenantID, scanID shared.ID, userID string) error {
	_, err := s.TriggerScan(ctx, TriggerScanExecInput{
		TenantID: tenantID.String(), ScanID: scanID.String(), TriggeredBy: userID,
		TriggerType: scanworkflow.TriggerTypeManual,
	})
	return err
}
