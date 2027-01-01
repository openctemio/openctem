package ingest

// Report output-type binding (research/27 P0-4, owner decision G12;
// RFC-040 §5.3 "same kind of output"; docs/architecture/scan-stages.md).
//
// A report bound to a command may carry only the asset types the command's
// tool is declared to produce or take (its scan stages in pkg/domain/stage:
// outputs, plus inputs it re-observes). A dnsx report naming a repository,
// or an httpx report minting cloud accounts, is out of its contract: a
// compromised or buggy sensor must not plant arbitrary assets through a
// legitimate command. What is out of contract follows the tenant's result
// policy (the #889 modes): in "quarantine" mode those assets, and the
// findings on them, are held for review and not applied; in "warn" mode
// (existing tenants) they are applied and the tenant's audit log says so.
// A tool the catalog does not know (a tenant's custom tool) has no catalog
// contract.
//
// A tool ported to the tool contract (sdk-go docs/rfcs/sensor-sdk-v2.md)
// also declares what it produces ("asset:<type>", "finding:<type>",
// "dependency") in its sensor's current manifest (tools[].contract). That
// declaration narrows the binding further: an asset, a finding or a
// dependency of a type the tool does not declare is out of contract too. It
// only narrows, never widens: the declaration comes from the sensor, so an
// asset must pass both the catalog (where it knows the tool) and the
// declaration. The declaration is read from the manifest of the sensor that
// submitted the report, scoped to that sensor's tenant: another tenant's
// sensor never contributes one. A sensor without contracts is checked as
// before.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/openctemio/openctem/server/pkg/safetext"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ToolContractSource reads a sensor's current manifest, where tools ported
// to the tool contract declare what they produce (sensor.ManifestStore).
type ToolContractSource interface {
	CurrentManifest(ctx context.Context, tenantID *shared.ID, sensorID shared.ID) (*sensor.ManifestVersion, error)
}

// SetToolContractSource wires the sensors' manifests, so a ported tool's
// declared produces narrow its reports (nil: the catalog contract only).
func (s *Service) SetToolContractSource(src ToolContractSource) {
	s.contracts = src
}

// declaredContract returns the tool contract the submitting sensor's current
// manifest names for tool, or nil (no manifest, no contract, or an error:
// then only the catalog contract applies, the behavior before contracts).
// A shared sensor's manifest is never read: it describes the installation's
// sensor and changes nothing for the organization whose report it is.
func (s *Service) declaredContract(ctx context.Context, agt *sensor.Sensor, tool string) *sensor.ToolContract {
	if s.contracts == nil || agt == nil || agt.IsShared() || agt.ID.IsZero() || tool == "" {
		return nil
	}
	v, err := s.contracts.CurrentManifest(ctx, agt.TenantID, agt.ID)
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			s.logger.Warn("ingest: could not read the sensor manifest for its tool contract",
				"sensor_id", agt.ID.String(), "error", err)
		}
		return nil
	}
	return v.Manifest.ToolContract(tool)
}

// maxContractTypesLogged bounds the type labels named in one log or audit
// entry; the counts are always exact.
const maxContractTypesLogged = 10

// outputContract returns the stages whose contract a report of tool must
// keep, or nil when the catalog does not know the tool.
func outputContract(tool string) []stage.Stage {
	return stage.ForTool(tool)
}

// inContract reports whether one of the stages may report an asset of the
// stored pair.
func inContract(stages []stage.Stage, ref asset.TypeRef) bool {
	for _, st := range stages {
		if st.MayReport(ref) {
			return true
		}
	}
	return false
}

// contractSplit is a report divided by its tool's contract.
type contractSplit struct {
	kept, held       *ctis.Report
	heldTypes        map[string]int // type label -> assets out of contract
	heldFindings     int
	heldDependencies int
	heldAssetRefs    map[string]bool
	// heldFindingIdx are the indices in the input report of the held findings.
	heldFindingIdx map[int]bool
}

// contractHolds names what the output-type binding took out of a report
// (asset refs, input finding indices), so the segment outcome can say
// "held for review" instead of calling them invalid. lost: the quarantine
// could not keep them.
type contractHolds struct {
	assetRefs map[string]bool
	findings  map[int]bool
	lost      bool
}

// outputRules are what a report of one tool may carry: the catalog stages
// (nil: the catalog does not know the tool) and the tool's declared contract
// (nil: none). Both apply when both exist.
type outputRules struct {
	stages   []stage.Stage
	declared *sensor.ToolContract
	// waive, set only for a verified first-party tool (contract_mismatch.go),
	// lets an asset the catalog allows but the descriptor does not declare
	// pass when it lies inside the job's targets; flagMismatch records what
	// passed that way (flagMismatch reads what was let through).
	waive func(a *ctis.Asset) bool
	// outside, set only for a late report (late_apply.go), names a located
	// asset outside the targets of the run the report was made for: it is
	// held with its findings and dependencies, whatever its type.
	outside func(a *ctis.Asset) bool
}

func (r outputRules) empty() bool { return len(r.stages) == 0 && r.declared == nil && r.outside == nil }

// assetAllowed reports whether the asset is in contract; label names its
// type for the summary when it is not.
func (r outputRules) assetAllowed(a *ctis.Asset) (bool, string) {
	if r.outside != nil && r.outside(a) {
		return false, ingestreceipt.ReasonOutsideJob
	}
	rt := resolveCTISAssetType(a).stored
	ref := asset.TypeRef{Type: rt.Type, SubType: rt.SubType}
	if len(r.stages) > 0 && (rt.Type == asset.AssetTypeUnclassified || !inContract(r.stages, ref)) {
		return false, stage.Label(ref)
	}
	if r.declared != nil && !r.declared.Declares(sensor.ProduceAsset, string(a.Type)) {
		if r.waive != nil && r.waive(a) {
			return true, ""
		}
		return false, sensor.ProduceAsset + ":" + sanitizeContractLabel(string(a.Type))
	}
	return true, ""
}

// findingAllowed: a finding of an undeclared type is held, unless the rules
// waive it (a verified first-party tool); splitByContract still holds a
// finding whose asset is held.
func (r outputRules) findingAllowed(f *ctis.Finding) bool {
	if r.declared == nil || r.declared.Declares(sensor.ProduceFinding, string(f.Type)) {
		return true
	}
	// Only a finding on an asset of its report can be checked against the
	// job's targets (a held asset still holds its findings).
	return r.waive != nil && f.AssetRef != ""
}

// endpointsAllowed reports whether the tool may report web endpoints: a
// catalog stage of the tool reports them, and a declared contract names
// them.
func (r outputRules) endpointsAllowed() bool {
	if len(r.stages) > 0 && !slices.ContainsFunc(r.stages, func(st stage.Stage) bool { return st.Endpoints }) {
		return false
	}
	return r.declared == nil || r.declared.Declares(sensor.ProduceEndpoint, "")
}

func (r outputRules) dependenciesAllowed() bool {
	return r.declared == nil || r.declared.Declares(sensor.ProduceDependency, "")
}

// sanitizeContractLabel bounds a report-supplied type for logs and audit.
func sanitizeContractLabel(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToLower(strings.TrimSpace(v)))
	v = safetext.TruncateBytes(v, 64)
	if v == "" {
		return "(none)"
	}
	return v
}

// splitByContract divides a report into what its tool's contract allows and
// what it does not: the out-of-contract assets, the findings that name them
// or whose type is not declared, and undeclared dependencies. The input
// report is not changed.
func splitByContract(report *ctis.Report, rules outputRules) *contractSplit {
	sp := &contractSplit{heldTypes: map[string]int{}, heldAssetRefs: map[string]bool{}, heldFindingIdx: map[int]bool{}}
	keptAssets := make([]ctis.Asset, 0, len(report.Assets))
	var heldAssets []ctis.Asset
	for i := range report.Assets {
		a := report.Assets[i]
		if ok, label := rules.assetAllowed(&a); !ok {
			heldAssets = append(heldAssets, a)
			sp.heldTypes[label]++
			if a.ID != "" {
				sp.heldAssetRefs[a.ID] = true
			}
			continue
		}
		keptAssets = append(keptAssets, a)
	}
	keptFindings := make([]ctis.Finding, 0, len(report.Findings))
	var heldFindings []ctis.Finding
	for i := range report.Findings {
		f := report.Findings[i]
		if (f.AssetRef != "" && sp.heldAssetRefs[f.AssetRef]) || !rules.findingAllowed(&f) {
			heldFindings = append(heldFindings, f)
			sp.heldFindingIdx[i] = true
			if !rules.findingAllowed(&f) {
				sp.heldTypes[sensor.ProduceFinding+":"+sanitizeContractLabel(string(f.Type))]++
			}
			continue
		}
		keptFindings = append(keptFindings, f)
	}
	keptDeps, heldDeps := report.Dependencies, []ctis.Dependency(nil)
	switch {
	case len(report.Dependencies) > 0 && !rules.dependenciesAllowed():
		keptDeps, heldDeps = nil, report.Dependencies
		sp.heldTypes[sensor.ProduceDependency] += len(heldDeps)
	case len(report.Dependencies) > 0 && rules.outside != nil:
		// A late report: a dependency of a held asset (or of none) is held.
		keptDeps = make([]ctis.Dependency, 0, len(report.Dependencies))
		for _, d := range report.Dependencies {
			if d.AssetRef == "" || sp.heldAssetRefs[d.AssetRef] {
				heldDeps = append(heldDeps, d)
				continue
			}
			keptDeps = append(keptDeps, d)
		}
		sp.heldTypes[sensor.ProduceDependency] += len(heldDeps)
	}
	keptEndpoints, heldEndpoints := report.Endpoints, []ctis.Endpoint(nil)
	if len(report.Endpoints) > 0 && !rules.endpointsAllowed() {
		keptEndpoints, heldEndpoints = nil, report.Endpoints
		sp.heldTypes[sensor.ProduceEndpoint] += len(heldEndpoints)
	}
	if len(heldAssets) == 0 && len(heldFindings) == 0 && len(heldDeps) == 0 && len(heldEndpoints) == 0 {
		return sp
	}
	kept := *report
	kept.Assets, kept.Findings, kept.Dependencies, kept.Endpoints = keptAssets, keptFindings, keptDeps, keptEndpoints
	held := *report
	held.Assets, held.Findings, held.Dependencies, held.Endpoints = heldAssets, heldFindings, heldDeps, heldEndpoints
	sp.kept, sp.held = &kept, &held
	sp.heldFindings, sp.heldDependencies = len(heldFindings), len(heldDeps)
	return sp
}

// typeSummary names the held types, most frequent first, bounded.
func (sp *contractSplit) typeSummary() []map[string]any {
	labels := make([]string, 0, len(sp.heldTypes))
	for l := range sp.heldTypes {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool {
		if sp.heldTypes[labels[i]] != sp.heldTypes[labels[j]] {
			return sp.heldTypes[labels[i]] > sp.heldTypes[labels[j]]
		}
		return labels[i] < labels[j]
	})
	out := make([]map[string]any, 0, min(len(labels), maxContractTypesLogged))
	for _, l := range labels[:min(len(labels), maxContractTypesLogged)] {
		out = append(out, map[string]any{"type": l, "assets": sp.heldTypes[l]})
	}
	return out
}

// heldCount is the assets held.
func (sp *contractSplit) heldCount() int {
	if sp.held == nil {
		return 0
	}
	return len(sp.held.Assets)
}

// anyHeld reports whether anything (assets, findings, dependencies) is held.
func (sp *contractSplit) anyHeld() bool {
	return sp.held != nil
}

// bindOutputTypes applies the output-type contract to a command-bound
// sensor report and returns the report to apply. In quarantine mode the
// out-of-contract part is stored for review (never applied, even when the
// quarantine cannot take it); in warn mode the report is applied whole.
// held counts the findings kept for review in the quarantine; lost those
// the quarantine could not take (they are not applied either).
func (s *Service) bindOutputTypes(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, binding Binding,
	report *ctis.Report, opts Options,
) (kept *ctis.Report, held, lost int) {
	kept, held, lost, _, _, _ = s.bindOutputTypesFlagged(ctx, agt, tenantID, binding, report, opts)
	return kept, held, lost
}

// bindOutputTypesHolds is bindOutputTypes that also names the items it took
// out of the report (nil when nothing was taken out).
func (s *Service) bindOutputTypesHolds(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, binding Binding,
	report *ctis.Report, opts Options,
) (kept *ctis.Report, held, lost int, holds *contractHolds) {
	kept, held, lost, holds, _, _ = s.bindOutputTypesFlagged(ctx, agt, tenantID, binding, report, opts)
	return kept, held, lost, holds
}

// bindOutputTypesFlagged is bindOutputTypesHolds that also returns what a
// verified first-party tool reported without declaring it (ingested and
// flagged, contract_mismatch.go); nil when nothing.
func (s *Service) bindOutputTypesFlagged(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, binding Binding,
	report *ctis.Report, opts Options,
) (kept *ctis.Report, held, lost int, holds *contractHolds, flagged *contractMismatch, err error) {
	if report != nil && binding.Kind != BindingCommand {
		// Only a command binds a report to a capability; a claim alone
		// never drives capability-specific handling.
		setReportCapability(report, "")
	}
	if (binding.Kind != BindingCommand && binding.Kind != BindingLate) || report == nil ||
		(len(report.Assets) == 0 && len(report.Findings) == 0 && len(report.Dependencies) == 0 && len(report.Endpoints) == 0) {
		return report, 0, 0, nil, nil, nil
	}
	tool := binding.Tool
	if tool == "" && report.Tool != nil {
		tool = report.Tool.Name
	}
	rules := outputRules{stages: outputContract(tool), declared: s.declaredContract(ctx, agt, tool)}
	if binding.Kind == BindingLate {
		// A late report: the tool's contract and the old run's targets, no
		// waiver, held whatever the tenant's mode (late_apply.go).
		rules.outside = lateOutside(binding, report)
		return s.holdLate(ctx, agt, tenantID, binding, tool, report, rules, opts)
	}
	// The capability the report answers is the platform's, from the
	// command's tool: the sensor's metadata.capability is only a hint.
	setReportCapability(report, boundCapability(rules, cmp.Or(binding.StepCapability, reportCapability(report)), tool))
	s.checkCapabilityContract(ctx, agt, tenantID, tool, report)
	if rules.empty() {
		return report, 0, 0, nil, nil, nil // no contract: a tool the catalog does not know, without a declaration
	}
	sp := splitByContract(report, rules)
	if sp.anyHeld() {
		// A verified first-party tool whose descriptor lags its importer: what
		// the catalog allows and the job's targets cover is ingested and
		// flagged instead of held (contract_mismatch.go).
		if c := s.firstPartyContract(ctx, agt, tenantID, tool); c != nil {
			rules.waive = jobCovers(binding)
			sp = splitByContract(report, rules)
			applied := report
			if sp.kept != nil {
				applied = sp.kept
			}
			if flagged = flagMismatch(applied, c); flagged != nil {
				s.reportContractMismatch(ctx, agt, tenantID, binding, tool, c, flagged)
			}
		}
	}
	if !sp.anyHeld() {
		return report, 0, 0, nil, flagged, nil
	}
	mode := s.ResultPolicy(ctx, tenantID).Mode
	event := auditapp.NewSuccessEvent(audit.ActionSensorResultsQuarantined, audit.ResourceTypeSensor, agt.ID.String()).
		WithResourceName(agt.Name).
		WithSeverity(audit.SeverityMedium).
		WithMetadata("reason", string(sensorresult.ReasonOutOfContract)).
		WithMetadata("tool_name", tool).
		WithMetadata("report_id", reportIDOf(ctx)).
		WithMetadata("out_of_contract_assets", sp.heldCount()).
		WithMetadata("out_of_contract_findings", sp.heldFindings).
		WithMetadata("out_of_contract_dependencies", sp.heldDependencies).
		WithMetadata("declared_contract", rules.declared != nil).
		WithMetadata("types", sp.typeSummary()).
		WithMetadata("mode", string(mode))
	if binding.CommandID != nil {
		event = event.WithMetadata("command_id", binding.CommandID.String())
	}

	if mode == sensorresult.ModeWarn {
		metrics.SensorUnsolicitedResultsTotal.WithLabelValues("out_of_contract_warned").Inc()
		s.logger.Warn("sensor report carries output types its tool does not produce; applied (tenant mode warn)",
			"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "tool", sanitizeIngestLogField(tool),
			"assets", sp.heldCount(), "findings", sp.heldFindings, "dependencies", sp.heldDependencies,
			"report_id", reportIDOf(ctx))
		s.auditAsync(auditapp.AuditContext{TenantID: tenantID.String()},
			event.WithMessage(fmt.Sprintf("Sensor report applied with %d asset(s), %d finding(s) and %d dependency(ies) its tool does not produce (warn mode)",
				sp.heldCount(), sp.heldFindings, sp.heldDependencies)))
		return report, 0, 0, nil, flagged, nil
	}

	quarantineID, again, err := s.holdForReview(ctx, agt, tenantID, sp, sensorresult.ReasonOutOfContract, tool, opts.Route)
	if err != nil {
		return nil, 0, 0, nil, nil, err
	}
	metrics.SensorUnsolicitedResultsTotal.WithLabelValues("out_of_contract_quarantined").Inc()
	s.logger.Info("sensor report: output types its tool does not produce were held for review",
		"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "tool", sanitizeIngestLogField(tool),
		"assets", sp.heldCount(), "findings", sp.heldFindings, "dependencies", sp.heldDependencies, "quarantine_id", quarantineID)
	// A report that ran again wrote its entry the first time. The entry follows
	// the item, so a process that stops between the two leaves an item without one.
	if !again {
		s.auditAsync(auditapp.AuditContext{TenantID: tenantID.String()},
			event.WithMetadata("quarantine_id", quarantineID).
				WithMessage(fmt.Sprintf("%d asset(s), %d finding(s) and %d dependency(ies) of types the tool does not produce were held for review, not applied",
					sp.heldCount(), sp.heldFindings, sp.heldDependencies)))
	}
	holds = &contractHolds{assetRefs: sp.heldAssetRefs, findings: sp.heldFindingIdx, lost: quarantineID == ""}
	if quarantineID == "" {
		return sp.kept, 0, sp.heldFindings, holds, flagged, nil
	}
	return sp.kept, sp.heldFindings, 0, holds, flagged, nil
}

// holdForReview stores the items the binding took out. A store that cannot
// be reached is not a verdict on them: the error asks for the whole report to
// run again, before any of it is applied, so nothing is lost and the store
// recognizes what it already holds. The one refusal it reports instead is a
// full quarantine: id is then empty, and the caller counts the items as not
// kept and says so.
func (s *Service) holdForReview(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, sp *contractSplit,
	reason sensorresult.Reason, tool, route string,
) (id string, again bool, err error) {
	if s.results == nil {
		return "", false, nil
	}
	payload, err := json.Marshal(sp.held)
	if err != nil {
		return "", false, fmt.Errorf("encode held results: %w", err)
	}
	item := &sensorresult.Item{
		TenantID: tenantID, SensorID: agt.ID, SensorType: string(s.sensorTypeOf(ctx, agt)),
		Protocol: sensorresult.ProtocolV2, Route: route, ReportID: reportIDOf(ctx),
		Reason: reason, Payload: payload,
		AssetsCount: len(sp.held.Assets), FindingsCount: len(sp.held.Findings), ToolName: tool,
	}
	err = s.results.Create(ctx, item, s.resultLimits)
	switch {
	case err == nil:
		return item.ID.String(), item.Again, nil
	case errors.Is(err, sensorresult.ErrFull):
		s.logger.Warn("held sensor output was not kept: the results quarantine is full",
			"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "reason", string(reason))
		return "", false, nil
	}
	s.logger.Warn("held sensor output could not be stored; the report is retried",
		"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "reason", string(reason),
		"error", logger.SanitizeError(err))
	return "", false, retryLater("held results", err)
}
