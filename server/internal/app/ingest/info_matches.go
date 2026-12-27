package ingest

// Info-severity matches of template scanners (docs/architecture/exposure-taxonomy.md,
// "Template scanner info matches"): a nuclei info match says what a host
// shows (technology, a login panel, TLS and header posture), not what is
// wrong with it. Unless the organization files them as findings
// (EASM settings info_matches_as_findings), they leave the report's
// findings before finding ingest, become info exposures of their assets,
// and the step run that reported them counts them (output
// info_observations), so a run that found no vulnerability still shows
// what it saw.
//
// Only matches the finding pipeline would have accepted are moved: the asset
// must resolve in this ingest's asset map and must not be excluded, outside
// the bound job or outside the uploader's scope (those stay in the findings
// and are refused there with the usual receipt item).

import (
	"context"
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/domain/templatefact"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// TemplateMatchProjector files template matches as exposures
// (*exposurebridge.Bridge). It returns the ones it could not file, by
// position in ascending order; an error means the store failed and nothing
// is known about the rest.
type TemplateMatchProjector interface {
	ProjectTemplateMatches(ctx context.Context, tenantID shared.ID, matches []exposure.TemplateMatch) ([]exposure.UnstoredMatch, error)
}

// StepInfoRecorder adds to the info_observations count of a step run
// (*postgres.ScanHopRepository). Tenant-scoped: a step run of another tenant
// is not changed.
type StepInfoRecorder interface {
	AddStepInfoObservations(ctx context.Context, tenantID, stepRunID shared.ID, n int) error
}

// StepDispositionRecorder adds the findings a step run's reports left
// unstored (*postgres.ScanHopRepository): held for review and refused.
type StepDispositionRecorder interface {
	AddStepFindingDispositions(ctx context.Context, tenantID, stepRunID shared.ID, held, refused int) error
}

// SetStepDispositionRecorder wires the per-run held and refused counts. Nil-safe.
func (s *Service) SetStepDispositionRecorder(r StepDispositionRecorder) { s.stepDispositions = r }

// recordStepDispositions adds what a command-bound segment held or refused
// to its step run, so the step's findings count (what the sensor reported)
// reconciles with the findings list.
func (s *Service) recordStepDispositions(ctx context.Context, tenantID shared.ID, binding Binding, held, refused int) {
	if s.stepDispositions == nil || binding.Kind != BindingCommand || binding.StepRunID == nil {
		return
	}
	if err := s.stepDispositions.AddStepFindingDispositions(ctx, tenantID, *binding.StepRunID, held, refused); err != nil {
		s.logger.Warn("ingest: step run finding dispositions not counted",
			"tenant_id", tenantID.String(), "scan_run_step_id", binding.StepRunID.String(), "error", logger.SanitizeError(err))
	}
}

// SetTemplateMatchProjector wires the info match projection. Nil-safe:
// unwired, info matches stay findings.
func (s *Service) SetTemplateMatchProjector(p TemplateMatchProjector) { s.templateMatches = p }

// SetStepInfoRecorder wires the per-run info observation count. Nil-safe.
func (s *Service) SetStepInfoRecorder(r StepInfoRecorder) { s.stepInfo = r }

// templateScanner reports whether tool runs vulnerability templates or web
// application checks (the tools whose info matches are context).
func templateScanner(tool string) bool {
	for _, st := range stage.ForTool(tool) {
		if st.Key == stage.VulnTemplates || st.Key == stage.DASTWeb {
			return true
		}
	}
	return false
}

// infoSplit is what splitInfoMatches decided about a report's findings.
type infoSplit struct {
	// leaves are the positions of the findings that leave the report: the
	// matches below and the ones stored as asset facts.
	leaves map[int]bool
	// matches become exposures; at is the position of each one's finding.
	matches []exposure.TemplateMatch
	at      []int
	// unmapped are the matches (by position in matches) the template facts
	// mapping does not name.
	unmapped map[int]bool
	// facts counts the matches the mapping stored as asset facts.
	facts int
}

// keep puts the finding of match m back into the report.
func (sp *infoSplit) keep(m int) {
	delete(sp.leaves, sp.at[m])
	delete(sp.unmapped, m)
}

// splitInfoMatches decides which of the report's findings are info matches
// of a template scanner that become exposures, and which the template facts
// mapping stored as asset facts. Pure: neither the report nor the output is
// changed.
func splitInfoMatches(report *ctis.Report, assetMap map[string]shared.ID, output *Output, stepRunID *shared.ID, facts *templatefact.Map, scope *alterScope) *infoSplit {
	sp := &infoSplit{leaves: map[int]bool{}, unmapped: map[int]bool{}}
	if report.Tool == nil || !templateScanner(report.Tool.Name) {
		return sp
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		assetID, ok := assetMap[f.AssetRef]
		if f.Severity != ctis.SeverityInfo || isReportedFixed(f) || !ok || assetID.IsZero() ||
			output.ExcludedAssetRefs[f.AssetRef] || output.OverCapAssetRefs[f.AssetRef] || output.OutOfScopeAssetRefs[f.AssetRef] {
			continue
		}
		sp.leaves[i] = true
		fact, mapped := infoFactClass(facts, f)
		if mapped && fact.Class.IsFact() && scope.factWasStored(i) {
			// Stored as a fact of its asset before the findings (info_facts.go).
			sp.facts++
			continue
		}
		if !mapped || fact.Class.IsFact() {
			// No mapping, or a mapping that left nothing on the asset
			// (unknown matcher, no web origin, no clean path, over a cap):
			// nothing is dropped, it is filed as an exposure and counted.
			sp.unmapped[len(sp.matches)] = true
		}
		m := exposure.TemplateMatch{AssetID: assetID, Tool: report.Tool.Name, RuleID: f.RuleID, Title: f.Title,
			Matcher: f.SourceExtra["matcher_name"], Tags: f.Tags, StepRunID: stepRunID,
			EventType: exposure.EventType(fact.EventType)}
		if f.Web != nil {
			m.URL = f.Web.URL
		}
		sp.matches = append(sp.matches, m)
		sp.at = append(sp.at, i)
	}
	return sp
}

// routeInfoMatches moves the report's template info matches to exposures
// or, for those the template facts mapping stored as asset facts, out of
// the findings (see the file comment), and counts them on output. A match
// that cannot be filed stays a finding. When the organization files them as
// findings, or nothing is wired, the report is left as it is.
//
// The error is a transient store error: the report is not changed and has
// to run again. Filing the matches again creates no second exposure.
func (s *Service) routeInfoMatches(ctx context.Context, tenantID shared.ID, report *ctis.Report, assetMap map[string]shared.ID, output *Output, binding Binding, facts *templatefact.Map, scope *alterScope) error {
	if s.templateMatches == nil || report == nil || len(report.Findings) == 0 {
		return nil
	}
	sp := splitInfoMatches(report, assetMap, output, binding.StepRunID, facts, scope)
	if len(sp.leaves) == 0 || s.infoMatchesAsFindings(ctx, tenantID) {
		return nil
	}
	if len(sp.matches) > 0 {
		unstored, err := s.templateMatches.ProjectTemplateMatches(ctx, tenantID, sp.matches)
		if err != nil && noteRetryable(output, err) {
			return err
		}
		if err != nil {
			// Not filed: they stay findings rather than vanish.
			s.logger.Warn("ingest: info matches not filed as exposures; kept as findings",
				"tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
			return nil
		}
		s.logUnstoredMatches(ctx, tenantID, sp.matches, unstored)
		for _, u := range unstored {
			sp.keep(u.Index)
		}
	}
	if len(sp.leaves) == 0 {
		return nil
	}
	left := make([]ctis.Finding, 0, len(report.Findings)-len(sp.leaves))
	for i := range report.Findings {
		if !sp.leaves[i] {
			left = append(left, report.Findings[i])
		}
	}
	output.findingsLeft(len(report.Findings), sp.leaves)
	report.Findings = left
	output.addOutcome(ingestreceipt.OutcomeExposure, len(sp.leaves))
	output.InfoObservations += len(sp.leaves)
	output.InfoFacts += sp.facts
	output.InfoUnmapped += len(sp.unmapped)
	if output.InfoUnmapped > 0 && report.Tool != nil {
		s.logger.Info("ingest: template info matches the template facts mapping does not name; filed as generic exposures",
			"tenant_id", tenantID.String(), "tool", report.Tool.Name, "count", output.InfoUnmapped)
	}
	return nil
}

// maxLoggedRules bounds the rule ids named in one log line.
const maxLoggedRules = 5

// logUnstoredMatches writes one line per report about the matches that stay
// findings: how many, the first cause and a few of their rules.
func (s *Service) logUnstoredMatches(ctx context.Context, tenantID shared.ID, matches []exposure.TemplateMatch, unstored []exposure.UnstoredMatch) {
	if len(unstored) == 0 {
		return
	}
	rules := make([]string, 0, maxLoggedRules)
	for _, u := range unstored {
		r := sanitizeIngestLogField(matches[u.Index].RuleID)
		if len(rules) < maxLoggedRules && !slices.Contains(rules, r) {
			rules = append(rules, r)
		}
	}
	s.logger.Warn("ingest: info matches not filed as exposures; kept as findings",
		"tenant_id", tenantID.String(), "report_id", reportIDOf(ctx), "count", len(unstored),
		"rules", rules, "first_error", logger.SanitizeError(unstored[0].Err))
}

// recordStepInfo adds the report's info observations to its step run. It
// runs after everything that can make the report run again, so a report
// counts once.
func (s *Service) recordStepInfo(ctx context.Context, tenantID shared.ID, binding Binding, output *Output) {
	if s.stepInfo == nil || binding.Kind != BindingCommand || binding.StepRunID == nil || output.InfoObservations == 0 || output.ReceiptFailed {
		return
	}
	if err := s.stepInfo.AddStepInfoObservations(ctx, tenantID, *binding.StepRunID, output.InfoObservations); err != nil {
		s.logger.Warn("ingest: step run info observations not counted",
			"tenant_id", tenantID.String(), "scan_run_step_id", binding.StepRunID.String(), "error", logger.SanitizeError(err))
	}
}

// infoMatchesRouted reports whether this ingest files the tool's info
// matches as exposures instead of findings (a template scanner, the
// projection wired, the organization's setting off). A covered run of such
// a tool then never reports an informational match as a finding, so its
// absence from the run proves nothing: coverage auto-resolve leaves the
// informational findings of the tool alone (they move to exposures with
// their own closure reason, never as fixed).
func (s *Service) infoMatchesRouted(ctx context.Context, tenantID shared.ID, tool string) bool {
	return s.templateMatches != nil && templateScanner(tool) && !s.infoMatchesAsFindings(ctx, tenantID)
}

// infoMatchesAsFindings reads the organization's choice (false when the
// tenant cannot be read: the default).
func (s *Service) infoMatchesAsFindings(ctx context.Context, tenantID shared.ID) bool {
	if s.tenantRepo == nil {
		return false
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		return false
	}
	return t.TypedSettings().EASM.InfoMatchesAsFindings
}
