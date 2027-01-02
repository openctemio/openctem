package ingest

// Source-asserted resolve (docs/rfcs/RFC-047-tenable-sc-sensor-connector.md
// §7.6): a source that keeps its own "mitigated" database (Tenable.sc) says
// explicitly that a vulnerability is gone. Such a finding is never stored as a
// sighting; it resolves the matching open finding when all of these hold:
//
//   - the report is bound to a command assigned to the submitting sensor;
//   - the report's tool is a source the platform trusts to say so
//     (sourceResolveTools) and the finding was last seen by that same tool,
//     so a Tenable mitigation never closes another tool's sighting;
//   - the finding is open (new, open, confirmed, in progress, fix applied),
//     never false positive, accepted or already resolved, and not from a
//     human source (pentest, manual, bug bounty, red team);
//   - the source's mitigation time is not older than the finding's last
//     sighting.
//
// Mode (INGEST_SOURCE_RESOLVE): off, dry_run (count and log, no state
// change) or enforce (the server's default). Under enforce the
// organization's closing mode decides each finding (method source_reported,
// closure_mode.go): off keeps it open, review records a Ready to close
// proposal, auto closes it. A mitigated row that matches no finding creates
// nothing.

import (
	"context"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/closuremode"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SourceResolveMode is how source-asserted resolve acts.
type SourceResolveMode string

const (
	SourceResolveOff     SourceResolveMode = "off"
	SourceResolveDryRun  SourceResolveMode = "dry_run"
	SourceResolveEnforce SourceResolveMode = "enforce"
)

// ParseSourceResolveMode reads the configured mode. Anything that is not
// "off" or "enforce" is dry_run: an unknown value must never start closing
// findings.
func ParseSourceResolveMode(v string) SourceResolveMode {
	switch SourceResolveMode(strings.ToLower(strings.TrimSpace(v))) {
	case SourceResolveOff:
		return SourceResolveOff
	case SourceResolveEnforce:
		return SourceResolveEnforce
	default:
		return SourceResolveDryRun
	}
}

// sourceResolveTools are the tools whose "mitigated" state the platform acts
// on. A tool not listed here never resolves anything by its say-so: what it
// reports as fixed is counted and changes nothing (isReportedFixed).
var sourceResolveTools = map[string]bool{
	"tenable_sc": true,
}

// sourceMitigatedState is the property value a connector sets on a finding
// that its source moved to the mitigated database.
const sourceMitigatedState = "mitigated"

// sourceResolver is implemented by the postgres finding repository. Optional:
// a repository without it (tests, mocks) disables the feature.
type sourceResolver interface {
	// ResolveSourceMitigated returns the open findings the items match; with
	// dryRun false it resolves them, limited to only when only is not nil.
	ResolveSourceMitigated(ctx context.Context, tenantID shared.ID, tool string,
		items []vulnerability.SourceMitigation, dryRun bool, only []shared.ID) ([]shared.ID, error)
}

// SetSourceResolveMode sets the source-asserted resolve mode.
func (s *Service) SetSourceResolveMode(mode SourceResolveMode) {
	s.findingProcessor.sourceResolveMode = mode
}

func (p *FindingProcessor) sourceResolve() SourceResolveMode {
	if p.sourceResolveMode == "" {
		return SourceResolveDryRun
	}
	return p.sourceResolveMode
}

// isSourceMitigated reports whether a report finding is its source's
// statement that the vulnerability is mitigated: a tool in
// sourceResolveTools, status resolved, and the source's fix time
// (source_lifecycle.last_fixed_at, CTIS 2.0, what the connector sends) or
// the property tenable_state "mitigated" (connector releases before CTIS
// 2.0).
func isSourceMitigated(report *ctis.Report, f *ctis.Finding) bool {
	if report == nil || report.Tool == nil || f == nil {
		return false
	}
	if !sourceResolveTools[strings.ToLower(strings.TrimSpace(report.Tool.Name))] {
		return false
	}
	if f.Status != ctis.FindingStatusResolved {
		return false
	}
	if f.SourceLifecycle != nil && f.SourceLifecycle.LastFixedAt != nil && !f.SourceLifecycle.LastFixedAt.IsZero() {
		return true
	}
	state, _ := f.Properties["tenable_state"].(string)
	return strings.EqualFold(strings.TrimSpace(state), sourceMitigatedState)
}

// isReportedFixed reports whether a report finding is its source's statement
// that the finding is fixed, whatever tool sends it: status resolved, source
// state fixed and the time of the fix. It is never a sighting. A compliance
// check that opens no finding (a pass, not applicable, an error) keeps its own
// meaning (compliance_checks.go).
func isReportedFixed(f *ctis.Finding) bool {
	if f == nil || f.Status != ctis.FindingStatusResolved {
		return false
	}
	l := f.SourceLifecycle
	if l == nil || l.State != ctis.SourceStateFixed || l.LastFixedAt == nil || l.LastFixedAt.IsZero() {
		return false
	}
	result, ok := complianceResultOf(f)
	return !ok || result.OpensFinding()
}

// mitigatedAt is when the source says the finding was mitigated:
// source_lifecycle.last_fixed_at, else the tenable_last_mitigated property
// (RFC 3339, older connectors), else its last sighting, else now. Never in
// the future.
func mitigatedAt(f *ctis.Finding, now time.Time) time.Time {
	t := now
	if f.SourceLifecycle != nil && f.SourceLifecycle.LastFixedAt != nil && !f.SourceLifecycle.LastFixedAt.IsZero() {
		t = *f.SourceLifecycle.LastFixedAt
	} else if v, ok := f.Properties["tenable_last_mitigated"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil {
			t = parsed
		}
	} else if f.LastSeenAt != nil {
		t = *f.LastSeenAt
	}
	if t.After(now) {
		t = now
	}
	return t.UTC()
}

// applySourceMitigations resolves (or counts, in dry_run) the open findings
// the report's source said are mitigated. Under enforce the organization's
// closing mode sorts them first: only the findings it lets close are
// resolved, the ones it sends to a person are proposed in Ready to close.
func (p *FindingProcessor) applySourceMitigations(ctx context.Context, tenantID shared.ID, report *ctis.Report,
	items []vulnerability.SourceMitigation, scope *alterScope, output *Output) {
	if len(items) == 0 {
		return
	}
	output.FindingsSourceMitigated += len(items)
	mode := p.sourceResolve()
	if mode == SourceResolveOff || scope == nil || !scope.commandBound {
		return
	}
	tool := strings.ToLower(strings.TrimSpace(report.Tool.Name))
	if items = sourceResolvable(scope, tool, items); len(items) == 0 {
		return
	}
	if items = p.withoutRotationRows(ctx, tenantID, scope, items, output); len(items) == 0 {
		return
	}
	repo, ok := p.repo.(sourceResolver)
	if !ok {
		return
	}
	ids, err := repo.ResolveSourceMitigated(ctx, tenantID, tool, items, true, nil)
	if err != nil {
		p.logger.Warn("source-asserted resolve failed", "tenant_id", tenantID.String(), "tool", logValue(tool), "error", err)
		addError(output, "source-asserted resolve failed")
		return
	}
	// A network scanner's "mitigated" closes only what a host check of the
	// same machine proves (va_evidence.go).
	ids = p.gateMitigated(ctx, tenantID, tool, ids, scope)
	if ids, ok = WithoutWhatOtherToolsSee(ctx, p.repo, p.logger, tenantID, tool, ids, mode == SourceResolveEnforce); !ok {
		addError(output, "source-asserted resolve failed")
		return
	}
	output.SourceResolveMode = mode
	if mode != SourceResolveEnforce {
		output.SourceResolveIDs = append(output.SourceResolveIDs, ids...)
		output.FindingsSourceWouldResolve += len(ids)
		if len(ids) > 0 {
			p.logger.Info("source-asserted resolve", "tenant_id", tenantID.String(), "tool", logValue(tool),
				"mode", string(mode), "findings", len(ids), "mitigated_rows", len(items))
		}
		return
	}
	if len(ids) == 0 {
		return
	}
	d := closuremode.Decider{Settings: p.closureSettings, Repo: p.repo, Log: p.logger}
	closeIDs, propose, _ := d.Split(ctx, tenantID, ids, vulnerability.ClosureMethodSourceReported)
	if len(propose) > 0 {
		at := time.Now().UTC()
		evidence := map[string]any{"source": "connector", evidenceTool: tool, "state": sourceMitigatedState,
			"observed_at": at.Format(time.RFC3339)}
		recs := make([]vulnerability.ClosureProposalRecord, len(propose))
		for i, id := range propose {
			recs[i] = vulnerability.ClosureProposalRecord{FindingID: id, Method: vulnerability.ClosureMethodSourceReported,
				Evidence: evidence, EvidenceAt: at}
		}
		d.Record(ctx, tenantID, recs)
		output.FindingsSourceProposed += len(propose)
	}
	var closed []shared.ID
	if len(closeIDs) > 0 {
		cctx, audited := p.closingContext(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
			return sourceResolveEvent(audit.ActionIngestSourceResolved, closingResourceOf(ctx), tool, mode, ids, len(items), len(propose))
		})
		closed, err = repo.ResolveSourceMitigated(cctx, tenantID, tool, items, false, closeIDs)
		if err != nil {
			p.logger.Warn("source-asserted resolve failed", "tenant_id", tenantID.String(), "tool", logValue(tool), "error", err)
			addError(output, "source-asserted resolve failed")
			return
		}
		output.sourceResolveAudited = audited && len(closed) > 0
	}
	MarkToolStopped(ctx, p.repo, p.logger, tenantID, tool, closed)
	output.SourceResolveIDs = append(output.SourceResolveIDs, closed...)
	output.FindingsSourceResolved += len(closed)
	p.logger.Info("source-asserted resolve", "tenant_id", tenantID.String(), "tool", logValue(tool),
		"mode", string(mode), "resolved", len(closed), "proposed", len(propose), "mitigated_rows", len(items))
}

// auditSourceResolve records, once per report, the findings source-asserted
// resolve closed (enforce) or would have closed (dry_run), with the count the
// organization's closing mode proposed to a person instead.
func (s *Service) auditSourceResolve(ctx context.Context, tenantID shared.ID, binding Binding, tool string, out *Output) {
	if (len(out.SourceResolveIDs) == 0 && out.FindingsSourceProposed == 0) || out.sourceResolveAudited || (s.auditSvc == nil && s.auditRepo == nil) {
		return
	}
	action := audit.ActionIngestSourceResolved
	if out.SourceResolveMode != SourceResolveEnforce {
		action = audit.ActionIngestSourceResolveDryRun
	}
	event := sourceResolveEvent(action, closingResource(binding, out.ReportID), tool, out.SourceResolveMode,
		out.SourceResolveIDs, out.FindingsSourceMitigated, out.FindingsSourceProposed)
	if err := s.writeIngestAuditLog(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, event); err != nil {
		s.logger.Warn("failed to write source-asserted resolve audit log", "error", err)
	}
}

// sourceResolveEvent is the entry of source-asserted resolve about ids.
func sourceResolveEvent(action audit.Action, resource, tool string, mode SourceResolveMode, ids []shared.ID, mitigated, proposed int) auditapp.AuditEvent {
	event := auditapp.NewSuccessEvent(action, audit.ResourceTypeIngest, resource)
	event.ResourceName = logValue(tool)
	event.Message = "source-asserted resolve: the source reported these findings mitigated"
	event.Metadata = map[string]any{
		auditMode: string(mode), vaKeyToolName: logValue(tool), vaKeyCount: len(ids),
		"mitigated_rows": mitigated, "proposed": proposed,
		auditFindingIDs: auditedIDs(ids), auditFindingIDsTruncated: len(ids) > maxAuditedFindingIDs,
	}
	return event
}

// sourceResolvable keeps the mitigations a bound report may close on its
// source's say-so. Only a connector command of the same tool may: a sync
// covers the connector's whole inventory, a connector scan only the assets
// this report may change (its targets and what it created). Any other
// command (a scan, a validate command that names no tool) resolves nothing,
// so a report cannot choose a source tool to close another tool's findings.
func sourceResolvable(scope *alterScope, tool string, items []vulnerability.SourceMitigation) []vulnerability.SourceMitigation {
	if scope.commandTool == "" || !tooldom.SameTool(scope.commandTool, tool) {
		return nil
	}
	switch scope.commandType {
	case command.CommandTypeConnectorSync:
		return items
	case command.CommandTypeConnectorScan:
		kept := items[:0:0]
		for _, it := range items {
			if scope.allowedAsset(it.AssetID) {
				kept = append(kept, it)
			}
		}
		return kept
	default:
		return nil
	}
}
