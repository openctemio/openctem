package ingest

// Source interoperability data at ingest (CTIS 1.4, ctis spec section 4.10).
//
// A report may carry, next to the normalized finding, what its source knew:
// the native identity (plugin ID, QID, rule, native severity and status,
// detection type, credentialed flag), every score with its source, typed
// vulnerability ids, the source lifecycle, solution metadata, a VEX statement
// and unmapped source fields. Ingest:
//
//   - fills the normalized members a report left empty from the typed ones
//     (fillFromInterop), so the server identity recipes (RFC-043) key a
//     finding on its CVE or the source's check id even when the producer only
//     sent them in the new members; a report that sets cve_id or rule_id keeps
//     exactly the key it had, so no stored fingerprint changes;
//   - stores the interop data per sighting (findings columns of migration
//     001117), for the finding detail view only;
//   - acts on a VEX not_affected statement under INGEST_VEX (off, dry_run by
//     default, enforce), with the same guards as source-asserted resolve: the
//     report is bound to a command assigned to the submitting sensor, the
//     finding is open and not from a human source; it becomes false_positive
//     with the justification as its resolution, and the run is audited.
//
// Threat model: the producer is untrusted (RFC-040). Every value is bounded
// (ctis Validate refused over-limit reports; vulnerability.SanitizeInteropData
// bounds again before storage). The location key is derived here, never
// taken from the report. A hostile sensor could try to close findings with a
// forged VEX statement: that needs enforce mode (an operator opt-in), a
// command assigned to that sensor, and leaves an audit record listing every
// finding it closed. Every write is scoped by tenant.

import (
	"context"
	"strings"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// fillFromInterop completes rule_id of f, only where the producer left it
// empty: from native.vuln_id, else from the preferred non-CVE vulnerability
// id (GHSA, OSV, vendor) when the finding names no CVE. A finding that names
// a CVE is keyed on it (vulnerability.ids), and one that names a rule keeps
// it, so its identity key does not change.
func fillFromInterop(f *ctis.Finding) {
	if f == nil || strings.TrimSpace(f.RuleID) != "" {
		return
	}
	if f.Native != nil && strings.TrimSpace(f.Native.VulnID) != "" {
		f.RuleID = strings.TrimSpace(f.Native.VulnID)
		return
	}
	if v := f.Vulnerability; v != nil && len(findingCVEs(v)) == 0 {
		if p, ok := ctis.PreferredVulnerabilityID(v); ok {
			f.RuleID = p.ID
		}
	}
}

// interopUpdate is a sighting's interop data.
func interopUpdate(fingerprint string, f *ctis.Finding) vulnerability.InteropUpdate {
	u := vulnerability.InteropUpdate{Fingerprint: fingerprint}
	d := &u.Data
	if n := f.Native; n != nil {
		d.Native = &vulnerability.InteropNative{
			Scheme: string(n.Scheme), VulnID: n.VulnID, InstanceID: n.InstanceID, Family: n.Family,
			Severity: n.Severity, Status: n.Status, DetectionType: string(n.DetectionType),
			Credentialed: n.IsCredentialed, RawRef: n.RawRef,
		}
	}
	for _, s := range f.Scores {
		d.Scores = append(d.Scores, vulnerability.InteropScore{
			System: string(s.System), Version: s.Version, Vector: s.Vector, Value: s.Value,
			Label: s.Label, Source: s.Source, AsOf: s.AsOf,
		})
	}
	for _, id := range ctis.VulnerabilityIDs(f.Vulnerability) {
		d.VulnerabilityIDs = append(d.VulnerabilityIDs, vulnerability.InteropVulnID{Type: string(id.Type), ID: id.ID, Source: id.Source})
	}
	if l := f.SourceLifecycle; l != nil {
		d.Lifecycle = &vulnerability.InteropLifecycle{
			FirstFound: l.FirstFoundAt, LastFound: l.LastFoundAt, LastFixed: l.LastFixedAt,
			TimesFound: l.TimesFound, State: string(l.State),
		}
	}
	if r := f.Remediation; r != nil && (r.SolutionType != "" || r.PatchPublishedAt != nil || len(r.Advisories) > 0) {
		s := &vulnerability.InteropSolution{Type: string(r.SolutionType), PatchPublishedAt: r.PatchPublishedAt}
		for _, a := range r.Advisories {
			s.Advisories = append(s.Advisories, vulnerability.InteropAdvisory{ID: a.ID, URL: a.URL, Source: a.Source})
		}
		d.Solution = s
	}
	if x := f.VEX; x != nil {
		d.VEX = &vulnerability.InteropVEX{
			Status: string(x.Status), Justification: string(x.Justification),
			NativeJustification: x.NativeJustification, Statement: x.Statement, Source: x.Source, AsOf: x.AsOf,
		}
	}
	if len(f.SourceExtra) > 0 {
		d.SourceExtra = make(map[string]string, len(f.SourceExtra))
		for k, v := range f.SourceExtra {
			d.SourceExtra[k] = v
		}
	}
	d.LocationKey = ctis.LocationKey(f)
	u.Data = vulnerability.SanitizeInteropData(u.Data)
	return u
}

// interopWriter stores interop data by fingerprint (postgres.FindingRepository).
// Optional: a repository without it keeps none.
type interopWriter interface {
	UpdateInteropBatch(ctx context.Context, tenantID shared.ID, updates []vulnerability.InteropUpdate) (int64, error)
}

// vexApplier closes findings a VEX not_affected statement covers
// (postgres.FindingRepository). Optional: without it VEX is stored only.
type vexApplier interface {
	ApplyVEXNotAffected(ctx context.Context, tenantID shared.ID, tool string, items []vulnerability.VEXNotAffected, refused []shared.ID, dryRun bool) ([]shared.ID, error)
}

// VEXRequestGuard names the findings nobody could approve a VEX statement's
// false-positive request for now (finding.VulnerabilityService), so none is
// made.
type VEXRequestGuard interface {
	RefusedVEXRequests(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]bool, error)
}

// SetVEXRequestGuard wires the guard; nil refuses nothing.
func (s *Service) SetVEXRequestGuard(g VEXRequestGuard) { s.findingProcessor.vexGuard = g }

// storeInterop writes each sighting's interop data. Best effort: a failure
// is logged and never fails the ingest.
func (p *FindingProcessor) storeInterop(ctx context.Context, tenantID shared.ID, updates []vulnerability.InteropUpdate) {
	w, ok := p.repo.(interopWriter)
	if !ok || len(updates) == 0 {
		return
	}
	if _, err := w.UpdateInteropBatch(ctx, tenantID, updates); err != nil {
		p.logger.Warn("failed to store finding interop data", "error", err, "count", len(updates))
	}
}

// VEXMode is how ingest acts on a VEX not_affected statement.
type VEXMode = SourceResolveMode

// ParseVEXMode reads INGEST_VEX. Anything that is not "off" or "enforce" is
// dry_run: an unknown value must never start closing findings.
func ParseVEXMode(v string) VEXMode { return ParseSourceResolveMode(v) }

// SetVEXMode sets how ingest acts on VEX not_affected statements.
func (s *Service) SetVEXMode(mode VEXMode) {
	s.findingProcessor.vexMode = mode
}

func (p *FindingProcessor) vex() VEXMode {
	if p.vexMode == "" {
		return SourceResolveDryRun
	}
	return p.vexMode
}

// vexSighting is one stored sighting of the report and its CTIS finding.
type vexSighting struct {
	fingerprint string
	assetID     shared.ID
	finding     *ctis.Finding
}

// vexNotAffectedItems are the sightings whose VEX statement says
// not_affected with a reason.
func vexNotAffectedItems(sightings []vexSighting) []vulnerability.VEXNotAffected {
	out := make([]vulnerability.VEXNotAffected, 0, len(sightings))
	for i := range sightings {
		fm := &sightings[i]
		x := fm.finding.VEX
		if x == nil || x.Status != ctis.VEXStatusNotAffected || (x.Justification == "" && strings.TrimSpace(x.Statement) == "") {
			continue
		}
		iv := vulnerability.SanitizeInteropData(vulnerability.InteropData{VEX: &vulnerability.InteropVEX{
			Status: string(x.Status), Justification: string(x.Justification), Statement: x.Statement, Source: x.Source,
		}}).VEX
		if iv == nil {
			continue
		}
		out = append(out, vulnerability.VEXNotAffected{
			Fingerprint:   fm.fingerprint,
			AssetID:       fm.assetID.String(),
			Resolution:    vulnerability.VEXResolutionText(iv),
			ClosureReason: vulnerability.ClosureReasonFromVEXJustification(iv.Justification),
		})
	}
	return out
}

// applyVEX closes (enforce) or counts (dry_run) the open findings the
// report's VEX statements say are not affected. A report may only speak for
// what its command scanned (vexScoped): the command's own tool, and the assets
// the command covers; the repository then closes only findings that tool
// reported.
func (p *FindingProcessor) applyVEX(ctx context.Context, tenantID shared.ID, report *ctis.Report, items []vulnerability.VEXNotAffected, scope *alterScope, output *Output) {
	if len(items) == 0 {
		return
	}
	output.FindingsVEXNotAffected += len(items)
	mode := p.vex()
	if mode == SourceResolveOff || scope == nil || !scope.commandBound || report == nil || report.Tool == nil {
		return
	}
	tool := strings.ToLower(strings.TrimSpace(report.Tool.Name))
	if items = vexScoped(scope, tool, items); len(items) == 0 {
		return
	}
	repo, ok := p.repo.(vexApplier)
	if !ok {
		return
	}
	cctx, audited := ctx, false
	if mode == SourceResolveEnforce {
		cctx, audited = p.closingContext(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
			return vexEvent(audit.ActionIngestVEXApplied, closingResourceOf(ctx), tool, mode, ids, output.FindingsVEXNotAffected)
		})
	}
	ids, err := p.requestVEX(cctx, repo, tenantID, tool, items, mode != SourceResolveEnforce)
	if err != nil {
		p.logger.Warn("vex not_affected failed", "tenant_id", tenantID.String(), "error", err)
		addError(output, "vex not_affected failed")
		return
	}
	output.VEXIDs = append(output.VEXIDs, ids...)
	output.VEXMode = mode
	output.vexAudited = audited && len(ids) > 0
	if mode == SourceResolveEnforce {
		output.FindingsVEXRequested += len(ids)
	} else {
		output.FindingsVEXWouldClose += len(ids)
	}
	if len(ids) > 0 {
		p.logger.Info("vex not_affected", "tenant_id", tenantID.String(), "mode", string(mode),
			"findings", len(ids), "statements", len(items))
	}
}

// requestVEX asks for (or, dry, counts) the false positives of items, without
// the findings nobody could approve one for.
func (p *FindingProcessor) requestVEX(ctx context.Context, repo vexApplier, tenantID shared.ID, tool string,
	items []vulnerability.VEXNotAffected, dryRun bool) ([]shared.ID, error) {
	if p.vexGuard == nil {
		return repo.ApplyVEXNotAffected(ctx, tenantID, tool, items, nil, dryRun)
	}
	matched, err := repo.ApplyVEXNotAffected(ctx, tenantID, tool, items, nil, true)
	if err != nil || len(matched) == 0 {
		return nil, err
	}
	refusedSet, err := p.vexGuard.RefusedVEXRequests(ctx, tenantID, matched)
	if err != nil {
		return nil, err
	}
	refused := make([]shared.ID, 0, len(refusedSet))
	kept := make([]shared.ID, 0, len(matched))
	for _, id := range matched {
		if refusedSet[id] {
			refused = append(refused, id)
		} else {
			kept = append(kept, id)
		}
	}
	if dryRun || len(kept) == 0 {
		return kept, nil
	}
	return repo.ApplyVEXNotAffected(ctx, tenantID, tool, items, refused, false)
}

// vexScoped keeps the not_affected statements a command-bound report may act
// on: the report's tool must be its command's tool, and each statement's asset
// one the command covers. A connector sync has no target list: its statements
// count only for assets this same report carries (persisted by this ingest),
// and the repository then matches only findings the connector's own tool last
// reported. A VEX statement in a report is untrusted input; it may never act
// on an asset the command did not scan or a finding another tool reported.
func vexScoped(scope *alterScope, tool string, items []vulnerability.VEXNotAffected) []vulnerability.VEXNotAffected {
	if scope.commandTool == "" || !tooldom.SameTool(scope.commandTool, tool) {
		return nil
	}
	kept := items[:0:0]
	for _, it := range items {
		id, err := shared.IDFromString(it.AssetID)
		if err != nil {
			continue
		}
		if scope.commandType == command.CommandTypeConnectorSync {
			if _, inReport := scope.seen[id]; inReport && !scope.actorDenies(id) {
				kept = append(kept, it)
			}
			continue
		}
		if scope.allowedAsset(id) {
			kept = append(kept, it)
		}
	}
	return kept
}

// auditVEX records, once per report, the findings a VEX statement closed
// (enforce) or would have closed (dry_run).
func (s *Service) auditVEX(ctx context.Context, tenantID shared.ID, binding Binding, tool string, out *Output) {
	if len(out.VEXIDs) == 0 || out.vexAudited || (s.auditSvc == nil && s.auditRepo == nil) {
		return
	}
	action := audit.ActionIngestVEXApplied
	if out.VEXMode != SourceResolveEnforce {
		action = audit.ActionIngestVEXDryRun
	}
	event := vexEvent(action, closingResource(binding, out.ReportID), tool, out.VEXMode, out.VEXIDs, out.FindingsVEXNotAffected)
	if err := s.writeIngestAuditLog(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, event); err != nil {
		s.logger.Warn("failed to write vex audit log", "error", err)
	}
}

// vexEvent is the entry of the VEX statements about ids.
func vexEvent(action audit.Action, resource, tool string, mode VEXMode, ids []shared.ID, statements int) auditapp.AuditEvent {
	event := auditapp.NewSuccessEvent(action, audit.ResourceTypeIngest, resource)
	event.ResourceName = logValue(tool)
	event.Message = "VEX not_affected: the report stated these findings are not affected"
	event.Metadata = map[string]any{
		auditMode: string(mode), vaKeyToolName: logValue(tool), vaKeyCount: len(ids), "statements": statements,
		auditFindingIDs: auditedIDs(ids), auditFindingIDsTruncated: len(ids) > maxAuditedFindingIDs,
	}
	return event
}

// maxHintLen and maxHintMACs bound stored identity hints (CTIS 1.4 limits).
const (
	maxHintLen  = 255
	maxHintMACs = 32
)

// identityHintProperties is the asset property form of identity hints, every
// value trimmed, stripped of control characters and bounded; nil when empty.
func identityHintProperties(h *ctis.IdentityHints) map[string]any {
	if h == nil {
		return nil
	}
	out := map[string]any{}
	for _, kv := range [][2]string{
		{"fqdn", h.FQDN}, {"netbios_name", h.NetBIOSName}, {"os_cpe", h.OSCPE},
		{"cloud_resource_id", h.CloudResourceID}, {"agent_id", h.ScannerAgentID},
	} {
		if c := hintText(kv[1]); c != "" {
			out[kv[0]] = c
		}
	}
	var macs []string
	for _, m := range h.MACAddresses {
		if len(macs) == maxHintMACs {
			break
		}
		if c := hintText(m); c != "" && len(c) <= 64 {
			macs = append(macs, c)
		}
	}
	if len(macs) > 0 {
		out["mac_addresses"] = macs
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hintText(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "")))
	if r := []rune(s); len(r) > maxHintLen {
		s = string(r[:maxHintLen])
	}
	return s
}
