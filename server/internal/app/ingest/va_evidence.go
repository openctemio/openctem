package ingest

// Closing network scanner findings by evidence
// (docs/architecture/tenable-sc-connector.md, "Closing by evidence").
//
// A Tenable.sc connector says two things that may close a finding: a row is
// mitigated (Tenable.sc moved it), or a rescan of the host did not report it.
// Neither is proof alone: a scan that could not log in, ran a policy without
// the check, used an old plugin feed, did not reach the port, or reached
// another machine at the same address reports nothing either. So:
//
//   - every sighting and mitigated row records the finding's machine and check
//     (va_finding_keys): the platform remembers them when Tenable.sc no longer
//     does (license rotation removes hosts);
//   - the connector reports a host check per machine it scanned (asset
//     property tenable_host_check): finished, alive, credentials, plugin feed,
//     policy, open ports and the checks it reported (va_host_checks);
//   - a finding closes only when vaevidence.Verify finds a check of the same
//     machine, newer than its last sighting, that proves the check ran
//     (va_finding_checks records every evaluation and why it stayed open).
//
// Without host checks (a connector release that does not send them) nothing
// closes: the findings stay open, marked not verified.

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// vaEvidenceTools are the tools whose findings close only by evidence.
// Repeated keys and values of this file.
const (
	vaProtoTCP      = "tcp"
	vaKeyObservedAt = "observed_at"
	vaKeyScanID     = "scan_id"
	vaKeyCount      = "count"
	vaKeyProposed   = "proposed"
	vaKeyToolName   = "tool_name"
)

var vaEvidenceTools = map[string]bool{"tenable_sc": true}

// IsVAEvidenceTool reports whether a tool's findings close only by evidence.
func IsVAEvidenceTool(tool string) bool {
	return vaEvidenceTools[strings.ToLower(strings.TrimSpace(tool))]
}

// VAEvidenceStore is implemented by postgres.VAEvidenceRepository.
type VAEvidenceStore interface {
	RecordFindingKeys(ctx context.Context, tenantID shared.ID, tool string, keys []vaevidence.Key) error
	RecordHostChecks(ctx context.Context, tenantID shared.ID, tool string, commandID *shared.ID, checks []vaevidence.HostCheck) error
	HostChecksOfCommand(ctx context.Context, tenantID, commandID shared.ID) ([]vaevidence.HostCheck, error)
	HostChecksFor(ctx context.Context, tenantID shared.ID, tool string, names, hostUUIDs []string, after time.Time) ([]vaevidence.HostCheck, error)
	OpenFindingsForHosts(ctx context.Context, tenantID shared.ID, tool string, names, hostUUIDs []string) ([]shared.ID, error)
	FindingFactsFor(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID) ([]vaevidence.StoredFinding, error)
	RecordFindingChecks(ctx context.Context, tenantID shared.ID, tool string, trig vaevidence.Trigger, commandID *shared.ID, results []vaevidence.Result) error
	PendingMitigated(ctx context.Context, tenantID, commandID shared.ID, tool string) ([]shared.ID, error)
	ResolveVerified(ctx context.Context, tenantID shared.ID, tool string, trig vaevidence.Trigger, ids []shared.ID) ([]shared.ID, error)
}

// SetVAEvidenceStore wires closing by evidence. Without it a Tenable.sc
// finding never closes by a mitigated row or a rescan.
func (s *Service) SetVAEvidenceStore(store VAEvidenceStore) {
	s.vaStore = store
	s.findingProcessor.vaStore = store
}

// Wire spelling of the connector's host check.
const (
	vaHostCheckProperty   = "tenable_host_check"
	vaRepositoryProperty  = sourceRepositoryProperty
	vaPluginTypeProperty  = "tenable_plugin_type"
	vaPluginModProperty   = "tenable_plugin_mod_date"
	vaHostRefPrefix       = "host:"
	vaSourceSystem        = "tenable_sc"
	vaMaxListEntries      = 5000
	vaMaxValueLen         = 128
	vaFeedVersionLayout   = "200601021504"
	vaMaxChecksPerReport  = 10000
	vaMaxKeysPerReport    = 50000
	vaMaxFindingsPerBatch = 20000
)

// vaReport indexes one report's machines: by document ref, the service refs
// a machine exposes, and the address a host name resolves to.
type vaReport struct {
	tool     string
	assets   map[string]*ctis.Asset
	svcHost  map[string]string
	nameAddr map[string]string
}

// newVAReport indexes a report of an evidence tool; nil for any other.
func newVAReport(report *ctis.Report) *vaReport {
	if report == nil || report.Tool == nil || !IsVAEvidenceTool(report.Tool.Name) {
		return nil
	}
	r := &vaReport{
		tool:     strings.ToLower(strings.TrimSpace(report.Tool.Name)),
		assets:   make(map[string]*ctis.Asset, len(report.Assets)),
		svcHost:  map[string]string{},
		nameAddr: map[string]string{},
	}
	for i := range report.Assets {
		a := &report.Assets[i]
		if a.ID != "" {
			r.assets[a.ID] = a
		}
	}
	for _, rel := range report.Relationships {
		switch rel.Type {
		case ctis.RelExposes:
			r.svcHost[rel.ToRef] = rel.FromRef
		case ctis.RelResolvesTo:
			if to := r.assets[rel.ToRef]; to != nil && to.Type == ctis.AssetTypeIPAddress {
				r.nameAddr[rel.FromRef] = to.Value
			}
		}
	}
	return r
}

// machineRef is the machine a finding's asset belongs to.
func (r *vaReport) machineRef(assetRef string) string {
	if h, ok := r.svcHost[assetRef]; ok {
		return h
	}
	return assetRef
}

// identity is what the report says about a machine.
func (r *vaReport) identity(ref string) vaevidence.Identity {
	var id vaevidence.Identity
	a := r.assets[ref]
	if a == nil {
		return id
	}
	switch a.Type {
	case ctis.AssetTypeIPAddress:
		id.IP = vaAddr(a.Value)
	case ctis.AssetTypeHost:
		id.FQDN = vaName(a.Value)
		id.IP = vaAddr(r.nameAddr[ref])
	}
	if h := a.IdentityHints; h != nil {
		if id.FQDN == "" {
			id.FQDN = vaName(h.FQDN)
		}
		id.NetBIOS = strings.ToLower(vaText(h.NetBIOSName))
	}
	for _, sr := range a.SourceRefs {
		if strings.EqualFold(sr.System, vaSourceSystem) && strings.HasPrefix(sr.ID, vaHostRefPrefix) {
			id.HostUUID = strings.ToLower(vaText(strings.TrimPrefix(sr.ID, vaHostRefPrefix)))
		}
	}
	if a.Identifiers != nil {
		for _, m := range a.Identifiers.MACAddresses {
			if v := strings.ToLower(vaText(m)); v != "" && len(id.MACs) < 32 {
				id.MACs = append(id.MACs, v)
			}
		}
	}
	id.Repository = repositoryValue(a.Properties[vaRepositoryProperty])
	return id
}

// key is what a finding's sighting (or mitigated row) says.
func (r *vaReport) key(fingerprint string, f *ctis.Finding) (vaevidence.Key, bool) {
	if fingerprint == "" || f == nil {
		return vaevidence.Key{}, false
	}
	k := vaevidence.Key{Fingerprint: fingerprint, Identity: r.identity(r.machineRef(f.AssetRef))}
	if repo := repositoryValue(f.Properties[vaRepositoryProperty]); repo != "" {
		k.Identity.Repository = repo
	}
	k.PluginID = vaText(f.RuleID)
	if f.Native != nil && k.PluginID == "" {
		k.PluginID = vaText(f.Native.VulnID)
	}
	if n := f.Network; n != nil && n.Port > 0 && n.Port <= 65535 {
		k.Port, k.Proto = n.Port, strings.ToLower(string(n.Transport))
		if k.Proto == "" {
			k.Proto = vaProtoTCP
		}
	}
	k.PluginType = strings.ToLower(vaText(vaString(f.Properties[vaPluginTypeProperty])))
	k.PluginFamily = vaText(f.Category)
	if f.Native != nil && k.PluginFamily == "" {
		k.PluginFamily = vaText(f.Native.Family)
	}
	k.PluginModDate = vaRFC3339(vaString(f.Properties[vaPluginModProperty]))
	if f.LastSeenAt != nil {
		k.SourceLastSeen = f.LastSeenAt.UTC()
	}
	return k, k.Identity.IP != "" || k.Identity.FQDN != "" || k.Identity.HostUUID != ""
}

// hostChecks are the host checks the report's machines carry.
func (r *vaReport) hostChecks() []vaevidence.HostCheck {
	var out []vaevidence.HostCheck
	for ref, a := range r.assets {
		raw, ok := a.Properties[vaHostCheckProperty].(map[string]any)
		if !ok {
			continue
		}
		c, ok := parseVAHostCheck(raw)
		if !ok {
			continue
		}
		c.Identity = r.identity(ref)
		if c.Identity.IP == "" && c.Identity.FQDN == "" && c.Identity.HostUUID == "" {
			continue
		}
		out = append(out, c)
		if len(out) >= vaMaxChecksPerReport {
			break
		}
	}
	return out
}

// parseVAHostCheck reads the connector's host check (untrusted: every value
// is checked and capped; an unreadable one is no check).
//
//	{"v":1, "scan_result_id":"4711", "checked_at":"<RFC 3339>", "completed":true, "alive":true,
//	 "credentialed":"yes|no|failed|unknown", "feed_version":"202612200000",
//	 "policy_id":"12", "policy_families":["..."], "policy_plugins":["12345"], "policy_complete":true,
//	 "open_ports":["445/tcp"], "found":["12345:445/tcp"], "found_complete":true}
func parseVAHostCheck(m map[string]any) (vaevidence.HostCheck, bool) {
	var c vaevidence.HostCheck
	if v, ok := m["v"].(float64); !ok || v != 1 {
		return c, false
	}
	c.CheckedAt = vaRFC3339(vaString(m["checked_at"]))
	if c.CheckedAt.IsZero() || c.CheckedAt.After(time.Now().Add(time.Hour)) {
		return c, false
	}
	c.ScanRef = vaText(vaString(m["scan_result_id"]))
	c.Completed, _ = m["completed"].(bool)
	c.Alive, _ = m["alive"].(bool)
	switch v := strings.ToLower(vaString(m["credentialed"])); v {
	case vaevidence.CredentialYes, vaevidence.CredentialNo, vaevidence.CredentialFailed:
		c.Credential = v
	default:
		c.Credential = vaevidence.CredentialUnknown
	}
	if t, err := time.Parse(vaFeedVersionLayout, vaString(m["feed_version"])); err == nil {
		c.FeedVersion = t.UTC()
	}
	c.PolicyRef = vaText(vaString(m["policy_id"]))
	c.PolicyFamilies = vaList(m["policy_families"], false)
	c.PolicyPlugins = vaList(m["policy_plugins"], false)
	c.PolicyComplete, _ = m["policy_complete"].(bool)
	c.OpenPorts = vaList(m["open_ports"], true)
	c.Found = vaList(m["found"], true)
	c.FoundComplete, _ = m["found_complete"].(bool)
	if raw, ok := m["found"].([]any); ok && len(raw) > vaMaxListEntries {
		c.FoundComplete = false // capped: what was cut off is unknown
	}
	return c, true
}

func vaString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t >= 0 && t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
	}
	return ""
}

// vaText keeps a short printable identifier.
func vaText(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || len(s) > vaMaxValueLen {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func vaAddr(s string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.Unmap().String()
	}
	return ""
}

func vaName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(vaText(s), "."))
	if vaAddr(s) != "" {
		return ""
	}
	return s
}

func vaRFC3339(s string) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// vaList reads a list of short values (lowercased when fold), capped.
func vaList(v any, fold bool) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, min(len(raw), vaMaxListEntries))
	for _, x := range raw {
		if len(out) >= vaMaxListEntries {
			break
		}
		s := vaText(vaString(x))
		if s == "" {
			continue
		}
		if fold {
			s = strings.ToLower(s)
		}
		out = append(out, s)
	}
	return out
}

// recordVAKeys stores the machine and check of a report's findings, before
// anything in the report may close a finding. Only a report bound to a
// connector command of the same tool counts.
func (p *FindingProcessor) recordVAKeys(ctx context.Context, tenantID shared.ID, r *vaReport, keys []vaevidence.Key, scope *alterScope) {
	if p.vaStore == nil || r == nil || !vaBound(scope, r.tool) {
		return
	}
	if len(keys) > vaMaxKeysPerReport {
		keys = keys[:vaMaxKeysPerReport]
	}
	if err := p.vaStore.RecordFindingKeys(ctx, tenantID, r.tool, keys); err != nil {
		p.logger.Warn("finding keys not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

// recordVAHostChecks stores the host checks of a report's machines, before
// its findings are processed. A report may list machines and no finding: a
// host whose every finding is fixed reports nothing else, and its check is
// what proves the fix.
func (p *FindingProcessor) recordVAHostChecks(ctx context.Context, tenantID shared.ID, report *ctis.Report, scope *alterScope) {
	if p.vaStore == nil {
		return
	}
	r := newVAReport(report)
	if r == nil || !vaBound(scope, r.tool) {
		return
	}
	checks := r.hostChecks()
	if len(checks) == 0 {
		return
	}
	if err := p.vaStore.RecordHostChecks(ctx, tenantID, r.tool, scope.commandID, checks); err != nil {
		p.logger.Warn("host checks not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

// vaBound: the report is bound to a connector command of its own tool.
func vaBound(scope *alterScope, tool string) bool {
	if scope == nil || !scope.commandBound || scope.commandID == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(scope.commandTool), tool) {
		return false
	}
	return scope.commandType == command.CommandTypeConnectorSync || scope.commandType == command.CommandTypeConnectorScan
}

// vaEvaluation is the outcome of evaluating findings.
type vaEvaluation struct {
	fixed   []shared.ID
	results []vaevidence.Result
}

// evaluateVA evaluates the open findings ids of tool against the host
// checks of their machines and records every result. rot names the
// connector's rotation repositories (an address may cross into them).
func evaluateVA(ctx context.Context, store VAEvidenceStore, tenantID shared.ID, tool string, commandID *shared.ID,
	ids []shared.ID, trig vaevidence.Trigger, rot map[string]bool) (vaEvaluation, error) {
	var ev vaEvaluation
	if store == nil || len(ids) == 0 {
		return ev, nil
	}
	if len(ids) > vaMaxFindingsPerBatch {
		ids = ids[:vaMaxFindingsPerBatch]
	}
	stored, err := store.FindingFactsFor(ctx, tenantID, tool, ids)
	if err != nil {
		return ev, err
	}
	findings := make([]vaevidence.Finding, 0, len(stored))
	var names, uuids []string
	seenName, seenUUID := map[string]bool{}, map[string]bool{}
	var oldest time.Time
	for _, s := range stored {
		f := s.Finding()
		findings = append(findings, f)
		for _, n := range []string{f.Identity.IP, f.Identity.FQDN} {
			if n != "" && !seenName[n] {
				seenName[n] = true
				names = append(names, n)
			}
		}
		if u := f.Identity.HostUUID; u != "" && !seenUUID[u] {
			seenUUID[u] = true
			uuids = append(uuids, u)
		}
		if oldest.IsZero() || f.LastSeen.Before(oldest) {
			oldest = f.LastSeen
		}
	}
	checks, err := store.HostChecksFor(ctx, tenantID, tool, names, uuids, oldest)
	if err != nil {
		return ev, err
	}
	opt := vaevidence.Options{RotationRepositories: rot}
	for _, f := range findings {
		res := vaevidence.Verify(f, vaChecksOf(f, checks), trig, opt)
		ev.results = append(ev.results, res)
		if res.Result == vaevidence.ResultFixed {
			if id, err := shared.IDFromString(f.ID); err == nil {
				ev.fixed = append(ev.fixed, id)
			}
		}
	}
	if err := store.RecordFindingChecks(ctx, tenantID, tool, trig, commandID, ev.results); err != nil {
		return ev, err
	}
	return ev, nil
}

// vaChecksOf narrows the checks to the ones that may concern f's machine
// (Verify decides identity).
func vaChecksOf(f vaevidence.Finding, checks []vaevidence.HostCheck) []vaevidence.HostCheck {
	out := make([]vaevidence.HostCheck, 0, 4)
	for _, c := range checks {
		id := f.Identity
		if (id.HostUUID != "" && strings.EqualFold(id.HostUUID, c.Identity.HostUUID)) ||
			(id.IP != "" && id.IP == c.Identity.IP) ||
			(id.FQDN != "" && strings.EqualFold(id.FQDN, c.Identity.FQDN)) {
			out = append(out, c)
		}
	}
	return out
}

// rotationOf returns the connector's rotation repositories for a command
// (nil when it does not rotate or is unknown).
func rotationOf(ctx context.Context, r RotationRepositoryReader, tenantID shared.ID, commandID *shared.ID) map[string]bool {
	if r == nil || commandID == nil {
		return nil
	}
	_, repos, err := r.RotationRepositories(ctx, tenantID, *commandID)
	if err != nil {
		return nil
	}
	return repos
}

// gateMitigated keeps, of the findings a source said are mitigated, the ones
// a host check proves; the others stay open, recorded not verified (the
// sync re-evaluates them once its host checks are in, ReevaluateMitigated).
func (p *FindingProcessor) gateMitigated(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID, scope *alterScope) []shared.ID {
	if p.vaStore == nil || !IsVAEvidenceTool(tool) || len(ids) == 0 {
		return ids
	}
	var cmd *shared.ID
	if scope != nil {
		cmd = scope.commandID
	}
	ev, err := evaluateVA(ctx, p.vaStore, tenantID, tool, cmd, ids, vaevidence.TriggerMitigated, rotationOf(ctx, p.rotationRepos, tenantID, cmd))
	if err != nil {
		p.logger.Warn("mitigated rows not verified: nothing closes", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return nil
	}
	return ev.fixed
}

// ReevaluateMitigated evaluates again, once a connector sync settled, the
// findings its mitigated rows named that no host check proved when their
// report arrived (the host checks may come in a later report of the sync),
// and closes the ones now proven, through the organization's closing mode.
// Returns how many it closed.
func (s *Service) ReevaluateMitigated(ctx context.Context, tenantID, commandID shared.ID, tool string) int {
	if s.vaStore == nil || !IsVAEvidenceTool(tool) || s.findingProcessor.sourceResolve() != SourceResolveEnforce {
		return 0
	}
	ids, err := s.vaStore.PendingMitigated(ctx, tenantID, commandID, tool)
	if err != nil || len(ids) == 0 {
		if err != nil {
			s.logger.Warn("mitigated findings not re-evaluated", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
		return 0
	}
	cmd := commandID
	ev, err := evaluateVA(ctx, s.vaStore, tenantID, tool, &cmd, ids, vaevidence.TriggerMitigated,
		rotationOf(ctx, s.findingProcessor.rotationRepos, tenantID, &cmd))
	if err != nil || len(ev.fixed) == 0 {
		if err != nil {
			s.logger.Warn("mitigated findings not re-evaluated", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
		return 0
	}
	fixed, ok := WithoutWhatOtherToolsSee(ctx, s.findingRepo, s.logger, tenantID, tool, ev.fixed, true)
	if !ok || len(fixed) == 0 {
		return 0
	}
	closeIDs, propose, _ := s.splitByClosureDecision(ctx, tenantID, fixed, vulnerability.ClosureMethodSourceReported)
	s.proposeVA(ctx, tenantID, commandID, tool, propose, vulnerability.ClosureMethodSourceReported)
	cctx, audited := s.withClosingEntry(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
		return vaClosedEvent(commandID, tool, vaevidence.TriggerMitigated, ids, len(propose))
	})
	closed, err := s.vaStore.ResolveVerified(cctx, tenantID, tool, vaevidence.TriggerMitigated, closeIDs)
	if err != nil {
		s.logger.Warn("mitigated findings not closed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return 0
	}
	MarkToolStopped(ctx, s.findingRepo, s.logger, tenantID, tool, closed)
	if !audited || len(closed) == 0 {
		s.auditVAClosed(ctx, tenantID, commandID, tool, vaevidence.TriggerMitigated, closed, len(propose))
	}
	return len(closed)
}

// proposeVA records Ready to close proposals for findings the closing mode
// sends to a person.
func (s *Service) proposeVA(ctx context.Context, tenantID, commandID shared.ID, tool string, ids []shared.ID, method vulnerability.ClosureMethod) {
	if len(ids) == 0 {
		return
	}
	at := time.Now().UTC()
	evidence := map[string]any{"source": "connector", evidenceTool: tool, keyCommandID: commandID.String(),
		"verified_by": "host_check", vaKeyObservedAt: at.Format(time.RFC3339)}
	recs := make([]vulnerability.ClosureProposalRecord, len(ids))
	for i, id := range ids {
		recs[i] = vulnerability.ClosureProposalRecord{FindingID: id, Method: method, Evidence: evidence, EvidenceAt: at}
	}
	s.closureDecider().Record(ctx, tenantID, recs)
}

// isVAEvidenceRun reports whether a command's run is a connector scan of an
// evidence tool (its absence closes only by evidence).
func isVAEvidenceRun(c *ingestreport.CommandCoverage) (string, bool) {
	if c == nil || c.CommandType != string(command.CommandTypeConnectorScan) {
		return "", false
	}
	for _, r := range c.Reports {
		if IsVAEvidenceTool(r.ToolName) {
			return strings.ToLower(strings.TrimSpace(r.ToolName)), true
		}
	}
	return "", false
}

// Reasons of an evidence run (metric label values).
const (
	vaReasonNoStore    = "evidence_unavailable"
	vaReasonNoChecks   = "no_host_checks"
	vaReasonEvaluated  = "evaluated"
	vaReasonEvalFailed = "evaluation_failed"
)

// evaluateVARescan is how a connector scan of an evidence tool closes
// findings: per machine it scanned, by evidence. A scan that left hosts
// unfinished still proves the ones it finished; nothing outside its host
// checks is touched.
func (s *Service) evaluateVARescan(ctx context.Context, tenantID, commandID shared.ID, cov *ingestreport.CommandCoverage, tool string) CoverageOutcome {
	mode := s.coverageAutoResolveMode()
	out := CoverageOutcome{Mode: mode}
	switch {
	case mode == CoverageAutoResolveOff:
		out.Reason = coverageDisabled
		return out
	case s.vaStore == nil:
		out.Reason = vaReasonNoStore
		return out
	}
	for _, r := range cov.Reports {
		switch r.State {
		case protov2.StateCompleted, protov2.StateFailed, protov2.StateExpired:
		default:
			out.Reason = coverageReportsPending
			return out
		}
	}
	checks, err := s.vaStore.HostChecksOfCommand(ctx, tenantID, commandID)
	if err != nil {
		out.Reason = vaReasonEvalFailed
		s.logger.Warn("rescan evidence: host checks unavailable", "command_id", commandID.String(), "error", logger.SanitizeError(err))
		return out
	}
	if len(checks) == 0 {
		out.Reason = vaReasonNoChecks
		return out
	}
	names, uuids := vaCheckedNames(checks)
	candidates, err := s.vaStore.OpenFindingsForHosts(ctx, tenantID, tool, names, uuids)
	if err != nil {
		out.Reason = vaReasonEvalFailed
		s.logger.Warn("rescan evidence: candidates unavailable", "command_id", commandID.String(), "error", logger.SanitizeError(err))
		return out
	}
	cmd := commandID
	ev, err := evaluateVA(ctx, s.vaStore, tenantID, tool, &cmd, candidates, vaevidence.TriggerRescan,
		rotationOf(ctx, s.findingProcessor.rotationRepos, tenantID, &cmd))
	if err != nil {
		out.Reason = vaReasonEvalFailed
		s.logger.Warn("rescan evidence: evaluation failed", "command_id", commandID.String(), "error", logger.SanitizeError(err))
		return out
	}
	out.Reason = vaReasonEvaluated
	out.WouldResolve = ev.fixed
	if len(ev.fixed) == 0 {
		return out
	}
	q := ingestreport.CoverageQuery{ToolName: tool, CommandID: commandID}
	out.Held = s.coverageGuard.Holds(len(ev.fixed), len(candidates))
	var ok bool
	if ev.fixed, ok = WithoutWhatOtherToolsSee(ctx, s.findingRepo, s.logger, tenantID, tool, ev.fixed,
		mode == CoverageAutoResolveEnforce && !out.Held); !ok {
		out.Reason, out.WouldResolve = vaReasonEvalFailed, nil
		return out
	}
	if out.WouldResolve = ev.fixed; len(ev.fixed) == 0 {
		// Another tool still sees each of them.
		out.Held = false
		return out
	}
	ctx = vulnerability.WithTransitionEvidence(ctx, map[string]any{evidenceScanner: tool, vaKeyScanID: commandID.String(), "verified_by": "host_check"})
	switch {
	case out.Held:
		if mode == CoverageAutoResolveEnforce {
			closeIDs, proposed, _ := s.splitByClosureDecision(ctx, tenantID, ev.fixed, vulnerability.ClosureMethodCoveredScan)
			out.Proposed = s.proposeClosures(ctx, tenantID, commandID, cov, q, append(closeIDs, proposed...), true, vulnerability.ClosureMethodCoveredScan)
		}
	case mode == CoverageAutoResolveDryRun:
		s.logger.Info("rescan evidence (dry run): would close findings", "command_id", commandID.String(), "count", len(ev.fixed))
	default:
		closeIDs, proposed, _ := s.splitByClosureDecision(ctx, tenantID, ev.fixed, vulnerability.ClosureMethodCoveredScan)
		out.Proposed = s.proposeClosures(ctx, tenantID, commandID, cov, q, proposed, false, vulnerability.ClosureMethodCoveredScan)
		cctx, queued := s.withClosingEntry(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
			return vaClosedEvent(commandID, tool, vaevidence.TriggerRescan, ids, len(out.Proposed))
		})
		closed, err := s.vaStore.ResolveVerified(cctx, tenantID, tool, vaevidence.TriggerRescan, closeIDs)
		if err != nil {
			s.logger.Warn("rescan evidence: closing failed", "command_id", commandID.String(), "error", logger.SanitizeError(err))
			return out
		}
		out.Resolved = closed
		MarkToolStopped(ctx, s.findingRepo, s.logger, tenantID, tool, closed)
		if queued && len(closed) > 0 {
			return out // the entry is queued with the closing
		}
	}
	s.auditVAClosed(ctx, tenantID, commandID, tool, vaevidence.TriggerRescan, out.Resolved, len(out.Proposed))
	return out
}

// auditVAClosed records, once per evaluation, the findings closed by
// evidence and how many the closing mode proposed to a person.
func (s *Service) auditVAClosed(ctx context.Context, tenantID, commandID shared.ID, tool string, trig vaevidence.Trigger, closed []shared.ID, proposed int) {
	if len(closed) == 0 && proposed == 0 {
		return
	}
	if s.auditSvc == nil && s.auditRepo == nil {
		return
	}
	event := vaClosedEvent(commandID, tool, trig, closed, proposed)
	if err := s.writeIngestAuditLog(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, event); err != nil {
		s.logger.Warn("failed to write evidence close audit log", "error", err)
	}
}

// vaClosedEvent is the entry of the findings closed by evidence.
func vaClosedEvent(commandID shared.ID, tool string, trig vaevidence.Trigger, closed []shared.ID, proposed int) auditapp.AuditEvent {
	event := auditapp.NewSuccessEvent(audit.ActionIngestSourceResolved, audit.ResourceTypeIngest, commandID.String())
	event.ResourceName = logValue(tool)
	event.Message = "findings closed by evidence: a host check proved the check ran and did not find them"
	event.Metadata = map[string]any{
		"trigger": trig.Name(), vaKeyToolName: logValue(tool), vaKeyCount: len(closed), vaKeyProposed: proposed,
		auditFindingIDs: auditedIDs(closed), auditFindingIDsTruncated: len(closed) > maxAuditedFindingIDs,
	}
	return event
}

// vaCheckedNames lists the inventory names the checks cover: each machine's
// address and FQDN, and its service assets (host:port/proto) on the ports
// the check saw open or found something on, plus the host UUIDs. Exact
// names keep the lookup on the assets' (tenant_id, name) index. A finding
// stored before its machine was remembered, on a port the check neither saw
// open nor reported, is not a candidate: it could not be verified anyway
// (the port must be open) and stays open.
func vaCheckedNames(checks []vaevidence.HostCheck) (names, uuids []string) {
	seen := map[string]bool{}
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for i := range checks {
		c := &checks[i]
		var ports []string
		ports = append(ports, c.OpenPorts...)
		for _, f := range c.Found {
			if _, port, ok := strings.Cut(f, ":"); ok && !strings.HasPrefix(port, "0/") {
				ports = append(ports, port)
			}
		}
		for _, host := range []string{c.Identity.IP, c.Identity.FQDN} {
			if host == "" {
				continue
			}
			add(host)
			prefix := host
			if strings.Contains(host, ":") { // an IPv6 address
				prefix = "[" + host + "]"
			}
			for _, p := range ports {
				add(prefix + ":" + p)
			}
		}
		if c.Identity.HostUUID != "" && !seen["uuid:"+c.Identity.HostUUID] {
			seen["uuid:"+c.Identity.HostUUID] = true
			uuids = append(uuids, c.Identity.HostUUID)
		}
	}
	return names, uuids
}
