// Package retest runs continuous retests (RFC-039,
// docs/rfcs/RFC-039-continuous-retest.md): it re-checks a finding against the
// finding's own target and settles the finding — fixed, still present
// (regression reopen) or unknown. It serves "Retest now", proof of fix and the
// auto-retest scheduler.
//
// Two methods:
//   - tool: when a sensor of the tenant reports "retest:<tool>" for the
//     finding's tool, one `retest` command asks that tool's retest handler for
//     a verdict on the finding (still present, fixed, unverifiable);
//   - validate: for nuclei findings otherwise, two ordinary `validate`
//     commands (the RFC-011 transport) re-run the template and probe the
//     target's reachability; their evidence is recorded advisory-only.
//
// Both ride the same queue, poll, lease, capability routing, expiry and
// active-probe gate; this service, not a validation verdict rule, decides what
// the result means for the finding.
package retest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/closuremode"
	evidenceapp "github.com/openctemio/openctem/server/internal/app/evidence"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/evidence"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Limits (RFC-039 §8.1). Server-side; a client cannot raise them.
const (
	// Cooldown is the minimum time between two retest requests of one finding.
	Cooldown = 10 * time.Minute
	// MaxPendingPerAsset bounds retests in flight against one asset.
	MaxPendingPerAsset = 3
	// MaxPendingManual / MaxPendingAuto bound a tenant's retests in flight.
	MaxPendingManual = 20
	MaxPendingAuto   = 50
	// Deadline is how long a retest may wait for its sensor results before it
	// is settled as unknown.
	Deadline = 30 * time.Minute
	// ResolvedLookback: an auto retest re-checks a resolved finding only when
	// it was resolved within this window.
	ResolvedLookback = 90 * 24 * time.Hour
	// checkTimeoutSeconds bounds one check on the sensor.
	checkTimeoutSeconds = 120
	// VersionDeadline is how long a version re-check may wait for its
	// fingerprint scan and the inventory update it brings.
	VersionDeadline = 2 * time.Hour
	// ingestGrace is how long after its fingerprint run ended a version
	// re-check that saw nothing waits for the run's report to be ingested.
	ingestGrace = 5 * time.Minute
)

// Store is the persistence the service needs (*postgres.FindingRetestRepository).
type Store interface {
	Create(ctx context.Context, rt *retestdom.Retest) error
	SetCommands(ctx context.Context, tenantID, id shared.ID, check, reach *shared.ID) error
	GetByID(ctx context.Context, tenantID, id shared.ID) (*retestdom.Retest, error)
	FindPendingByCommand(ctx context.Context, tenantID, commandID shared.ID) (*retestdom.Retest, error)
	ListByFinding(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]*retestdom.Retest, error)
	ListByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*retestdom.Retest, error)
	LastRequestedAt(ctx context.Context, tenantID, findingID shared.ID) (*time.Time, error)
	CountPending(ctx context.Context, tenantID shared.ID, trigger retestdom.Trigger) (int, error)
	CountPendingForAsset(ctx context.Context, tenantID, assetID shared.ID) (int, error)
	ListSettleCandidates(ctx context.Context, now time.Time, limit int) ([]*retestdom.Retest, error)
	Settle(ctx context.Context, in retestdom.SettleInput) (retestdom.SettleResult, error)
	RecordRequested(ctx context.Context, rt *retestdom.Retest, source vulnerability.ActivitySource) error
	// NetworkPath compares the retest's network path with that of the scan
	// that last saw the finding.
	NetworkPath(ctx context.Context, rt *retestdom.Retest) (retestdom.PathMatch, error)
}

// RunRecorder records a retest as a scan run (kind retest) so it shows up in
// Runs with its tasks and logs (research/62 P0-3). Implemented by the scan
// run service.
type RunRecorder interface {
	StartRetestRun(ctx context.Context, rt *retestdom.Retest) (runID, stepRunID shared.ID, err error)
	FinishRetestRun(ctx context.Context, tenantID, runID shared.ID, succeeded bool, message, code string) error
}

// unableRunFinisher settles a retest's run as blocked, not failed, when the
// tool could not run the check (the scan run service).
type unableRunFinisher interface {
	FinishRetestRunUnable(ctx context.Context, tenantID, runID shared.ID, message, code string) error
}

// resultRunFinisher settles a retest's run that completed with a conclusion
// (inconclusive, or exposed at another path): completed, not failed.
type resultRunFinisher interface {
	FinishRetestRunResult(ctx context.Context, tenantID, runID shared.ID, kind, code string) error
}

// RunCodeToolUnable is the refusal code of a retest run whose tool could not
// run the check.
const RunCodeToolUnable = "RETEST_UNAVAILABLE"

// runLinker stores a retest's run id (*postgres.FindingRetestRepository).
type runLinker interface {
	SetRun(ctx context.Context, tenantID, id, runID shared.ID) error
}

// runRef is the run a retest's commands are tagged with (zero when no run
// recorder is wired).
type runRef struct{ run, step shared.ID }

// FindingReader reads one finding of a tenant.
type FindingReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
}

// AssetReader reads one asset of a tenant.
type AssetReader interface {
	GetByID(ctx context.Context, tenantID, assetID shared.ID) (*asset.Asset, error)
}

// CommandReader reads a command of a tenant (its status and result).
type CommandReader interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*commanddom.Command, error)
}

// SensorAvailability answers "can a sensor of this tenant re-check this
// finding right now?" (online, with capacity): with the retest handler of the
// finding's tool (retest:<tool>), or by re-running a nuclei template
// (validate:nuclei).
//
// RetestTools lists the tools whose findings an online sensor of the tenant
// can re-check now (validation.RetestToolsOf over the online sensors'
// capabilities): the auto-retest picks candidates among them only.
type SensorAvailability interface {
	HasNucleiValidationSensor(ctx context.Context, tenantID shared.ID) (bool, error)
	HasRetestSensor(ctx context.Context, tenantID shared.ID, tool string) (bool, error)
	// HasRetestTemplatesSensor: an online sensor whose retest handler for
	// tool also runs delivered templates (capability
	// "retest-templates:<tool>"), the one a custom retest check needs.
	HasRetestTemplatesSensor(ctx context.Context, tenantID shared.ID, tool string) (bool, error)
	RetestTools(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// Dispatcher queues the two checks (*validation.CommandDispatcher). Dispatch
// passes every job through the active-probe gate (scope exclusions, the
// private-range policy, attribution, scan zones); Preflight runs the same
// gate before the retest row exists, so a refused target never claims the
// finding's retest slot.
type Dispatcher interface {
	validation.JobDispatcher
	Preflight(ctx context.Context, tenantID shared.ID, t validation.Target) error
	// DispatchToolRetest queues one retest command for the finding's tool,
	// through the same gate.
	DispatchToolRetest(ctx context.Context, job validation.ToolRetestJob) (shared.ID, error)
}

// Policy answers the tenant's retest policy: whether a confirmed fix
// resolves a finding (true) or only stamps it not reproducible for a person to
// confirm (false, the default).
type Policy interface {
	AutoResolve(ctx context.Context, tenantID shared.ID) bool
}

// EvidenceStore keeps a retest attempt's proof (internal/app/evidence).
type EvidenceStore interface {
	StoreRetest(ctx context.Context, tenantID, findingID, retestID shared.ID, items []evidence.Item, meta evidenceapp.Meta)
}

// CustomCheck is a finding's custom retest check, ready to run
// (docs/architecture/finding-retest-checks.md): a nuclei template of the
// tenant's library, sent with the retest and signed into the job by digest.
type CustomCheck struct {
	CheckID      shared.ID
	TemplateID   shared.ID
	TemplateName string
	// NucleiID is the template's id (the retest item's rule id).
	NucleiID string
	Content  []byte
	// Digest is "sha256:<hex>" of Content.
	Digest string
	// Path is the first request's path on the target.
	Path string
}

// CheckSource answers a finding's custom retest check (the retestcheck
// service). RunnableCheck returns (nil, nil) when the finding has none, and
// an error wrapping shared.ErrValidation when it has one that cannot run
// now (the retest is then refused with that reason, never run without it).
type CheckSource interface {
	RunnableCheck(ctx context.Context, tenantID, findingID shared.ID) (*CustomCheck, error)
	CalibratedDigest(ctx context.Context, tenantID, findingID, checkID shared.ID) (string, error)
	MarkCalibrated(ctx context.Context, tenantID, checkID shared.ID, digest string) error
}

// AuditLogger writes audit-log events.
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service runs retests.
type Service struct {
	store      Store
	findings   FindingReader
	assets     AssetReader
	commands   CommandReader
	dispatcher Dispatcher
	sensors    SensorAvailability
	audit      AuditLogger
	// regressionSLA and announcer run after a retest moved a finding.
	regressionSLA RegressionSLA
	announcer     Announcer
	policy        Policy
	closure       closuremode.SettingsReader
	evidence      EvidenceStore
	detections    DetectionURLs
	runs          RunRecorder
	checks        CheckSource
	versions      VersionEvidence
	fingerprinter Fingerprinter
	runReader     RunReader
	templates     TemplateEvidence
	// heldBack queues the checks a limit held back (NewProofOfFix).
	heldBack *ProofOfFix
	now      func() time.Time
	logger   *logger.Logger
}

// NewService wires the service.
func NewService(store Store, findings FindingReader, assets AssetReader, commands CommandReader,
	dispatcher Dispatcher, sensors SensorAvailability, log *logger.Logger,
) *Service {
	return &Service{
		store: store, findings: findings, assets: assets, commands: commands,
		dispatcher: dispatcher, sensors: sensors,
		now: time.Now, logger: log.With("service", "retest"),
	}
}

// SetRunRecorder wires the scan run service: each retest then gets a run.
func (s *Service) SetRunRecorder(r RunRecorder) { s.runs = r }

// SetRegressionSLA wires the fresh-SLA-on-regression restart (RFC-039 D2).
func (s *Service) SetRegressionSLA(r RegressionSLA) { s.regressionSLA = r }

// SetAnnouncer wires the ticket comment + notification on a fix or regression.
func (s *Service) SetAnnouncer(a Announcer) { s.announcer = a }

// SetPolicy wires the tenant retest policy. Nil: a confirmed fix never
// resolves on its own.
func (s *Service) SetPolicy(p Policy) { s.policy = p }

// SetEvidenceStore wires storage of each attempt's proof. Nil: none is kept.
func (s *Service) SetEvidenceStore(e EvidenceStore) { s.evidence = e }

// SetCheckSource wires the findings' custom retest checks.
func (s *Service) SetCheckSource(c CheckSource) { s.checks = c }

// SetAuditLogger wires the audit log for "Retest now" requests.
func (s *Service) SetAuditLogger(a AuditLogger) { s.audit = a }

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// RequestInput is one retest request.
type RequestInput struct {
	TenantID    shared.ID
	FindingID   shared.ID
	Trigger     retestdom.Trigger
	RequestedBy *shared.ID            // the user, for a manual retest
	Audit       auditapp.AuditContext // request context, for a manual retest
	// Mode is ModeDefault (the finding's strategy) or ModeActiveCheck.
	Mode string
}

// Request validates and queues one retest. The tenant comes from the caller's
// authenticated context; a finding id of another tenant is "not found".
func (s *Service) Request(ctx context.Context, in RequestInput) (*retestdom.Retest, error) {
	if in.TenantID.IsZero() || in.FindingID.IsZero() {
		return nil, fmt.Errorf("%w: tenant and finding are required", shared.ErrValidation)
	}
	if in.Trigger != retestdom.TriggerManual && !in.Trigger.IsSystem() {
		return nil, fmt.Errorf("%w: unknown retest trigger", shared.ErrValidation)
	}
	if in.Mode != ModeDefault && in.Mode != ModeActiveCheck {
		return nil, fmt.Errorf("%w: unknown retest mode", shared.ErrValidation)
	}

	c, err := s.eligible(ctx, in.TenantID, in.FindingID, in.Mode)
	if err != nil {
		return nil, err
	}
	f, a := c.f, c.a

	if err := s.checkLimits(ctx, in.TenantID, f.ID(), a.ID(), in.Trigger); err != nil {
		return nil, err
	}
	method, err := s.methodFor(ctx, in.TenantID, c)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	rt := &retestdom.Retest{
		ID: shared.NewID(), TenantID: in.TenantID, FindingID: f.ID(), AssetID: a.ID(),
		Trigger: in.Trigger, RequestedBy: in.RequestedBy, Status: retestdom.StatusPending,
		PriorStatus: f.Status(), TemplateID: c.rule, Target: c.target, Method: method,
		EndpointSource: c.source,
		DeadlineAt:     now.Add(Deadline), CreatedAt: now,
	}
	if method == retestdom.MethodVersion {
		// A fingerprint scan is a whole scan run: it gets a longer deadline.
		rt.DeadlineAt = now.Add(VersionDeadline)
	}
	if in.Trigger.IsSystem() {
		rt.RequestedBy = nil
	}
	if c.chk != nil {
		id := c.chk.CheckID
		rt.CheckID, rt.CheckDigest, rt.CheckPath = &id, c.chk.Digest, c.chk.Path
	}
	// The pending row claims the finding's single retest slot before anything
	// is sent to a sensor.
	if err := s.store.Create(ctx, rt); err != nil {
		return nil, err
	}

	var checkID, reachID *shared.ID
	var dispatchErr error
	switch method {
	case retestdom.MethodVersion:
		dispatchErr = s.dispatchVersion(ctx, rt, c)
	case retestdom.MethodTool:
		ref := s.startRun(ctx, rt)
		checkID, dispatchErr = s.dispatchTool(ctx, rt, a, c, ref)
	default:
		ref := s.startRun(ctx, rt)
		checkID, reachID, dispatchErr = s.dispatch(ctx, rt, a, ref)
	}
	if checkID != nil || reachID != nil {
		if err := s.store.SetCommands(ctx, rt.TenantID, rt.ID, checkID, reachID); err != nil {
			s.logger.Error("failed to record retest commands", "retest_id", rt.ID.String(), "error", err)
		}
		rt.CheckCommandID, rt.ReachCommandID = checkID, reachID
	}
	if dispatchErr != nil {
		s.logger.Warn("retest dispatch failed; settling as unknown",
			"retest_id", rt.ID.String(), "finding_id", rt.FindingID.String(), "error", dispatchErr)
		if _, err := s.settle(ctx, rt, retestdom.Inconclusive(retestdom.ReasonError, "dispatch failed: the checks could not be queued"), s.now()); err != nil {
			s.logger.Error("failed to settle undispatched retest", "retest_id", rt.ID.String(), "error", err)
		}
		return nil, fmt.Errorf("queue retest: %w", dispatchErr)
	}

	if err := s.store.RecordRequested(ctx, rt, activitySource(rt.Trigger)); err != nil {
		s.logger.Warn("failed to record retest request activity", "retest_id", rt.ID.String(), "error", err)
	}
	if in.Trigger == retestdom.TriggerManual {
		s.auditRequest(ctx, in.Audit, rt)
	}
	s.logger.Info("retest queued", "tenant_id", rt.TenantID.String(), "finding_id", rt.FindingID.String(),
		"retest_id", rt.ID.String(), "trigger", string(rt.Trigger), "template_id", c.rule, "method", method,
		"strategy", c.strategy.Kind)
	return rt, nil
}

// maxRuleIDLen bounds the rule id sent to a sensor (the column is 255).
const maxRuleIDLen = 255

// findingTool is the finding's tool name as sensors register it.
func findingTool(f *vulnerability.Finding) string {
	return strings.ToLower(strings.TrimSpace(f.ToolName()))
}

// validRuleID: non-empty, bounded, printable, no whitespace inside.
func validRuleID(id string) bool {
	if id == "" || len(id) > maxRuleIDLen {
		return false
	}
	for _, r := range id {
		if r <= ' ' || r == 0x7f || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// chooseMethod picks how a finding of tool is re-checked: the tool's own
// retest handler when a tenant sensor offers it, else (nuclei only) the
// template re-run plus reachability probe. Without a sensor for either the
// request is refused (ErrNoSensor) before any state is recorded.
func (s *Service) chooseMethod(ctx context.Context, tenantID shared.ID, tool string) (string, error) {
	if s.sensors == nil {
		if tool == nucleiTool {
			return retestdom.MethodValidate, nil
		}
		return retestdom.MethodTool, nil
	}
	ok, err := s.sensors.HasRetestSensor(ctx, tenantID, tool)
	if err != nil {
		return "", fmt.Errorf("sensor availability: %w", err)
	}
	if ok {
		return retestdom.MethodTool, nil
	}
	if tool == nucleiTool {
		ok, err := s.sensors.HasNucleiValidationSensor(ctx, tenantID)
		if err != nil {
			return "", fmt.Errorf("sensor availability: %w", err)
		}
		if ok {
			return retestdom.MethodValidate, nil
		}
	}
	return "", retestdom.ErrNoSensor
}

// methodFor picks how a finding is re-checked and, for a template re-run,
// the sensor it is addressed to (c.pin):
//   - a custom check needs a sensor whose nuclei retest handler runs
//     delivered templates (always the tool method);
//   - a version re-check needs an online sensor with the fingerprint tool;
//   - an active check goes to a sensor that ran the template before;
//   - a nuclei template re-run goes to a sensor that has the template
//     (PickTemplateSensor), or is refused with ErrNoTemplateSensor;
//   - anything else follows chooseMethod.
func (s *Service) methodFor(ctx context.Context, tenantID shared.ID, c *candidate) (string, error) {
	switch {
	case c.chk != nil:
		if s.sensors == nil {
			return retestdom.MethodTool, nil
		}
		ok, err := s.sensors.HasRetestTemplatesSensor(ctx, tenantID, nucleiTool)
		if err != nil {
			return "", fmt.Errorf("sensor availability: %w", err)
		}
		if !ok {
			return "", retestdom.ErrNoCheckSensor
		}
		return retestdom.MethodTool, nil
	case c.activeCheck:
		pin, err := s.activeCheckSensor(ctx, tenantID, c.rule)
		if err != nil {
			return "", err
		}
		if pin == nil {
			return "", retestdom.ErrNoTemplateSensor
		}
		c.pin = pin
		return retestdom.MethodTool, nil
	case c.strategy.Kind == StrategyVersionRecheck:
		if sc, ok := s.sensors.(SensorCandidates); ok {
			has, err := sc.HasToolSensor(ctx, tenantID, c.tool)
			if err != nil {
				return "", fmt.Errorf("sensor availability: %w", err)
			}
			if !has {
				return "", retestdom.ErrNoSensor
			}
		}
		return retestdom.MethodVersion, nil
	}
	method, err := s.chooseMethod(ctx, tenantID, c.tool)
	if err != nil {
		return "", err
	}
	if method == retestdom.MethodTool && c.tool == nucleiTool {
		pin, ok, err := s.templateSensor(ctx, tenantID, c.f)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", retestdom.ErrNoTemplateSensor
		}
		c.pin = pin
	}
	return method, nil
}

// templateSensor picks the sensor a nuclei template re-run is addressed to
// (PickTemplateSensor over the online sensors with the retest capability).
// Without a candidate list (the availability does not offer one) any capable
// sensor may run it.
func (s *Service) templateSensor(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) (*shared.ID, bool, error) {
	sc, ok := s.sensors.(SensorCandidates)
	if !ok {
		return nil, true, nil
	}
	cands, err := sc.RetestSensors(ctx, tenantID, []string{validation.RetestCapability(nucleiTool)})
	if err != nil {
		return nil, false, fmt.Errorf("sensor availability: %w", err)
	}
	release := ""
	if store, ok := s.findings.(vulnerability.TemplateProvenanceStore); ok {
		if p, err := store.TemplateBaseline(ctx, tenantID, f.ID()); err == nil {
			release = p.TemplatesVersion
		}
	}
	pin, ok := PickTemplateSensor(cands, f.SensorID(), release)
	return pin, ok, nil
}

// activeCheckSensor is an online sensor of the tenant, with the nuclei
// retest capability, that reported a finding of the template before (so it
// has it installed); nil when none.
func (s *Service) activeCheckSensor(ctx context.Context, tenantID shared.ID, templateID string) (*shared.ID, error) {
	if s.templates == nil {
		return nil, nil
	}
	sc, ok := s.sensors.(SensorCandidates)
	if !ok {
		return nil, nil
	}
	seen, err := s.templates.TemplateSightingSensors(ctx, tenantID, nucleiTool, templateID, 10)
	if err != nil {
		return nil, fmt.Errorf("template sightings: %w", err)
	}
	if len(seen) == 0 {
		return nil, nil
	}
	cands, err := sc.RetestSensors(ctx, tenantID, []string{validation.RetestCapability(nucleiTool)})
	if err != nil {
		return nil, fmt.Errorf("sensor availability: %w", err)
	}
	for _, id := range seen {
		for _, c := range cands {
			if c.ID == id {
				pin := c.ID
				return &pin, nil
			}
		}
	}
	return nil, nil
}

// nucleiTool is the tool of the template re-verify rung.
const nucleiTool = validation.ReverifyTool

// candidate is a finding that passed the eligibility checks, with how it is
// re-checked.
type candidate struct {
	f        *vulnerability.Finding
	a        *asset.Asset
	strategy Strategy
	// rule is the template or rule id re-run (the CVE for a version re-check).
	rule string
	// target is the re-run target (an origin for a template, the host or
	// host:port the fingerprint scans for a version re-check).
	target string
	// tool re-checks: nuclei, the finding's tool, or the fingerprint tool.
	tool string
	chk  *CustomCheck
	link *softwarematch.FindingLink
	// activeCheck: the version-match finding's CVE template runs instead of
	// the version re-check.
	activeCheck bool
	// source says where target was read from ("" for a version re-check).
	source EndpointSource
	// pin is the sensor the retest command is addressed to (methodFor).
	pin *shared.ID
}

// strategyOf says how a finding would be re-checked, before any asset or
// sensor check: the strategy, or a reason code when there is none.
func strategyOf(f *vulnerability.Finding, chk *CustomCheck) (Strategy, string) {
	switch {
	case chk != nil:
		return Strategy{Kind: StrategyCustomCheck, Rule: chk.NucleiID, Tool: nucleiTool}, ""
	case f.FindingType() == vulnerability.FindingTypeSecret || f.Source() == vulnerability.FindingSourceSecret:
		return Strategy{Kind: StrategyNone}, ReasonSecretNeedsRotation
	case isVersionMatch(f):
		return Strategy{Kind: StrategyVersionRecheck, Rule: strings.TrimSpace(f.RuleID())}, ""
	case isHumanFinding(f):
		return Strategy{Kind: StrategyNone}, ReasonNoAutomaticRetest
	case isBroughtIn(f):
		return Strategy{Kind: StrategyNone}, ReasonReimportToVerify
	}
	return Strategy{Kind: StrategyTemplate, Rule: strings.TrimSpace(f.RuleID()), Tool: recheckTool(f)}, ""
}

// eligible loads the finding and its asset and checks that a re-check can
// run. On a refusal the candidate is still returned once the finding is
// read (its strategy says how it would be re-checked); callers check the
// error first. The checks: an eligible status, a strategy (see strategyOf), the strategy's own
// rules (a template that passes the template guard; a version re-check's
// software link and a source a fingerprint re-reads), an active,
// network-addressable asset that passes every target gate.
//
// A finding with a custom retest check is re-checked by that check (its
// template id is the rule), whatever tool and rule it was reported with; a
// check that cannot run refuses the retest with its reason. ModeActiveCheck
// runs the template named after a version-match finding's CVE.
func (s *Service) eligible(ctx context.Context, tenantID, findingID shared.ID, mode string) (*candidate, error) {
	c := &candidate{}
	f, err := s.findings.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	c.f = f
	if !retestdom.CheckableStatus(f.Status()) {
		return c, ineligible(ReasonStatusNotEligible, fmt.Errorf("%w: a %s finding is not retested", retestdom.ErrNotEligible, f.Status()))
	}
	var chk *CustomCheck
	if s.checks != nil {
		if chk, err = s.checks.RunnableCheck(ctx, tenantID, findingID); err != nil {
			if errors.Is(err, shared.ErrValidation) {
				return c, ineligible(ReasonCheckCannotRun, fmt.Errorf("%w: the retest check cannot run: %w", retestdom.ErrNotEligible, err))
			}
			return c, fmt.Errorf("retest check: %w", err)
		}
	}
	c.chk = chk
	st, reason := strategyOf(f, chk)
	c.strategy = st
	switch reason {
	case "":
	case ReasonSecretNeedsRotation:
		// A leaked secret is not fixed by a check that stops matching it: only
		// rotation or revocation is, and a person verifies that.
		return c, ineligible(reason, fmt.Errorf("%w: a leaked secret is verified by rotating it, not by a re-check", retestdom.ErrNotEligible))
	case ReasonReimportToVerify:
		return c, ineligible(reason, fmt.Errorf("%w: an imported scanner report is re-checked by importing a newer report (or attach a retest check)", retestdom.ErrNotEligible))
	default:
		return c, ineligible(reason, fmt.Errorf("%w: a finding a person reported has no automatic retest (attach a retest check)", retestdom.ErrNotEligible))
	}
	if mode == ModeActiveCheck {
		if st.Kind != StrategyVersionRecheck {
			return c, fmt.Errorf("%w: an active check is offered only for a version-based finding", shared.ErrValidation)
		}
		c.activeCheck = true
	}
	c.rule = st.Rule
	c.tool = st.Tool
	switch {
	case chk != nil:
		if !validRuleID(c.rule) {
			return c, ineligible(ReasonCheckCannotRun, fmt.Errorf("%w: the retest check's template id is not valid", retestdom.ErrNotEligible))
		}
	case c.activeCheck:
		c.tool = nucleiTool
		if !validRuleID(c.rule) || !validation.TemplateSignatureAllowed(c.rule) {
			return c, ineligible(ReasonTemplateNotRerun, fmt.Errorf("%w: this template is not run by a retest", retestdom.ErrNotEligible))
		}
	case st.Kind == StrategyVersionRecheck:
		rerun, err := s.versionEligible(ctx, tenantID, c)
		if err != nil {
			return c, err
		}
		if rerun {
			if err := templateRuleCheck(c); err != nil {
				return c, err
			}
		}
	default:
		if err := templateRuleCheck(c); err != nil {
			return c, err
		}
	}
	if f.AssetID().IsZero() {
		return c, ineligible(ReasonNoAsset, fmt.Errorf("%w: the finding has no asset", retestdom.ErrNotEligible))
	}
	a, err := s.assets.GetByID(ctx, tenantID, f.AssetID())
	if err != nil {
		return c, fmt.Errorf("asset lookup: %w", err)
	}
	c.a = a
	if a.Status() != asset.StatusActive {
		return c, ineligible(ReasonAssetInactive, fmt.Errorf("%w: the asset is %s", retestdom.ErrNotEligible, a.Status()))
	}
	if !validation.IsNetworkAddressable(a.Type()) {
		return c, ineligible(ReasonAssetNotNetworkAddressable, fmt.Errorf("%w: a %s asset has no network address to retest", retestdom.ErrNotEligible, a.Type()))
	}
	if c.strategy.Kind == StrategyVersionRecheck && !c.activeCheck {
		c.target = fingerprintTarget(a.Name(), c.link)
	} else {
		c.target, c.source = s.targetOf(ctx, tenantID, f, c.tool, a.Name())
	}
	if c.target == "" {
		return c, ineligible(ReasonAssetNoAddress, fmt.Errorf("%w: the asset has no address", retestdom.ErrNotEligible))
	}
	// A gate refusal is policy, not ineligibility: it wraps
	// validation.ErrTargetRefused (never ErrNotEligible), so proof-of-fix
	// stops instead of falling back to another probe of the same target.
	if err := s.dispatcher.Preflight(ctx, tenantID, probeTarget(a, c.target)); err != nil {
		return c, err
	}
	return c, nil
}

// templateRuleCheck: a template re-run needs a well-formed tool and rule,
// and a nuclei template that passes the template guard.
func templateRuleCheck(c *candidate) error {
	switch {
	case !validation.ValidRetestTool(c.tool) || !validRuleID(c.rule):
		return ineligible(ReasonNoToolRule, fmt.Errorf("%w: only findings with a tool and a rule id can be retested", retestdom.ErrNotEligible))
	case c.tool == nucleiTool && !validation.TemplateSignatureAllowed(c.rule):
		return ineligible(ReasonTemplateNotRerun, fmt.Errorf("%w: this nuclei template is not re-run by a retest", retestdom.ErrNotEligible))
	}
	return nil
}

// versionEligible reads a version-match finding's software link and picks
// the fingerprint tool that re-reads its version. When a scanner has
// reported the finding since, that scanner re-runs its own rule instead:
// rerun is true and the candidate becomes a template re-run.
func (s *Service) versionEligible(ctx context.Context, tenantID shared.ID, c *candidate) (rerun bool, err error) {
	if s.versions == nil || s.fingerprinter == nil {
		return false, ineligible(ReasonVersionEvidenceMissing, fmt.Errorf("%w: the version re-check is not available", retestdom.ErrNotEligible))
	}
	link, err := s.versions.FindingLink(ctx, tenantID, c.f.ID())
	if err != nil {
		return false, fmt.Errorf("version evidence: %w", err)
	}
	if link != nil && link.LastSeenTool != "" && !tooldom.SameTool(link.LastSeenTool, softwarematch.ToolName) {
		c.tool = strings.ToLower(strings.TrimSpace(link.LastSeenTool))
		c.strategy = Strategy{Kind: StrategyTemplate, Rule: c.rule, Tool: c.tool}
		return true, nil
	}
	if link == nil || link.Source == "" || link.ProductID.IsZero() || link.VersionID.IsZero() || !validRuleID(c.rule) {
		return false, ineligible(ReasonVersionEvidenceMissing, fmt.Errorf("%w: the software this finding was matched on is no longer known", retestdom.ErrNotEligible))
	}
	tool := fingerprintToolFor(link)
	if tool == "" {
		return false, ineligible(ReasonVersionSourceNotRescannable, fmt.Errorf("%w: the version came from a source no network fingerprint re-reads", retestdom.ErrNotEligible))
	}
	c.link, c.tool = link, tool
	c.strategy.Tool, c.strategy.Product, c.strategy.Version = tool, link.Product, link.Version
	return false, nil
}

// CanRetest reports whether a retest of the finding would be accepted now
// for its eligibility, the target gates and an online sensor able to
// re-check it (cooldown and in-flight caps aside). It records nothing. The
// console shows "Retest now" from it, so no tool name is known there.
func (s *Service) CanRetest(ctx context.Context, tenantID, findingID shared.ID) (bool, error) {
	ok, _, err := s.Availability(ctx, tenantID, findingID)
	return ok, err
}

// Availability is CanRetest with the reason code when a retest would be
// refused (one of the Reason* constants). It records nothing.
func (s *Service) Availability(ctx context.Context, tenantID, findingID shared.ID) (bool, string, error) {
	o, err := s.Offer(ctx, tenantID, findingID)
	if err != nil {
		return false, "", err
	}
	return o.Available, o.Reason, nil
}

// Offer says how the finding would be re-checked, whether a retest would be
// accepted now (and why not) and, for a version-match finding, whether an
// installed template can run as an optional active check. It records
// nothing.
func (s *Service) Offer(ctx context.Context, tenantID, findingID shared.ID) (Offer, error) {
	var o Offer
	c, err := s.eligible(ctx, tenantID, findingID, ModeDefault)
	switch {
	case c != nil && c.strategy.Kind != "":
		o.Strategy = c.strategy
	case c != nil:
		o.Strategy, _ = strategyOf(c.f, c.chk)
	}
	if reason, done, err := availabilityReason(err); done {
		o.Reason = reason
		if err != nil {
			return Offer{}, err
		}
		o.ActiveCheck = s.offerActiveCheck(ctx, tenantID, findingID, o.Strategy)
		return o, nil
	}
	_, err = s.methodFor(ctx, tenantID, c)
	if reason, done, err := availabilityReason(err); done {
		o.Reason = reason
		if err != nil {
			return Offer{}, err
		}
		if reason == ReasonNoSensor && c.strategy.Kind == StrategyTemplate && isImported(c.f) {
			// An imported finding whose tool no sensor of the organization runs.
			o.Reason = ReasonImportedNoRetest
		}
	} else {
		o.Available = true
	}
	o.ActiveCheck = s.offerActiveCheck(ctx, tenantID, findingID, o.Strategy)
	return o, nil
}

// availabilityReason maps an eligibility or method error to a reason code.
// done is false for nil; err is returned for an unexpected error.
func availabilityReason(err error) (reason string, done bool, out error) {
	switch {
	case err == nil:
		return "", false, nil
	case errors.Is(err, validation.ErrTargetRefused):
		return ReasonTargetRefused, true, nil
	case errors.Is(err, retestdom.ErrNotEligible):
		return IneligibleReason(err), true, nil
	case errors.Is(err, retestdom.ErrNoSensor):
		return ReasonNoSensor, true, nil
	case errors.Is(err, retestdom.ErrNoCheckSensor):
		return ReasonNoCheckSensor, true, nil
	case errors.Is(err, retestdom.ErrNoTemplateSensor):
		return ReasonNoTemplateSensor, true, nil
	}
	return "", true, err
}

// offerActiveCheck is the optional active check of a version-match finding:
// offered when a template named after its CVE ran on a sensor of the
// organization before; available when that sensor is online now. nil for
// other strategies and when no such template is known.
func (s *Service) offerActiveCheck(ctx context.Context, tenantID, findingID shared.ID, st Strategy) *ActiveCheck {
	if st.Kind != StrategyVersionRecheck || s.templates == nil || !validRuleID(st.Rule) || !validation.TemplateSignatureAllowed(st.Rule) {
		return nil
	}
	seen, err := s.templates.TemplateSightingSensors(ctx, tenantID, nucleiTool, st.Rule, 1)
	if err != nil || len(seen) == 0 {
		return nil
	}
	ac := &ActiveCheck{Template: st.Rule}
	c, err := s.eligible(ctx, tenantID, findingID, ModeActiveCheck)
	if reason, done, _ := availabilityReason(err); done {
		ac.Reason = nonEmptyStr(reason, ReasonNotEligible)
		return ac
	}
	if _, err := s.methodFor(ctx, tenantID, c); err != nil {
		reason, _, _ := availabilityReason(err)
		ac.Reason = nonEmptyStr(reason, ReasonActiveCheckUnavailable)
		return ac
	}
	ac.Available = true
	return ac
}

// errOrganizationBusy is the organization's in-flight cap: nothing else of it
// can start now.
var errOrganizationBusy = fmt.Errorf("%w", retestdom.ErrRateLimited)

// TooSoonError is the per-finding cooldown: when the finding may be checked
// again.
type TooSoonError struct{ RetryAt time.Time }

func (e *TooSoonError) Error() string {
	return fmt.Sprintf("%v: this finding was checked less than %d minutes ago; try again after %s",
		retestdom.ErrTooSoon, int(Cooldown.Minutes()), e.RetryAt.UTC().Format(time.RFC3339))
}

func (e *TooSoonError) Unwrap() error { return retestdom.ErrTooSoon }

// AssetBusyError is the per-asset cap.
type AssetBusyError struct{ Running int }

func (e *AssetBusyError) Error() string {
	return fmt.Sprintf("%v: %d checks of this asset are already running; try again when one finishes (at most %d minutes)",
		retestdom.ErrRateLimited, e.Running, int(Deadline.Minutes()))
}

func (e *AssetBusyError) Unwrap() error { return retestdom.ErrRateLimited }

// checkItemLimits applies the per-finding cooldown and the per-asset cap.
func (s *Service) checkItemLimits(ctx context.Context, tenantID, findingID, assetID shared.ID) error {
	last, err := s.store.LastRequestedAt(ctx, tenantID, findingID)
	if err != nil {
		return err
	}
	if last != nil && s.now().Sub(*last) < Cooldown {
		return &TooSoonError{RetryAt: last.Add(Cooldown)}
	}
	n, err := s.store.CountPendingForAsset(ctx, tenantID, assetID)
	if err != nil {
		return err
	}
	if n >= MaxPendingPerAsset {
		return &AssetBusyError{Running: n}
	}
	return nil
}

// checkLimits applies the per-finding cooldown and the in-flight caps.
func (s *Service) checkLimits(ctx context.Context, tenantID, findingID, assetID shared.ID, trigger retestdom.Trigger) error {
	if err := s.checkItemLimits(ctx, tenantID, findingID, assetID); err != nil {
		return err
	}
	limit := MaxPendingManual
	if trigger.IsSystem() {
		limit = MaxPendingAuto
	}
	n, err := s.store.CountPending(ctx, tenantID, trigger)
	if err != nil {
		return err
	}
	if held, ok := s.store.(HeldStore); ok && trigger == retestdom.TriggerProofOfFix {
		plain, err := held.CountPendingPlain(ctx, tenantID)
		if err != nil {
			return err
		}
		n += plain
	}
	if n >= limit {
		return fmt.Errorf("%w: %d %s retests are already running for this organization", errOrganizationBusy, n, trigger)
	}
	return nil
}

// probeTarget is what both checks probe: the re-run address on the asset.
func probeTarget(a *asset.Asset, address string) validation.Target {
	return validation.Target{AssetID: a.ID(), Type: a.Type().String(), Address: address, AssetName: a.Name()}
}

// dispatch queues the template re-run and the reachability probe.
func (s *Service) dispatch(ctx context.Context, rt *retestdom.Retest, a *asset.Asset, ref runRef) (*shared.ID, *shared.ID, error) {
	target := probeTarget(a, rt.Target)
	check := validation.ValidationJob{
		JobID: shared.NewID(), TenantID: rt.TenantID, FindingID: rt.FindingID,
		ExecutorKind: validation.KindNuclei, Technique: validation.NucleiTechnique,
		Target: target, TimeoutSeconds: checkTimeoutSeconds, TemplateID: rt.TemplateID, RetestID: rt.ID,
		ScanRunID: ref.run, ScanRunStepID: ref.step,
	}
	checkID, err := s.dispatcher.Dispatch(ctx, check)
	if err != nil {
		return nil, nil, err
	}
	reach := validation.ValidationJob{
		JobID: shared.NewID(), TenantID: rt.TenantID, FindingID: rt.FindingID,
		ExecutorKind: validation.KindSafeCheck, Technique: validation.SafeCheckTechnique,
		Target: target, TimeoutSeconds: checkTimeoutSeconds, RetestID: rt.ID,
		ScanRunID: ref.run, ScanRunStepID: ref.step,
	}
	reachID, err := s.dispatcher.Dispatch(ctx, reach)
	if err != nil {
		return &checkID, nil, err
	}
	return &checkID, &reachID, nil
}

// dispatchTool queues the one retest command for the finding's own tool
// (nuclei for a custom check or an active check). A custom check travels with
// the command as its one custom template; a sensor picked for the template
// (c.pin) gets the command addressed to it.
func (s *Service) dispatchTool(ctx context.Context, rt *retestdom.Retest, a *asset.Asset, c *candidate, ref runRef) (*shared.ID, error) {
	tool := c.tool
	if c.chk != nil {
		tool = nucleiTool
	}
	job := validation.ToolRetestJob{
		TenantID: rt.TenantID, FindingID: rt.FindingID, RetestID: rt.ID, Tool: tool,
		Target: probeTarget(a, rt.Target), RuleID: rt.TemplateID, Fingerprint: c.f.Fingerprint(),
		TimeoutSeconds: checkTimeoutSeconds,
		ScanRunID:      ref.run, ScanRunStepID: ref.step,
		SensorID: c.pin,
	}
	if c.chk != nil {
		job.Template = &validation.RetestTemplate{ID: c.chk.TemplateID.String(), Name: c.chk.TemplateName, Content: c.chk.Content}
	}
	id, err := s.dispatcher.DispatchToolRetest(ctx, job)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func (s *Service) auditRequest(ctx context.Context, actx auditapp.AuditContext, rt *retestdom.Retest) {
	if s.audit == nil {
		return
	}
	actx.TenantID = rt.TenantID.String()
	event := auditapp.NewSuccessEvent(auditdom.ActionFindingRetestRequested, auditdom.ResourceTypeFinding, rt.FindingID.String()).
		WithMessage("Retest requested").
		WithMetadata("retest_id", rt.ID.String()).
		WithMetadata("template_id", rt.TemplateID).
		WithMetadata("target", rt.Target).
		WithMetadata("status", string(rt.PriorStatus))
	if rt.CheckID != nil {
		event = event.WithMetadata("retest_check_id", rt.CheckID.String()).WithMetadata("check_digest", rt.CheckDigest)
	}
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.logger.Warn("failed to audit retest request", "retest_id", rt.ID.String(), "error", err)
	}
}

// List returns a finding's retests, newest first.
func (s *Service) List(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]*retestdom.Retest, error) {
	if _, err := s.findings.GetByID(ctx, tenantID, findingID); err != nil {
		return nil, err
	}
	return s.store.ListByFinding(ctx, tenantID, findingID, limit)
}

// ListByIDs returns the tenant's retests among ids. It applies no data scope:
// the caller decides which findings may be seen.
func (s *Service) ListByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*retestdom.Retest, error) {
	return s.store.ListByIDs(ctx, tenantID, ids)
}

// OnCommandFinished is called when a sensor completes or fails a command. When
// the command is one of a pending retest's checks and both checks are now
// terminal, the retest is settled. The tenant is the command's own.
func (s *Service) OnCommandFinished(ctx context.Context, tenantID, commandID shared.ID) {
	rt, err := s.store.FindPendingByCommand(ctx, tenantID, commandID)
	if err != nil {
		s.logger.Warn("retest lookup by command failed", "command_id", commandID.String(), "error", err)
		return
	}
	if rt == nil {
		return
	}
	if _, err := s.trySettle(ctx, rt, false); err != nil {
		s.logger.Error("failed to settle retest", "retest_id", rt.ID.String(), "error", err)
	}
}

// Sweep settles pending retests whose checks all ended (failed, expired,
// canceled) or whose deadline passed. Returns how many it settled.
func (s *Service) Sweep(ctx context.Context, limit int) (int, error) {
	now := s.now().UTC()
	list, err := s.store.ListSettleCandidates(ctx, now, limit)
	if err != nil {
		return 0, err
	}
	settled := 0
	for _, rt := range list {
		ok, err := s.trySettle(ctx, rt, !now.Before(rt.DeadlineAt))
		if err != nil {
			s.logger.Error("failed to settle retest", "retest_id", rt.ID.String(), "error", err)
			continue
		}
		if ok {
			settled++
		}
	}
	return settled, nil
}

// trySettle reads both checks; when both are terminal (or force — the deadline
// passed), it decides and settles. Returns whether it settled.
func (s *Service) trySettle(ctx context.Context, rt *retestdom.Retest, force bool) (bool, error) {
	if rt.Method == retestdom.MethodVersion {
		return s.trySettleVersion(ctx, rt, force)
	}
	matchedAt, source := s.matchedAt(ctx, rt)
	rt.EndpointSource = source
	checkedAt := s.checkCompletedAt(ctx, rt)
	cls := s.settleClass(ctx, rt, checkedAt)
	if rt.CheckID != nil {
		// A custom check proves the endpoint it requests, not the one the
		// finding was reported at.
		matchedAt = CheckEndpoint(rt.Target, rt.CheckPath)
	}
	if cmd, done, ok := s.readToolRetest(ctx, rt); ok {
		rt.Method = retestdom.MethodTool
		if !done && !force {
			return false, nil
		}
		v := retestdom.Inconclusive(retestdom.ReasonNoResult, "no sensor result before the deadline")
		var tr retestdom.ToolResult
		switch {
		case cmd == nil:
			v = retestdom.Inconclusive(retestdom.ReasonNoResult, "no result from the tool's retest")
		case cmd.Status == commanddom.CommandStatusCompleted:
			tr = retestdom.DecideToolVerdict(cmd.Result, rt.FindingID.String(), matchedAt, cls)
			v = tr.Verdict
		case done:
			v = retestdom.Inconclusive(retestdom.ReasonError, "the tool's retest did not complete: "+
				nonEmptyStr(evidence.RedactText(retestdom.CleanDetail(cmd.ErrorMessage)), string(cmd.Status)))
		}
		if rt.CheckID != nil {
			v = s.applyCheck(ctx, rt, v, tr.TemplateDigest)
		} else {
			v = explainSource(v, matchedAt, source, rt.Target)
			v = s.applyDrift(ctx, rt, v, tr.TemplateDigest, false)
		}
		s.storeAttempt(ctx, rt, tr.Evidence, tr.TemplateDigest)
		if cmd != nil {
			rt.SensorID = cmd.SensorID
		}
		return s.settle(ctx, rt, v, checkedAt)
	}
	rt.Method = retestdom.MethodValidate
	check, checkDone := s.readCheck(ctx, rt.TenantID, rt.CheckCommandID)
	reach, reachDone := s.readCheck(ctx, rt.TenantID, rt.ReachCommandID)
	if !(checkDone && reachDone) && !force {
		return false, nil
	}
	v := retestdom.Decide(check, reach, matchedAt, cls)
	if !(checkDone && reachDone) && v.Outcome == retestdom.OutcomeInconclusive && v.Code == retestdom.ReasonNoResult {
		v.Reason = "no sensor result before the deadline"
	}
	v = explainSource(v, matchedAt, source, rt.Target)
	v = s.applyDrift(ctx, rt, v, check.TemplateDigest, true)
	s.storeAttempt(ctx, rt, check.Evidence, check.TemplateDigest)
	rt.SensorID = s.checkSensor(ctx, rt)
	return s.settle(ctx, rt, v, checkedAt)
}

// checkCompletedAt is when the retest's check command finished: the moment
// its result was seen, whatever time the settlement runs at. The current time
// stands in when the command has no completion time (never ran, or gone).
func (s *Service) checkCompletedAt(ctx context.Context, rt *retestdom.Retest) time.Time {
	if rt.CheckCommandID != nil {
		if c, err := s.commands.GetByTenantAndID(ctx, rt.TenantID, *rt.CheckCommandID); err == nil && c != nil && c.CompletedAt != nil {
			return *c.CompletedAt
		}
	}
	return s.now()
}

// checkSensor is the sensor that claimed the retest's check command (nil when
// none did, or it cannot be read).
func (s *Service) checkSensor(ctx context.Context, rt *retestdom.Retest) *shared.ID {
	if rt.CheckCommandID == nil {
		return nil
	}
	c, err := s.commands.GetByTenantAndID(ctx, rt.TenantID, *rt.CheckCommandID)
	if err != nil || c == nil {
		return nil
	}
	return c.SensorID
}

// applyDrift makes a conclusive verdict inconclusive when the re-run cannot
// be tied to the template the finding was last seen with. A baseline that
// cannot be read fails closed.
func (s *Service) applyDrift(ctx context.Context, rt *retestdom.Retest, v retestdom.Verdict, digest string, requireDigest bool) retestdom.Verdict {
	if !v.Outcome.Conclusive() {
		return v
	}
	baseline, err := s.templateBaseline(ctx, rt)
	if err != nil {
		return retestdom.Inconclusive(retestdom.ReasonTemplateChanged, "the finding's template baseline could not be read")
	}
	return retestdom.ApplyTemplateDrift(v, baseline, digest, requireDigest)
}

// applyCheck applies the calibration rule to a custom check's verdict and
// calibrates the check on a match of the content that was sent. A
// calibration that cannot be read fails closed (no fix proven).
func (s *Service) applyCheck(ctx context.Context, rt *retestdom.Retest, v retestdom.Verdict, digest string) retestdom.Verdict {
	calibrated := ""
	if s.checks != nil && v.Outcome == retestdom.OutcomeConfirmedFixed {
		c, err := s.checks.CalibratedDigest(ctx, rt.TenantID, rt.FindingID, *rt.CheckID)
		if err != nil {
			return retestdom.Inconclusive(retestdom.ReasonError, "the retest check's calibration could not be read")
		}
		calibrated = c
	}
	v = retestdom.ApplyCheckCalibration(v, rt.CheckDigest, digest, calibrated)
	if v.Outcome == retestdom.OutcomeStillVulnerable && s.checks != nil {
		if err := s.checks.MarkCalibrated(ctx, rt.TenantID, *rt.CheckID, rt.CheckDigest); err != nil {
			s.logger.Warn("retest check not calibrated", "retest_id", rt.ID.String(), "error", err)
		}
	}
	return v
}

// CheckEndpoint is the URL a custom check's first request goes to: the
// retest's target (an origin) and the check's path.
func CheckEndpoint(target, path string) string {
	if path == "" {
		path = "/"
	}
	return strings.TrimRight(target, "/") + path
}

// settleClass is what the settlement needs to know about the finding: whether
// the platform template that matched it is of the exposure class (from the
// template tags the scanner recorded at the sighting, never the finding's
// editable tags; a custom check never is) and whether its previous completed
// retest, at least MinDenialGap and at most MaxDenialAge ago and after the finding's last
// sighting or reopening, was an origin refusal of the same check.
// Anything unreadable gives the careful answer.
func (s *Service) settleClass(ctx context.Context, rt *retestdom.Retest, checkedAt time.Time) retestdom.Class {
	var cls retestdom.Class
	if rt.CheckID != nil {
		return cls
	}
	store, ok := s.findings.(vulnerability.TemplateProvenanceStore)
	if !ok {
		return cls
	}
	p, err := store.TemplateBaseline(ctx, rt.TenantID, rt.FindingID)
	if err != nil || !p.ExposureClass {
		return cls
	}
	cls.Exposure = true
	sightedAt := p.SightedAt
	prev, err := s.store.ListByFinding(ctx, rt.TenantID, rt.FindingID, 5)
	if err != nil {
		return cls
	}
	for _, p := range prev {
		if p.ID == rt.ID || p.Status != retestdom.StatusCompleted {
			continue
		}
		cls.PriorAccessDenied = p.Outcome == retestdom.OutcomeInconclusive &&
			p.ReasonCode == retestdom.ReasonAccessDenied && p.TemplateID == rt.TemplateID && p.Target == rt.Target &&
			p.CompletedAt != nil && checkedAt.Sub(*p.CompletedAt) >= retestdom.MinDenialGap &&
			// A denial counts only when it is recent and the finding was not
			// seen or reopened since: a sighting after it shows the page was
			// reachable, so the refusal is no longer the first of a pair.
			checkedAt.Sub(*p.CompletedAt) <= retestdom.MaxDenialAge && p.CompletedAt.After(sightedAt)
		break
	}
	return cls
}

// storeAttempt keeps what the re-run reported it sent and received.
func (s *Service) storeAttempt(ctx context.Context, rt *retestdom.Retest, items []evidence.Item, digest string) {
	if s.evidence == nil || len(items) == 0 {
		return
	}
	tool := nucleiTool
	if rt.Method == retestdom.MethodTool && rt.CheckID == nil {
		tool = ""
		if f, err := s.findings.GetByID(ctx, rt.TenantID, rt.FindingID); err == nil && f != nil {
			tool = f.ToolName()
		}
	}
	s.evidence.StoreRetest(ctx, rt.TenantID, rt.FindingID, rt.ID, items, evidenceapp.Meta{
		ToolName: tool, RuleID: rt.TemplateID, TemplateDigest: digest,
	})
}

// readToolRetest reads a retest's check command when it is a tool retest (ok;
// a retest command of the retest's tenant). It returns the command (nil when
// it is gone) and whether it is terminal. ok is false for a validate retest,
// and when the command cannot be read (the validate path then treats it as a
// missing result).
func (s *Service) readToolRetest(ctx context.Context, rt *retestdom.Retest) (cmd *commanddom.Command, done, ok bool) {
	if rt.CheckCommandID == nil {
		return nil, true, rt.Method == retestdom.MethodTool
	}
	c, err := s.commands.GetByTenantAndID(ctx, rt.TenantID, *rt.CheckCommandID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) && rt.ReachCommandID == nil && rt.Method == retestdom.MethodTool {
			return nil, true, true
		}
		return nil, false, false
	}
	if c.Type != commanddom.CommandTypeRetest {
		return nil, false, false
	}
	switch c.Status {
	case commanddom.CommandStatusCompleted, commanddom.CommandStatusFailed,
		commanddom.CommandStatusExpired, commanddom.CommandStatusCanceled:
		return c, true, true
	default:
		return c, false, true
	}
}

func nonEmptyStr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// readCheck returns a command's result and whether the command is terminal. A
// missing, failed, expired or canceled command (or one with no outcome) is a
// Missing result; a command still queued or running is not terminal.
func (s *Service) readCheck(ctx context.Context, tenantID shared.ID, id *shared.ID) (retestdom.CheckResult, bool) {
	if id == nil {
		return retestdom.CheckResult{Missing: true}, true
	}
	cmd, err := s.commands.GetByTenantAndID(ctx, tenantID, *id)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return retestdom.CheckResult{Missing: true}, true
		}
		s.logger.Warn("retest command lookup failed", "command_id", id.String(), "error", err)
		return retestdom.CheckResult{Missing: true}, false
	}
	switch cmd.Status {
	case commanddom.CommandStatusCompleted:
		outcome, summary, digest, items, requests := commandOutcome(cmd.Result)
		if outcome == "" {
			return retestdom.CheckResult{Missing: true}, true
		}
		stopped, _ := commanddom.RunStopped(cmd.Result)
		return retestdom.CheckResult{Outcome: outcome, Summary: summary, TemplateDigest: digest, Evidence: items, Requests: requests, Stopped: stopped}, true
	case commanddom.CommandStatusFailed, commanddom.CommandStatusExpired, commanddom.CommandStatusCanceled:
		return retestdom.CheckResult{Missing: true, Summary: cmd.ErrorMessage}, true
	default:
		return retestdom.CheckResult{Missing: true}, false
	}
}

// commandOutcome extracts outcome/summary from a validate command's result. The
// SDK poller nests an executor's metadata under "metadata"; a client completing
// the command directly may put it at the top level. Same rule as the
// validation completion hook. The attempt's proof is evidence.evidence_items
// (CTIS 1.6 items), normalized.
func commandOutcome(raw json.RawMessage) (outcome, summary, templateDigest string, items []evidence.Item, requests []retestdom.RequestResult) {
	if len(raw) == 0 {
		return "", "", "", nil, nil
	}
	var result struct {
		validation.ValidateResultPayload
		Metadata validation.ValidateResultPayload `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", "", "", nil, nil
	}
	v := result.ValidateResultPayload
	if v.Outcome == "" {
		v = result.Metadata
	}
	// The template the re-run used (sensor#134, research/18 O6); sanitized:
	// anything that is not a sha256 digest counts as not reported.
	if d, ok := v.Evidence["template_digest"].(string); ok {
		templateDigest = vulnerability.SanitizeTemplateDigest(d)
	}
	if rawItems, ok := v.Evidence["evidence_items"]; ok {
		if b, err := json.Marshal(rawItems); err == nil {
			for _, it := range evidence.DecodeList(b, evidence.MaxItemsPerRetest) {
				if n, ok := evidence.Normalize(it); ok {
					items = append(items, n)
				}
			}
		}
	}
	requests = retestdom.DecodeRequestsFromAny(v.Evidence["requests"])
	return v.Outcome, v.Summary, templateDigest, items, requests
}

// templateBaseline is the template digest recorded at the finding's last
// sighting ("" when none was recorded, or the finding store records no
// provenance). A read error is returned: the caller fails closed.
func (s *Service) templateBaseline(ctx context.Context, rt *retestdom.Retest) (string, error) {
	store, ok := s.findings.(vulnerability.TemplateProvenanceStore)
	if !ok {
		return "", nil
	}
	p, err := store.TemplateBaseline(ctx, rt.TenantID, rt.FindingID)
	if err != nil {
		s.logger.Warn("retest: cannot read the finding's template baseline", "finding_id", rt.FindingID.String(), "error", err)
		return "", err
	}
	return vulnerability.SanitizeTemplateDigest(p.TemplateDigest), nil
}

// settle completes the retest: the finding moves per the outcome (decided under
// the row lock from its current status) and the completion is written with the
// actor "system: retest".
func (s *Service) settle(ctx context.Context, rt *retestdom.Retest, v retestdom.Verdict, checkedAt time.Time) (bool, error) {
	if v.Outcome.FoundNothing() {
		path, err := s.store.NetworkPath(ctx, rt)
		if err != nil {
			s.logger.Warn("retest: cannot compare the network path; it counts as unknown", "finding_id", rt.FindingID.String(), "error", err)
			path = retestdom.PathUnknown
		}
		v = retestdom.ApplyNetworkPath(v, path, rt.Trigger)
	}
	outcome, reason := v.Outcome, evidence.RedactText(v.Reason)
	autoResolve := s.policy != nil && s.policy.AutoResolve(ctx, rt.TenantID)
	var resolvedBy *shared.ID
	if rt.Trigger == retestdom.TriggerManual {
		resolvedBy = rt.RequestedBy
	}
	changes := map[string]any{
		"retest_id":   rt.ID.String(),
		"trigger":     string(rt.Trigger),
		"outcome":     string(outcome),
		"reason_code": string(v.Code),
		"reason":      reason,
		"template_id": rt.TemplateID,
		"target":      rt.Target,
		"actor":       retestdom.ActorName,
	}
	if rt.Method != "" {
		changes["method"] = rt.Method
	}
	if rt.EndpointSource != "" {
		changes["endpoint_source"] = string(rt.EndpointSource)
	}
	if len(v.OtherPaths) > 0 {
		// The other paths the check matched at (outcome still_exposed_elsewhere):
		// kept on the activity so a person can open a finding for each.
		changes["other_paths"] = v.OtherPaths
	}
	if rt.CheckID != nil {
		changes["retest_check_id"] = rt.CheckID.String()
		changes["check_digest"] = rt.CheckDigest
	}
	if rt.RequestedBy != nil {
		changes["requested_by"] = rt.RequestedBy.String()
	}
	if rt.CheckCommandID != nil {
		changes["check_command_id"] = rt.CheckCommandID.String()
	}
	if rt.ReachCommandID != nil {
		changes["reach_command_id"] = rt.ReachCommandID.String()
	}
	if rt.SensorID != nil {
		changes["sensor_id"] = rt.SensorID.String()
	}
	// A confirmed fix the tenant lets resolve still passes the organization's
	// closing mode: review proposes it to a person, off keeps it open.
	decision := ""
	if autoResolve && outcome == retestdom.OutcomeConfirmedFixed {
		decision = s.closureDecision(ctx, rt.TenantID, rt.FindingID)
		// A fix a block could also produce is never closed without a person.
		if v.Weak && decision == closureDecisionClose {
			decision = closureDecisionPropose
		}
		autoResolve = decision == closureDecisionClose
		changes["closure_decision"] = decision
	}
	source := activitySource(rt.Trigger)
	var regression bool
	res, err := s.store.Settle(ctx, retestdom.SettleInput{
		TenantID: rt.TenantID, RetestID: rt.ID, FindingID: rt.FindingID, Trigger: rt.Trigger,
		Outcome: outcome, ReasonCode: v.Code, Reason: reason, SensorID: rt.SensorID, ResolvedBy: resolvedBy, TemplateID: rt.TemplateID, CheckedAt: checkedAt,
		Decide: func(current vulnerability.FindingStatus) retestdom.SettleDecision {
			next, change := retestdom.NextStatus(current, outcome, autoResolve)
			regression = change && retestdom.IsRegression(current, next)
			if regression {
				changes["regression"] = true
			}
			return retestdom.SettleDecision{Next: next, Change: change}
		},
		Activity: changes,
		Source:   source,
	})
	if err != nil {
		return false, err
	}
	if res.Stale {
		// A scan sighted the finding after the check ran: the repository
		// recorded the attempt as inconclusive and moved nothing.
		v = retestdom.StaleFixVerdict()
		outcome = v.Outcome
	}
	if res.Applied && !res.Stale && !res.Moved && len(res.StillSeenBy) == 0 && decision == closureDecisionPropose && retestdom.EligibleStatus(res.PriorStatus) &&
		res.PriorStatus != vulnerability.FindingStatusResolved {
		s.proposeFix(ctx, rt, checkedAt)
	}
	if res.Applied {
		s.finishRun(ctx, rt, v)
		s.logger.Info("retest settled", "tenant_id", rt.TenantID.String(), "finding_id", rt.FindingID.String(),
			"retest_id", rt.ID.String(), "outcome", string(outcome), "from", string(res.PriorStatus),
			"to", string(res.ResultStatus), "regression", regression)
		if res.Moved {
			s.followUp(ctx, rt, res, regression, reason)
		}
	}
	return res.Applied, nil
}

// followUp runs after a retest moved a finding: a regression gets a fresh SLA
// deadline (D2), and a fix, a regression or a rejected fix is announced on the
// linked ticket and through notifications. Best-effort.
func (s *Service) followUp(ctx context.Context, rt *retestdom.Retest, res retestdom.SettleResult, regression bool, reason string) {
	if regression && s.regressionSLA != nil {
		if _, err := s.regressionSLA.RestartForRegression(ctx, rt.TenantID, []shared.ID{rt.FindingID}, "retest"); err != nil {
			s.logger.Warn("retest: SLA restart failed", "finding_id", rt.FindingID.String(), "error", err)
		}
	}
	if s.announcer == nil {
		return
	}
	kind := ChangeKind("")
	switch {
	case res.ResultStatus == vulnerability.FindingStatusResolved:
		kind = ChangeFixed
	case regression:
		kind = ChangeRegression
	case res.PriorStatus == vulnerability.FindingStatusFixApplied:
		kind = ChangeFixRejected
	default:
		return // a refuted validation downgrade: no one closed it, nothing to announce
	}
	detail := fmt.Sprintf("Retest of template %s against %s: %s.", rt.TemplateID, rt.Target, reason)
	if rt.Method == retestdom.MethodTool {
		detail = fmt.Sprintf("Retest of rule %s by its tool against %s: %s.", rt.TemplateID, rt.Target, reason)
	}
	if rt.CheckID != nil {
		detail = fmt.Sprintf("Retest with the custom check %s (%s) against %s: %s.", rt.TemplateID, rt.CheckDigest, rt.Target, reason)
	}
	if rt.Method == retestdom.MethodVersion {
		detail = fmt.Sprintf("Version re-check of %s on %s: %s.", rt.TemplateID, rt.Target, reason)
	}
	s.announcer.Announce(ctx, Change{
		TenantID: rt.TenantID, FindingID: rt.FindingID, Kind: kind, Source: "retest",
		Detail: detail,
	})
}

// activitySource is the activity source a retest's entries are written with.
func activitySource(t retestdom.Trigger) vulnerability.ActivitySource {
	switch t {
	case retestdom.TriggerManual:
		return vulnerability.SourceAPI
	case retestdom.TriggerProofOfFix:
		return vulnerability.SourceAuto
	default:
		return vulnerability.SourceScheduled
	}
}

// hostOf returns the host part of an asset name (a bare host, host:port or URL).
func hostOf(name string) string { return asset.HostOf(name) }

// startRun records the retest's run (kind retest) and links it to the
// retest. Best-effort: a retest whose run could not be recorded still runs,
// it is only missing from Runs.
func (s *Service) startRun(ctx context.Context, rt *retestdom.Retest) runRef {
	if s.runs == nil {
		return runRef{}
	}
	runID, stepID, err := s.runs.StartRetestRun(ctx, rt)
	if err != nil {
		s.logger.Warn("failed to record the retest run", "retest_id", rt.ID.String(), "error", err)
		return runRef{}
	}
	rt.RunID = &runID
	if l, ok := s.store.(runLinker); ok {
		if err := l.SetRun(ctx, rt.TenantID, rt.ID, runID); err != nil {
			s.logger.Warn("failed to link the retest to its run", "retest_id", rt.ID.String(), "error", err)
		}
	}
	return runRef{run: runID, step: stepID}
}

// finishRun settles the retest's run with the verdict: a verdict (fixed,
// not reproduced, still vulnerable, exposed at another path) completes it, and
// so does an inconclusive one the tool ran to the end (the run carries the
// result). A tool that could not run the check blocks it; a retest that
// produced no result, or whose target did not answer, fails it with the reason.
func (s *Service) finishRun(ctx context.Context, rt *retestdom.Retest, v retestdom.Verdict) {
	// A version re-check's run is its fingerprint scan, which the scan run
	// service settles itself.
	if s.runs == nil || rt.RunID == nil || rt.Method == retestdom.MethodVersion {
		return
	}
	succeeded := v.Outcome != retestdom.OutcomeInconclusive
	// The reason can quote what a sensor reported; a platform sensor may have
	// run the check, so its own addresses and paths are masked on the run
	// (the run is shown on the Runs page, beside platform-run scans).
	msg := sensordom.RedactPlatformText(evidence.RedactText(v.Reason))
	if f, ok := s.runs.(unableRunFinisher); ok && v.Outcome == retestdom.OutcomeInconclusive && v.Code.ToolUnable() {
		if err := f.FinishRetestRunUnable(ctx, rt.TenantID, *rt.RunID, msg, RunCodeToolUnable); err != nil {
			s.logger.Warn("failed to settle the retest run", "retest_id", rt.ID.String(), "run_id", rt.RunID.String(), "error", err)
		}
		return
	}
	// A retest whose tool ran to the end and concluded "inconclusive" (the
	// endpoint answered something that proves nothing, a CDN block, another
	// path was checked) completed: it is not a failure of the tool, the sensor
	// or the platform. Failed stays for a retest that produced no result.
	if f, ok := s.runs.(resultRunFinisher); ok && v.Code != retestdom.ReasonNoResult && v.Code != retestdom.ReasonUnreachable &&
		(v.Outcome == retestdom.OutcomeInconclusive || v.Outcome == retestdom.OutcomeStillExposedElsewhere) {
		if err := f.FinishRetestRunResult(ctx, rt.TenantID, *rt.RunID, string(v.Outcome), string(v.Code)); err != nil {
			s.logger.Warn("failed to settle the retest run", "retest_id", rt.ID.String(), "run_id", rt.RunID.String(), "error", err)
		}
		return
	}
	if err := s.runs.FinishRetestRun(ctx, rt.TenantID, *rt.RunID, succeeded, msg, strings.ToUpper(string(v.Code))); err != nil {
		s.logger.Warn("failed to settle the retest run", "retest_id", rt.ID.String(), "run_id", rt.RunID.String(), "error", err)
	}
}
