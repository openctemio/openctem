package command

// The claim-time scope re-check (docs/architecture/active-probe-gate.md,
// "Re-check at claim"): a probing job (scan, validate, retest, connector
// scan) can wait in the queue while its scope
// changes (an exclusion added, a scope entry removed or its tier lowered, an
// asset's ownership rejected, a scan zone deleted or shrunk, the actor's act
// scope revoked). Before a sensor gets such a command, its targets pass the
// dispatch gate again with the inputs recorded when it was created
// (commanddom.DispatchGate). Targets the gate now refuses are taken out of
// the job; a job left with none is failed with SCOPE_CHANGED (or with
// NO_RESOLVING_TARGETS or TARGET_NOT_ONE_VALUE when the only reason is a
// fact about the targets: their names stopped resolving in DNS, or their
// text is not one target), and what waits on it (step,
// validation run, retest) hears about it. A gate that cannot decide withholds the job (fail closed):
// it stays pending for a later claim, and the command TTL is the backstop.
//
// One enforcement point: Poll, Claim and Acknowledge (claim by id) all call
// recheckScope; protocol v2 and v3 reach the command service only through
// them.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/onetarget"
)

// FailureScopeChanged is the step failure code of a job whose every target
// the claim-time re-check refused (scanrun failure class "scope").
const FailureScopeChanged = scanrundom.FailureScopeChanged

// ScopeGate is the dispatch gate (scan.Service.ResolveDispatchTargets).
type ScopeGate interface {
	ResolveDispatchTargets(ctx context.Context, in scanapp.DispatchTargetsInput) (*scanapp.DispatchTargets, error)
}

// FailureObserver is told about a command the re-check failed, to settle
// what waits on it as a sensor's failure would: the scan step, the
// validation run, the retest (the command handler, OnCommandFailed).
type FailureObserver interface {
	OnCommandFailed(ctx context.Context, cmd *commanddom.Command, message, code string)
}

// ScopeRecheckStore writes the re-check's outcome (the command repository).
// Both writes apply only while the command is still pending as read.
type ScopeRecheckStore interface {
	// NarrowPendingPayload writes the narrower payload while the command is
	// still pending with the payload that was read, and records note as a
	// command event in the same statement.
	NarrowPendingPayload(ctx context.Context, cmd *commanddom.Command, payload json.RawMessage, note commanddom.ChangeNote) (bool, error)
	FailPending(ctx context.Context, cmd *commanddom.Command, message string) (bool, error)
}

// WithScopeRecheck makes Poll, Claim and Acknowledge re-check the targets of
// every command that records a dispatch gate (and every scan command) with
// g before a sensor gets it. Without it no command
// is re-checked.
func WithScopeRecheck(g ScopeGate) Option {
	return func(s *Service) { s.scopeGate = g }
}

// SetFailureObserver wires who hears about a command the re-check failed
// (the command handler is built after the command service).
func (s *Service) SetFailureObserver(o FailureObserver) { s.failures = o }

// maxRecheckTargets bounds one gate call (the gate's per-run limit); a
// larger batch of commands is split.
const maxRecheckTargets = 10000

// ErrScopeChanged: every target of the command was refused when it was
// claimed. It reads as "claimed" (command-claimed), so the sensor drops it;
// the command is failed with SCOPE_CHANGED.
var ErrScopeChanged = fmt.Errorf("%w (%w): the scope of this job changed and none of its targets may be scanned",
	ErrCommandClaimed, shared.ErrConflict)

// ErrNoResolvingTargets: no target name of the command resolves in DNS
// any more. It reads as "claimed", so the sensor drops it; the command is
// failed with NO_RESOLVING_TARGETS.
var ErrNoResolvingTargets = fmt.Errorf("%w (%w): none of this job's target names resolves in DNS now",
	ErrCommandClaimed, shared.ErrConflict)

// ErrNotOneTarget: no target of the command is one value. It reads as
// "claimed", so the sensor drops it; the command is failed with
// TARGET_NOT_ONE_VALUE.
var ErrNotOneTarget = fmt.Errorf("%w (%w): none of this job's targets is one value",
	ErrCommandClaimed, shared.ErrConflict)

// ErrScopeRecheckUnavailable: the re-check could not decide. It reads as
// "claimed"; the command stays pending for a later claim.
var ErrScopeRecheckUnavailable = fmt.Errorf("%w (%w): the job's scope could not be checked; try later",
	ErrCommandClaimed, shared.ErrConflict)

// recheckOutcome is the re-check's decision for one command.
type recheckOutcome int

const (
	recheckKeep     recheckOutcome = iota // hand out (maybe narrowed)
	recheckFailed                         // failed (SCOPE_CHANGED, GATE_RECORD_MISSING)
	recheckEnded                          // failed for a fact about the targets (NO_RESOLVING_TARGETS)
	recheckNotOne                         // failed: no target is one value (TARGET_NOT_ONE_VALUE)
	recheckWithheld                       // not decided, or changed meanwhile: stays pending
)

// recheckJob is one command under re-check.
type recheckJob struct {
	cmd     *commanddom.Command
	targets []string
	gate    commanddom.DispatchGate
	// job is the command's tool and port settings, checked against port-
	// and path-limited scope entries.
	job scopedom.JobShape
	// platform: the job is for platform sensors (ownership confirmation
	// applies on the hosted service, attribution.Placement).
	platform bool
}

// recheckKey groups jobs the gate can decide in one call.
type recheckKey struct {
	gate     commanddom.DispatchGate
	job      scopedom.JobShape
	platform bool
	// zone is the command's scan zone when its scan picked one.
	zone string
}

// platformJob reports whether c runs on platform sensors: a job queued for
// them, or any job a shared sensor claims (the caller marks the context).
func platformJob(ctx context.Context, c *commanddom.Command) bool {
	return c.IsPlatformJob || attribution.PlacementOf(ctx) == attribution.PlacementPlatform
}

// jobShapeOf reads a command's tool and port settings as the sensor's
// admission check does (sensordom.JobOf), plus whether it asks for a
// "top N" port list.
func jobShapeOf(c *commanddom.Command) scopedom.JobShape {
	j := sensordom.JobOf(string(c.Type), c.Payload)
	shape := scopedom.JobShape{Tool: j.Tool, Capability: j.Capability, Ports: j.Ports, CustomTemplates: j.CustomTemplates > 0, Interactsh: j.Interactsh}
	var p struct {
		Config        map[string]any `json:"config"`
		ScannerConfig map[string]any `json:"scanner_config"`
	}
	if json.Unmarshal(c.Payload, &p) != nil {
		shape.Settings = scopedom.SettingsUnreadable
		return shape
	}
	// Either map may carry the port settings (commanddom.PayloadPortSettings
	// reads both); a list in scanner_config alone still limits the job.
	if shape.Ports == "" {
		shape.Ports, _ = commanddom.PayloadPortSettings(c.Payload)
	}
	for _, cfg := range []map[string]any{p.Config, p.ScannerConfig} {
		switch v := cfg["top_ports"].(type) {
		case nil:
		case string:
			shape.TopPorts = shape.TopPorts || strings.TrimSpace(v) != ""
		case float64:
			shape.TopPorts = shape.TopPorts || v != 0
		default:
			shape.TopPorts = true
		}
	}
	merged, ok := scopedom.LowImpactConfig(p.Config, p.ScannerConfig)
	switch {
	case !ok:
		shape.Settings = scopedom.SettingsUnreadable
	case len(merged) > 0:
		b, err := json.Marshal(merged) // map keys are sorted: canonical
		if err != nil {
			shape.Settings = scopedom.SettingsUnreadable
		} else {
			shape.Settings = string(b)
		}
	}
	return shape
}

// recheckScope re-checks cmds for sensorID and returns those to hand out, in
// order: unchanged, or with a narrowed payload. Commands it failed or
// withheld are left out.
func (s *Service) recheckScope(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, cmds []*commanddom.Command) []*commanddom.Command {
	if (s.scopeGate == nil && s.activeScan == nil && s.webScope == nil) || len(cmds) == 0 {
		return cmds
	}
	out, _ := s.recheck(ctx, tenantID, sensorID, cmds)
	return out
}

// recheckOne re-checks one command a sensor claims by id. It returns the
// command to hand out (maybe narrowed) or ErrScopeChanged /
// ErrScopeRecheckUnavailable.
func (s *Service) recheckOne(ctx context.Context, sensorID shared.ID, cmd *commanddom.Command) (*commanddom.Command, error) {
	if s.scopeGate == nil && s.activeScan == nil && s.webScope == nil {
		return cmd, nil
	}
	out, outcomes := s.recheck(ctx, cmd.TenantID, &sensorID, []*commanddom.Command{cmd})
	if len(out) == 1 {
		return out[0], nil
	}
	switch outcomes[cmd.ID] {
	case recheckFailed:
		return nil, ErrScopeChanged
	case recheckEnded:
		return nil, ErrNoResolvingTargets
	case recheckNotOne:
		return nil, ErrNotOneTarget
	}
	return nil, ErrScopeRecheckUnavailable
}

func (s *Service) recheck(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, cmds []*commanddom.Command) ([]*commanddom.Command, map[shared.ID]recheckOutcome) {
	outcomes := make(map[shared.ID]recheckOutcome, len(cmds))
	replaced := map[shared.ID]*commanddom.Command{}
	jobs := make([]recheckJob, 0, len(cmds))
	enforced := s.enforcesLimits(ctx, tenantID, sensorID)
	var active *activeScanState // read once, for the tenant, at the first probe
	for _, c := range cmds {
		if !c.TenantID.Equals(tenantID) {
			// Never another tenant's command (the poll is tenant-scoped;
			// this keeps the re-check from ever acting across tenants).
			outcomes[c.ID] = recheckWithheld
			continue
		}
		targets, unread := commanddom.ReadTargetNames(c.Payload)
		if unread != nil && commanddom.NamesTargets(c.Type) && (c.DispatchGate != nil || c.Type == commanddom.CommandTypeScan) {
			// Nobody can check what such a job would scan: it ends here, as
			// the guard at creation refuses it (scope.WebJobGuard).
			if outcomes[c.ID] = s.failAtClaim(ctx, c, targetsUnreadableMessage, scanrundom.FailureNotOneTarget); outcomes[c.ID] == recheckFailed {
				outcomes[c.ID] = recheckNotOne
			}
			continue
		}
		// Passive only: a probe of an organization without active scanning
		// is never handed out (active_scanning.go). Before the scope gate,
		// which may be unwired; the tier is the server's own.
		if s.activeScan != nil && probeTier(c, nil) > 0 {
			if active == nil {
				st := s.activeScanning(ctx, tenantID)
				active = &st
			}
			if o := s.activeScanningRecheck(ctx, c, *active); o != recheckKeep {
				outcomes[c.ID] = o
				continue
			}
		}
		if s.scopeGate == nil {
			continue
		}
		gate, ok := recheckGateOf(c)
		if !ok {
			continue
		}
		if max, capped := gate.IntensityMaxTier(); capped && gate.Tier > max {
			// Never dispatched above the scan's intensity (RFC-071): the
			// queue never builds such a job; this refuses one that exists.
			outcomes[c.ID] = s.failAtClaim(ctx, c, intensityExceededMessage, FailureIntensityExceeded)
			continue
		}
		if len(targets) == 0 {
			if c.DispatchGate == nil && c.Type != commanddom.CommandTypeScan {
				// A probe queued before records existed whose targets
				// cannot be read: nothing may go out unchecked.
				outcomes[c.ID] = s.failAtClaim(ctx, c, gateRecordMissingMessage, FailureGateRecordMissing)
			}
			continue
		}
		shape := jobShapeOf(c)
		shape.LimitsEnforced = enforced
		jobs = append(jobs, recheckJob{cmd: c, targets: targets, gate: gate, job: shape, platform: platformJob(ctx, c)})
	}
	for _, batch := range recheckBatches(jobs) {
		s.recheckBatch(ctx, tenantID, sensorID, batch, outcomes, replaced)
	}
	out := cmds[:0:0]
	for _, c := range cmds {
		if outcomes[c.ID] != recheckKeep {
			continue
		}
		if r, ok := replaced[c.ID]; ok {
			c = r
		}
		if s.webScope != nil {
			next, o := s.refreshAtClaim(ctx, c)
			if outcomes[c.ID] = o; o != recheckKeep {
				continue
			}
			c = next
		}
		out = append(out, c)
	}
	return out, outcomes
}

// recheckGateOf is the gate a command is re-checked with: its record, or
// the baseline for a scan command created without one. Other commands
// without a record are not re-checked.
func recheckGateOf(c *commanddom.Command) (commanddom.DispatchGate, bool) {
	if c.DispatchGate != nil {
		return *c.DispatchGate, true
	}
	return commanddom.StrictDispatchGateFor(c.Type)
}

// FailureGateRecordMissing is the failure code of a probing job queued
// without a record whose targets cannot be read to re-check them.
const FailureGateRecordMissing = scanrundom.FailureGateRecordMissing

// FailureIntensityExceeded is the failure code of a job whose tier is
// above the scan intensity it was queued under (RFC-071).
const FailureIntensityExceeded = scanrundom.FailureIntensityExceeded

// intensityExceededMessage is the error recorded on such a job.
const intensityExceededMessage = FailureIntensityExceeded +
	": this job probes above its scan's intensity and is never dispatched"

// gateRecordMissingMessage is the error recorded on such a job.
const gateRecordMissingMessage = FailureGateRecordMissing +
	": this job was queued before its scope check was recorded and its targets cannot be checked now; create it again"

// pinnedZoneOf is the scan zone a job's scan picked ("" when it did not):
// the gate record says whether the zone was picked, the command holds it.
func pinnedZoneOf(j recheckJob) string {
	if !j.gate.ZonePinned || j.cmd.ScanZoneID == nil {
		return ""
	}
	return j.cmd.ScanZoneID.String()
}

// recheckBatches groups the jobs that share a gate record, so the gate runs
// once per group (a step's chunks share one), split at maxRecheckTargets.
func recheckBatches(jobs []recheckJob) [][]recheckJob {
	index := map[recheckKey]int{}
	var groups [][]recheckJob
	sizes := []int{}
	for _, j := range jobs {
		key := recheckKey{gate: j.gate, job: j.job, platform: j.platform, zone: pinnedZoneOf(j)}
		i, ok := index[key]
		if !ok || sizes[i]+len(j.targets) > maxRecheckTargets {
			groups = append(groups, nil)
			sizes = append(sizes, 0)
			i = len(groups) - 1
			index[key] = i
		}
		groups[i] = append(groups[i], j)
		sizes[i] += len(j.targets)
	}
	return groups
}

// recheckBatch runs the gate once for jobs (same record) and settles each.
func (s *Service) recheckBatch(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, jobs []recheckJob,
	outcomes map[shared.ID]recheckOutcome, replaced map[shared.ID]*commanddom.Command,
) {
	verdict, err := s.gateVerdict(ctx, tenantID, sensorID, jobs)
	if err != nil {
		s.withholdAll(jobs, outcomes, "the dispatch gate could not decide", err)
		return
	}
	for _, j := range jobs {
		s.settle(ctx, j, verdict, outcomes, replaced)
	}
}

// gateVerdict asks the dispatch gate about the targets of jobs that share a
// gate record. An error means it could not decide.
func (s *Service) gateVerdict(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, jobs []recheckJob) (targetVerdict, error) {
	g := jobs[0].gate
	tier := scopedom.Tier(g.Tier)
	in := scanapp.DispatchTargetsInput{
		TenantID: tenantID, SensorID: sensorID, Path: "claim_recheck",
		AllowNonNetworkTargets: !g.Validated, SkipZoneRouting: g.NoZoneRouting,
		Tier: &tier, PassiveOnly: g.Passive, ActScope: g.ActScope,
		SystemPolicy: g.SystemPolicy,
		Placement:    attribution.PlacementTenant,
	}
	if jobs[0].platform {
		in.Placement = attribution.PlacementPlatform
	}
	if jobs[0].cmd.ScanZoneID != nil && pinnedZoneOf(jobs[0]) != "" {
		// The scan picked this zone: its targets are routed inside it, as
		// the trigger routed them (a target several sites hold is not
		// ambiguous for such a scan).
		in.PinnedZoneID = jobs[0].cmd.ScanZoneID
	}
	if g.ActScope && g.Actor == "" && g.SystemPolicy == "" {
		return targetVerdict{}, errors.New("the job has no recorded actor and no system authority")
	}
	job := jobs[0].job
	in.Job = &job
	if g.ActScope && g.Actor != "" {
		actor, err := shared.IDFromString(g.Actor)
		if err != nil || actor.IsZero() {
			return targetVerdict{}, errors.New("the recorded actor is not a user id")
		}
		in.FallbackUser = &actor
	}
	for _, j := range jobs {
		in.Targets = append(in.Targets, j.targets...)
	}
	d, err := s.scopeGate.ResolveDispatchTargets(ctx, in)
	if err != nil {
		return targetVerdict{}, err
	}
	if d == nil {
		return targetVerdict{}, errors.New("the dispatch gate gave no answer")
	}
	return newTargetVerdict(d), nil
}

func (s *Service) withholdAll(jobs []recheckJob, outcomes map[shared.ID]recheckOutcome, why string, err error) {
	for _, j := range jobs {
		outcomes[j.cmd.ID] = recheckWithheld
	}
	s.logger.Warn("SECURITY: claim-time scope re-check failed; withholding the jobs",
		"tenant_id", jobs[0].cmd.TenantID.String(), "commands", len(jobs), "reason", why, "error", err)
}

// targetVerdict is the gate's answer by lower-cased target.
type targetVerdict struct {
	allowed map[string]*shared.ID // allowed target -> its zone (nil: unzoned)
	refused map[string]string     // refused target -> refusal code
}

func newTargetVerdict(d *scanapp.DispatchTargets) targetVerdict {
	v := targetVerdict{allowed: make(map[string]*shared.ID, len(d.Allowed)), refused: map[string]string{}}
	for _, t := range d.Allowed {
		var zone *shared.ID
		if z := d.Zone(t); z != nil {
			id := z.ID
			zone = &id
		}
		v.allowed[strings.ToLower(t)] = zone
	}
	for _, t := range d.Excluded {
		v.refused[strings.ToLower(t)] = scopedom.RefusalExcluded
	}
	for _, r := range d.Refused {
		v.refused[strings.ToLower(r.Target)] = r.Code
	}
	return v
}

// codeZoneChanged: the target now routes to another scan zone than the one
// the job was routed to (or into or out of every zone).
const codeZoneChanged = "zone_changed"

// split divides a job's targets into the ones it may still scan and the
// refused ones (target -> code).
func (v targetVerdict) split(j recheckJob) ([]string, map[string]string) {
	kept := make([]string, 0, len(j.targets))
	refused := map[string]string{}
	for _, t := range j.targets {
		key := strings.ToLower(strings.TrimSpace(t))
		zone, ok := v.allowed[key]
		switch {
		case !ok:
			code := v.refused[key]
			if code == "" {
				code = scopedom.RefusalInvalidTarget
			}
			refused[t] = code
		case !sameZone(j.cmd.ScanZoneID, zone):
			refused[t] = codeZoneChanged
		default:
			kept = append(kept, t)
		}
	}
	return kept, refused
}

func sameZone(a, b *shared.ID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equals(*b)
}

// settle applies the verdict to one job: hand it out as is, narrowed, or
// fail it.
func (s *Service) settle(ctx context.Context, j recheckJob, v targetVerdict,
	outcomes map[shared.ID]recheckOutcome, replaced map[shared.ID]*commanddom.Command,
) {
	kept, refused := v.split(j)
	if len(refused) == 0 {
		outcomes[j.cmd.ID] = recheckKeep
		return
	}
	if len(kept) == 0 && clampable(refused) && s.clampAtClaim(ctx, j, refused, outcomes, replaced) {
		return
	}
	if !j.job.LimitsEnforced && s.jobs != nil && s.limits != nil && hasCode(refused, scopedom.RefusalConstrained) {

		// A sensor that enforces scope limits may run this job inside them:
		// it stays pending for one rather than being narrowed or failed.
		outcomes[j.cmd.ID] = recheckWithheld
		s.logger.Info("job withheld at claim: its targets are limited to some ports or paths and this sensor does not enforce scope limits",
			"tenant_id", j.cmd.TenantID.String(), "command_id", j.cmd.ID.String())
		return
	}
	store, ok := s.repo.(ScopeRecheckStore)
	if !ok {
		outcomes[j.cmd.ID] = recheckWithheld
		s.logger.Error("command repository cannot record a scope re-check; withholding the job",
			"command_id", j.cmd.ID.String())
		return
	}
	log := s.logger.With("tenant_id", j.cmd.TenantID.String(), "command_id", j.cmd.ID.String())
	if len(kept) == 0 {
		if onlyTargetSide(refused) {
			// Nothing about the scope changed: the names stopped resolving
			// while the job was queued. An honest outcome, not a scope one.
			outcomes[j.cmd.ID] = s.failAtClaim(ctx, j.cmd, noResolvingTargetsMessage(refused), FailureNoResolvingTargets)
			if outcomes[j.cmd.ID] == recheckFailed {
				outcomes[j.cmd.ID] = recheckEnded
				log.Info("job ended at claim: none of its target names resolves in DNS now",
					"type", string(j.cmd.Type), "refused", len(refused))
			}
			return
		}
		if onlyCode(refused, scopedom.RefusalNotOneTarget) {
			outcomes[j.cmd.ID] = s.failAtClaim(ctx, j.cmd, notOneTargetMessage(refused), scanrundom.FailureNotOneTarget)
			if outcomes[j.cmd.ID] == recheckFailed {
				outcomes[j.cmd.ID] = recheckNotOne
				log.Info("job ended at claim: none of its targets is one value",
					"type", string(j.cmd.Type), "refused", len(refused))
			}
			return
		}
		outcomes[j.cmd.ID] = s.failAtClaim(ctx, j.cmd, scopeChangedMessage(refused), FailureScopeChanged)
		if outcomes[j.cmd.ID] == recheckFailed {
			log.Warn("SECURITY: job failed at claim: its scope changed and no target may be scanned",
				"type", string(j.cmd.Type), "refused", len(refused), "codes", refusalCodes(refused))
		}
		return
	}
	payload, err := narrowPayload(j.cmd.Payload, kept)
	if err != nil {
		outcomes[j.cmd.ID] = recheckWithheld
		log.Warn("cannot narrow a job whose scope changed; withholding it", "error", err)
		return
	}
	note := commanddom.ChangeNote{Code: commanddom.NarrowedScopeCode, Message: narrowedMessage(len(refused), len(kept)+len(refused), refused)}
	if onlyCode(refused, scopedom.RefusalNotOneTarget) {
		note = commanddom.ChangeNote{Code: commanddom.NarrowedOneTargetCode,
			Message: fmt.Sprintf("%d of %d targets left out: %s", len(refused), len(kept)+len(refused), onetarget.ErrNotOne)}
	}
	won, err := store.NarrowPendingPayload(ctx, j.cmd, payload, note)
	if err != nil || !won {
		// Changed by another claim meanwhile: the next poll reads it anew.
		outcomes[j.cmd.ID] = recheckWithheld
		if err != nil {
			log.Warn("cannot narrow a job whose scope changed; withholding it", "error", err)
		}
		return
	}
	cp := *j.cmd
	cp.Payload = payload
	replaced[j.cmd.ID] = &cp
	outcomes[j.cmd.ID] = recheckKeep
	log.Warn("SECURITY: targets left out of a scan job at claim: its scope changed",
		"refused", len(refused), "kept", len(kept), "codes", refusalCodes(refused))
}

// reportScopeChanged hands a command the re-check failed to the failure
// observer, which settles its step, validation run or retest.
func (s *Service) reportScopeChanged(ctx context.Context, cmd *commanddom.Command, msg, code string) {
	if s.failures == nil {
		return
	}
	failed := *cmd
	failed.Fail(msg)
	s.failures.OnCommandFailed(context.WithoutCancel(ctx), &failed, msg, code)
}

// failAtClaim fails a pending command with msg (a conditional write, so a
// second or concurrent claim records nothing) and reports it to the
// failure observer with code. A command another writer changed, or a
// failed write, is withheld.
func (s *Service) failAtClaim(ctx context.Context, cmd *commanddom.Command, msg, code string) recheckOutcome {
	store, ok := s.repo.(ScopeRecheckStore)
	if !ok {
		s.logger.Error("command repository cannot record a scope re-check; withholding the job",
			"command_id", cmd.ID.String())
		return recheckWithheld
	}
	won, err := store.FailPending(ctx, cmd, msg)
	if err != nil || !won {
		if err != nil {
			s.logger.Warn("cannot fail a job at claim; withholding it", "command_id", cmd.ID.String(), "error", err)
		}
		return recheckWithheld
	}
	if code == FailureGateRecordMissing {
		s.logger.Warn("SECURITY: job without a scope record refused at claim",
			"tenant_id", cmd.TenantID.String(), "command_id", cmd.ID.String(), "type", string(cmd.Type))
	}
	s.reportScopeChanged(ctx, cmd, msg, code)
	return recheckFailed
}

// FailureNoResolvingTargets is the failure code of a job whose every target
// the re-check refused only because the name no longer resolves in DNS.
const FailureNoResolvingTargets = scanrundom.FailureNoResolvingTargets

// onlyTargetSide reports whether every refusal is a fact about the target
// (its name does not resolve) rather than about the scope: such a job ends
// as NO_RESOLVING_TARGETS, never SCOPE_CHANGED.
func onlyTargetSide(refused map[string]string) bool {
	return onlyCode(refused, scopedom.RefusalUnresolved)
}

// onlyCode reports whether every refusal has the code.
func onlyCode(refused map[string]string, code string) bool {
	for _, c := range refused {
		if c != code {
			return false
		}
	}
	return len(refused) > 0
}

// targetsUnreadableMessage is the error recorded on a job whose targets are in
// a form that cannot be read.
const targetsUnreadableMessage = scanrundom.FailureNotOneTarget +
	": the targets of this job cannot be read, so it was not sent to a sensor. Run the scan again."

// notOneTargetMessage is the error recorded on a job none of whose targets
// is one value: it was queued before every target was kept as one.
func notOneTargetMessage(refused map[string]string) string {
	return refusedListMessage(scanrundom.FailureNotOneTarget+
		": none of this job's targets is one address, range, name or URL. Run the scan again: ", refused)
}

// noResolvingTargetsMessage is the error recorded on such a job.
func noResolvingTargetsMessage(refused map[string]string) string {
	return refusedListMessage(FailureNoResolvingTargets+
		": none of this job's target names resolves in DNS now, so there is nothing to scan: ", refused)
}

// maxListedRefused bounds the targets a SCOPE_CHANGED message names.
const maxListedRefused = 10

// scopeChangedMessage is the error recorded on a failed command and its
// step: the refused targets with their refusal code.
func scopeChangedMessage(refused map[string]string) string {
	return refusedListMessage(FailureScopeChanged+
		": the scope changed while the job was queued and none of its targets may be scanned now: ", refused)
}

// narrowedMessage is the event message of a job narrowed at claim: how many
// of its targets were left out, of how many, and the refusal codes with
// their counts. The run timeline reads the two numbers from the start.
func narrowedMessage(left, total int, refused map[string]string) string {
	codes := refusalCodes(refused)
	names := make([]string, 0, len(codes))
	for c := range codes {
		names = append(names, c)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, c := range names {
		parts = append(parts, fmt.Sprintf("%s: %d", c, codes[c]))
	}
	return fmt.Sprintf("%d of %d targets left out: the scope changed while the job was queued (%s)",
		left, total, strings.Join(parts, ", "))
}

// refusedListMessage is prefix and the refused targets with their code,
// bounded.
func refusedListMessage(prefix string, refused map[string]string) string {
	targets := make([]string, 0, len(refused))
	for t := range refused {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	parts := make([]string, 0, min(len(targets), maxListedRefused))
	for i, t := range targets {
		if i == maxListedRefused {
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", t, refused[t]))
	}
	msg := prefix + strings.Join(parts, "; ")
	if n := len(targets) - len(parts); n > 0 {
		msg += fmt.Sprintf("; and %d more", n)
	}
	return truncateUTF8(msg, MaxFailErrorMessageBytes)
}

// refusalCodes counts the refusal codes (for the log).
func refusalCodes(refused map[string]string) map[string]int {
	out := map[string]int{}
	for _, c := range refused {
		out[c]++
	}
	return out
}

// payloadTargets are the targets a command payload names, trimmed and
// de-duplicated.
func payloadTargets(payload json.RawMessage) []string { return commanddom.PayloadTargetNames(payload) }

// narrowPayload keeps only the kept targets in a payload: in "targets" and
// "target" at the top level, in "context" (the run context a step carries)
// and in the tool settings ("config", "scanner_config", and the context's
// "scanner_config"), where a quick scan carries its target list too: a
// narrowed job never names a target it no longer runs on. "target" stays
// only when it is kept, or becomes the one target left. Everything else is
// unchanged (numbers keep their exact text).
func narrowPayload(payload json.RawMessage, kept []string) (json.RawMessage, error) {
	keep := make(map[string]bool, len(kept))
	for _, t := range kept {
		keep[strings.ToLower(strings.TrimSpace(t))] = true
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return nil, fmt.Errorf("decode command payload: %w", err)
	}
	narrowTargets(fields, keep)
	narrowSettingsTargets(fields, keep)
	if ctxFields, ok := fields["context"].(map[string]any); ok {
		narrowTargets(ctxFields, keep)
		narrowSettingsTargets(ctxFields, keep)
	}
	return json.Marshal(fields)
}

// narrowSettingsTargets narrows the target lists of the tool settings in
// fields ("config", "scanner_config").
func narrowSettingsTargets(fields map[string]any, keep map[string]bool) {
	for _, k := range []string{"config", "scanner_config"} {
		if cfg, ok := fields[k].(map[string]any); ok {
			narrowTargets(cfg, keep)
		}
	}
}

func narrowTargets(fields map[string]any, keep map[string]bool) {
	kept := func(v any) bool {
		str, ok := v.(string)
		return ok && keep[strings.ToLower(strings.TrimSpace(str))]
	}
	var left []any
	if list, ok := fields["targets"].([]any); ok {
		left = make([]any, 0, len(list))
		for _, v := range list {
			if kept(v) {
				left = append(left, v)
			}
		}
		fields["targets"] = left
	}
	if t, ok := fields["target"]; ok && !kept(t) {
		if len(left) == 1 {
			fields["target"] = left[0]
		} else {
			delete(fields, "target")
		}
	}
}

// hasCode reports whether any refused target has code.
func hasCode(refused map[string]string, code string) bool {
	for _, c := range refused {
		if c == code {
			return true
		}
	}
	return false
}
