package command

// An exclusion reaches work that already exists
// (docs/architecture/active-probe-gate.md, "Running jobs"):
//   - a running job that now holds an excluded target, or whose web scope
//     became stricter, is returned to the queue; its sensor is told to stop
//     (the heartbeat cancel list) and the job is checked again at its next
//     claim, which leaves the excluded targets out;
//   - a job claimed from the queue gets the web scope of the exclusions in
//     effect at that moment, not only of those in effect when it was created.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// WebScopeRefresher rebuilds a web job's scope from the current exclusions
// (scope.WebJobGuard). changed is true only when the job must be narrower
// than its payload says; a *shared.DomainError means the job may no longer
// run at all.
type WebScopeRefresher interface {
	RefreshWebScope(ctx context.Context, cmd *commanddom.Command) (payload json.RawMessage, changed bool, err error)
}

// WithWebScopeRefresh wires the web scope refresh.
func WithWebScopeRefresh(r WebScopeRefresher) Option {
	return func(s *Service) { s.webScope = r }
}

const (
	// scopeStopPage bounds one read of running work.
	scopeStopPage = 500
	// scopeStopDelay keeps a job taken back from being claimed again before
	// its holder has heard the cancel on a heartbeat.
	scopeStopDelay = 2 * time.Minute
)

// StopExcludedWork makes one pass over the running probing jobs of the
// organizations whose exclusions changed, and returns to the queue those an
// exclusion now covers. It returns how many it returned.
func (s *Service) StopExcludedWork(ctx context.Context) (int, error) {
	store, ok := s.repo.(commanddom.ScopeStopStore)
	if !ok || (s.scopeGate == nil && s.webScope == nil) {
		return 0, nil
	}
	total := 0
	var after shared.ID
	for {
		page, err := store.RunningUnderNewExclusions(ctx, after, scopeStopPage)
		if err != nil {
			return total, err
		}
		total += s.stopExcluded(ctx, store, page)
		if len(page) < scopeStopPage {
			return total, nil
		}
		after = page[len(page)-1].Command.ID
	}
}

// stopHolder groups running jobs the gate can be asked about together.
type stopHolder struct{ tenant, sensor shared.ID }

func (s *Service) stopExcluded(ctx context.Context, store commanddom.ScopeStopStore, page []*commanddom.RunningCommand) int {
	groups := map[stopHolder][]*commanddom.RunningCommand{}
	var order []stopHolder
	for _, rc := range page {
		h := stopHolder{tenant: rc.Command.TenantID}
		if rc.SensorID != nil {
			h.sensor = *rc.SensorID
		}
		if _, ok := groups[h]; !ok {
			order = append(order, h)
		}
		groups[h] = append(groups[h], rc)
	}
	total := 0
	for _, h := range order {
		running := groups[h]
		excluded := s.excludedTargetsOf(ctx, h.tenant, running[0].SensorID, running)
		for _, rc := range running {
			c := rc.Command
			stopped := excluded[c.ID]
			if len(stopped) == 0 && !s.webScopeStricter(ctx, c) {
				continue
			}
			won, err := store.RequeueForScope(ctx, rc, stopped, s.clock().Add(scopeStopDelay))
			if err != nil {
				s.logger.Warn("running job under a new exclusion not returned to the queue",
					"tenant_id", h.tenant.String(), "command_id", c.ID.String(), "error", err)
				continue
			}
			if won {
				total++
				s.logger.Warn("SECURITY: running job stopped: an exclusion now covers part of it",
					"tenant_id", h.tenant.String(), "command_id", c.ID.String(), "excluded_targets", len(stopped))
			}
		}
	}
	return total
}

// excludedTargetsOf asks the dispatch gate about the targets of running jobs
// and returns, per command, those an exclusion refuses. Other refusals are
// left to the next claim: only an exclusion stops running work. A gate that
// cannot decide leaves the jobs running for the next pass.
func (s *Service) excludedTargetsOf(ctx context.Context, tenantID shared.ID, sensorID *shared.ID,
	running []*commanddom.RunningCommand,
) map[shared.ID][]string {
	out := map[shared.ID][]string{}
	if s.scopeGate == nil {
		return out
	}
	enforced := s.enforcesLimits(ctx, tenantID, sensorID)
	var jobs []recheckJob
	for _, rc := range running {
		c := rc.Command
		targets, unread := commanddom.ReadTargetNames(c.Payload)
		gate, ok := recheckGateOf(c)
		if unread != nil || !ok || len(targets) == 0 {
			continue
		}
		shape := jobShapeOf(c)
		shape.LimitsEnforced = enforced
		jobs = append(jobs, recheckJob{cmd: c, targets: targets, gate: gate, job: shape, platform: platformJob(ctx, c)})
	}
	for _, batch := range recheckBatches(jobs) {
		verdict, err := s.gateVerdict(ctx, tenantID, sensorID, batch)
		if err != nil {
			s.logger.Warn("running jobs not checked against new exclusions",
				"tenant_id", tenantID.String(), "commands", len(batch), "error", err)
			continue
		}
		for _, j := range batch {
			_, refused := verdict.split(j)
			for t, code := range refused {
				if code == scopedom.RefusalExcluded {
					out[j.cmd.ID] = append(out[j.cmd.ID], t)
				}
			}
			slices.Sort(out[j.cmd.ID])
		}
	}
	return out
}

// webScopeStricter reports whether the exclusions in effect now limit a
// running job more than the scope it was handed.
func (s *Service) webScopeStricter(ctx context.Context, c *commanddom.Command) bool {
	if s.webScope == nil {
		return false
	}
	_, changed, err := s.webScope.RefreshWebScope(ctx, c)
	if err != nil {
		var refused *shared.DomainError
		if errors.As(err, &refused) {
			return true
		}
		s.logger.Warn("web scope of a running job not checked against new exclusions",
			"tenant_id", c.TenantID.String(), "command_id", c.ID.String(), "error", err)
		return false
	}
	return changed
}

// narrowedScopeMessage is the event recorded when a claim adds to a job's
// web scope.
const narrowedScopeMessage = "the job's web scope was narrowed: exclusions were added since it was created"

// refreshAtClaim gives a job the web scope of the exclusions in effect now.
// It returns the command to hand out (c itself when nothing changed).
func (s *Service) refreshAtClaim(ctx context.Context, c *commanddom.Command) (*commanddom.Command, recheckOutcome) {
	payload, changed, err := s.webScope.RefreshWebScope(ctx, c)
	if err != nil {
		var refused *shared.DomainError
		if errors.As(err, &refused) {
			return c, s.failAtClaim(ctx, c, fmt.Sprintf("%s: %s", refused.Code, refused.Message), refused.Code)
		}
		s.logger.Warn("SECURITY: web scope could not be read at claim; withholding the job",
			"tenant_id", c.TenantID.String(), "command_id", c.ID.String(), "error", err)
		return c, recheckWithheld
	}
	if !changed {
		return c, recheckKeep
	}
	store, ok := s.repo.(ScopeRecheckStore)
	if !ok {
		return c, recheckWithheld
	}
	won, err := store.NarrowPendingPayload(ctx, c, payload,
		commanddom.ChangeNote{Code: commanddom.NarrowedScopeCode, Message: narrowedScopeMessage})
	if err != nil || !won {
		if err != nil {
			s.logger.Warn("cannot store a job's narrower web scope; withholding it", "command_id", c.ID.String(), "error", err)
		}
		return c, recheckWithheld
	}
	cp := *c
	cp.Payload = payload
	// A new required feature: this sensor may not have it. Placement, which
	// reads the stored payload, decides at the next claim.
	if !slices.Equal(commanddom.PayloadRequiredFeatures(c.Payload), commanddom.PayloadRequiredFeatures(payload)) {
		return &cp, recheckWithheld
	}
	return &cp, recheckKeep
}
