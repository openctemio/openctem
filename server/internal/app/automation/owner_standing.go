package automation

import (
	"context"
	"errors"
	"fmt"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// StandingReason says why the person a run acts as may not run a step, whatever
// finding it is about.
type StandingReason string

const (
	StandingNoOwner         StandingReason = "no_owner"
	StandingLeft            StandingReason = "left"
	StandingLacksPermission StandingReason = "lacks_permission"
)

// StandingError is a refusal because of the person, not of the finding.
type StandingError struct {
	Reason     StandingReason
	Permission permission.Permission // the missing one, for StandingLacksPermission
}

func (e *StandingError) Error() string {
	if e.Permission != "" {
		return string(e.Reason) + " " + string(e.Permission)
	}
	return string(e.Reason)
}

// Unwrap makes the refusal a forbidden one.
func (e *StandingError) Unwrap() error { return shared.ErrForbidden }

// OwnerProblem is the first step of an automation its owner may not run, and why.
type OwnerProblem struct {
	StandingError
	NodeKey  string
	StepName string
}

// ownerProblem checks the owner of graph against the permissions of its steps, with
// the same authorizer a run uses. nil: every step may run. An error means unknown.
func ownerProblem(ctx context.Context, auth StepAuthorizer, graph *automationdom.Workflow) (*OwnerProblem, error) {
	var owner shared.ID
	if graph.CreatedBy != nil {
		owner = *graph.CreatedBy
	}
	held := map[permission.Permission]bool{}
	for _, n := range graph.Nodes {
		for _, p := range NodePermissions(n.Config) {
			if held[p] {
				continue
			}
			_, err := auth.AuthorizeStep(ctx, StepAuthorization{TenantID: graph.TenantID, PrincipalID: owner, Permission: p})
			var se *StandingError
			if errors.As(err, &se) {
				return &OwnerProblem{StandingError: *se, NodeKey: n.NodeKey, StepName: n.Name}, nil
			}
			if err != nil {
				return nil, err
			}
			held[p] = true
		}
	}
	return nil, nil
}

// recordStanding tells the administrators the first time a live run is refused because
// of the owner, and forgets it once the owner may run every step again.
func (e *WorkflowExecutor) recordStanding(ctx context.Context, execCtx *ExecutionContext, wf *automationdom.Workflow) {
	run := execCtx.Run
	marker, ok := e.workflowRepo.(automationdom.OwnerRefusalMarker)
	if !ok || run.Mode != automationdom.ModeLive || run.TriggerType == automationdom.TriggerTypeManual {
		return // a manual run acts as the person who started it, and they see it
	}
	if execCtx.standing != nil {
		first, err := marker.MarkOwnerRefused(ctx, run.TenantID, wf.ID)
		if err != nil {
			e.logger.Warn("remember a refused automation owner", "workflow_id", wf.ID, "error", err)
			return
		}
		if first {
			e.tellRefused(ctx, wf, execCtx.standing)
		}
		return
	}
	if wf.OwnerRefusedAt == nil {
		return
	}
	// The refused step may just not have been reached: ask about all of them.
	p, err := ownerProblem(ctx, e.authorizer, execCtx.Workflow)
	if err != nil || p != nil {
		return
	}
	if err := marker.ClearOwnerRefused(ctx, run.TenantID, wf.ID); err != nil {
		e.logger.Warn("clear a refused automation owner", "workflow_id", wf.ID, "error", err)
	}
}

func (e *WorkflowExecutor) tellRefused(ctx context.Context, wf *automationdom.Workflow, why *StandingError) {
	p := notificationdom.NotificationParams{
		Title:    "An automation step is refused",
		Body:     fmt.Sprintf("A step of the automation '%s' does not run: the automation has no active owner. A person who may run its steps can switch it off and on again to become its owner.", wf.Name),
		Message:  notificationdom.Msg("automation.owner_missing", "automation", wf.Name),
		Severity: "high",
	}
	if why.Reason == StandingLacksPermission {
		p.Body = fmt.Sprintf("A step of the automation '%s' does not run: its owner does not have the permission %s. Give it to the owner, or a person who has it switches the automation off and on again to become its owner.", wf.Name, why.Permission)
		p.Message = notificationdom.Msg("automation.owner_lacks_permission", "automation", wf.Name, "permission", string(why.Permission))
	}
	e.tellAdmins(ctx, wf, p)
}
