package handler

// Who works on a finding, as an entry of update_findings says it
// (docs/specs/ai-acts.md, R8f to R8i). It runs the functions of the
// console: the assignment on the finding's page, and "Assign to asset
// owners". No person is named, neither by the application nor to it.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPFindingTaker gives a finding to a person and takes it back as the
// finding's page does (*finding.VulnerabilityService).
type MCPFindingTaker interface {
	AssignFinding(ctx context.Context, findingID, tenantID, userID, assignerID string) (*vulnerability.Finding, error)
	UnassignFinding(ctx context.Context, findingID, tenantID, actorID string) (*vulnerability.Finding, error)
	AssigneeVisible(ctx context.Context, tenantID, userID string) bool
}

// MCPOwnerAssigner gives a finding to the owner of its asset
// (*finding.FindingActionsService).
type MCPOwnerAssigner interface {
	PlanOwnerAssignment(ctx context.Context, tenantID, assignerID, findingID string, as vulnerability.FindingStatus) (*finding.OwnerAssignment, error)
	AssignToAssetOwner(ctx context.Context, tenantID, assignerID, findingID string) (*finding.OwnerAssignment, error)
}

// SetFindingAssigners lets update_findings say who works on a finding.
func (h *MCPHandler) SetFindingAssigners(t MCPFindingTaker, o MCPOwnerAssigner) {
	h.takers, h.owners = t, o
}

// The values of assignee.
const (
	argAssignee    = "assignee"
	assignMe       = "me"
	assignNone     = "none"
	assignOwner    = "asset_owner"
	typePerson     = "person"
	typeGroup      = "group"
	typeTags       = "tags"
	actAssign      = "finding.assign"
	fieldAssigned  = "assigned"
	fieldStarted   = "work_started"
	leftAssigned   = "already_assigned"
	leftNoOwner    = "no_owner"
	leftManyOwners = "many_owners"
	msgNotAssigned = "the finding was not assigned: "
)

// Who has a finding now, as the answer says it. mcpNobody is the fourth.
const (
	assignedYou   = "you"
	assignedOwner = "owner"
	assignedTeam  = "team"
)

// updateFindingsNeeds are the rights a call needs for what its entries do: a
// status, an assignee, and more than one finding, as on the findings page.
func updateFindingsNeeds(raw json.RawMessage) []string {
	var a updateFindingsArgs
	_ = json.Unmarshal(raw, &a) // a call that cannot be read is refused later
	var out []string
	if slices.ContainsFunc(a.Changes, func(c findingChange) bool { return c.Status != "" }) {
		out = append(out, string(permission.FindingsStatus)+eitherPermission+string(permission.FindingsFixApply))
	}
	if slices.ContainsFunc(a.Changes, func(c findingChange) bool { return c.Assignee != "" }) {
		out = append(out, string(permission.FindingsAssign))
	}
	if len(a.Changes) > 1 {
		out = append(out, string(permission.FindingsBulkUpdate))
	}
	return out
}

// updateFindingsActs are the permissions whose kinds of work a call does.
// Giving a finding to an owner can start work on it, which is a status. nil
// is the tool in general: any of them.
func updateFindingsActs(raw json.RawMessage) []string {
	status, assign := string(permission.FindingsStatus), string(permission.FindingsAssign)
	if raw == nil {
		return []string{status, assign}
	}
	var a updateFindingsArgs
	_ = json.Unmarshal(raw, &a)
	var out []string
	if slices.ContainsFunc(a.Changes, func(c findingChange) bool { return c.Assignee != "" }) {
		out = append(out, assign)
	}
	if len(out) == 0 || slices.ContainsFunc(a.Changes, func(c findingChange) bool { return c.Status != "" || c.Assignee == assignOwner }) {
		out = append(out, status)
	}
	return out
}

// findingStep is one entry of a call, checked for the caller as the finding
// is now, and not done yet.
type findingStep struct {
	f *vulnerability.Finding
	// moves: the status changes. assigns: the assignee does.
	moves, assigns bool
	// owner is who gets it, for asset_owner.
	owner *finding.OwnerAssignment
}

// checkFindingChange checks everything one entry asks for before any of it is
// done. left and err are as in mayMove.
func (h *MCPHandler) checkFindingChange(ctx context.Context, tenantID string, c findingChange) (findingStep, string, error) {
	f, left, err := h.seenFinding(ctx, tenantID, c.FindingID)
	if err != nil {
		return findingStep{}, left, err
	}
	s := findingStep{f: f}
	if c.Status != "" {
		left, err = h.mayMove(ctx, tenantID, f, c)
		// Being there already is no reason to leave out the assignee.
		if err != nil && (left != leftNoChange || c.Assignee == "") {
			return findingStep{}, left, err
		}
		s.moves = err == nil
	}
	if c.Assignee == "" {
		return s, "", nil
	}
	if left, err = h.mayAssign(ctx, tenantID, &s, c); err != nil && (left != leftNoChange || !s.moves) {
		return findingStep{}, left, err
	}
	s.assigns = err == nil
	return s, "", nil
}

// mayAssign checks the assignee of c, and finds the owner for asset_owner.
func (h *MCPHandler) mayAssign(ctx context.Context, tenantID string, s *findingStep, c findingChange) (string, error) {
	if h.takers == nil || h.owners == nil {
		return leftNotAllowed, toolInputError{"assigning is not available here"}
	}
	if s.f.Source() == vulnerability.FindingSourcePentest {
		return leftNotAllowed, toolInputError{"a finding of a pentest is assigned in its campaign." + h.onItsPage(tenantID, c.FindingID)}
	}
	has := s.f.AssignedTo()
	switch c.Assignee {
	case assignMe:
		if has != nil && has.String() == actingUser(ctx) {
			return leftNoChange, toolInputError{"the finding is assigned to the user already"}
		}
	case assignNone:
		if has == nil {
			return leftNoChange, toolInputError{"the finding is assigned to nobody already"}
		}
	default:
		as := vulnerability.FindingStatus("")
		if s.moves {
			as = vulnerability.FindingStatus(c.Status)
		}
		to, err := h.owners.PlanOwnerAssignment(ctx, tenantID, actingUser(ctx), c.FindingID, as)
		if err != nil {
			return h.whyNoOwner(ctx, tenantID, s.f, err)
		}
		if s.owner = to; to.TeamHasIt {
			return leftNoChange, toolInputError{"the finding is with the team that owns the asset already"}
		}
	}
	return "", nil
}

// whyNoOwner says why a finding does not go to the owner of its asset, and
// never who has it.
func (h *MCPHandler) whyNoOwner(ctx context.Context, tenantID string, f *vulnerability.Finding, err error) (string, error) {
	onPage := h.onItsPage(tenantID, f.ID().String())
	switch {
	case errors.Is(err, finding.ErrOwnerAlreadyAssigned):
		if has := f.AssignedTo(); has != nil && has.String() == actingUser(ctx) {
			return leftAssigned, toolInputError{"the finding is assigned to the user already"}
		}
		return leftAssigned, toolInputError{"the finding is assigned to someone already"}
	case errors.Is(err, finding.ErrOwnerFindingClosed):
		return leftClosed, toolInputError{"the finding is closed; only an open one goes to the owner of its asset"}
	case errors.Is(err, finding.ErrOwnerNone):
		return leftNoOwner, toolInputError{"the asset has no owner, so nobody was chosen." + onPage}
	case errors.Is(err, finding.ErrOwnerSeveral):
		return leftManyOwners, toolInputError{"the asset has more than one owner, so none was chosen." + onPage}
	case errors.Is(err, shared.ErrNotFound): //errmap:ok names why one finding of a list stays; the error itself goes on
		return mcpErrNotFound, err
	}
	return "", err
}

func (h *MCPHandler) onItsPage(tenantID, findingID string) string {
	return " The user can do it in " + brand.Name() + ": " + h.consoleURL("/findings/"+findingID, tenantID)
}

// findingOutcome is what became of one finding.
type findingOutcome struct {
	status, assigned string
	started          bool
	// notAssigned says why, when the status changed and the assignee could
	// not any more.
	notAssigned string
}

// assign makes the assignment of a checked step.
func (h *MCPHandler) assign(ctx context.Context, tenantID string, c findingChange, out *findingOutcome) (string, error) {
	me := actingUser(ctx)
	switch c.Assignee {
	case assignMe, assignNone:
		var f *vulnerability.Finding
		var err error
		if out.assigned = assignedYou; c.Assignee == assignMe {
			f, err = h.takers.AssignFinding(ctx, c.FindingID, tenantID, me, me)
		} else {
			out.assigned = mcpNobody
			f, err = h.takers.UnassignFinding(ctx, c.FindingID, tenantID, me)
		}
		if err != nil {
			return leftOfConflict(err), err
		}
		out.status = f.Status().String()
		return "", nil
	}
	to, err := h.owners.AssignToAssetOwner(ctx, tenantID, me, c.FindingID)
	if err != nil {
		f, _, seen := h.seenFinding(ctx, tenantID, c.FindingID)
		if seen != nil {
			return leftOfConflict(err), err
		}
		left, why := h.whyNoOwner(ctx, tenantID, f, err)
		if left == "" {
			left = leftOfConflict(err)
		}
		return left, why
	}
	if out.assigned = assignedOwner; to.GroupID != nil {
		out.assigned = assignedTeam
	}
	if out.started = to.StartsWork; out.started {
		out.status = vulnerability.FindingStatusInProgress.String()
	}
	return "", nil
}

// leftOfConflict names why one finding of a list stays when somebody else
// changed it at the same time; "" for a fault.
func leftOfConflict(err error) string {
	if errors.Is(err, shared.ErrConflict) { //errmap:ok names why one finding of a list stays; the error itself goes on
		return leftChanged
	}
	return ""
}

// assigneeField is the assignee before and after, with the names the person
// reads on our page. The application gets none of them.
func (h *MCPHandler) assigneeField(ctx context.Context, tenantID string, s findingStep, c findingChange) ChangeField {
	field := ChangeField{Name: argAssignee, Type: typePerson, Old: []ChangeValue{{Empty: true}}, New: ChangeValue{Empty: true}}
	if has := s.f.AssignedTo(); has != nil {
		field.Old = []ChangeValue{h.personValue(ctx, tenantID, has.String())}
	}
	switch {
	case c.Assignee == assignMe:
		field.New = h.personValue(ctx, tenantID, actingUser(ctx))
	case s.owner == nil:
	case s.owner.GroupID != nil:
		field.Type, field.New = typeGroup, ChangeValue{Value: s.owner.GroupID.String(), Label: s.owner.GroupName}
	default:
		field.New = h.personValue(ctx, tenantID, s.owner.UserID.String())
	}
	return field
}

// personValue names a member of the organization. Somebody who is none any
// more is only an id, as in the console.
func (h *MCPHandler) personValue(ctx context.Context, tenantID, userID string) ChangeValue {
	v := ChangeValue{Value: userID}
	if h.people == nil || !h.takers.AssigneeVisible(ctx, tenantID, userID) {
		return v
	}
	u, err := h.people.GetProfile(ctx, userID)
	if err != nil {
		h.logger.Warn("mcp: the assignee's name could not be read", "error", logger.SanitizeError(err))
		return v
	}
	v.Label = u.Name()
	return v
}

// holds reports whether the caller has need: one permission, or either of two.
func holds(ctx context.Context, need string) bool {
	return slices.ContainsFunc(splitNeed(need), func(p string) bool { return middleware.HasPermission(ctx, p) })
}
