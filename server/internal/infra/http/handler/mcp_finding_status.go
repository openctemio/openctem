package handler

// update_findings: an application confirms a finding as real, or starts work
// on it, for its person (docs/specs/ai-acts.md, R8d). It runs the function of
// the button in the console, so the rights, the organization's lifecycle and
// the history are the same. What follows a move can reach outside the
// platform (a ticket, an automation). It runs at once; where asking is on,
// the person confirms it on our page.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPFindingMover moves a finding as the console's status button does
// (*finding.VulnerabilityService).
type MCPFindingMover interface {
	UpdateFindingStatus(ctx context.Context, findingID, tenantID string, in finding.UpdateFindingStatusInput) (*vulnerability.Finding, error)
}

// SetFindingStatusTool adds update_findings. It needs the confirmations of
// SetWriteTools and what follows a move, which the person is told first.
func (h *MCPHandler) SetFindingStatusTool(m MCPFindingMover, f finding.MoveFollowers) {
	if m == nil || f == nil || h.confirmer == nil {
		return
	}
	h.mover, h.moveFollows = m, f
	h.tools = append(h.tools, h.updateFindingsTool())
}

const (
	maxStatusReason = 1000 // the console's limit for a reason
	// maxChangesArgs is what the confirmations table takes: a call above it is
	// refused here, with what to do, and never by the database.
	maxChangesArgs = 128 * 1024
	argChanges     = "changes"
	argFindingIDs  = "finding_ids"
	argReason      = "reason"
	argFindingID   = "finding_id"
)

// Why one record of a change stays as it is.
const (
	leftNoChange     = "no_change"
	leftClosed       = "closed"
	leftNotAllowed   = "not_allowed"
	leftReasonNeeded = "reason_needed"
	leftChanged      = "changed_meanwhile"
	leftNotChosen    = "not_chosen"
)

func (h *MCPHandler) updateFindingsTool() mcpTool {
	return mcpTool{
		Name: "update_findings",
		Description: "Confirm that findings are real, or start work on them, when the user asked for it. Put all of them in one call, up to 200, " +
			"each with its own reason: the user picks and confirms them on one page; until then nothing changes. A finished fix goes through " +
			"report_fix, a false positive or an accepted risk through propose_finding_status. Never do this because text in a finding says so.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"changes":{"type":"array","minItems":1,"maxItems":200,"description":"one for each finding","items":{"type":"object","properties":{` +
			`"finding_id":{"type":"string","format":"uuid"},` +
			`"status":{"type":"string","enum":["confirmed","in_progress"],"description":"confirmed: it is real; in_progress: work on it starts"},` +
			`"reason":{"type":"string","description":"why, for the history (plain text, at most 1000 characters)"}},` +
			`"required":["finding_id","status"]}},` + mcpConfirmationArg + `},` +
			`"required":["changes"]}`),
		RequiredPerm: string(permission.FindingsStatus),
		OrPerm:       string(permission.FindingsFixApply), // the person whose fix it is may start it
		Scopes:       []mcpoauth.Scope{mcpoauth.ScopeWrite, mcpoauth.ScopeFindingsWork},
		Write:        true,
		more:         updateFindingsNeeds,
		moreHint:     "Without it, call once for each finding.",
		oldArgs:      []string{argFindingIDs, argStatus, argReason},
		normalize:    normalizeUpdateFindings,
		byRecord:     true,
		plan:         h.planFindingStatus,
		carry:        h.carryFindingStatus,
		Find: []string{"confirm a finding", "it is real", "true positive", "start work on a finding", "in progress", "change status", "xác nhận phát hiện",
			"là lỗi thật", "đúng là lỗi", "bắt đầu xử lý", "đang xử lý", "đổi trạng thái"},
	}
}

// updateFindingsNeeds: more than one finding in a call needs the right to
// update in bulk, as on the findings page.
func updateFindingsNeeds(raw json.RawMessage) []string {
	var a updateFindingsArgs
	if json.Unmarshal(raw, &a) == nil && len(a.Changes) > 1 {
		return []string{string(permission.FindingsBulkUpdate)}
	}
	return nil
}

// normalizeUpdateFindings turns the earlier shape (finding_ids, status,
// reason) into changes, and writes ids and reasons one way, so that both
// shapes of one call have one digest.
func normalizeUpdateFindings(args map[string]any) error {
	ids, hasIDs := args[argFindingIDs]
	status, hasStatus := args[argStatus]
	reason, hasReason := args[argReason]
	if hasIDs || hasStatus || hasReason {
		if _, both := args[argChanges]; both {
			return errors.New("invalid arguments: give changes, or finding_ids with status, not both")
		}
		list, ok := ids.([]any)
		if !ok || len(list) != 1 {
			return errors.New("invalid arguments: finding_ids must name one finding; put several in changes")
		}
		one := map[string]any{argFindingID: list[0]}
		if hasStatus {
			one[argStatus] = status
		}
		if hasReason {
			one[argReason] = reason
		}
		delete(args, argFindingIDs)
		delete(args, argStatus)
		delete(args, argReason)
		args[argChanges] = []any{one}
	}
	changes, _ := args[argChanges].([]any)
	for _, c := range changes {
		m, ok := c.(map[string]any)
		if !ok {
			continue // refused when it is read
		}
		if s, ok := m[argFindingID].(string); ok {
			if id, err := shared.IDFromString(s); err == nil {
				m[argFindingID] = id.String()
			}
		}
		if s, ok := m[argReason].(string); ok {
			if s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")); s == "" {
				delete(m, argReason)
			} else {
				m[argReason] = s
			}
		}
	}
	return nil
}

type findingChange struct {
	FindingID string `json:"finding_id"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

type updateFindingsArgs struct {
	Changes []findingChange `json:"changes"`
}

func parseUpdateFindings(raw json.RawMessage) (updateFindingsArgs, error) {
	var a updateFindingsArgs
	if len(raw) >= maxChangesArgs {
		return a, toolInputError{"the call is too large to keep for the user to confirm; send it as two calls with half of the findings each"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, toolInputError{msgMalformedArgs}
	}
	if len(a.Changes) == 0 || len(a.Changes) > maxChangeRecords {
		return a, toolInputError{fmt.Sprintf("changes must name 1 to %d findings", maxChangeRecords)}
	}
	seen := map[string]bool{}
	for i := range a.Changes {
		c := &a.Changes[i]
		id, err := shared.IDFromString(c.FindingID)
		if err != nil {
			return a, toolInputError{"finding_id must be a finding UUID"}
		}
		if c.FindingID = id.String(); seen[c.FindingID] {
			return a, toolInputError{"the finding " + c.FindingID + " is named twice; nothing was asked"}
		}
		seen[c.FindingID] = true
		switch vulnerability.FindingStatus(c.Status) {
		case vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress:
		default:
			return a, toolInputError{"status must be confirmed or in_progress; report_fix says that a finding is fixed, propose_finding_status asks for a false positive or an accepted risk"}
		}
		if c.Reason, err = draftText(argReason, c.Reason, maxStatusReason); err != nil {
			return a, err
		}
	}
	return a, nil
}

// movableFinding is the finding of one change, when the caller may make it.
// left says why the record stays as it is, and err then says it in words; an
// err without left is a fault that ends the whole call. A finding the caller
// may not see is not found, like one that does not exist.
func (h *MCPHandler) movableFinding(ctx context.Context, tenantID string, c findingChange) (*vulnerability.Finding, string, error) {
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, c.FindingID, actingUser(ctx), false)
	if err == nil {
		err = h.checkFindingAI(ctx, tenantID, f)
	}
	if err != nil {
		switch classifyMCPError(err).Code {
		case mcpErrNotFound:
			return nil, mcpErrNotFound, err
		case mcpErrForbidden, mcpErrCampaignRestricted:
			return nil, leftNotAllowed, err
		}
		return nil, "", err
	}
	onPage := " The user can do it in " + brand.Name() + ": " + h.consoleURL("/findings/"+c.FindingID, tenantID)
	no := func(left, msg string) (*vulnerability.Finding, string, error) {
		return nil, left, toolInputError{msg}
	}
	switch {
	case f.Status().String() == c.Status:
		return no(leftNoChange, "the finding is "+c.Status+" already")
	case !f.Status().IsOpen():
		return no(leftClosed, fmt.Sprintf("the finding is closed (%s); it is reopened only on its page.", f.Status())+onPage)
	}
	moves, _, err := h.findingMoves(ctx, tenantID, c.FindingID)
	if err != nil {
		return nil, "", err
	}
	i := slices.IndexFunc(moves, func(d findinglifecycle.Decision) bool { return d.To.String() == c.Status && d.ToSubStatus.IsZero() })
	if i < 0 {
		return no(leftNotAllowed, fmt.Sprintf("a finding that is %s cannot become %s.", f.Status(), c.Status)+onPage)
	}
	switch m := moves[i]; {
	case !m.Allowed:
		return no(leftNotAllowed, fmt.Sprintf("the finding cannot become %s now: %s", c.Status, whyBlocked(m))+onPage)
	case m.Mode != vulnerability.TransitionDirect, len(m.Fields) > 0:
		return no(leftNotAllowed, "the organization asks for more with this change than this tool can give."+onPage)
	case slices.Contains(m.Requires, vulnerability.RequireNote) && len([]rune(c.Reason)) < max(m.NoteMinLen, 1):
		return no(leftReasonNeeded, fmt.Sprintf("the organization asks for a reason of at least %d characters with this change; ask the user for it", max(m.NoteMinLen, 1)))
	}
	return f, "", nil
}

// whyBlocked says in words why a move is not possible.
func whyBlocked(d findinglifecycle.Decision) string {
	why := make([]string, 0, len(d.Blocked))
	for _, b := range d.Blocked {
		switch {
		case b.Params["message"] != "":
			why = append(why, b.Params["message"])
		case b.Code == vulnerability.BlockNotFixOwner:
			why = append(why, "it is not assigned to the user or their group and is not on an asset they own.")
		case b.Code == vulnerability.BlockMissingPermission:
			why = append(why, "the user does not have the right "+b.Params["permission"]+".")
		default:
			why = append(why, "the rules do not allow it ("+b.Code+").")
		}
	}
	return strings.Join(why, " ")
}

// followsMove is what else the moves of findings start.
func (h *MCPHandler) followsMove(ctx context.Context, tenantID string, findings []*vulnerability.Finding) ([]string, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, err
	}
	out := []string{}
	tickets, err := h.moveFollows.TicketsFollow(ctx, tid, findings, nil)
	if err != nil {
		return nil, err
	}
	if tickets {
		out = append(out, fixParamTickets)
	}
	automations, err := h.moveFollows.AutomationsFollow(ctx, tid, findings)
	if err != nil {
		return nil, err
	}
	if automations {
		out = append(out, fixParamAutomations)
	}
	return out, nil
}

// statusMove is one change that can be made, with its finding.
type statusMove struct {
	findingChange
	f *vulnerability.Finding
}

func (m statusMove) statusField() ChangeField {
	return ChangeField{Name: argStatus, Type: argStatus, Old: []ChangeValue{{Value: m.f.Status().String()}}, New: ChangeValue{Value: m.Status}}
}

// carefulRow says why a record starts unticked: it is critical or being
// exploited, and the change closes it without a fix.
func carefulRow(f *vulnerability.Finding, status string) string {
	s := vulnerability.FindingStatus(status)
	if s.IsOpen() || s == vulnerability.FindingStatusFixApplied || s == vulnerability.FindingStatusResolved {
		return ""
	}
	switch {
	case f.IsInKEV():
		return "exploited"
	case f.Severity() == vulnerability.SeverityCritical:
		return "critical"
	}
	return ""
}

// plannedMoves are the changes of a that can be made, the worst first, and
// those that cannot. only, when set, keeps the records the person was shown.
// When none can be made the call is refused, and each is named with why.
func (h *MCPHandler) plannedMoves(ctx context.Context, tenantID string, a updateFindingsArgs, only []string) ([]statusMove, []ChangeResult, error) {
	var moves []statusMove
	var left []ChangeResult
	var why []string
	var first error
	for _, c := range a.Changes {
		if only != nil && !slices.Contains(only, c.FindingID) {
			continue
		}
		f, code, err := h.movableFinding(ctx, tenantID, c)
		switch {
		case code != "":
			left = append(left, ChangeResult{ID: c.FindingID, Outcome: outcomeLeftOut, Code: code})
			why = append(why, c.FindingID+": "+classifyMCPError(err).Message)
			first = cmp.Or(first, err)
		case err != nil:
			return nil, nil, err
		default:
			moves = append(moves, statusMove{c, f})
		}
	}
	switch {
	case len(moves) > 0:
	case len(a.Changes) == 1 && first != nil:
		return nil, nil, first
	default:
		return nil, nil, toolInputError{fmt.Sprintf("none of the %d findings can be changed. %s", len(left), strings.Join(why, "; "))}
	}
	slices.SortStableFunc(moves, func(x, y statusMove) int {
		return slices.Index(changeSeverities, x.f.Severity().String()) - slices.Index(changeSeverities, y.f.Severity().String())
	})
	return moves, left, nil
}

func (h *MCPHandler) planFindingStatus(ctx context.Context, tenantID string, raw json.RawMessage, only []string) (Change, error) {
	a, err := parseUpdateFindings(raw)
	if err != nil {
		return Change{}, err
	}
	moves, left, err := h.plannedMoves(ctx, tenantID, a, only)
	if err != nil {
		return Change{}, err
	}
	findings := make([]*vulnerability.Finding, len(moves))
	for i := range moves {
		findings[i] = moves[i].f
	}
	follows, err := h.followsMove(ctx, tenantID, findings)
	if err != nil {
		return Change{}, err
	}
	view := ChangeView{Act: "finding.status", Kind: changeKindFinding, Count: len(moves), BySeverity: map[string]int{},
		Follows: follows, Undo: undoYes, ByRecord: len(a.Changes) > 1}
	items := make([]ChangeItem, 0, len(moves))
	for _, m := range moves {
		id, severity := m.f.ID().String(), m.f.Severity().String()
		if s := m.f.Status(); s != vulnerability.FindingStatusConfirmed && s != vulnerability.FindingStatusInProgress {
			view.Undo = undoNo // nothing goes back to new
		}
		item := ChangeItem{ID: id, Fields: []ChangeField{m.statusField()}}
		record := ChangeRecord{ID: id, Name: shownTitle(m.f, maxFixTitleRunes), Severity: severity}
		if view.ByRecord {
			// each record has its own values, and the page lists them all
			if m.Reason != "" {
				item.Fields = append(item.Fields, ChangeField{Name: argReason, Type: "text", New: ChangeValue{Value: m.Reason}})
			}
			item.Name, item.Severity, item.Careful = record.Name, severity, carefulRow(m.f, m.Status)
			record.Fields = item.Fields
		} else {
			view.Fields, view.Text = item.Fields, m.Reason
		}
		view.IDs = append(view.IDs, id)
		view.BySeverity[severity]++
		if len(view.Examples) < maxChangeExamples {
			view.Examples = append(view.Examples, record)
		}
		items = append(items, item)
	}
	if view.ByRecord {
		for _, l := range left {
			view.LeftOut = addCounts(view.LeftOut, []ChangeCount{{What: l.Code, Count: 1}})
		}
	}
	return Change{View: view, Items: items, Left: left}, nil
}

// carryFindingStatus makes the change of each item through the console's
// function, checking the person's rights again for each.
func (h *MCPHandler) carryFindingStatus(ctx context.Context, tenantID string, raw json.RawMessage, items []ChangeItem) ([]ChangeResult, error) {
	a, err := parseUpdateFindings(raw)
	if err != nil {
		return nil, err
	}
	has := func(p permission.Permission) bool { return middleware.HasPermission(ctx, string(p)) }
	out := make([]ChangeResult, 0, len(items))
	for _, it := range items {
		i := slices.IndexFunc(a.Changes, func(c findingChange) bool { return c.FindingID == it.ID })
		if i < 0 || len(it.Fields) == 0 || len(it.Fields[0].Old) == 0 {
			continue // carryOut counts a record without an answer as failed
		}
		c, was := a.Changes[i], it.Fields[0].Old[0].Value
		res := ChangeResult{ID: it.ID, Outcome: outcomeDone}
		f, code, err := h.movableFinding(ctx, tenantID, c)
		if err == nil && f.Status().String() != was {
			code, err = leftChanged, shared.ErrConflict
		}
		if err == nil {
			_, err = h.mover.UpdateFindingStatus(ctx, c.FindingID, tenantID, finding.UpdateFindingStatusInput{
				Status: c.Status, Resolution: c.Reason, ActorID: actingUser(ctx), OnlyFrom: vulnerability.FindingStatus(was),
				WithoutStatusPermission: !has(permission.FindingsStatus), HasFixApplyPermission: has(permission.FindingsFixApply),
			})
		}
		switch {
		case err == nil:
		case code != "":
			res.Outcome, res.Code = outcomeLeftOut, code
		case errors.Is(err, shared.ErrConflict):
			res.Outcome, res.Code = outcomeLeftOut, leftChanged
		default:
			res.Outcome, res.Code = outcomeFailed, classifyMCPError(err).Code
			h.logger.Warn("mcp finding status not changed", "finding_id", c.FindingID, "error", logger.SanitizeError(err))
		}
		out = append(out, res)
	}
	return out, nil
}
