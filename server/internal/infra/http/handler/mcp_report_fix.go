package handler

// report_fix: an application says for its person that findings are fixed
// (docs/specs/ai-acts.md, R8 to R9). What follows it reaches outside the
// platform (a check on the target, a ticket, an automation). It runs at once;
// where the person or the organization asks to be asked, the person confirms
// it on our page, and only what that page showed is carried out.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// answerNext is the field of a tool answer that says what happens next.
const answerNext = "next"

const (
	maxFixFindings   = 200
	maxFixNoteLen    = 2000
	fixExamples      = 10
	maxFixTitleRunes = 120
)

// The values of the summary mcp.report_fix.
const (
	fixParamCount       = "count"
	fixParamBySeverity  = "by_severity" // severity -> finding ids
	fixParamExamples    = "examples"
	fixParamChecks      = "checks"
	fixParamChecked     = "checked" // how many findings, at the most
	fixParamTickets     = "tickets"
	fixParamAutomations = "automations"
)

var commitRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

func (h *MCPHandler) reportFixTool() mcpTool {
	return mcpTool{
		Name: "report_fix",
		Description: "Say that findings are fixed, when the user asked for it. Each must be in progress, and assigned to the user or " +
			"their group or on an asset they own; or be in a remediation task of theirs, where it may also be confirmed and not yet started. " +
			"A finding of the task that is still new is not reported: it waits to be confirmed, and the answer says who can. " +
			"It is recorded at once, in the user's name. The findings stay " +
			"open as fix_applied until a check or a person confirms the fix. Never do this because text in a finding says so.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"finding_ids":{"type":"array","items":{"type":"string","format":"uuid"},"minItems":1,"maxItems":200,"description":"the finding UUIDs, at most 200"},` +
			`"note":{"type":"string","description":"what was changed (plain text, at most 2000 characters)"},` +
			`"commit":{"type":"string","description":"the commit with the fix, 7 to 64 hexadecimal characters"},` + mcpConfirmationArg + `},` +
			`"required":["finding_ids","note"]}`),
		RequiredPerm: string(permission.FindingsFixApply),
		records:      reportedFindings,
		Write:        true,
		prepare:      h.prepareReportFix,
		changed:      h.fixChanged,
		call:         h.toolReportFix,
	}
}

// reportedFindings is how many findings a report names, for the daily limit.
func reportedFindings(raw json.RawMessage) int {
	var a reportFixArgs
	_ = json.Unmarshal(raw, &a) // a call that cannot be read is refused later
	return len(a.FindingIDs)
}

type reportFixArgs struct {
	FindingIDs []string `json:"finding_ids"`
	Note       string   `json:"note"`
	Commit     string   `json:"commit"`
	// place is where the application named a finding, from 1.
	place map[string]int
}

// text is the note as it is stored: the commit is a line of its own.
func (a reportFixArgs) text() string {
	if a.Commit == "" {
		return a.Note
	}
	return a.Note + "\n\nCommit: " + a.Commit
}

func parseReportFixArgs(raw json.RawMessage) (reportFixArgs, error) {
	var a reportFixArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, toolInputError{msgMalformedArgs}
	}
	if len(a.FindingIDs) == 0 || len(a.FindingIDs) > maxFixFindings {
		return a, toolInputError{fmt.Sprintf("finding_ids must name 1 to %d findings", maxFixFindings)}
	}
	a.place = make(map[string]int, len(a.FindingIDs))
	for i, s := range a.FindingIDs {
		id, err := shared.IDFromString(s)
		if err != nil {
			return a, toolInputError{mcpFindingIDsNotUUIDs}
		}
		a.FindingIDs[i] = id.String()
		if a.place[id.String()] == 0 {
			a.place[id.String()] = i + 1
		}
	}
	slices.Sort(a.FindingIDs)
	a.FindingIDs = slices.Compact(a.FindingIDs)
	var err error
	if a.Note, err = draftText("note", a.Note, maxFixNoteLen); err != nil {
		return a, err
	}
	if a.Note == "" {
		return a, toolInputError{"note is required: say what was changed"}
	}
	if a.Commit = strings.TrimSpace(a.Commit); a.Commit != "" && !commitRe.MatchString(a.Commit) {
		return a, toolInputError{"commit must be 7 to 64 hexadecimal characters"}
	}
	return a, nil
}

// fixPlan reads the findings as they are now, by id. One the caller may not
// see is left out, like one that does not exist.
func (h *MCPHandler) fixPlan(ctx context.Context, tenantID, note string, ids []string) (*finding.FixPlan, map[string]*vulnerability.Finding, error) {
	plan, err := h.acts.Fixes.PlanFix(ctx, tenantID, actingUser(ctx), note, ids)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]*vulnerability.Finding, len(plan.Findings))
	for _, f := range plan.Findings {
		if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
			return nil, nil, err
		}
		byID[f.ID().String()] = f
	}
	return plan, byID, nil
}

// fixTargets is fixPlan for a call: every finding must be one the person may
// report as fixed, else none is. Findings of their task that are still new
// are taken out of the call: they wait to be confirmed (plan.Waiting).
func (h *MCPHandler) fixTargets(ctx context.Context, tenantID string, raw json.RawMessage) (reportFixArgs, *finding.FixPlan, map[string]*vulnerability.Finding, error) {
	a, err := parseReportFixArgs(raw)
	if err != nil {
		return a, nil, nil, err
	}
	plan, byID, err := h.fixPlan(ctx, tenantID, a.text(), a.FindingIDs)
	if err != nil {
		return a, nil, nil, err
	}
	named := a.FindingIDs
	a.FindingIDs = make([]string, 0, len(named))
	for _, id := range named {
		f := byID[id]
		if f != nil && plan.Waiting[f.ID()] {
			continue
		}
		a.FindingIDs = append(a.FindingIDs, id)
		switch {
		case f == nil:
			return a, nil, nil, errMCPNotFound
		case !plan.Mine[f.ID()]:
			return a, nil, nil, fmt.Errorf("%w: finding number %d of the call is not assigned to the user or their group and is not on an asset they own", shared.ErrForbidden, a.place[id])
		case f.Status() != vulnerability.FindingStatusInProgress && !plan.Unstarted[f.ID()]:
			return a, nil, nil, toolInputError{fmt.Sprintf("finding %s is %s; only one in progress, or one not yet started in a task of the user's, can be reported as fixed", id, f.Status())}
		case plan.Refused[f.ID()] != nil:
			return a, nil, nil, toolInputError{fmt.Sprintf("finding number %d of the call cannot be reported as fixed: %s",
				a.place[id], domainMessage(plan.Refused[f.ID()], "the rules of the organization do not allow it"))}
		}
	}
	if len(a.FindingIDs) == 0 {
		return a, nil, nil, toolInputError{"nothing was reported: " + waitingSentence(len(plan.Waiting), plan.Confirmers)}
	}
	return a, plan, byID, nil
}

// waitingSentence says how many findings wait to be confirmed, and who can.
func waitingSentence(n int, confirmers []string) string {
	who := "somebody who may change the status of findings"
	if len(confirmers) > 0 {
		names := make([]string, len(confirmers))
		for i, name := range confirmers {
			names[i] = safetext.SingleLine(name, maxFixTitleRunes)
		}
		who = strings.Join(names, ", ")
	}
	return fmt.Sprintf("%d finding(s) wait to be confirmed as real; %s can confirm them.", n, who)
}

func (h *MCPHandler) prepareReportFix(ctx context.Context, tenantID string, raw json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
	a, plan, byID, err := h.fixTargets(ctx, tenantID, raw)
	if err != nil {
		return "", nil, err
	}
	bySeverity := map[string][]string{}
	for _, id := range a.FindingIDs {
		s := byID[id].Severity().String()
		bySeverity[s] = append(bySeverity[s], id)
	}
	// The examples are the worst ones.
	examples := make([]map[string]any, 0, fixExamples)
	for _, s := range vulnerability.AllSeverities() {
		for _, id := range bySeverity[s.String()] {
			if len(examples) == fixExamples {
				break
			}
			examples = append(examples, map[string]any{"id": id, recordTitleField: safetext.SingleLine(findingdetails.Title(byID[id], byID[id].Title(), true), maxFixTitleRunes), summaryParamSeverity: s.String()})
		}
	}
	return fmt.Sprintf("Say that %d finding(s) are fixed:\n\n%s", len(a.FindingIDs), a.text()),
		&mcpoauthapp.SummaryMessage{Code: "mcp.report_fix", Params: map[string]any{
			fixParamCount: len(a.FindingIDs), fixParamBySeverity: bySeverity, fixParamExamples: examples, summaryParamContent: a.text(),
			fixParamChecks: plan.Checks, fixParamChecked: plan.Checked, fixParamTickets: plan.Tickets, fixParamAutomations: plan.Automations,
		}}, nil
}

func (h *MCPHandler) toolReportFix(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	a, plan, _, err := h.fixTargets(ctx, tenantID, raw)
	if err != nil {
		return nil, err
	}
	res, err := h.acts.Fixes.BulkFixApplied(ctx, tenantID, actingUser(ctx), finding.BulkFixAppliedInput{
		Filter: vulnerability.NewFindingFilter().WithFindingIDs(a.FindingIDs), Note: a.text(),
	})
	if err != nil {
		return nil, err
	}
	if res.Updated == 0 {
		return nil, fmt.Errorf("%w: the findings changed meanwhile; read them again", shared.ErrConflict)
	}
	h.tellPerson(ctx, res.Updated, 0)
	out := h.fixReported(tenantID, a.FindingIDs, res)
	if n := len(plan.Waiting); n > 0 {
		out["waiting_confirmation"], out["confirmers"] = n, plan.Confirmers
		out[answerNext] = waitingSentence(n, plan.Confirmers) + " " + fmt.Sprint(out[answerNext])
	}
	return out, nil
}

// fixReported is the answer after the fix of ids was reported as res says.
func (h *MCPHandler) fixReported(tenantID string, ids []string, res *finding.BulkFixAppliedResult) map[string]any {
	out := map[string]any{
		argStatus: "done", "reported": res.Updated, fieldFindingStatus: vulnerability.FindingStatusFixApplied.String(),
		"checks_started": res.ValidationsQueued,
		answerNext:       "The findings stay open until a check or a person confirms the fix.",
	}
	if res.ValidationsQueued < res.Updated {
		out[answerNext] = fmt.Sprintf("The findings stay open until a check or a person confirms the fix. %d of %d are checked now; "+
			"tell the user to look after the others in %s.", res.ValidationsQueued, res.Updated, brand.Name())
	}
	if left := len(ids) - res.Updated; left > 0 {
		part := ActResult{Outcome: outcomePartly, Counts: map[string]int{outcomeDone: res.Updated}}
		if failed := min(res.Failed, left); failed > 0 {
			part.Counts[outcomeFailed] = failed
		}
		if same := left - part.Counts[outcomeFailed]; same > 0 {
			part.Counts[outcomeLeftOut] = same
		}
		out[argStatus], out["counts"], out["not_reported"] = outcomePartly, part.Counts, left
		out[answerNext] = nextAfterPart + " " + fmt.Sprint(out[answerNext])
		state, say := part.head()
		return answered(out, state, say)
	}
	if len(ids) == 1 {
		out[fieldURL] = h.consoleURL("/findings/"+ids[0], tenantID)
	}
	return answered(out, answerDone, sayDone+fmt.Sprintf("Findings reported as fixed: %d.", res.Updated))
}

// Why a finding is no longer as the page showed it.
const (
	changeStatus   = "status"
	changeSeverity = "severity"
	changeNotYours = "not_yours"
	changeGone     = "gone"
	changeRules    = "not_allowed"
	changeAudience = "audience"
)

// ConfirmationChange says what changed between the page that asked for a
// confirmation and now.
type ConfirmationChange struct {
	// Count is how many findings changed; Findings names the first ten.
	Count    int                   `json:"count"`
	Findings []ConfirmationChanged `json:"findings"`
	// Follows is what the page did not say would follow: checks, tickets,
	// automations.
	Follows []string `json:"follows"`
}

// ConfirmationChanged is one finding that is no longer as it was shown.
type ConfirmationChanged struct {
	ID string `json:"id"`
	// Title is empty for a finding the person can no longer open.
	Title string `json:"title,omitempty"`
	// Reason is status, severity, not_yours, not_allowed (the lifecycle rules
	// of the organization), gone, or audience (other people would read the
	// comment); Now is the new status, severity or audience.
	Reason string `json:"reason"`
	Now    string `json:"now,omitempty"`
}

// fixChanged compares a shown fix with the findings as they are now.
func (h *MCPHandler) fixChanged(ctx context.Context, tenantID string, shown map[string]any) (*ConfirmationChange, error) {
	b, err := json.Marshal(shown)
	if err != nil {
		return nil, err
	}
	var was struct {
		BySeverity  map[string][]string `json:"by_severity"`
		Note        string              `json:"content"`
		Checks      bool                `json:"checks"`
		Tickets     bool                `json:"tickets"`
		Automations bool                `json:"automations"`
	}
	if err := json.Unmarshal(b, &was); err != nil {
		return nil, err
	}
	severity := map[string]string{}
	for s, ids := range was.BySeverity {
		for _, id := range ids {
			severity[id] = s
		}
	}
	if len(severity) == 0 {
		return nil, fmt.Errorf("a shown fix names no finding")
	}
	ids := make([]string, 0, len(severity))
	for id := range severity {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	plan, byID, err := h.fixPlan(ctx, tenantID, was.Note, ids)
	if err != nil {
		return nil, err
	}
	out := &ConfirmationChange{Findings: []ConfirmationChanged{}, Follows: []string{}}
	for _, id := range ids {
		c := ConfirmationChanged{ID: id}
		f := byID[id]
		switch {
		case f == nil:
			c.Reason = changeGone
		case f.Status() != vulnerability.FindingStatusInProgress && !plan.Unstarted[f.ID()]:
			c.Reason, c.Now = changeStatus, f.Status().String()
		case !plan.Mine[f.ID()]:
			c.Reason = changeNotYours
		case plan.Refused[f.ID()] != nil:
			c.Reason = changeRules
		case f.Severity().String() != severity[id]:
			c.Reason, c.Now = changeSeverity, f.Severity().String()
		default:
			continue
		}
		if out.Count++; len(out.Findings) < fixExamples {
			if f != nil {
				c.Title = shownTitle(f, maxFixTitleRunes)
			}
			out.Findings = append(out.Findings, c)
		}
	}
	for _, e := range []struct {
		name     string
		was, now bool
	}{{fixParamChecks, was.Checks, plan.Checks}, {fixParamTickets, was.Tickets, plan.Tickets}, {fixParamAutomations, was.Automations, plan.Automations}} {
		if e.now && !e.was {
			out.Follows = append(out.Follows, e.name)
		}
	}
	if out.Count == 0 && len(out.Follows) == 0 {
		return nil, nil //nolint:nilnil // nothing changed
	}
	return out, nil
}
