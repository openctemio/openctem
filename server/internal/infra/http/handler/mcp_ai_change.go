package handler

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// A change that runs at once is recorded with what puts it back
// (docs/specs/ai-acts.md, "The record of a change"). Every tool that changes
// something is in exactly one of the two lists below.

// mcpRecordedChanges are the recorded tools, each with the argument that says
// why. They take the findings they change as finding_ids, as one finding_id,
// or as changes with a finding_id and a reason each.
var mcpRecordedChanges = map[string]string{
	toolNameUpdateFindings: argReason,
	toolNameReportFix:      argNote,
	// Recorded when the call decides; a call that files a request changes no
	// field of the finding and so leaves no row.
	toolNameProposeFindingStatus: argJustification,
	toolNameRequestSeverity:      argReason,
}

// mcpUnrecordedChanges are the other changing tools, each with the reason
// there is nothing to record.
var mcpUnrecordedChanges = map[string]string{
	toolNameAddFindingComment:   "adds a comment and changes no field of a finding",
	toolNameWithdrawRequest:     "withdraws a request that waits for a person; the finding does not change",
	toolNameDraftPentestFinding: "creates a new draft; there is no earlier value to put back",
	toolNameSaveTasks:           "saves remediation tasks, which have their own history with the person and the application; no field of a finding changes",
	toolNameUndoChange:          "puts recorded values back and marks that record; an undo is not undone",
	toolNameRequestRetest:       "asks for a check, which has its own record with the person and the application; asking changes no field of a finding",
	toolNameMarkDuplicate:       "always waits for a person, and a merge cannot be put back; the history of both findings names the person and the application",
}

// argNote and argJustification are why, in report_fix and in
// propose_finding_status.
const (
	argNote          = "note"
	argJustification = "justification"
)

// mcpAIReasonLimit is the length of the stored reason.
const mcpAIReasonLimit = 1000

// runRecorded runs a change that nobody has to confirm, so that its writes
// are recorded. When they cannot be recorded, nothing runs.
func (h *MCPHandler) runRecorded(ctx context.Context, tenantID string, tool *mcpTool, canonical json.RawMessage) ([]byte, *mcpError) {
	ctx, err := recordAtOnce(ctx, tool, canonical)
	if err != nil {
		var bad toolInputError
		if errors.As(err, &bad) {
			//errmap:ok a sentence of recordAtOnce that names the argument to correct
			return nil, &mcpError{Code: mcpErrInvalidArgument, Message: bad.Error()}
		}
		h.logger.Warn("mcp AI change not recorded", "tool", tool.Name, "error", err)
		return nil, &mcpError{Code: mcpErrUnavailable, Message: "the change could not be recorded, so nothing was changed"}
	}
	return h.runChange(ctx, tenantID, tool, canonical)
}

// recordAtOnce returns the context a recorded tool runs with when its change
// runs without a person confirming it. An error means the tool must not run:
// a toolInputError names an argument the caller has to correct, any other
// error means the change cannot be recorded.
func recordAtOnce(ctx context.Context, tool *mcpTool, args json.RawMessage) (context.Context, error) {
	field, ok := mcpRecordedChanges[tool.Name]
	if !ok || actWay(ctx, tool, args) != aiact.WayRun {
		return ctx, nil
	}
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return ctx, errors.New("record AI change: no connection")
	}
	c := vulnerability.AIChange{ClientName: safetext.Truncate(p.ClientName, 255), CallID: shared.NewID(), Written: &vulnerability.AIWritten{}}
	var a map[string]json.RawMessage
	if err := json.Unmarshal(args, &a); err != nil {
		return ctx, toolInputError{"invalid arguments: expected a JSON object"}
	}
	var findings []string
	// A call that names no finding changes none: the tool refuses it.
	if raw, ok := a[argFindingIDs]; ok {
		if json.Unmarshal(raw, &findings) != nil {
			return ctx, toolInputError{"invalid arguments: finding_ids must be a list of strings"}
		}
	}
	if raw, ok := a[argFindingID]; ok {
		var one string
		if json.Unmarshal(raw, &one) != nil {
			return ctx, toolInputError{"invalid arguments: finding_id must be a string"}
		}
		findings = append(findings, one)
	}
	for _, s := range findings {
		// One that is no id names no finding; the tool refuses it.
		if id, err := shared.IDFromString(s); err == nil {
			c.Findings = append(c.Findings, id)
		}
	}
	var why string
	if raw, ok := a[field]; ok {
		if json.Unmarshal(raw, &why) != nil {
			return ctx, toolInputError{"invalid arguments: " + field + " must be a string"}
		}
	}
	c.Reason = maskedReason(why)
	if raw, ok := a[argChanges]; ok {
		var changes []struct {
			FindingID string `json:"finding_id"`
			Reason    string `json:"reason"`
		}
		if json.Unmarshal(raw, &changes) != nil {
			return ctx, toolInputError{"invalid arguments: changes must be a list of objects, finding_id and reason as strings"}
		}
		c.Reasons = make(map[shared.ID]string, len(changes))
		for _, ch := range changes {
			if id, err := shared.IDFromString(ch.FindingID); err == nil {
				c.Findings = append(c.Findings, id)
				c.Reasons[id] = maskedReason(ch.Reason)
			}
		}
	}
	var errTenant, errUser, errGrant error
	c.TenantID, errTenant = shared.IDFromString(p.TenantID)
	c.UserID, errUser = shared.IDFromString(p.UserID)
	c.GrantID, errGrant = shared.IDFromString(p.GrantID)
	if err := errors.Join(errTenant, errUser, errGrant); err != nil {
		return ctx, err
	}
	return vulnerability.WithAIChange(ctx, c), nil
}

// maskedReason is the stored form of why a change was made.
func maskedReason(why string) string {
	return safetext.Truncate(safetext.MaskEmails(safetext.RedactSecrets(why)), mcpAIReasonLimit)
}

// writtenChange names the record a call wrote for a finding, for the answer
// that lets the application take it back.
func writtenChange(ctx context.Context, finding shared.ID) (change, run string) {
	c, ok := vulnerability.AIChangeFrom(ctx)
	if !ok {
		return "", ""
	}
	changeID, runID, ok := c.Written.Of(finding)
	if !ok {
		return "", ""
	}
	return changeID.String(), runID.String()
}

// writtenChangeOf is writtenChange for a finding id as a call sent it.
func writtenChangeOf(ctx context.Context, findingID string) (change, run string) {
	id, err := shared.IDFromString(findingID)
	if err != nil {
		return "", ""
	}
	return writtenChange(ctx, id)
}
