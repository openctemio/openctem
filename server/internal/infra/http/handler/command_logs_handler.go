package handler

// GET /api/v1/commands/{id}/logs: the log lines a sensor sent for any
// command (scan, retest, validate, connector, system), not only the tasks of
// a run (research/62 §4.3). Lines were capped, cleaned and redacted when they
// were stored, on the sensor and again here.
//
// Who may read them: the command's own gate (commands:read). A command about
// a finding (a retest, a validate job) also needs findings:read and the
// finding inside the caller's data scope and pentest campaigns; otherwise it
// is not found, never forbidden, so its existence is not disclosed. The log of
// any other command follows the rule of a run's task log: a reader with a
// limited data scope gets it when every target of the command is in it.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/commandlog"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// findingScope checks a finding against the caller's data scope and pentest
// campaigns (*datascope.Enforcer).
type findingScope interface {
	AssertFinding(ctx context.Context, tenantID, findingID shared.ID) error
	// AssertFindingCampaign: the caller is in the finding's pentest campaign,
	// or it has none.
	AssertFindingCampaign(ctx context.Context, tenantID, findingID shared.ID) error
	// CampaignReader is the person whose campaigns limit a list; nil for an
	// administrator.
	CampaignReader(ctx context.Context) *shared.ID
}

// SetFindingScope makes the logs of a command about a finding readable only
// to a caller who may open that finding.
func (h *CommandHandler) SetFindingScope(s findingScope) { h.findingScope = s }

// GetLogs handles GET /api/v1/commands/{id}/logs
// @Summary      A command's logs
// @Description  The log lines the sensor sent for the command, oldest first, at most 5000, for every command kind. Kept 14 days. A command of another organization, or about a finding outside the caller's data scope or pentest campaigns, is not found. For another command with targets outside the caller's data scope the log is closed (closed_reason).
// @Tags         Commands
// @Produce      json
// @Param        id   path      string  true  "Command ID"
// @Success      200  {object}  RunTaskLogsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /commands/{id}/logs [get]
func (h *CommandHandler) GetLogs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
	if err != nil {
		apierror.NotFound("Command").WriteJSON(w)
		return
	}
	commandID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid command id").WriteJSON(w)
		return
	}
	if h.logs == nil {
		apierror.NotFound("Command").WriteJSON(w)
		return
	}
	subject, err := h.logs.CommandSubject(ctx, tenantID, commandID)
	if err != nil {
		h.logger.Error("failed to read the command's subject", "error", err)
		apierror.InternalServerError("failed to read the command's logs").WriteJSON(w)
		return
	}
	if subject != nil && !h.mayReadFinding(ctx, tenantID, *subject) {
		apierror.NotFound("Command").WriteJSON(w)
		return
	}
	open := true
	if subject == nil {
		open, err = h.readerNames.commandOpen(ctx, tenantID.String(), func() (*commanddom.Command, error) {
			return h.service.Get(ctx, tenantID.String(), commandID.String())
		})
	}
	var page commandlog.Page
	if err == nil {
		page, err = h.logs.ListForCommand(ctx, tenantID, commandID)
	}
	switch {
	case errors.Is(err, commandlog.ErrNotFound), errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Command").WriteJSON(w)
		return
	case err != nil:
		h.logger.Error("failed to read command logs", "error", err)
		apierror.InternalServerError("failed to read the command's logs").WriteJSON(w)
		return
	}
	resp := RunTaskLogsResponse{}
	if !open {
		page, resp.ClosedReason = commandlog.Page{}, logClosedOutsideScope
	}
	resp.Lines, resp.Truncated = make([]RunTaskLogLine, 0, len(page.Lines)), page.Truncated
	for _, l := range page.Lines {
		resp.Lines = append(resp.Lines, RunTaskLogLine{TS: l.TS, Level: l.Level, Msg: l.Msg, Source: l.Source, Fields: l.Fields, Attempt: l.Attempt})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// findingContentReadable reports, per command, whether the caller may see
// the content it carries about a finding (its payload and result): true for a
// command about no finding; for one about a finding (an AI analysis job, a
// retest's command, a validate job), findings:read and the finding in the
// caller's data scope and pentest campaigns. Without the subject resolver, the kinds that always
// carry a finding (analyze, validate) are not readable (fail closed). byFinding
// says which commands this rule decided; the others are about no finding.
func (h *CommandHandler) findingContentReadable(ctx context.Context, cmds []*commanddom.Command) (out, byFinding []bool, err error) {
	out, byFinding = make([]bool, len(cmds)), make([]bool, len(cmds))
	tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
	if err != nil {
		return out, byFinding, nil //nolint:nilerr // no tenant: nothing is readable
	}
	var subjects map[shared.ID]shared.ID
	if h.logs != nil && len(cmds) > 0 {
		ids := make([]shared.ID, len(cmds))
		for i, c := range cmds {
			ids[i] = c.ID
		}
		if subjects, err = h.logs.CommandSubjects(ctx, tenantID, ids); err != nil {
			return nil, nil, err
		}
	}
	checked := make(map[shared.ID]bool)
	for i, c := range cmds {
		subject, about := subjects[c.ID]
		switch {
		case about:
			ok, seen := checked[subject]
			if !seen {
				ok = h.mayReadFinding(ctx, tenantID, subject)
				checked[subject] = ok
			}
			out[i], byFinding[i] = ok, true
		case c.Type == commanddom.CommandTypeAnalyze, c.Type == commanddom.CommandTypeValidate && subjects == nil:
			out[i], byFinding[i] = false, true
		default:
			out[i] = true
		}
	}
	return out, byFinding, nil
}

// mayReadFinding: findings:read, and the finding in the caller's data
// scope and pentest campaigns (no enforcer wired: the permission alone). A zero id (an unreadable
// subject) is never readable.
func (h *CommandHandler) mayReadFinding(ctx context.Context, tenantID, findingID shared.ID) bool {
	if findingID.IsZero() || !middleware.HasPermission(ctx, permission.FindingsRead.String()) {
		return false
	}
	if h.findingScope == nil {
		return true
	}
	return h.findingScope.AssertFinding(ctx, tenantID, findingID) == nil &&
		h.findingScope.AssertFindingCampaign(ctx, tenantID, findingID) == nil
}
