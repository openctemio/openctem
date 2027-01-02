package handler

// Undo of the changes an AI application made at once, for the person they were
// made for (docs/specs/ai-acts.md, "Undo"). Only that person's signed-in
// session gets here, and it stays open while AI is turned off.

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AIUndoer takes recorded changes back (*finding.VulnerabilityService).
type AIUndoer interface {
	UndoAIChanges(ctx context.Context, in finding.UndoInput) ([]finding.UndoResult, error)
}

// AIUndoHandler serves POST /api/v1/ai-work/runs/{id}/undo.
type AIUndoHandler struct {
	undo AIUndoer
	log  *logger.Logger
}

// NewAIUndoHandler returns the handler.
func NewAIUndoHandler(u AIUndoer, log *logger.Logger) *AIUndoHandler {
	return &AIUndoHandler{undo: u, log: log}
}

// UndoAIChangesRequest names the changes of a run to take back.
type UndoAIChangesRequest struct {
	ChangeIDs []string `json:"change_ids"`
}

// UndoAIChangesResponse has one result for each change named.
type UndoAIChangesResponse struct {
	Results []finding.UndoResult `json:"results"`
}

// Undo handles POST /api/v1/ai-work/runs/{id}/undo.
//
// @Summary      Undo changes an AI application made
// @Description  Puts back the recorded earlier values of the named changes of one run, where the finding still holds what the change left. Only the caller's own changes, of the last 30 days, with the rights the caller has now. Each change has its own result.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "Run ID"
// @Param        body body UndoAIChangesRequest true "Changes (1 to 200)"
// @Success      200  {object}  UndoAIChangesResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /ai-work/runs/{id}/undo [post]
func (h *AIUndoHandler) Undo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// An API key or an application's token is not the person pressing.
	if middleware.IsDelegatedCredential(ctx) {
		apierror.Forbidden("Only a signed-in person can undo these changes").WriteJSON(w)
		return
	}
	tenantID, err1 := shared.IDFromString(middleware.MustGetTenantID(ctx))
	userID, err2 := shared.IDFromString(middleware.GetUserID(ctx))
	if err1 != nil || err2 != nil {
		apierror.Forbidden("Only a signed-in person can undo these changes").WriteJSON(w)
		return
	}
	runID, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.NotFound("Change").WriteJSON(w)
		return
	}
	var req UndoAIChangesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, argChangeIDs, &req.ChangeIDs, finding.MaxUndoChanges) {
		return
	}
	if len(req.ChangeIDs) == 0 {
		apierror.BadRequest("change_ids must name 1 to 200 changes").WriteJSON(w)
		return
	}
	ids := make([]shared.ID, len(req.ChangeIDs))
	for i, s := range req.ChangeIDs {
		if ids[i], err = shared.IDFromString(s); err != nil {
			apierror.BadRequest("change_ids must be UUIDs").WriteJSON(w)
			return
		}
	}
	results, err := h.undo.UndoAIChanges(ctx, finding.UndoInput{
		TenantID: tenantID, ActorID: userID, Changes: ids, Run: runID,
		Rights: func(ctx context.Context) (context.Context, finding.UndoRights, error) {
			return ctx, undoRightsOf(ctx), nil
		},
	})
	if err != nil {
		apierror.WriteServiceError(w, h.log, err, "Change")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(UndoAIChangesResponse{Results: results}); err != nil {
		h.log.Warn("undo: write the answer", "error", err)
	}
}

// undoRightsOf are the rights ctx holds that undo asks about.
func undoRightsOf(ctx context.Context) finding.UndoRights {
	has := func(p permission.Permission) bool { return middleware.HasPermission(ctx, string(p)) }
	return finding.UndoRights{
		Status:   has(permission.FindingsStatus),
		FixApply: has(permission.FindingsFixApply),
		Assign:   has(permission.FindingsAssign),
		Write:    has(permission.FindingsWrite),
		Severity: has(permission.FindingsSeverity),
		Approve:  mayDecideSeverity(ctx),
	}
}
