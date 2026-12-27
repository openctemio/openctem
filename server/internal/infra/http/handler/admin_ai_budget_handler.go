package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AdminAIBudgetHandler sets the monthly AI tokens of an organization in the
// console (docs/specs/ai-check-findings.md, R29).
type AdminAIBudgetHandler struct {
	budget *aitriage.BudgetService
	audit  aiBudgetAudit
	log    *logger.Logger
}

type aiBudgetAudit interface {
	Create(ctx context.Context, entry *admin.AuditLog) error
}

// NewAdminAIBudgetHandler creates it.
func NewAdminAIBudgetHandler(budget *aitriage.BudgetService, audit aiBudgetAudit, log *logger.Logger) *AdminAIBudgetHandler {
	return &AdminAIBudgetHandler{budget: budget, audit: audit, log: log.With("handler", "admin-ai-budget")}
}

// AdminAIBudget is what an organization's AI work may use in a month.
type AdminAIBudget struct {
	// MonthlyTokens, 0 = no limit.
	MonthlyTokens int64 `json:"monthly_tokens"`
	Used          int64 `json:"used"`
	Left          int64 `json:"left"`
	// SetByAdministrator is false when the default of the installation holds.
	SetByAdministrator bool `json:"set_by_administrator"`
	// Enforced is false when the installation has the budget switched off.
	Enforced bool      `json:"enforced"`
	ResetsAt time.Time `json:"resets_at"`
}

// SetAIBudgetRequest is the new number of tokens, 0 = no limit.
type SetAIBudgetRequest struct {
	MonthlyTokens *int64 `json:"monthly_tokens"`
}

// Get handles GET /api/v1/admin/tenants/{tenantId}/ai-budget
// @Summary      Get the monthly AI tokens of an organization (platform admin)
// @Tags         Admin Organizations
// @Produce      json
// @Param        tenantId  path  string  true  "Organization ID"
// @Success      200  {object}  AdminAIBudget
// @Router       /admin/tenants/{tenantId}/ai-budget [get]
func (h *AdminAIBudgetHandler) Get(w http.ResponseWriter, r *http.Request) {
	if id, ok := adminTenantID(w, r); ok {
		h.write(w, r, id)
	}
}

// Set handles PUT /api/v1/admin/tenants/{tenantId}/ai-budget
// @Summary      Set the monthly AI tokens of an organization (platform admin)
// @Description  Holds from the next AI call on and in the months after. 0 = no limit. What was used this month still counts.
// @Tags         Admin Organizations
// @Accept       json
// @Produce      json
// @Param        tenantId  path  string              true  "Organization ID"
// @Param        request   body  SetAIBudgetRequest  true  "Tokens"
// @Success      200  {object}  AdminAIBudget
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /admin/tenants/{tenantId}/ai-budget [put]
func (h *AdminAIBudgetHandler) Set(w http.ResponseWriter, r *http.Request) {
	var req SetAIBudgetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.MonthlyTokens == nil ||
		*req.MonthlyTokens < 0 || *req.MonthlyTokens > aitriage.MostMonthlyTokens {
		apierror.BadRequest("Give a number of tokens of 0 (no limit) or more").WriteJSON(w)
		return
	}
	h.change(w, r, "organization.ai_budget_set", req.MonthlyTokens)
}

// Remove handles DELETE /api/v1/admin/tenants/{tenantId}/ai-budget
// @Summary      Remove the monthly AI tokens set for an organization (platform admin)
// @Description  The default of the installation holds again.
// @Tags         Admin Organizations
// @Produce      json
// @Param        tenantId  path  string  true  "Organization ID"
// @Success      200  {object}  AdminAIBudget
// @Router       /admin/tenants/{tenantId}/ai-budget [delete]
func (h *AdminAIBudgetHandler) Remove(w http.ResponseWriter, r *http.Request) {
	h.change(w, r, "organization.ai_budget_removed", nil)
}

func (h *AdminAIBudgetHandler) change(w http.ResponseWriter, r *http.Request, action string, tokens *int64) {
	id, ok := adminTenantID(w, r)
	if !ok {
		return
	}
	actor := middleware.GetAdminUser(r.Context())
	if actor == nil {
		apierror.Unauthorized("administrator session required").WriteJSON(w)
		return
	}
	if err := h.budget.LimitOrganization(r.Context(), id, tokens, actor.ID()); err != nil {
		h.fail(w, err)
		return
	}
	body := map[string]any{}
	if tokens != nil {
		body["monthly_tokens"] = *tokens
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := h.audit.Create(ctx, admin.NewAuditLogBuilder(actor, action).Resource("tenant", &id, "").
		Context(middleware.ClientIP(r), r.UserAgent()).Request(r.Method, "", body).High().Build()); err != nil {
		h.log.Error("write admin audit", "action", action, "error", err)
	}
	h.write(w, r, id)
}

func (h *AdminAIBudgetHandler) write(w http.ResponseWriter, r *http.Request, id shared.ID) {
	s, err := h.budget.Status(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSONOK(w, AdminAIBudget{MonthlyTokens: s.Limit, Used: s.Used, Left: s.Remaining, SetByAdministrator: s.SetByAdmin, Enforced: h.budget.Enabled(), ResetsAt: s.PeriodEnd})
}

func (h *AdminAIBudgetHandler) fail(w http.ResponseWriter, err error) {
	apierror.WriteServiceError(w, h.log, err, "Organization")
}
