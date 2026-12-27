package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	appfinding "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sqlnull"
)

// PriorityRuleHandler handles priority override rule CRUD endpoints.
// Uses direct SQL queries for pragmatic speed (no DDD repo layer yet).
type PriorityRuleHandler struct {
	db     *sql.DB
	logger *logger.Logger
	// Optional. Evaluates a DRAFT rule against the tenant's open findings with
	// the real classification engine (POST /priority-rules/dry-run). Nil = the
	// dry-run endpoint returns 503 (no classifier wired, e.g. no database).
	dryRunner priorityRuleDryRunner
	audit     *auditapp.AuditService
	// dryRunLimit rate limits the dry run per tenant: it classifies up to
	// finding.DefaultDryRunCap open findings (scoring_preview_limit.go).
	dryRunLimit *tenantRateLimiter
}

// SetAuditService wires the audit log for priority rule changes. A rule can
// re-classify every finding (and so stretch SLA deadlines): changes are High.
func (h *PriorityRuleHandler) SetAuditService(a *auditapp.AuditService) { h.audit = a }

// ruleAuditView loads a rule as recorded in audit diffs (nil when missing).
func (h *PriorityRuleHandler) ruleAuditView(ctx context.Context, tenantID, id string) *priorityRuleResponse {
	var resp priorityRuleResponse
	var createdAt, updatedAt time.Time
	err := sqlnull.ScanAsZero(h.db.QueryRowContext(ctx, `
		SELECT id, name, COALESCE(description,''), priority_class, conditions,
			is_active, evaluation_order, created_at, updated_at
		FROM priority_override_rules
		WHERE tenant_id = $1 AND id = $2
	`, tenantID, id), &resp.ID, &resp.Name, &resp.Description, &resp.PriorityClass,
		&resp.Conditions, &resp.IsActive, &resp.EvaluationOrder, &createdAt, &updatedAt)
	if err != nil {
		return nil
	}
	return &resp
}

func (h *PriorityRuleHandler) auditRule(r *http.Request, action auditdom.Action, id string, before, after *priorityRuleResponse, message string) {
	name := ""
	var b, a any
	if before != nil {
		name, b = before.Name, before
	}
	if after != nil {
		name, a = after.Name, after
	}
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r),
		auditapp.NewChangeEvent(action, auditdom.ResourceTypePriorityRule, id, b, a).
			WithResourceName(name).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage(message))
}

// priorityRuleDryRunner is the read-only slice of the priority-classification
// service the dry-run endpoint needs: evaluate a draft rule against the tenant's
// open findings using the same enrichment + engine the classifier uses, without
// mutating or persisting anything.
type priorityRuleDryRunner interface {
	DryRunRule(
		ctx context.Context,
		tenantID shared.ID,
		draft *vulnerability.PriorityOverrideRule,
		cap int,
		sampleSize int,
	) (appfinding.DryRunResult, error)
	DryRunRuleEdit(
		ctx context.Context,
		tenantID shared.ID,
		draft *vulnerability.PriorityOverrideRule,
		cap int,
		sampleSize int,
	) (appfinding.DryRunResult, error)
}

// NewPriorityRuleHandler creates a new handler.
func NewPriorityRuleHandler(db *sql.DB, log *logger.Logger) *PriorityRuleHandler {
	return &PriorityRuleHandler{db: db, logger: log,
		dryRunLimit: newTenantRateLimiter(scoringPreviewPerMinute, scoringPreviewBurst)}
}

// SetDryRunner wires the priority-classification service used by the dry-run
// endpoint. Safe after construction; nil makes POST /priority-rules/dry-run
// return 503.
func (h *PriorityRuleHandler) SetDryRunner(d priorityRuleDryRunner) {
	h.dryRunner = d
}

// Bounds on a priority rule's free text (name is varchar(100) in the table).
const (
	maxPriorityRuleName        = 100
	maxPriorityRuleDescription = 1000
)

// parseRuleConditions decodes and validates a rule's conditions. Every write
// goes through the domain validator: an empty list would match every finding
// (the first matching rule wins, so one such rule re-classes the whole tenant),
// and an unknown field, operator or key would be stored and silently never
// match. Unknown keys inside a condition are refused rather than dropped.
func parseRuleConditions(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%w: at least one condition is required", shared.ErrValidation)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var conds []vulnerability.RuleCondition
	if err := dec.Decode(&conds); err != nil {
		return nil, fmt.Errorf("%w: conditions must be a list of {field, operator, value}", shared.ErrValidation)
	}
	if err := vulnerability.ValidateRuleConditions(conds); err != nil {
		return nil, err
	}
	normalized, err := json.Marshal(conds)
	if err != nil {
		return nil, fmt.Errorf("marshal conditions: %w", err)
	}
	return normalized, nil
}

func validatePriorityRuleText(name, description *string) error {
	if name != nil {
		if *name == "" {
			return fmt.Errorf("%w: name is required", shared.ErrValidation)
		}
		if len(*name) > maxPriorityRuleName {
			return fmt.Errorf("%w: name must be at most %d characters", shared.ErrValidation, maxPriorityRuleName)
		}
	}
	if description != nil && len(*description) > maxPriorityRuleDescription {
		return fmt.Errorf("%w: description must be at most %d characters", shared.ErrValidation, maxPriorityRuleDescription)
	}
	return nil
}

// priorityRuleValidationText is the user-facing text of a domain validation error
// (without the generic "validation" prefix).
func priorityRuleValidationText(err error) string {
	return strings.TrimPrefix(err.Error(), shared.ErrValidation.Error()+": ")
}

func writePriorityRuleValidation(w http.ResponseWriter, err error) {
	apierror.ValidationFailed(priorityRuleValidationText(err), nil).WriteJSON(w)
}

type priorityRuleResponse struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Description     string          `json:"description,omitempty"`
	PriorityClass   string          `json:"priority_class"`
	Conditions      json.RawMessage `json:"conditions"`
	IsActive        bool            `json:"is_active"`
	EvaluationOrder int             `json:"evaluation_order"`
	CreatedAt       string          `json:"created_at"`
	UpdatedAt       string          `json:"updated_at"`
}

// List lists priority override rules for a tenant.
func (h *PriorityRuleHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	rows, err := h.db.QueryContext(r.Context(), `
		SELECT id, name, COALESCE(description,''), priority_class, conditions,
			is_active, evaluation_order, created_at, updated_at
		FROM priority_override_rules
		WHERE tenant_id = $1
		ORDER BY evaluation_order DESC, created_at, id
	`, tenantID)
	if err != nil {
		h.logger.Error("list priority rules", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer func() { _ = rows.Close() }()

	result := make([]priorityRuleResponse, 0)
	for rows.Next() {
		var resp priorityRuleResponse
		var createdAt, updatedAt time.Time
		if err := sqlnull.ScanAsZero(rows, &resp.ID, &resp.Name, &resp.Description, &resp.PriorityClass,
			&resp.Conditions, &resp.IsActive, &resp.EvaluationOrder,
			&createdAt, &updatedAt); err != nil {
			h.logger.Error("scan priority rule", "error", err)
			continue
		}
		resp.CreatedAt = createdAt.Format(time.RFC3339)
		resp.UpdatedAt = updatedAt.Format(time.RFC3339)
		result = append(result, resp)
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("list priority rules", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data":  result,
		"total": len(result),
	})
}

// Get retrieves a single priority override rule.
func (h *PriorityRuleHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Rule")
	if !ok {
		return
	}

	var resp priorityRuleResponse
	var createdAt, updatedAt time.Time
	err := sqlnull.ScanAsZero(h.db.QueryRowContext(r.Context(), `
		SELECT id, name, COALESCE(description,''), priority_class, conditions,
			is_active, evaluation_order, created_at, updated_at
		FROM priority_override_rules
		WHERE tenant_id = $1 AND id = $2
	`, tenantID, id), &resp.ID, &resp.Name, &resp.Description, &resp.PriorityClass,
		&resp.Conditions, &resp.IsActive, &resp.EvaluationOrder, &createdAt, &updatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			apierror.NotFound("rule not found").WriteJSON(w)
			return
		}
		h.logger.Error("get priority rule", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	resp.CreatedAt = createdAt.Format(time.RFC3339)
	resp.UpdatedAt = updatedAt.Format(time.RFC3339)
	writeJSON(w, http.StatusOK, resp)
}

// Create creates a new priority override rule.
func (h *PriorityRuleHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req struct {
		Name            string          `json:"name"`
		Description     string          `json:"description"`
		PriorityClass   string          `json:"priority_class"`
		Conditions      json.RawMessage `json:"conditions"`
		IsActive        bool            `json:"is_active"`
		EvaluationOrder int             `json:"evaluation_order"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Name == "" {
		apierror.BadRequest("name is required").WriteJSON(w)
		return
	}
	if req.PriorityClass != "P0" && req.PriorityClass != "P1" &&
		req.PriorityClass != "P2" && req.PriorityClass != "P3" {
		apierror.BadRequest("priority_class must be P0, P1, P2, or P3").WriteJSON(w)
		return
	}
	if err := validatePriorityRuleText(&req.Name, &req.Description); err != nil {
		writePriorityRuleValidation(w, err)
		return
	}
	conditions, err := parseRuleConditions(req.Conditions)
	if err != nil {
		writePriorityRuleValidation(w, err)
		return
	}
	req.Conditions = conditions

	var id string
	err = h.db.QueryRowContext(r.Context(), `
		INSERT INTO priority_override_rules (tenant_id, name, description, priority_class,
			conditions, is_active, evaluation_order, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id
	`, tenantID, req.Name, req.Description, req.PriorityClass,
		req.Conditions, req.IsActive, req.EvaluationOrder, userID,
	).Scan(&id)
	if err != nil {
		h.logger.Error("create priority rule", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	// The rules trigger records the scoring change and queues the open
	// findings for a new priority (migration scoring_versions).
	h.auditRule(r, auditdom.ActionPriorityRuleCreated, id, nil, h.ruleAuditView(r.Context(), tenantID, id), "Priority rule created")

	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

// Update updates a priority override rule.
func (h *PriorityRuleHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())
	id, ok := pathUUID(w, r, "id", "Rule")
	if !ok {
		return
	}

	var req struct {
		Name            *string          `json:"name"`
		Description     *string          `json:"description"`
		PriorityClass   *string          `json:"priority_class"`
		Conditions      *json.RawMessage `json:"conditions"`
		IsActive        *bool            `json:"is_active"`
		EvaluationOrder *int             `json:"evaluation_order"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	// Same rule as Create: priority_class is varchar(2) holding P0-P3, and an
	// unchecked value reached the database as a 500.
	if req.PriorityClass != nil {
		if _, err := vulnerability.ParsePriorityClass(*req.PriorityClass); err != nil {
			apierror.BadRequest("priority_class must be P0, P1, P2, or P3").WriteJSON(w)
			return
		}
	}
	if err := validatePriorityRuleText(req.Name, req.Description); err != nil {
		writePriorityRuleValidation(w, err)
		return
	}
	if req.Conditions != nil {
		conditions, err := parseRuleConditions(*req.Conditions)
		if err != nil {
			writePriorityRuleValidation(w, err)
			return
		}
		normalized := json.RawMessage(conditions)
		req.Conditions = &normalized
	} else if req.IsActive != nil && *req.IsActive {
		// Re-enabling keeps the stored conditions, so they must be valid too: a
		// rule switched off by migration 000942 for having none must not come
		// back on unchanged.
		var stored json.RawMessage
		err := h.db.QueryRowContext(r.Context(),
			`SELECT conditions FROM priority_override_rules WHERE tenant_id = $1 AND id = $2`,
			tenantID, id).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			apierror.NotFound("rule not found").WriteJSON(w)
			return
		}
		if err != nil {
			h.logger.Error("load priority rule conditions", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		if _, err := parseRuleConditions(stored); err != nil {
			writePriorityRuleValidation(w, fmt.Errorf("%w: fix the rule's conditions before enabling it (%s)",
				shared.ErrValidation, priorityRuleValidationText(err)))
			return
		}
	}

	before := h.ruleAuditView(r.Context(), tenantID, id)
	result, err := h.db.ExecContext(r.Context(), `
		UPDATE priority_override_rules SET
			name = COALESCE($3, name),
			description = COALESCE($4, description),
			priority_class = COALESCE($5, priority_class),
			conditions = COALESCE($6, conditions),
			is_active = COALESCE($7, is_active),
			evaluation_order = COALESCE($8, evaluation_order),
			updated_by = $9,
			updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2
	`, tenantID, id, req.Name, req.Description, req.PriorityClass,
		req.Conditions, req.IsActive, req.EvaluationOrder, userID)
	if err != nil {
		h.logger.Error("update priority rule", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		apierror.NotFound("rule not found").WriteJSON(w)
		return
	}

	h.auditRule(r, auditdom.ActionPriorityRuleUpdated, id, before, h.ruleAuditView(r.Context(), tenantID, id), "Priority rule updated")

	w.WriteHeader(http.StatusNoContent)
}

// Delete removes a priority override rule.
func (h *PriorityRuleHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Rule")
	if !ok {
		return
	}

	beforeDelete := h.ruleAuditView(r.Context(), tenantID, id)
	result, err := h.db.ExecContext(r.Context(),
		"DELETE FROM priority_override_rules WHERE tenant_id = $1 AND id = $2",
		tenantID, id,
	)
	if err != nil {
		h.logger.Error("delete priority rule", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		apierror.NotFound("rule not found").WriteJSON(w)
		return
	}

	h.auditRule(r, auditdom.ActionPriorityRuleDeleted, id, beforeDelete, nil, "Priority rule deleted")

	w.WriteHeader(http.StatusNoContent)
}

// dryRunConditionRequest mirrors vulnerability.RuleCondition's JSON exactly so
// the UI can post the same {field,operator,value} shape it edits.
type dryRunSampleResponse struct {
	FindingID    string `json:"finding_id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	CurrentClass string `json:"current_class"`
	WouldBeClass string `json:"would_be_class"`
}

// editDraft gives a draft the identity of the organization's saved rule: its
// id, its age and, unless the edit changes it, its order.
func (h *PriorityRuleHandler) editDraft(ctx context.Context, tenantID shared.ID, rawID string, order *int, draft *vulnerability.PriorityOverrideRule) (*vulnerability.PriorityOverrideRule, error) {
	id, err := shared.IDFromString(rawID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	data := vulnerability.PriorityOverrideRuleData{
		ID: id, TenantID: tenantID, Name: draft.Name(), PriorityClass: draft.PriorityClass(), Conditions: draft.Conditions(), IsActive: true,
	}
	err = h.db.QueryRowContext(ctx, `SELECT COALESCE(evaluation_order, 0), created_at FROM priority_override_rules WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()).Scan(&data.EvaluationOrder, &data.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if order != nil {
		data.EvaluationOrder = *order
	}
	return vulnerability.ReconstitutePriorityOverrideRule(data), nil
}

// DryRun evaluates a DRAFT (possibly unsaved) priority rule against the tenant's
// OPEN findings using the real classification engine (platform floors and the
// attribution cap included), returning an exact match count over the whole
// tenant up to the cap ("capped" marks a sample, "open_findings" is the
// tenant total), how many matches a floor keeps above the rule's class, a
// would-be priority-class distribution, and a bounded sample. Read-only:
// nothing is mutated or persisted. Backs the settings priority-rule "dry run"
// dialog, replacing its client-side heuristic with real engine results.
func (h *PriorityRuleHandler) DryRun(w http.ResponseWriter, r *http.Request) {
	if h.dryRunner == nil {
		apierror.ServiceUnavailable("priority classification is not available").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("invalid tenant").WriteJSON(w)
		return
	}
	if h.dryRunLimit != nil {
		if ok, retryAfter := h.dryRunLimit.allow(tenantID, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			apierror.TooManyRequests(fmt.Sprintf("The rule dry run is limited to %d per minute. Try again in %d seconds.",
				scoringPreviewPerMinute, retryAfter)).WriteJSON(w)
			return
		}
	}

	var req struct {
		Conditions    []vulnerability.RuleCondition `json:"conditions"`
		PriorityClass string                        `json:"priority_class"`
		// An edit of a saved rule: the run then compares with the rule in force.
		RuleID          string `json:"rule_id"`
		EvaluationOrder *int   `json:"evaluation_order"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}

	class, err := vulnerability.ParsePriorityClass(req.PriorityClass)
	if err != nil {
		apierror.BadRequest("priority_class must be P0, P1, P2, or P3").WriteJSON(w)
		return
	}
	if len(req.Conditions) == 0 {
		apierror.BadRequest("at least one condition is required").WriteJSON(w)
		return
	}

	// createdBy is irrelevant to a never-persisted draft; use the caller when
	// resolvable, else the zero ID.
	var createdBy shared.ID
	if uid, uerr := shared.IDFromString(middleware.GetUserID(r.Context())); uerr == nil {
		createdBy = uid
	}

	draft, err := vulnerability.NewPriorityOverrideRule(tid, "dry-run", class, req.Conditions, createdBy)
	if err != nil {
		// Domain validation (unknown field/operator, nil value, …) → 400.
		if errors.Is(err, shared.ErrValidation) {
			apierror.BadRequest(err.Error()).WriteJSON(w)
			return
		}
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	run := h.dryRunner.DryRunRule
	if req.RuleID != "" {
		if draft, err = h.editDraft(r.Context(), tid, req.RuleID, req.EvaluationOrder, draft); err != nil {
			apierror.WriteServiceError(w, h.logger, err, "Priority rule")
			return
		}
		run = h.dryRunner.DryRunRuleEdit
	}
	result, err := run(r.Context(), tid, draft, 0, 0)
	if err != nil {
		h.logger.Error("priority rule dry-run", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	sample := make([]dryRunSampleResponse, 0, len(result.Sample))
	for _, s := range result.Sample {
		sample = append(sample, dryRunSampleResponse{
			FindingID:    s.FindingID,
			Title:        s.Title,
			Severity:     s.Severity,
			CurrentClass: s.CurrentClass,
			WouldBeClass: s.WouldBeClass,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"evaluated":             result.Evaluated,
		"open_findings":         result.OpenFindings,
		"matched":               result.Matched,
		"changed":               result.Changed,
		"released":              result.Released,
		"floored":               result.Floored,
		"capped":                result.Capped,
		"cap":                   result.Cap,
		"sample":                sample,
		"would_be_distribution": result.Distribution,
	})
}
