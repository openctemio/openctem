package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/validation"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ctemcycle"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// CTEMCycleHandler handles CTEM cycle CRUD and state transition endpoints.
// Uses direct SQL queries for pragmatic speed (no DDD repo layer yet).
type CTEMCycleHandler struct {
	db          *sql.DB
	metrics     ctemcycle.MetricsRepository
	dataScope   *datascope.Enforcer
	cyclePolicy CyclePolicyReader
	audit       cycleAuditWriter
	// coverageQuery replaces the validation coverage query (tests); nil
	// uses postgres.ValidationCoverageByPriority.
	coverageQuery func(ctx context.Context, tenantID, startDate, endDate string) (validation.ValidationCoverage, error)
	logger        *logger.Logger
}

// cycleAuditWriter records audit events (*auditapp.AuditService).
type cycleAuditWriter interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// WithAudit records the audited cycle actions (a close that overrides a
// failed coverage check). Without it such an override is refused.
func (h *CTEMCycleHandler) WithAudit(a cycleAuditWriter) *CTEMCycleHandler {
	h.audit = a
	return h
}

// CyclePolicyReader reads an organization's CTEM cycle policy.
type CyclePolicyReader interface {
	GetCycleSettings(ctx context.Context, tenantID string) (*tenant.CycleSettings, error)
}

// WithCyclePolicy sets where the close gate reads the organization's policy
// (nil: the coverage SLO is advisory for everyone).
func (h *CTEMCycleHandler) WithCyclePolicy(p CyclePolicyReader) *CTEMCycleHandler {
	h.cyclePolicy = p
	return h
}

// WithDataScope limits a cycle's scope snapshot to the assets the caller
// may see (nil: the whole snapshot).
func (h *CTEMCycleHandler) WithDataScope(e *datascope.Enforcer) *CTEMCycleHandler {
	h.dataScope = e
	return h
}

// NewCTEMCycleHandler creates a new handler. metrics may be nil (metric
// computation/serving is then disabled but the cycle lifecycle still
// works); internal/server wires the postgres implementation.
func NewCTEMCycleHandler(db *sql.DB, metrics ctemcycle.MetricsRepository, log *logger.Logger) *CTEMCycleHandler {
	return &CTEMCycleHandler{db: db, metrics: metrics, logger: log}
}

// List lists CTEM cycles for the tenant.
func (h *CTEMCycleHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	var total int64
	err := h.db.QueryRowContext(r.Context(),
		"SELECT COUNT(*) FROM ctem_cycles WHERE tenant_id = $1", tenantID,
	).Scan(&total)
	if err != nil {
		h.logger.Error("ctem cycle list count", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	rows, err := h.db.QueryContext(r.Context(),
		`SELECT `+ctemCycleColumns+`
		   FROM ctem_cycles
		  WHERE tenant_id = $1
		  ORDER BY created_at DESC
		  LIMIT $2 OFFSET $3`,
		tenantID, page.Limit(), page.Offset(),
	)
	if err != nil {
		h.logger.Error("ctem cycle list", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]CTEMCycleResponse, 0, pagination.MaxPerPage)
	for rows.Next() {
		c, err := h.scanCycle(rows)
		if err != nil {
			h.logger.Error("ctem cycle scan", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		items = append(items, h.withVisibleEvaluation(r.Context(), tenantID, c))
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("ctem cycle rows", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, pagination.NewResult(items, total, page))
}

// Get retrieves a single CTEM cycle.
// @Summary      Get CTEM cycle
// @Description  Returns one CTEM cycle with its charter and, once closed, the evaluation of each charter success criterion.
// @Tags         CTEM Cycles
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Cycle ID"  format(uuid)
// @Success      200  {object}  CTEMCycleResponse
// @Failure      404  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /ctem-cycles/{id} [get]
func (h *CTEMCycleHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		apierror.NotFound("cycle not found").WriteJSON(w)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`SELECT `+ctemCycleColumns+`
		   FROM ctem_cycles
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id,
	)
	c, err := h.scanCycle(row)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.NotFound("cycle not found").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle get", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, h.withVisibleEvaluation(r.Context(), tenantID, c))
}

// Create creates a new CTEM cycle.
func (h *CTEMCycleHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateCTEMCycleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Name == "" {
		apierror.BadRequest("name is required").WriteJSON(w)
		return
	}
	description, ok := cycleDescription(w, req.Description)
	if !ok {
		return
	}

	charterJSON, err := charterObject(req.Charter)
	if err != nil {
		apierror.BadRequest("invalid charter JSON").WriteJSON(w)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`INSERT INTO ctem_cycles
		        (tenant_id, name, start_date, end_date, charter, created_by, description)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING `+ctemCycleColumns,
		tenantID, req.Name, nilString(req.StartDate), nilString(req.EndDate),
		charterJSON, userID, description,
	)
	c, err := h.scanCycle(row)
	if err != nil {
		h.logger.Error("ctem cycle create", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// Update updates a CTEM cycle (only allowed in planning status).
func (h *CTEMCycleHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	var req CreateCTEMCycleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}

	// An omitted description keeps the stored one (the charter editor
	// does not send it).
	var description any
	if req.Description != nil {
		d, ok := cycleDescription(w, req.Description)
		if !ok {
			return
		}
		description = d
	}

	charterJSON, err := charterObject(req.Charter)
	if err != nil {
		apierror.BadRequest("invalid charter JSON").WriteJSON(w)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`UPDATE ctem_cycles
		    SET name = $3, start_date = $4, end_date = $5, charter = $6,
		        description = COALESCE($7, description), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'planning'
		 RETURNING `+ctemCycleColumns,
		tenantID, id, req.Name, nilString(req.StartDate), nilString(req.EndDate), charterJSON, description,
	)
	c, err := h.scanCycle(row)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in planning status").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle update", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// Activate transitions a cycle from planning to active.
// On activation, the current scope is snapshot into ctem_cycle_scope_snapshots —
// this freezes what was in-scope at the moment the cycle started, per RFC-005 Gap 3.
//
// P0-3: scope_target_id is no longer dead. When the cycle's Charter specifies
// `in_scope_services` (business-service IDs), the snapshot is filtered to
// assets linked to those services via `business_service_assets`. Each
// snapshot row records which business service pulled it in (scope_target_id),
// enabling per-service cycle metrics and CTEM-correct targeted scoping
// instead of "freeze everything the tenant owns".
//
// Entries that are not UUIDs (charters from before the service picker held
// names) are skipped with a warning instead of failing the whole insert.
//
// Fallback: when `in_scope_services` is empty, or none of its entries is a
// UUID, every tenant asset is snapshotted and scope_target_id is NULL.
func (h *CTEMCycleHandler) Activate(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	// The transition, the activation stamp and the scope snapshot are one
	// transaction: a cycle is never active without its snapshot, and a
	// failed snapshot leaves it in planning with a visible error.
	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		h.logger.Error("ctem cycle activate: begin", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer func() { _ = tx.Rollback() }()

	// activated_at is stamped on the first activation only, so per-cycle
	// metrics have a true window start [activated_at, closed_at].
	c, err := h.scanCycle(tx.QueryRowContext(r.Context(),
		`UPDATE ctem_cycles
		    SET status = 'active', activated_at = COALESCE(activated_at, NOW()), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'planning'
		 RETURNING `+ctemCycleColumns,
		tenantID, id,
	))
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in planning status").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle activate", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	charterRaw, err := json.Marshal(c.Charter)
	if err != nil {
		h.logger.Error("ctem cycle activate: charter", "cycle_id", sanitizeLogField(id), "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	inScopeServices, droppedServices := partitionServiceIDs(extractInScopeServices(charterRaw))
	if len(droppedServices) > 0 {
		// Charters written before the service picker stored names, not IDs.
		// One non-UUID entry used to fail the whole ::uuid[] cast, so the
		// cycle activated with an empty snapshot. Snapshot from the valid
		// IDs and say what was skipped.
		h.logger.Warn("cycle charter in_scope_services has non-UUID entries; skipping them",
			"cycle_id", sanitizeLogField(id),
			"skipped_count", len(droppedServices),
			"skipped", sanitizeLogField(strings.Join(capStrings(droppedServices, maxLoggedServiceIDs), ", ")),
			"valid_count", len(inScopeServices),
		)
	}

	var result sql.Result
	if len(inScopeServices) > 0 {
		// Targeted scope: only assets linked to the named business services.
		// scope_target_id = the business_service_id that selected the asset.
		result, err = tx.ExecContext(r.Context(), `
			INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id, scope_target_id)
			SELECT $1, bsa.asset_id, bsa.service_id
			  FROM business_service_assets bsa
			  JOIN business_services bs ON bs.id = bsa.service_id AND bs.tenant_id = $2
			  JOIN assets a ON a.id = bsa.asset_id AND a.tenant_id = $2
			 WHERE bsa.service_id = ANY($3::uuid[])
			ON CONFLICT DO NOTHING`,
			id, tenantID, pq.Array(inScopeServices))
	} else {
		// No scope filter declared: freeze every asset.
		result, err = tx.ExecContext(r.Context(), `
			INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id)
			SELECT $1, id FROM assets WHERE deleted_at IS NULL AND tenant_id = $2
			ON CONFLICT DO NOTHING`,
			id, tenantID)
	}
	if err != nil {
		h.logger.Error("cycle scope snapshot failed; the cycle stays in planning",
			"cycle_id", sanitizeLogField(id), "error", logger.SanitizeError(err))
		apierror.InternalServerError("The scope snapshot could not be taken, so the cycle was not activated. Try again.").WriteJSON(w)
		return
	}
	if err := tx.Commit(); err != nil {
		h.logger.Error("ctem cycle activate: commit", "cycle_id", sanitizeLogField(id), "error", logger.SanitizeError(err))
		apierror.InternalServerError("The scope snapshot could not be taken, so the cycle was not activated. Try again.").WriteJSON(w)
		return
	}
	scopedRows, _ := result.RowsAffected()
	h.logger.Info("cycle activated with scope snapshot",
		"cycle_id", sanitizeLogField(id),
		"assets_snapshotted", scopedRows,
		"scope_mode", scopeModeLabel(inScopeServices),
		"services_in_scope", len(inScopeServices),
	)

	writeJSON(w, http.StatusOK, c)
}

// extractInScopeServices reads Charter.in_scope_services from raw JSONB.
// Returns nil on any parse failure so the caller falls back to the "all
// assets" snapshot path rather than activating with an empty scope.
func extractInScopeServices(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var charter struct {
		InScopeServices []string `json:"in_scope_services"`
	}
	if err := json.Unmarshal(raw, &charter); err != nil {
		return nil
	}
	// Filter out empty strings defensively.
	out := make([]string, 0, len(charter.InScopeServices))
	for _, s := range charter.InScopeServices {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// maxLoggedServiceIDs bounds how many skipped charter entries a log line
// carries.
const maxLoggedServiceIDs = 10

// partitionServiceIDs splits charter in_scope_services into entries that
// parse as UUIDs (usable in the snapshot's ::uuid[] filter) and the rest.
// When no valid entry remains, the caller falls back to the all-assets
// snapshot, exactly as for an empty list.
func partitionServiceIDs(ids []string) (valid, invalid []string) {
	valid = make([]string, 0, len(ids))
	for _, s := range ids {
		// Canonical form only: uuid.Parse also takes "urn:uuid:..." which
		// Postgres rejects, and that would fail the whole insert again.
		if _, err := uuid.Parse(s); err != nil || len(s) != 36 {
			invalid = append(invalid, s)
			continue
		}
		valid = append(valid, s)
	}
	return valid, invalid
}

func capStrings(ss []string, n int) []string {
	if len(ss) > n {
		return ss[:n]
	}
	return ss
}

func scopeModeLabel(inScope []string) string {
	if len(inScope) > 0 {
		return "targeted"
	}
	return "all-tenant-assets"
}

// StartReview transitions a cycle from active to review.
func (h *CTEMCycleHandler) StartReview(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	c, err := h.transitionStatus(r, w, tenantID, id, "active", "review")
	if err != nil {
		return // error already written
	}
	writeJSON(w, http.StatusOK, c)
}

// Close transitions a cycle from review to closed.
//
// On close the cycle metrics are computed over [activated_at, closed_at] and
// each charter success criterion is judged against them (met / unmet /
// not_measurable); the verdicts are returned as charter_evaluation.
//
// gate: before closing, compute validation-evidence coverage
// for findings that reached a terminal state within the cycle window.
// If any enforced priority class is under its SLO threshold, the
// close is rejected with 400 so the operator can either attach
// evidence or explicitly accept the breach (future: cycle charter).
//
// Enforcement is the organization's CTEM cycle policy
// (PUT /api/v1/organization/settings/cycles, enforce_coverage_slo; default
// off, advisory: the shortfall is logged).
//
// @Summary      Close CTEM cycle
// @Description  Closes a cycle in review, computes its metrics and evaluates each charter success criterion.
// @Tags         CTEM Cycles
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Cycle ID"  format(uuid)
// @Success      200  {object}  CTEMCycleResponse
// @Failure      400  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /ctem-cycles/{id}/close [post]
func (h *CTEMCycleHandler) Close(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())
	id := chi.URLParam(r, "id")

	// The body is optional (no body = no override).
	var req CloseCTEMCycleRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			apierror.BadRequest("invalid request body").WriteJSON(w)
			return
		}
	}
	req.OverrideReason = strings.TrimSpace(req.OverrideReason)
	if req.OverrideCoverageCheck && (len([]rune(req.OverrideReason)) < minOverrideReason || len([]rune(req.OverrideReason)) > maxOverrideReason) {
		apierror.BadRequest(fmt.Sprintf("an override needs a reason of %d to %d characters", minOverrideReason, maxOverrideReason)).WriteJSON(w)
		return
	}

	// Load cycle window first — need start_date/end_date for coverage query.
	var cycleStart, cycleEnd sql.NullString
	if err := h.db.QueryRowContext(r.Context(),
		`SELECT start_date, end_date FROM ctem_cycles
		  WHERE tenant_id = $1 AND id = $2 AND status = 'review'`,
		tenantID, id,
	).Scan(&cycleStart, &cycleEnd); err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in review status").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle close: load window", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	// Compute coverage and apply SLO.
	coverage, covErr := h.computeValidationCoverage(r.Context(), tenantID, cycleStart.String, cycleEnd.String)
	if covErr != nil {
		// The check could not run: refuse, unless a person overrides it
		// with a reason, and the override is audited before the close.
		h.logger.Error("ctem cycle close: validation coverage query failed",
			"cycle_id", logger.SanitizeValue(id), "error", logger.SanitizeError(covErr))
		if !req.OverrideCoverageCheck {
			apierror.New(http.StatusConflict, CodeCoverageCheckFailed,
				"The validation coverage check could not run, so the cycle was not closed. Try again, or close it with an override and a reason.").WriteJSON(w)
			return
		}
		if !h.auditCloseOverride(r, id, req.OverrideReason) {
			apierror.ServiceUnavailable("The override could not be recorded in the audit log, so the cycle was not closed. Try again.").WriteJSON(w)
			return
		}
	} else if sloErr := validation.Enforce(coverage, validation.DefaultThresholds); sloErr != nil {
		enforce := false
		if h.cyclePolicy != nil {
			policy, err := h.cyclePolicy.GetCycleSettings(r.Context(), tenantID)
			if err != nil {
				// The organization may require the SLO: do not close on a guess.
				h.logger.Error("ctem cycle close: read the cycle policy", "error", err)
				apierror.InternalServerError("internal error").WriteJSON(w)
				return
			}
			enforce = policy.EnforceCoverageSLO
		}
		if enforce {
			h.logger.Warn("cycle close blocked by coverage SLO",
				"cycle_id", id, "tenant_id", tenantID, "breach", sloErr.Error())
			apierror.BadRequest(sloErr.Error()).WriteJSON(w)
			return
		}
		// Advisory mode: log so operators can see the gap without being blocked.
		h.logger.Warn("cycle close: coverage SLO below threshold (advisory, not enforced)",
			"cycle_id", logger.SanitizeValue(id), "tenant_id", tenantID, "breach", sloErr.Error())
	}

	row := h.db.QueryRowContext(r.Context(),
		`UPDATE ctem_cycles
		    SET status = 'closed', closed_by = $3, closed_at = NOW(), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'review'
		 RETURNING `+ctemCycleColumns,
		tenantID, id, userID,
	)
	c, err := h.scanCycle(row)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in review status").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle close", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	// Best-effort: compute & persist the cycle metrics now that the
	// window [activated_at, closed_at] is final, and judge each charter
	// success criterion against them. Never block the close on a metrics
	// error — the lazy compute-on-read path (GetMetrics) backfills both.
	if ev := h.persistMetrics(r.Context(), tenantID, id); ev != nil {
		c.CharterEvaluation = ev
	}

	writeJSON(w, http.StatusOK, h.withVisibleEvaluation(r.Context(), tenantID, c))
}

// UpdateScopeRefinement records the feedback-to-scope notes for a cycle — the
// lessons a review/close produces about scope (gaps to add, items to exclude
// next cycle). This closes the CTEM Mobilization → Scoping loop.
//
// Unlike Update (planning-only), this is allowed while the cycle is in review
// OR closed status, because the notes only become meaningful once the cycle has
// run. The value rides the charter JSONB (no schema change) under the
// `scope_refinement_notes` key, set via jsonb_set so the rest of the charter is
// untouched.
func (h *CTEMCycleHandler) UpdateScopeRefinement(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	var req UpdateScopeRefinementRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`UPDATE ctem_cycles
		    SET charter = jsonb_set(CASE WHEN jsonb_typeof(charter) = 'object' THEN charter ELSE '{}'::jsonb END,
		                            '{scope_refinement_notes}', to_jsonb($3::text), true),
		        updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status IN ('review', 'closed')
		 RETURNING `+ctemCycleColumns,
		tenantID, id, req.ScopeRefinementNotes,
	)
	c, err := h.scanCycle(row)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in review/closed status").WriteJSON(w)
			return
		}
		h.logger.Error("ctem cycle scope refinement", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, h.withVisibleEvaluation(r.Context(), tenantID, c))
}

// computeValidationCoverage is the cycle window's validation coverage: the
// shared query (postgres.ValidationCoverageByPriority, also used by the
// tenant-wide Validation overview) over the cycle's dates. Evidence is a
// validation_evidence row for the finding. An empty window means everything
// to date.
func (h *CTEMCycleHandler) computeValidationCoverage(
	ctx context.Context,
	tenantID, startDate, endDate string,
) (validation.ValidationCoverage, error) {
	if h.coverageQuery != nil {
		return h.coverageQuery(ctx, tenantID, startDate, endDate)
	}
	return postgres.ValidationCoverageByPriority(ctx, h.db, tenantID, startDate, endDate, nil)
}

// GetScope retrieves the scope snapshot for a cycle, with each asset's name,
// type and criticality.
// @Summary      Get a cycle's scope snapshot
// @Tags         CTEM Cycles
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Cycle ID"  format(uuid)
// @Success      200  {array}   CTEMScopeSnapshotResponse
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /ctem-cycles/{id}/scope [get]
func (h *CTEMCycleHandler) GetScope(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	if !h.cycleBelongsToTenant(r.Context(), w, tenantID, id) {
		return
	}

	// The cycle join repeats the tenant check in the query itself. Assets are
	// LEFT JOINed: a snapshot row outlives a deleted asset (no FK), and then
	// the name, type and criticality come back empty.
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT s.id, s.asset_id, s.scope_target_id, s.included_at,
		        COALESCE(a.name, ''), COALESCE(a.asset_type, ''), COALESCE(a.criticality, '')
		   FROM ctem_cycle_scope_snapshots s
		   JOIN ctem_cycles c ON c.id = s.cycle_id AND c.tenant_id = $2
		   LEFT JOIN assets a ON a.id = s.asset_id AND a.tenant_id = $2
		  WHERE s.cycle_id = $1
		  ORDER BY s.included_at, s.id`,
		id, tenantID,
	)
	if err != nil {
		h.logger.Error("ctem cycle get scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]CTEMScopeSnapshotResponse, 0)
	for rows.Next() {
		var s CTEMScopeSnapshotResponse
		var scopeTargetID sql.NullString
		if err := rows.Scan(&s.ID, &s.AssetID, &scopeTargetID, &s.IncludedAt,
			&s.AssetName, &s.AssetType, &s.AssetCriticality); err != nil {
			h.logger.Error("ctem cycle scope scan", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		s.ScopeTargetID = scopeTargetID.String
		items = append(items, s)
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("ctem cycle scope rows", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	items, err = filterLinksInScope(r, h.dataScope, tenantID, items, func(s CTEMScopeSnapshotResponse) string { return s.AssetID })
	if err != nil {
		h.logger.Error("ctem cycle scope data scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, items)
}

// LinkProfile links an attacker profile to a cycle.
func (h *CTEMCycleHandler) LinkProfile(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	var req struct {
		ProfileIDs []string `json:"profile_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "profile_ids", &req.ProfileIDs, maxSettingRequestIDs) {
		return
	}

	if !h.cycleBelongsToTenant(r.Context(), w, tenantID, id) {
		return
	}

	// Link only profiles that belong to the same tenant. A malformed id is
	// skipped like a foreign one instead of failing the uuid cast with a 500.
	// All ids go in one statement: either every link is written or none is.
	profileIDs := make([]string, 0, len(req.ProfileIDs))
	for _, profileID := range req.ProfileIDs {
		if _, err := uuid.Parse(profileID); err == nil {
			profileIDs = append(profileIDs, profileID)
		}
	}
	if len(profileIDs) > 0 {
		if _, err := h.db.ExecContext(r.Context(),
			`INSERT INTO ctem_cycle_attacker_profiles (cycle_id, profile_id)
			 SELECT $1, p.id FROM attacker_profiles p
			 WHERE p.id = ANY($2::uuid[]) AND p.tenant_id = $3
			   AND EXISTS (SELECT 1 FROM ctem_cycles c WHERE c.id = $1 AND c.tenant_id = $3)
			 ON CONFLICT DO NOTHING`,
			id, pq.Array(profileIDs), tenantID,
		); err != nil {
			h.logger.Error("ctem cycle link profiles", "error", logger.SanitizeError(err))
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// ListProfiles lists the attacker profiles linked to a cycle, each in the
// shape GET /attacker-profiles/{id} returns. Only the tenant's own profiles
// (including its built-in is_default ones) can be linked, so only those are
// listed.
// @Summary      List a cycle's attacker profiles
// @Tags         CTEM Cycles
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Cycle ID"  format(uuid)
// @Success      200  {object}  CTEMCycleProfilesResponse
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /ctem-cycles/{id}/profiles [get]
func (h *CTEMCycleHandler) ListProfiles(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")
	if !h.cycleBelongsToTenant(r.Context(), w, tenantID, id) {
		return
	}

	rows, err := h.db.QueryContext(r.Context(),
		`SELECT ap.id, ap.name, ap.profile_type, ap.description, ap.capabilities, ap.assumptions,
		        ap.is_default, ap.created_by, ap.created_at, ap.updated_at
		   FROM ctem_cycle_attacker_profiles cap
		   JOIN attacker_profiles ap ON ap.id = cap.profile_id AND ap.tenant_id = $2
		  WHERE cap.cycle_id = $1
		  ORDER BY ap.is_default DESC, ap.name`,
		id, tenantID,
	)
	if err != nil {
		h.logger.Error("ctem cycle list profiles", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]AttackerProfileResponse, 0)
	for rows.Next() {
		rec, err := postgres.ScanAttackerProfile(rows)
		if err != nil {
			h.logger.Error("ctem cycle profile scan", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		items = append(items, attackerProfileResponse(rec))
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("ctem cycle profile rows", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, CTEMCycleProfilesResponse{Data: items})
}

// UnlinkProfile removes an attacker profile from a cycle. Removing a profile
// that is not linked is a no-op (204), like linking one twice.
// @Summary      Unlink an attacker profile from a cycle
// @Tags         CTEM Cycles
// @Security     BearerAuth
// @Param        id         path  string  true  "Cycle ID"    format(uuid)
// @Param        profileId  path  string  true  "Profile ID"  format(uuid)
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /ctem-cycles/{id}/profiles/{profileId} [delete]
func (h *CTEMCycleHandler) UnlinkProfile(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")
	profileID := chi.URLParam(r, "profileId")
	if !h.cycleBelongsToTenant(r.Context(), w, tenantID, id) {
		return
	}
	if _, err := uuid.Parse(profileID); err != nil {
		apierror.NotFound("attacker profile not found").WriteJSON(w)
		return
	}

	if _, err := h.db.ExecContext(r.Context(),
		`DELETE FROM ctem_cycle_attacker_profiles
		  WHERE cycle_id = $1 AND profile_id = $2`,
		id, profileID,
	); err != nil {
		h.logger.Error("ctem cycle unlink profile", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// cycleBelongsToTenant writes 404 and returns false unless the cycle exists
// in the tenant. A malformed id is a 404, not a database error.
func (h *CTEMCycleHandler) cycleBelongsToTenant(ctx context.Context, w http.ResponseWriter, tenantID, id string) bool {
	if _, err := uuid.Parse(id); err != nil {
		apierror.NotFound("cycle not found").WriteJSON(w)
		return false
	}
	var exists bool
	if err := h.db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM ctem_cycles WHERE tenant_id = $1 AND id = $2)",
		tenantID, id,
	).Scan(&exists); err != nil {
		h.logger.Error("ctem cycle lookup", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return false
	}
	if !exists {
		apierror.NotFound("cycle not found").WriteJSON(w)
		return false
	}
	return true
}

// CTEMCycleProfilesResponse is the body of GET /ctem-cycles/{id}/profiles.
type CTEMCycleProfilesResponse struct {
	Data []AttackerProfileResponse `json:"data"`
}

// ─── Internal Helpers ───

// transitionStatus performs a state transition on a cycle.
func (h *CTEMCycleHandler) transitionStatus(
	r *http.Request,
	w http.ResponseWriter,
	tenantID, id, fromStatus, toStatus string,
) (CTEMCycleResponse, error) {
	row := h.db.QueryRowContext(r.Context(),
		`UPDATE ctem_cycles
		    SET status = $4, updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = $3
		 RETURNING `+ctemCycleColumns,
		tenantID, id, fromStatus, toStatus,
	)

	c, err := h.scanCycle(row)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.BadRequest("cycle not found or not in " + fromStatus + " status").WriteJSON(w)
			return c, err
		}
		h.logger.Error("ctem cycle transition", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return c, err
	}

	return c, nil
}

// ctemCycleColumns is the column list every cycle read/RETURNING uses; it
// must stay in step with the Scan order in scanCycle.
const ctemCycleColumns = `id, name, status, start_date, end_date, charter,
	closed_by, closed_at, created_by, created_at, updated_at, charter_evaluation, description`

// rowScanner abstracts *sql.Row and *sql.Rows for shared scan logic.
type ctemRowScanner interface {
	Scan(dest ...any) error
}

// scanCycle scans a cycle row into a response struct.
func (h *CTEMCycleHandler) scanCycle(scanner ctemRowScanner) (CTEMCycleResponse, error) {
	var c CTEMCycleResponse
	var startDate, endDate sql.NullString
	var closedBy sql.NullString
	var closedAt sql.NullTime
	var charter, evaluation []byte

	err := scanner.Scan(
		&c.ID, &c.Name, &c.Status, &startDate, &endDate, &charter,
		&closedBy, &closedAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
		&evaluation, &c.Description,
	)
	if err != nil {
		return c, err
	}
	if len(evaluation) > 0 {
		var ev ctemcycle.CharterEvaluation
		if jerr := json.Unmarshal(evaluation, &ev); jerr == nil {
			c.CharterEvaluation = &ev
		} else {
			h.logger.Warn("ctem cycle: undecodable charter_evaluation", "cycle_id", sanitizeLogField(c.ID), "error", jerr)
		}
	}
	c.StartDate = startDate.String
	c.EndDate = endDate.String
	c.ClosedBy = closedBy.String
	if closedAt.Valid {
		c.ClosedAt = &closedAt.Time
	}
	if charter != nil {
		_ = json.Unmarshal(charter, &c.Charter)
	}
	if c.Charter == nil {
		c.Charter = map[string]any{}
	}

	return c, nil
}

// CodeCoverageCheckFailed: a close was refused because the validation
// coverage check could not run; the client may retry with an override.
const CodeCoverageCheckFailed apierror.Code = "COVERAGE_CHECK_FAILED"

// Bounds of a close override reason and of a cycle description.
const (
	minOverrideReason   = 10
	maxOverrideReason   = 1000
	maxCycleDescription = 2000
)

// auditCloseOverride records a close that overrides a failed coverage
// check. It reports false when no audit log is wired or the record fails:
// an override that leaves no trace is refused.
func (h *CTEMCycleHandler) auditCloseOverride(r *http.Request, cycleID, reason string) bool {
	if h.audit == nil {
		return false
	}
	event := auditapp.NewSuccessEvent(auditdom.ActionCTEMCycleCloseOverridden, auditdom.ResourceTypeCTEMCycle, cycleID).
		WithMessage("Cycle closed although its validation coverage check could not run").
		WithMetadata("reason", reason).
		WithSeverity(auditdom.SeverityHigh)
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	if err := h.audit.LogEvent(r.Context(), actx, event); err != nil {
		h.logger.Error("ctem cycle close override: audit", "cycle_id", sanitizeLogField(cycleID), "error", logger.SanitizeError(err))
		return false
	}
	return true
}

// cycleDescription trims and bounds a description; it writes the 400 and
// reports false when it is too long.
func cycleDescription(w http.ResponseWriter, d *string) (string, bool) {
	if d == nil {
		return "", true
	}
	v := strings.TrimSpace(*d)
	if len([]rune(v)) > maxCycleDescription {
		apierror.BadRequest(fmt.Sprintf("description is at most %d characters", maxCycleDescription)).WriteJSON(w)
		return "", false
	}
	return v, true
}

// charterObject is the charter as stored: always a JSON object ({} when
// the request has none), never JSON null.
func charterObject(c map[string]any) ([]byte, error) {
	if c == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(c)
}

// ─── Request/Response Types ───

// CreateCTEMCycleRequest is the request body for creating/updating a CTEM cycle.
type CreateCTEMCycleRequest struct {
	Name string `json:"name"`
	// Description is what the cycle is for. Omitted on update keeps the
	// stored one.
	Description *string        `json:"description,omitempty"`
	StartDate   string         `json:"start_date"`
	EndDate     string         `json:"end_date"`
	Charter     map[string]any `json:"charter"`
}

// CloseCTEMCycleRequest is the optional body of a close. Override closes a
// cycle whose validation-coverage check could not run; it needs a reason
// and is audited. It never overrides an enforced coverage SLO breach.
type CloseCTEMCycleRequest struct {
	OverrideCoverageCheck bool   `json:"override_coverage_check,omitempty"`
	OverrideReason        string `json:"override_reason,omitempty"`
}

// UpdateScopeRefinementRequest is the body for recording a cycle's
// feedback-to-scope notes at review/close.
type UpdateScopeRefinementRequest struct {
	ScopeRefinementNotes string `json:"scope_refinement_notes"`
}

// CTEMCycleResponse is the JSON response for a CTEM cycle.
type CTEMCycleResponse struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Status      string         `json:"status"`
	StartDate   string         `json:"start_date,omitempty"`
	EndDate     string         `json:"end_date,omitempty"`
	Charter     map[string]any `json:"charter"`
	ClosedBy    string         `json:"closed_by,omitempty"`
	ClosedAt    *time.Time     `json:"closed_at,omitempty"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	// CharterEvaluation is the close-time verdict on each charter success
	// criterion (met / unmet / not_measurable, with the measured value).
	// Absent until the cycle is closed with at least one criterion.
	CharterEvaluation *ctemcycle.CharterEvaluation `json:"charter_evaluation,omitempty"`
}

// CTEMScopeSnapshotResponse is the JSON response for a scope snapshot entry.
type CTEMScopeSnapshotResponse struct {
	ID            string    `json:"id"`
	AssetID       string    `json:"asset_id"`
	ScopeTargetID string    `json:"scope_target_id,omitempty"`
	IncludedAt    time.Time `json:"included_at"`
	// Asset fields, empty when the asset has since been deleted.
	AssetName        string `json:"asset_name"`
	AssetType        string `json:"asset_type"`
	AssetCriticality string `json:"asset_criticality"`
}
