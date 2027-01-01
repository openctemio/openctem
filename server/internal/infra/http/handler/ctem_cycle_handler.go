package handler

import (
	"context"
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

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ctemcycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// CTEMCycleStore is where the cycle handler reads and writes cycles
// (*postgres.CTEMCycleRepository): the cycle repository plus the validation
// coverage query of the close gate. Every method takes the caller's tenant.
type CTEMCycleStore interface {
	ctemcycle.Repository
	ValidationCoverage(ctx context.Context, tenantID shared.ID, startDate, endDate string) (validation.ValidationCoverage, error)
}

// CTEMCycleHandler handles CTEM cycle CRUD and state transition endpoints.
// The SQL lives in the repository; the handler validates, maps errors and
// audits.
type CTEMCycleHandler struct {
	repo        CTEMCycleStore
	metrics     ctemcycle.MetricsRepository
	dataScope   *datascope.Enforcer
	cyclePolicy CyclePolicyReader
	audit       cycleAuditWriter
	// coverageQuery replaces the validation coverage query (tests); nil
	// uses the repository's ValidationCoverage.
	coverageQuery func(ctx context.Context, tenantID, startDate, endDate string) (validation.ValidationCoverage, error)
	logger        *logger.Logger
}

// cycleAuditWriter records audit events (*auditapp.AuditService).
type cycleAuditWriter interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// WithAudit records the cycle's writes. A close that overrides a failed
// coverage check is refused without it.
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
// works); internal/server wires the postgres implementations.
func NewCTEMCycleHandler(repo CTEMCycleStore, metrics ctemcycle.MetricsRepository, log *logger.Logger) *CTEMCycleHandler {
	return &CTEMCycleHandler{repo: repo, metrics: metrics, logger: log}
}

// List lists CTEM cycles for the tenant.
func (h *CTEMCycleHandler) List(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	records, total, err := h.repo.List(r.Context(), tid, page.Limit(), page.Offset())
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	items := make([]CTEMCycleResponse, 0, min(len(records), pagination.MaxPerPage))
	for _, rec := range records {
		items = append(items, h.withVisibleEvaluation(r.Context(), tid.String(), h.cycleResponse(rec)))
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
	tid, id, ok := h.tenantAndCycle(w, r, cycleNotFound)
	if !ok {
		return
	}
	rec, err := h.repo.Get(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	writeJSON(w, http.StatusOK, h.withVisibleEvaluation(r.Context(), tid.String(), h.cycleResponse(rec)))
}

// Create creates a new CTEM cycle.
func (h *CTEMCycleHandler) Create(w http.ResponseWriter, r *http.Request) {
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
		writeCharterErr(w, err)
		return
	}
	if !cycleDates(w, req.StartDate, req.EndDate) {
		return
	}
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	// created_by is required: a request without a user cannot create one.
	createdBy, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	rec, err := h.repo.Create(r.Context(), tid, createdBy, ctemcycle.Input{
		Name: req.Name, Description: description, StartDate: req.StartDate, EndDate: req.EndDate, Charter: charterJSON,
	})
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	h.auditCycle(r, auditdom.ActionCTEMCycleCreated, rec.ID, rec.Name, cycleCreation(rec))
	writeJSON(w, http.StatusCreated, h.cycleResponse(rec))
}

// Update updates a CTEM cycle (only allowed in planning status).
func (h *CTEMCycleHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req CreateCTEMCycleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}

	// An omitted description keeps the stored one (the charter editor
	// does not send it).
	var description *string
	if req.Description != nil {
		d, ok := cycleDescription(w, req.Description)
		if !ok {
			return
		}
		description = &d
	}

	charterJSON, err := charterObject(req.Charter)
	if err != nil {
		writeCharterErr(w, err)
		return
	}
	if !cycleDates(w, req.StartDate, req.EndDate) {
		return
	}
	const notPlanning = "cycle not found or not in planning status"
	tid, id, ok := h.tenantAndCycle(w, r, notInStatus(notPlanning))
	if !ok {
		return
	}

	before, err := h.repo.Get(r.Context(), tid, id)
	if err != nil {
		h.writeStatusErr(w, err, notPlanning)
		return
	}
	rec, err := h.repo.Update(r.Context(), tid, id, ctemcycle.UpdateInput{
		Name: req.Name, Description: description, StartDate: req.StartDate, EndDate: req.EndDate, Charter: charterJSON,
	})
	if err != nil {
		h.writeStatusErr(w, err, notPlanning)
		return
	}
	h.auditCycle(r, auditdom.ActionCTEMCycleUpdated, rec.ID, rec.Name, cycleEdit(before, rec))
	writeJSON(w, http.StatusOK, h.cycleResponse(rec))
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
//
// The transition, the activation stamp and the scope snapshot are one
// transaction in the repository: a cycle is never active without its
// snapshot, and a failed snapshot leaves it in planning with a visible error.
//
// A scope that holds no asset is refused with 409 CYCLE_NO_ASSETS.
func (h *CTEMCycleHandler) Activate(w http.ResponseWriter, r *http.Request) {
	const notPlanning = "cycle not found or not in planning status"
	tid, id, ok := h.tenantAndCycle(w, r, notInStatus(notPlanning))
	if !ok {
		return
	}
	cycleID := id.String()

	var inScopeServices []string
	rec, scopedRows, err := h.repo.Activate(r.Context(), tid, id, func(charter map[string]any) []string {
		valid, dropped := ctemcycle.ServiceIDs(charter)
		if len(dropped) > 0 {
			// Charters written before the service picker stored names, not IDs.
			// One non-UUID entry used to fail the whole ::uuid[] cast, so the
			// cycle activated with an empty snapshot. Snapshot from the valid
			// IDs and say what was skipped.
			h.logger.Warn("cycle charter in_scope_services has non-UUID entries; skipping them",
				"cycle_id", cycleID,
				"skipped_count", len(dropped),
				"skipped", sanitizeLogField(strings.Join(capStrings(dropped, maxLoggedServiceIDs), ", ")),
				"valid_count", len(valid),
			)
		}
		inScopeServices = valid
		return valid
	})
	switch {
	case errors.Is(err, ctemcycle.ErrScopeSnapshot):
		h.logger.Error("cycle scope snapshot failed; the cycle stays in planning",
			"cycle_id", cycleID, "error", logger.SanitizeError(err))
		apierror.InternalServerError("The scope snapshot could not be taken, so the cycle was not activated. Try again.").WriteJSON(w)
		return
	case errors.Is(err, ctemcycle.ErrNoServiceAssets):
		apierror.New(http.StatusConflict, CodeCycleNoAssets,
			"The services in scope have no assets, so the cycle was not activated. Link assets to the services or change the scope, then try again.").WriteJSON(w)
		return
	case ctemcycle.IsNoAssets(err):
		apierror.New(http.StatusConflict, CodeCycleNoAssets,
			"There are no assets to include, so the cycle was not activated. Add assets, then try again.").WriteJSON(w)
		return
	case err != nil:
		h.writeStatusErr(w, err, notPlanning)
		return
	}
	h.logger.Info("cycle activated with scope snapshot",
		"cycle_id", cycleID,
		"assets_snapshotted", scopedRows,
		"scope_mode", scopeModeLabel(inScopeServices),
		"services_in_scope", len(inScopeServices),
	)
	h.auditCycle(r, auditdom.ActionCTEMCycleActivated, rec.ID, rec.Name,
		cycleStatusChange("planning", "active").SetAfter("assets_in_scope", scopedRows))

	writeJSON(w, http.StatusOK, h.cycleResponse(rec))
}

// maxLoggedServiceIDs bounds how many skipped charter entries a log line
// carries.
const maxLoggedServiceIDs = 10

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
	const notActive = "cycle not found or not in active status"
	tid, id, ok := h.tenantAndCycle(w, r, notInStatus(notActive))
	if !ok {
		return
	}
	rec, err := h.repo.Transition(r.Context(), tid, id, "active", "review")
	if err != nil {
		h.writeStatusErr(w, err, notActive)
		return
	}
	h.auditCycle(r, auditdom.ActionCTEMCycleReviewStarted, rec.ID, rec.Name, cycleStatusChange("active", "review"))
	writeJSON(w, http.StatusOK, h.cycleResponse(rec))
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
	const notReview = "cycle not found or not in review status"
	tid, cid, ok := h.tenantAndCycle(w, r, notInStatus(notReview))
	if !ok {
		return
	}
	tenantID, id := tid.String(), cid.String()

	// Load cycle window first — need start_date/end_date for coverage query.
	cycleStart, cycleEnd, err := h.repo.ReviewWindow(r.Context(), tid, cid)
	if err != nil {
		h.writeStatusErr(w, err, notReview)
		return
	}

	// Compute coverage and apply SLO.
	coverage, covErr := h.computeValidationCoverage(r.Context(), tenantID, cycleStart, cycleEnd)
	if covErr != nil {
		// The check could not run: refuse, unless a person overrides it
		// with a reason, and the override is audited before the close.
		h.logger.Error("ctem cycle close: validation coverage query failed",
			"cycle_id", id, "error", logger.SanitizeError(covErr))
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
			"cycle_id", id, "tenant_id", tenantID, "breach", sloErr.Error())
	}

	var closedBy *shared.ID
	if uid, err := shared.IDFromString(middleware.GetUserID(r.Context())); err == nil {
		closedBy = &uid
	}
	rec, err := h.repo.Close(r.Context(), tid, cid, closedBy)
	if err != nil {
		h.writeStatusErr(w, err, notReview)
		return
	}
	h.auditCycle(r, auditdom.ActionCTEMCycleClosed, rec.ID, rec.Name, cycleStatusChange("review", "closed"))
	c := h.cycleResponse(rec)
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
	var req UpdateScopeRefinementRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	const notReviewOrClosed = "cycle not found or not in review/closed status"
	tid, id, ok := h.tenantAndCycle(w, r, notInStatus(notReviewOrClosed))
	if !ok {
		return
	}
	before, err := h.repo.Get(r.Context(), tid, id)
	if err != nil {
		h.writeStatusErr(w, err, notReviewOrClosed)
		return
	}
	rec, err := h.repo.SetScopeRefinementNotes(r.Context(), tid, id, req.ScopeRefinementNotes)
	if err != nil {
		h.writeStatusErr(w, err, notReviewOrClosed)
		return
	}
	h.auditCycle(r, auditdom.ActionCTEMCycleScopeNotesUpdated, rec.ID, rec.Name,
		auditdom.NewChanges().Set(auditCycleScopeNotes, cycleNotes(before), cycleNotes(rec)))
	writeJSON(w, http.StatusOK, h.withVisibleEvaluation(r.Context(), tid.String(), h.cycleResponse(rec)))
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
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return validation.ValidationCoverage{}, err
	}
	return h.repo.ValidationCoverage(ctx, tid, startDate, endDate)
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
	tid, id, ok := h.tenantAndOwnCycle(w, r)
	if !ok {
		return
	}
	entries, err := h.repo.ListScope(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	items := make([]CTEMScopeSnapshotResponse, 0, len(entries))
	for _, s := range entries {
		items = append(items, CTEMScopeSnapshotResponse{
			ID: s.ID, AssetID: s.AssetID, ScopeTargetID: s.ScopeTargetID, IncludedAt: s.IncludedAt,
			AssetName: s.AssetName, AssetType: s.AssetType, AssetCriticality: s.AssetCriticality,
		})
	}
	items, err = filterLinksInScope(r, h.dataScope, tid.String(), items, func(s CTEMScopeSnapshotResponse) string { return s.AssetID })
	if err != nil {
		h.logger.Error("ctem cycle scope data scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, items)
}

// LinkProfile links an attacker profile to a cycle.
func (h *CTEMCycleHandler) LinkProfile(w http.ResponseWriter, r *http.Request) {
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
	tid, id, ok := h.tenantAndOwnCycle(w, r)
	if !ok {
		return
	}

	// Link only profiles that belong to the same tenant. A malformed id is
	// skipped like a foreign one instead of failing the uuid cast with a 500.
	// All ids go in one statement: either every link is written or none is.
	profileIDs := make([]shared.ID, 0, len(req.ProfileIDs))
	for _, profileID := range req.ProfileIDs {
		if pid, err := shared.IDFromString(profileID); err == nil {
			profileIDs = append(profileIDs, pid)
		}
	}
	before, err := h.linkedProfileIDs(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	if err := h.repo.LinkProfiles(r.Context(), tid, id, profileIDs); err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	h.auditProfiles(r, auditdom.ActionCTEMCycleProfilesLinked, tid, id, before)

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
	tid, id, ok := h.tenantAndOwnCycle(w, r)
	if !ok {
		return
	}
	records, err := h.repo.ListProfiles(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	items := make([]AttackerProfileResponse, 0, len(records))
	for _, rec := range records {
		items = append(items, attackerProfileResponse(rec))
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
	tid, id, ok := h.tenantAndOwnCycle(w, r)
	if !ok {
		return
	}
	profileID, err := shared.IDFromString(chi.URLParam(r, "profileId"))
	if err != nil {
		apierror.NotFound("attacker profile not found").WriteJSON(w)
		return
	}
	before, err := h.linkedProfileIDs(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	// The repository's delete reaches the link only through a cycle of
	// this tenant, whatever the check above said.
	if err := h.repo.UnlinkProfile(r.Context(), tid, id, profileID); err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	h.auditProfiles(r, auditdom.ActionCTEMCycleProfileUnlinked, tid, id, before)

	w.WriteHeader(http.StatusNoContent)
}

// CTEMCycleProfilesResponse is the body of GET /ctem-cycles/{id}/profiles.
type CTEMCycleProfilesResponse struct {
	Data []AttackerProfileResponse `json:"data"`
}

// ─── Internal Helpers ───

// cycleResource names a cycle in a 404 ("cycle not found").
const cycleResource = "cycle"

// cycleNotFound writes the 404 for a cycle id that is malformed or unknown.
func cycleNotFound(w http.ResponseWriter) {
	apierror.NotFound(cycleResource).WriteJSON(w)
}

// notInStatus writes the 400 a state change answers for a cycle that is
// missing or not in the status it needs; a malformed id gets the same.
func notInStatus(msg string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { apierror.BadRequest(msg).WriteJSON(w) }
}

// writeStatusErr answers a state change: a missing cycle (or one not in
// the needed status) is the 400 msg, anything else goes through the shared
// error mapping.
func (h *CTEMCycleHandler) writeStatusErr(w http.ResponseWriter, err error, msg string) {
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok a state change has always answered a missing cycle with this 400 sentence
		apierror.BadRequest(msg).WriteJSON(w)
		return
	}
	apierror.WriteServiceError(w, h.logger, err, cycleResource)
}

// tenant parses the authenticated tenant. A malformed one is unexpected at
// this layer and answers 500.
func (h *CTEMCycleHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.InternalServerError("internal error").WriteJSON(w)
		return shared.ID{}, false
	}
	return tid, true
}

// tenantAndCycle parses the tenant and the cycle id in the path; a
// malformed cycle id is answered by bad, like an unknown one.
func (h *CTEMCycleHandler) tenantAndCycle(w http.ResponseWriter, r *http.Request, bad func(http.ResponseWriter)) (shared.ID, shared.ID, bool) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return shared.ID{}, shared.ID{}, false
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		bad(w)
		return shared.ID{}, shared.ID{}, false
	}
	return tid, id, true
}

// tenantAndOwnCycle is tenantAndCycle for the child resources of a cycle:
// it also writes 404 and returns false unless the cycle exists in the
// tenant. The repository's child statements carry the tenant themselves;
// this check gives an unknown cycle its 404.
func (h *CTEMCycleHandler) tenantAndOwnCycle(w http.ResponseWriter, r *http.Request) (shared.ID, shared.ID, bool) {
	tid, id, ok := h.tenantAndCycle(w, r, cycleNotFound)
	if !ok {
		return tid, id, false
	}
	exists, err := h.repo.Exists(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return tid, id, false
	}
	if !exists {
		cycleNotFound(w)
		return tid, id, false
	}
	return tid, id, true
}

// cycleResponse is the API shape of a stored cycle.
func (h *CTEMCycleHandler) cycleResponse(rec ctemcycle.Record) CTEMCycleResponse {
	if rec.EvaluationUndecodable {
		h.logger.Warn("ctem cycle: undecodable charter_evaluation", "cycle_id", sanitizeLogField(rec.ID))
	}
	serviceScoped := ctemcycle.ServiceScoped(rec.Charter)
	noAssets := cycleHasNoAssets(rec)
	return CTEMCycleResponse{
		ScopeKind: ctemcycle.ScopeKind(rec.Charter), ScopeAssets: rec.ScopeAssets, NoAssets: noAssets,
		ID: rec.ID, Name: rec.Name, Description: rec.Description, Status: rec.Status,
		StartDate: rec.StartDate, EndDate: rec.EndDate, Charter: rec.Charter,
		ClosedBy: rec.ClosedBy, ClosedAt: rec.ClosedAt, CreatedBy: rec.CreatedBy,
		CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt,
		CharterEvaluation: rec.CharterEvaluation.View(serviceScoped, noAssets),
	}
}

// cycleHasNoAssets reports an activated cycle whose snapshot is empty.
func cycleHasNoAssets(rec ctemcycle.Record) bool {
	return rec.Status != "planning" && rec.ScopeAssets == 0
}

// CodeCycleNoAssets: an activation was refused because the cycle would have
// no assets.
const CodeCycleNoAssets apierror.Code = "CYCLE_NO_ASSETS"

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
	if err := h.audit.LogEvent(r.Context(), cycleAuditContext(r), event); err != nil {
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
	if field := ctemcycle.InvalidCharterField(c); field != "" {
		return nil, charterFieldError(field)
	}
	return json.Marshal(c)
}

// charterFieldError names the charter field whose value has the wrong shape.
// The name is one of ours, never request text.
type charterFieldError string

func (e charterFieldError) Error() string { return "charter field has the wrong type: " + string(e) }

func writeCharterErr(w http.ResponseWriter, err error) {
	var field charterFieldError
	if errors.As(err, &field) {
		apierror.BadRequest("charter field has the wrong type: " + string(field)).WriteJSON(w)
		return
	}
	apierror.BadRequest("invalid charter JSON").WriteJSON(w)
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
	// ScopeKind is "services" when the charter limits the cycle to business
	// services, else "organization".
	ScopeKind string `json:"scope_kind"`
	// ScopeAssets is how many assets the cycle's snapshot holds.
	ScopeAssets int64 `json:"scope_assets"`
	// NoAssets marks an activated cycle with an empty snapshot: it has no
	// figures.
	NoAssets bool `json:"no_assets,omitempty"`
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
