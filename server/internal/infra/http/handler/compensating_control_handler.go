package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/compensatingcontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// CompensatingControlHandler handles compensating control CRUD endpoints.
// Uses direct SQL queries for pragmatic speed (no DDD repo layer yet).
type CompensatingControlHandler struct {
	db     *sql.DB
	logger *logger.Logger
	// B2: optional. When set, mutations enqueue a
	// reclassify sweep for the assets this control protects so
	// priority reflects changed protection promptly. Nil = legacy
	// no-fan-out behaviour.
	publisher *controller.ControlChangePublisher
	// dataScope applies the caller's data scope to the asset and finding
	// links: a link lowers the priority of the findings it covers, so a
	// restricted caller may only link, change or delete what they can see.
	// Nil leaves the links tenant-wide.
	dataScope *datascope.Enforcer
	// findings tells which ids are findings of the organization. Nil refuses
	// every finding link.
	findings FindingLookup
	// audit records every change, test and link: an effective control
	// lowers the priority and SLA of the findings it covers.
	audit *auditapp.AuditService
}

// FindingLookup reads the status of each finding of the organization among
// ids; an id of another organization or of no finding is absent.
type FindingLookup interface {
	FindingStatuses(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]string, error)
}

// SetFindings wires the lookup that a link to findings needs.
func (h *CompensatingControlHandler) SetFindings(f FindingLookup) { h.findings = f }

// SetAuditService wires the audit log for control changes.
func (h *CompensatingControlHandler) SetAuditService(a *auditapp.AuditService) { h.audit = a }

// controlView loads a control as recorded in audit diffs (nil when missing).
func (h *CompensatingControlHandler) controlView(ctx context.Context, tenantID, id string) *CompensatingControlResponse {
	c, err := scanControl(h.db.QueryRowContext(ctx,
		`SELECT `+controlColumns+` FROM compensating_controls WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if err != nil {
		return nil
	}
	return &c
}

func (h *CompensatingControlHandler) auditControl(r *http.Request, action auditdom.Action, id string,
	before, after *CompensatingControlResponse, message string, metadata map[string]any,
) {
	name := ""
	var b, a any
	if before != nil {
		name, b = before.Name, before
	}
	if after != nil {
		name, a = after.Name, after
	}
	ev := auditapp.NewChangeEvent(action, auditdom.ResourceTypeCompensatingControl, id, b, a).
		WithResourceName(name).
		WithMessage(message)
	for k, v := range metadata {
		ev = ev.WithMetadata(k, v)
	}
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), ev)
}

// WithDataScope applies the caller's data scope to link, update, delete and
// test of a control.
func (h *CompensatingControlHandler) WithDataScope(e *datascope.Enforcer) *CompensatingControlHandler {
	h.dataScope = e
	return h
}

// requireActOnLinks refuses (written) a change to a control the caller may
// not make: 404 unless the control is the organization's, 403 when it is
// linked to assets or findings outside the caller's data scope. What cannot be
// read refuses as well.
func (h *CompensatingControlHandler) requireActOnLinks(w http.ResponseWriter, r *http.Request, tenantID, controlID string) bool {
	if h.dataScope == nil {
		return true
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.NotFound("compensating control not found").WriteJSON(w)
		return false
	}
	if !h.requireControl(w, r, tenantID, controlID) {
		return false
	}
	err = h.actOnLinks(r.Context(), tid, controlID)
	switch {
	case err == nil:
		return true
	case errors.Is(err, datascope.ErrActOutOfScope):
		apierror.Forbidden("this control is linked to assets or findings outside your data scope").WriteJSON(w)
	default:
		h.logger.Error("compensating control scope check", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
	}
	return false
}

// controlExists reports whether the organization has a control with this id.
// A malformed id is an unknown id.
func (h *CompensatingControlHandler) controlExists(ctx context.Context, tenantID, controlID string) (exists bool, err error) {
	if _, ok := parseUUIDList([]string{controlID}); !ok {
		return false, nil
	}
	err = h.db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM compensating_controls WHERE tenant_id = $1 AND id = $2)",
		tenantID, controlID,
	).Scan(&exists)
	return exists, err
}

// requireControl answers 404 (written) unless the organization has the
// control, and 500 when that cannot be read.
func (h *CompensatingControlHandler) requireControl(w http.ResponseWriter, r *http.Request, tenantID, controlID string) bool {
	exists, err := h.controlExists(r.Context(), tenantID, controlID)
	switch {
	case err != nil:
		h.logger.Error("compensating control lookup", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
	case !exists:
		apierror.NotFound("compensating control not found").WriteJSON(w)
	default:
		return true
	}
	return false
}

// actOnLinks is the data scope rule behind requireActOnLinks: nil when the
// caller may act on everything the control is linked to,
// datascope.ErrActOutOfScope for a link outside the data scope.
func (h *CompensatingControlHandler) actOnLinks(ctx context.Context, tenantID shared.ID, controlID string) error {
	assets, err := h.loadControlAssetIDs(ctx, tenantID.String(), controlID)
	if err != nil {
		return err
	}
	findings, err := h.loadControlFindingIDs(ctx, tenantID.String(), controlID)
	if err != nil {
		return err
	}
	if err := h.dataScope.RequireActOnAssets(ctx, tenantID, assets); err != nil {
		return err
	}
	return h.dataScope.RequireActOnFindings(ctx, tenantID, findings)
}

// parseUUIDList parses UUID strings; ok is false when any is not a UUID.
func parseUUIDList(raw []string) ([]shared.ID, bool) {
	ids := make([]shared.ID, 0, len(raw))
	for _, r := range raw {
		id, err := shared.IDFromString(r)
		if err != nil {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

// idStrings returns ids as strings, for a uuid[] parameter.
func idStrings(ids []shared.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

// NewCompensatingControlHandler creates a new handler.
func NewCompensatingControlHandler(db *sql.DB, log *logger.Logger) *CompensatingControlHandler {
	return &CompensatingControlHandler{db: db, logger: log}
}

// SetChangePublisher wires the reclassify publisher. Safe after
// construction; nil disables the fan-out.
func (h *CompensatingControlHandler) SetChangePublisher(p *controller.ControlChangePublisher) {
	h.publisher = p
}

// enqueueReclassifyForControl loads asset IDs protected by the given
// control and enqueues one sweep request per tenant. All errors are
// logged — control-change fan-out is advisory and must never fail the
// write that triggered it.
func (h *CompensatingControlHandler) enqueueReclassifyForControl(
	ctx context.Context,
	tenantID shared.ID,
	controlID string,
	reason string,
) {
	if h.publisher == nil {
		return
	}
	assetIDs, err := h.loadControlAssetIDs(ctx, tenantID.String(), controlID)
	if err != nil {
		// A partial set would skip some assets: publish nothing.
		h.logger.Warn("load control assets for reclassify failed",
			"control_id", logger.SanitizeValue(controlID), "error", logger.SanitizeError(err))
		return
	}
	if len(assetIDs) == 0 {
		return
	}
	h.publisher.PublishChange(ctx, tenantID, assetIDs, reason)
}

// enqueueReclassifyForAssets enqueues a sweep for an explicit asset
// list (used by LinkAssets where we already know the IDs).
func (h *CompensatingControlHandler) enqueueReclassifyForAssets(
	ctx context.Context,
	tenantID shared.ID,
	assetIDRaw []string,
	reason string,
) {
	if h.publisher == nil {
		return
	}
	assetIDs := make([]shared.ID, 0, len(assetIDRaw))
	for _, raw := range assetIDRaw {
		id, err := shared.IDFromString(raw)
		if err != nil {
			continue
		}
		assetIDs = append(assetIDs, id)
	}
	if len(assetIDs) == 0 {
		return
	}
	h.publisher.PublishChange(ctx, tenantID, assetIDs, reason)
}

// joinValues renders an enum allowlist for an error message.
func joinValues[T ~string](values []T) string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, string(v))
	}
	return strings.Join(out, ", ")
}

// validateCompensatingControl checks the request against the same vocabulary
// the compensating_controls CHECK constraints enforce.
//
// Without this, a bad control_type/status/reduction_factor reaches Postgres as
// a constraint violation, which the error arms below turn into a 500 — so a
// plain client input mistake looked like a server fault and the caller got no
// idea what was wrong. Every value checked here mirrors a CHECK in
// migrations/000146_compensating_controls.up.sql, via the domain constants.
func validateCompensatingControl(req *CreateCompensatingControlRequest) *apierror.Error {
	if strings.TrimSpace(req.Name) == "" {
		return apierror.BadRequest("name is required")
	}
	if !compensatingcontrol.ControlType(req.ControlType).IsValid() {
		return apierror.BadRequest(fmt.Sprintf(
			"control_type must be one of: %s",
			joinValues(compensatingcontrol.AllControlTypes()),
		))
	}
	// Empty status is allowed — the INSERT/UPDATE defaults it.
	if req.Status != "" && !compensatingcontrol.ControlStatus(req.Status).IsValid() {
		return apierror.BadRequest(fmt.Sprintf(
			"status must be one of: %s",
			joinValues(compensatingcontrol.AllControlStatuses()),
		))
	}
	// reduction_factor is a FRACTION, not a percentage: 0.30 means "30%".
	// Zero is rejected rather than stored because the classifier only treats an
	// asset as protected when the factor is > 0 (see
	// finding.applyControlProtection) — a control saved with 0 would be
	// accepted here and then silently do nothing.
	if req.ReductionFactor <= 0 || req.ReductionFactor > 1 {
		return apierror.BadRequest(
			"reduction_factor must be a fraction greater than 0 and at most 1 " +
				"(e.g. 0.3 for a 30% risk reduction)")
	}
	// Every control carries a review date: it stops lowering priorities
	// then, until someone re-tests it and sets a new one. Create defaults
	// it (DefaultControlReviewPeriod), update keeps the stored one.
	if req.ExpiresAt == nil {
		return nil
	}
	now := time.Now()
	if !req.ExpiresAt.After(now) {
		return apierror.BadRequest("expires_at must be in the future")
	}
	if req.ExpiresAt.After(now.Add(MaxControlReviewPeriod)) {
		return apierror.BadRequest(fmt.Sprintf("expires_at must be within %d days", int(MaxControlReviewPeriod.Hours()/24)))
	}
	return nil
}

// MaxControlReviewPeriod is the longest a control may go before its review
// date (expires_at); DefaultControlReviewPeriod is the review date a control
// created without one gets.
const (
	MaxControlReviewPeriod     = 366 * 24 * time.Hour
	DefaultControlReviewPeriod = 90 * 24 * time.Hour
)

// controlColumns is the column list every read of a compensating control uses,
// in the order scanControl expects.
const controlColumns = `id, name, description, control_type, status, reduction_factor,
	        last_tested_at, test_result, test_evidence, expires_at,
	        created_by, created_at, updated_at`

// controlRowScanner is satisfied by both *sql.Row and *sql.Rows.
type controlRowScanner interface {
	Scan(dest ...any) error
}

// scanControl reads one control row.
//
// description, test_result, test_evidence, created_by and last_tested_at are all
// nullable and are NULL on a freshly created row, so they must go through
// sql.Null* wrappers. Create/Update/RecordTest previously scanned their own
// RETURNING clause straight into plain strings, which failed with "converting
// NULL to string is unsupported" AFTER the row had already been written — the
// caller got a 500 while the control really had been created. Everything reads
// through this one function so that cannot diverge again.
func scanControl(s controlRowScanner) (CompensatingControlResponse, error) {
	var c CompensatingControlResponse
	var desc, testResult, testEvidence, createdBy sql.NullString
	var reductionFactor sql.NullFloat64
	var lastTestedAt, expiresAt sql.NullTime

	if err := s.Scan(
		&c.ID, &c.Name, &desc, &c.ControlType, &c.Status, &reductionFactor,
		&lastTestedAt, &testResult, &testEvidence, &expiresAt,
		&createdBy, &c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return CompensatingControlResponse{}, err
	}

	c.Description = desc.String
	c.ReductionFactor = reductionFactor.Float64
	c.TestResult = testResult.String
	c.TestEvidence = testEvidence.String
	c.CreatedBy = createdBy.String
	if lastTestedAt.Valid {
		c.LastTestedAt = &lastTestedAt.Time
	}
	if expiresAt.Valid {
		c.ExpiresAt = &expiresAt.Time
	}
	return c, nil
}

// List lists compensating controls for the tenant.
func (h *CompensatingControlHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	// Count total
	var total int64
	err := h.db.QueryRowContext(r.Context(),
		"SELECT COUNT(*) FROM compensating_controls WHERE tenant_id = $1", tenantID,
	).Scan(&total)
	if err != nil {
		h.logger.Error("compensating control list count", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	rows, err := h.db.QueryContext(r.Context(),
		`SELECT `+controlColumns+`
		   FROM compensating_controls
		  WHERE tenant_id = $1
		  ORDER BY created_at DESC
		  LIMIT $2 OFFSET $3`,
		tenantID, page.Limit(), page.Offset(),
	)
	if err != nil {
		h.logger.Error("compensating control list", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]CompensatingControlResponse, 0, pagination.MaxPerPage)
	for rows.Next() {
		c, err := scanControl(rows)
		if err != nil {
			h.logger.Error("compensating control scan", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("compensating control rows", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, pagination.NewResult(items, total, page))
}

// Get retrieves a single compensating control.
func (h *CompensatingControlHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}

	c, err := scanControl(h.db.QueryRowContext(r.Context(),
		`SELECT `+controlColumns+`
		   FROM compensating_controls
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apierror.NotFound("compensating control not found").WriteJSON(w)
			return
		}
		h.logger.Error("compensating control get", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, c)
}

// Create creates a new compensating control.
func (h *CompensatingControlHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateCompensatingControlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if verr := validateCompensatingControl(&req); verr != nil {
		verr.WriteJSON(w)
		return
	}

	if req.ExpiresAt == nil {
		review := time.Now().Add(DefaultControlReviewPeriod).UTC()
		req.ExpiresAt = &review
	}
	c, err := scanControl(h.db.QueryRowContext(r.Context(),
		`INSERT INTO compensating_controls
		        (tenant_id, name, description, control_type, status, reduction_factor, expires_at, created_by)
		 VALUES ($1, $2, $3, $4, COALESCE(NULLIF($5,''), 'active'), $6, $7, $8)
		 RETURNING `+controlColumns,
		tenantID, req.Name, req.Description, req.ControlType, req.Status,
		req.ReductionFactor, nilTime(req.ExpiresAt), nilString(userID),
	))
	if err != nil {
		h.logger.Error("compensating control create", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	h.auditControl(r, auditdom.ActionCompensatingControlCreated, c.ID, nil, &c, "Compensating control created", nil)

	writeJSON(w, http.StatusCreated, c)
}

// Update updates an existing compensating control.
func (h *CompensatingControlHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}

	var req CreateCompensatingControlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if verr := validateCompensatingControl(&req); verr != nil {
		verr.WriteJSON(w)
		return
	}
	if !h.requireActOnLinks(w, r, tenantID, id) {
		return
	}
	before := h.controlView(r.Context(), tenantID, id)

	c, err := scanControl(h.db.QueryRowContext(r.Context(),
		`UPDATE compensating_controls
		    SET name = $3, description = $4, control_type = $5,
		        status = COALESCE(NULLIF($6,''), status),
		        reduction_factor = $7, expires_at = COALESCE($8, expires_at), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2
		 RETURNING `+controlColumns,
		tenantID, id, req.Name, req.Description, req.ControlType,
		req.Status, req.ReductionFactor, nilTime(req.ExpiresAt),
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apierror.NotFound("compensating control not found").WriteJSON(w)
			return
		}
		h.logger.Error("compensating control update", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	h.auditControl(r, auditdom.ActionCompensatingControlUpdated, id, before, &c, "Compensating control updated", nil)

	// B2: protection may have changed (status/reduction_factor) → sweep.
	if tid, ok := middleware.GetTenantIDFromContext(r.Context()); ok {
		h.enqueueReclassifyForControl(r.Context(), tid, id, "control_updated")
	}

	writeJSON(w, http.StatusOK, c)
}

// Delete deletes a compensating control.
func (h *CompensatingControlHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}
	if !h.requireActOnLinks(w, r, tenantID, id) {
		return
	}

	// B2: capture the protected asset set BEFORE the cascade delete
	// drops the link rows. Without this we'd have nothing to sweep.
	protectedAssetIDs, err := h.loadControlAssetIDs(r.Context(), tenantID, id)
	if err != nil {
		h.logger.Error("compensating control delete: read assets", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	before := h.controlView(r.Context(), tenantID, id)

	res, err := h.db.ExecContext(r.Context(),
		"DELETE FROM compensating_controls WHERE tenant_id = $1 AND id = $2",
		tenantID, id,
	)
	if err != nil {
		h.logger.Error("compensating control delete", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		apierror.NotFound("compensating control not found").WriteJSON(w)
		return
	}
	h.auditControl(r, auditdom.ActionCompensatingControlDeleted, id, before, nil, "Compensating control deleted",
		map[string]any{"asset_count": len(protectedAssetIDs)})

	// Protection removed → findings may reclassify upwards.
	if len(protectedAssetIDs) > 0 && h.publisher != nil {
		if tid, ok := middleware.GetTenantIDFromContext(r.Context()); ok {
			h.publisher.PublishChange(r.Context(), tid, protectedAssetIDs, "control_deleted")
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// loadControlAssetIDs reads the assets the organization's control is linked to.
func (h *CompensatingControlHandler) loadControlAssetIDs(ctx context.Context, tenantID, controlID string) ([]shared.ID, error) {
	return h.loadControlLinks(ctx, `SELECT l.asset_id FROM compensating_control_assets l
		   JOIN compensating_controls c ON c.id = l.control_id
		  WHERE c.tenant_id = $1 AND l.control_id = $2`, tenantID, controlID)
}

// loadControlFindingIDs reads the findings the organization's control is linked to.
func (h *CompensatingControlHandler) loadControlFindingIDs(ctx context.Context, tenantID, controlID string) ([]shared.ID, error) {
	return h.loadControlLinks(ctx, `SELECT l.finding_id FROM compensating_control_findings l
		   JOIN compensating_controls c ON c.id = l.control_id
		  WHERE c.tenant_id = $1 AND l.control_id = $2`, tenantID, controlID)
}

// loadControlLinks returns every linked id or an error, never a part of them:
// the data scope check passes on an empty set.
func (h *CompensatingControlHandler) loadControlLinks(ctx context.Context, query, tenantID, controlID string) ([]shared.ID, error) {
	rows, err := h.db.QueryContext(ctx, query, tenantID, controlID)
	if err != nil {
		return nil, fmt.Errorf("load control links: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []shared.ID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan control link: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("parse control link: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read control links: %w", err)
	}
	return ids, nil
}

// RecordTest records a test result for a compensating control.
func (h *CompensatingControlHandler) RecordTest(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}

	var req struct {
		TestResult   string `json:"test_result"`
		TestEvidence string `json:"test_evidence"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !h.requireActOnLinks(w, r, tenantID, id) {
		return
	}
	// An empty or unknown test_result violates the test_result CHECK and used
	// to surface as a 500.
	if !compensatingcontrol.TestResult(req.TestResult).IsValid() {
		apierror.BadRequest(fmt.Sprintf(
			"test_result must be one of: %s",
			joinValues(compensatingcontrol.AllTestResults()),
		)).WriteJSON(w)
		return
	}

	// A failed test deactivates the control, matching the domain rule in
	// compensatingcontrol.CompensatingControl.RecordTest. Previously status
	// stayed 'active' and only the effective-control SQL (which excludes
	// test_result='fail') kept scoring correct, so the API reported a failed
	// control as active. Deactivation is one-way on purpose: a later passing
	// test does not silently re-activate a control an operator may have
	// disabled for other reasons — reactivate explicitly via update.
	//
	// test_result is bound twice ($3 for the assignment, $5 for the CASE) on
	// purpose: reusing $3 in both an assignment to a varchar column and a
	// comparison against an untyped literal makes Postgres fail the whole
	// statement with "inconsistent types deduced for parameter $3" (42P08).
	c, err := scanControl(h.db.QueryRowContext(r.Context(),
		`UPDATE compensating_controls
		    SET test_result = $3, test_evidence = $4, last_tested_at = NOW(), updated_at = NOW(),
		        status = CASE WHEN $5 = 'fail' THEN 'inactive' ELSE status END
		  WHERE tenant_id = $1 AND id = $2
		 RETURNING `+controlColumns,
		tenantID, id, req.TestResult, req.TestEvidence, req.TestResult,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apierror.NotFound("compensating control not found").WriteJSON(w)
			return
		}
		h.logger.Error("compensating control record test", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	h.auditControl(r, auditdom.ActionCompensatingControlTested, id, nil, &c, "Compensating control test recorded: "+req.TestResult, nil)

	// B2: test result changed the effective protection → sweep.
	if tid, ok := middleware.GetTenantIDFromContext(r.Context()); ok {
		h.enqueueReclassifyForControl(r.Context(), tid, id, "control_tested")
	}

	writeJSON(w, http.StatusOK, c)
}

// LinkAssets links assets to a compensating control.
func (h *CompensatingControlHandler) LinkAssets(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}

	var req struct {
		AssetIDs []string `json:"asset_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "asset_ids", &req.AssetIDs, maxBulkRequestIDs) {
		return
	}

	// Verify control belongs to tenant
	if !h.requireControl(w, r, tenantID, id) {
		return
	}

	assetIDs, ok := parseUUIDList(req.AssetIDs)
	if !ok {
		apierror.BadRequest("asset_ids must be UUIDs").WriteJSON(w)
		return
	}
	// Every asset must be a live asset of the tenant that the caller may see;
	// one refused id refuses the whole request (404, no existence oracle).
	if h.dataScope != nil {
		tid, _ := shared.IDFromString(tenantID)
		admit, err := h.dataScope.FilterAssetRefs(r.Context(), tid, assetIDs)
		if err != nil {
			h.logger.Error("compensating control link asset scope", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		for _, a := range assetIDs {
			if !admit(a) {
				apierror.NotFound("asset not found").WriteJSON(w)
				return
			}
		}
	}

	// Link only live assets of the same tenant, all ids in one statement:
	// either every link is written or none is.
	if _, err := h.db.ExecContext(r.Context(),
		`INSERT INTO compensating_control_assets (control_id, asset_id)
		 SELECT $1, a.id FROM assets a
		 WHERE a.id = ANY($2::uuid[]) AND a.tenant_id = $3 AND a.deleted_at IS NULL
		   AND EXISTS (SELECT 1 FROM compensating_controls c WHERE c.id = $1 AND c.tenant_id = $3)
		 ON CONFLICT DO NOTHING`,
		id, pq.Array(idStrings(assetIDs)), tenantID,
	); err != nil {
		h.logger.Error("compensating control link assets", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	h.auditControl(r, auditdom.ActionCompensatingControlAssetsLinked, id, nil, nil, "Assets linked to a compensating control",
		map[string]any{"asset_ids": req.AssetIDs})

	// B2: new assets came under protection → sweep them so findings
	// on those assets may reclassify down.
	if tid, ok := middleware.GetTenantIDFromContext(r.Context()); ok {
		h.enqueueReclassifyForAssets(r.Context(), tid, req.AssetIDs, "control_linked")
	}

	w.WriteHeader(http.StatusNoContent)
}

// LinkFindings links findings to a compensating control.
func (h *CompensatingControlHandler) LinkFindings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id, ok := pathUUID(w, r, "id", "Compensating control")
	if !ok {
		return
	}

	var req struct {
		FindingIDs []string `json:"finding_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "finding_ids", &req.FindingIDs, maxBulkRequestIDs) {
		return
	}

	// Verify control belongs to tenant
	if !h.requireControl(w, r, tenantID, id) {
		return
	}

	findingIDs, ok := parseUUIDList(req.FindingIDs)
	if !ok {
		apierror.BadRequest("finding_ids must be UUIDs").WriteJSON(w)
		return
	}
	// One id that is no finding of the organization refuses the whole request,
	// in the same words as one the caller may not open.
	tid, _ := shared.IDFromString(tenantID)
	if h.findings == nil {
		h.logger.Error("compensating control find findings", "error", "no finding lookup")
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	known, err := h.findings.FindingStatuses(r.Context(), tid, findingIDs)
	if err != nil {
		h.logger.Error("compensating control find findings", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	for _, f := range findingIDs {
		if _, ok := known[f]; !ok {
			apierror.NotFound("finding not found").WriteJSON(w)
			return
		}
	}
	if h.dataScope != nil {
		scope, err := h.dataScope.Resolve(r.Context(), tid)
		if err == nil {
			var admit, opens func(shared.ID) bool
			if admit, err = h.dataScope.FilterFindings(r.Context(), scope, findingIDs); err == nil {
				opens, err = h.dataScope.FilterFindingCampaigns(r.Context(), tid, findingIDs)
			}
			if err == nil {
				for _, f := range findingIDs {
					if !admit(f) || !opens(f) {
						apierror.NotFound("finding not found").WriteJSON(w)
						return
					}
				}
			}
		}
		if err != nil {
			h.logger.Error("compensating control link finding scope", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
	}

	// Link only findings of the same tenant, all ids in one statement:
	// either every link is written or none is.
	if _, err := h.db.ExecContext(r.Context(),
		`INSERT INTO compensating_control_findings (control_id, finding_id)
		 SELECT $1, f.id FROM findings f
		 WHERE f.id = ANY($2::uuid[]) AND f.tenant_id = $3
		   AND EXISTS (SELECT 1 FROM compensating_controls c WHERE c.id = $1 AND c.tenant_id = $3)
		 ON CONFLICT DO NOTHING`,
		id, pq.Array(idStrings(findingIDs)), tenantID,
	); err != nil {
		h.logger.Error("compensating control link findings", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	h.auditControl(r, auditdom.ActionCompensatingControlFindingsLinked, id, nil, nil, "Findings linked to a compensating control",
		map[string]any{"finding_ids": req.FindingIDs})

	w.WriteHeader(http.StatusNoContent)
}

// ─── Request/Response Types ───

// CreateCompensatingControlRequest is the request body for creating/updating a compensating control.
type CreateCompensatingControlRequest struct {
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	ControlType     string     `json:"control_type"`
	Status          string     `json:"status"`
	ReductionFactor float64    `json:"reduction_factor"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

// CompensatingControlResponse is the JSON response for a compensating control.
type CompensatingControlResponse struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	ControlType     string     `json:"control_type"`
	Status          string     `json:"status"`
	ReductionFactor float64    `json:"reduction_factor"`
	LastTestedAt    *time.Time `json:"last_tested_at,omitempty"`
	TestResult      string     `json:"test_result,omitempty"`
	TestEvidence    string     `json:"test_evidence,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// nilTime returns nil interface if time pointer is nil, otherwise the time value.
func nilTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

// nilString returns nil interface if string is empty, otherwise the string.
func nilString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
