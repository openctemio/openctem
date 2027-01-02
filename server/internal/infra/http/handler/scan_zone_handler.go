package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	scanzoneapp "github.com/openctemio/openctem/server/internal/app/scanzone"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ScanZoneHandler serves the scan zone management API (RFC-023 Phase 1):
// /api/v1/scan-zones. Tenant from the JWT; every query is tenant-scoped.
type ScanZoneHandler struct {
	service *scanzoneapp.Service
	preview ScanZoneRoutingPreviewer
	logger  *logger.Logger
	// readerNames limits target names to the reader's data scope.
	readerNames *ReaderNames
}

// SetReaderNames limits the names in a preview to the reader's data scope.
func (h *ScanZoneHandler) SetReaderNames(n *ReaderNames) { h.readerNames = n }

// ScanZoneRoutingPreviewer computes where a scan's targets would go.
// *scanapp.Service implements it with the trigger's own routing code.
type ScanZoneRoutingPreviewer interface {
	PreviewZoneRouting(ctx context.Context, in scanapp.ZoneRoutingPreviewInput) (*scanapp.ZoneRoutingPreview, error)
}

// NewScanZoneHandler creates a ScanZoneHandler.
func NewScanZoneHandler(svc *scanzoneapp.Service, preview ScanZoneRoutingPreviewer, log *logger.Logger) *ScanZoneHandler {
	return &ScanZoneHandler{service: svc, preview: preview, logger: log.With("handler", "scan_zone")}
}

// ScanZonePreviewRequest is a scan about to be created: its targets, asset
// groups, scanner and zone picker value.
type ScanZonePreviewRequest struct {
	Targets       []string `json:"targets"`
	AssetGroupIDs []string `json:"asset_group_ids"`
	ScanType      string   `json:"scan_type"`
	ScannerName   string   `json:"scanner_name"`
	TargetsPerJob int      `json:"targets_per_job"`
	ScanZoneID    *string  `json:"scan_zone_id"`
	// TargetOptions: how the scan's runs resolve its selectors (omitted:
	// the defaults).
	TargetOptions *scan.TargetOptions `json:"target_options,omitempty"`
	// ScanWorkflowID is accepted so a client can send its whole draft; a workflow
	// is routed the same whatever its steps, so it does not change the result.
	ScanWorkflowID *string `json:"scan_workflow_id,omitempty"`
}

// ScanZoneResponse is a scan zone.
type ScanZoneResponse struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsDefault   bool      `json:"is_default"`
	Ranges      []string  `json:"ranges"`
	SensorIDs   []string  `json:"sensor_ids"`
	CreatedBy   string    `json:"created_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// SameRangeZones, on create and update only: the organization's other
	// zones that hold one of this zone's ranges exactly. While their sensors
	// differ, scans of those addresses must pick their zone (ambiguous_zone).
	SameRangeZones []ScanZoneRef `json:"same_range_zones,omitempty"`
}

// ScanZoneRef names a scan zone.
type ScanZoneRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ScanZoneListResponse is the list of a tenant's scan zones.
type ScanZoneListResponse struct {
	Data  []ScanZoneResponse `json:"data"`
	Total int                `json:"total"`
}

// CreateScanZoneRequest creates a scan zone. ranges accepts addresses,
// CIDRs and inclusive address ranges ("10.0.0.1-10.0.0.200").
type CreateScanZoneRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	IsDefault   bool     `json:"is_default"`
	Ranges      []string `json:"ranges"`
}

// UpdateScanZoneRequest changes a scan zone; omitted fields are unchanged.
type UpdateScanZoneRequest struct {
	Name        *string   `json:"name,omitempty"`
	Description *string   `json:"description,omitempty"`
	IsDefault   *bool     `json:"is_default,omitempty"`
	Ranges      *[]string `json:"ranges,omitempty"`
}

// ScanZoneCoverageZone is the coverage of one zone.
type ScanZoneCoverageZone struct {
	ZoneID          string `json:"zone_id"`
	Name            string `json:"name"`
	IsDefault       bool   `json:"is_default"`
	HasPrivateRange bool   `json:"has_private_range"`
	AssignedSensors int    `json:"assigned_sensors"`
	HealthySensors  int    `json:"healthy_sensors"`
	PausedSensors   int    `json:"paused_sensors"`
	Addresses       int    `json:"addresses"`
}

// ScanZoneCoverageWarning is an actionable coverage problem.
type ScanZoneCoverageWarning struct {
	Code    string `json:"code"`
	ZoneID  string `json:"zone_id,omitempty"`
	Message string `json:"message"`
}

// ScanZoneCoverageResponse is how inventory addresses fall into zones.
type ScanZoneCoverageResponse struct {
	InventoryAddresses int                       `json:"inventory_addresses"`
	InZones            int                       `json:"in_zones"`
	OutsidePublic      int                       `json:"outside_public"`
	OutsidePrivate     int                       `json:"outside_private"`
	HasDefaultZone     bool                      `json:"has_default_zone"`
	Zones              []ScanZoneCoverageZone    `json:"zones"`
	Warnings           []ScanZoneCoverageWarning `json:"warnings"`
}

func toScanZoneResponse(z *scanzone.Zone) ScanZoneResponse {
	out := ScanZoneResponse{
		ID:          z.ID.String(),
		TenantID:    z.TenantID.String(),
		Name:        z.Name,
		Description: z.Description,
		IsDefault:   z.IsDefault,
		Ranges:      z.RangeStrings(),
		SensorIDs:   make([]string, 0, len(z.SensorIDs)),
		CreatedAt:   z.CreatedAt,
		UpdatedAt:   z.UpdatedAt,
	}
	for _, id := range z.SensorIDs {
		out.SensorIDs = append(out.SensorIDs, id.String())
	}
	if z.CreatedBy != nil {
		out.CreatedBy = z.CreatedBy.String()
	}
	return out
}

// List handles GET /api/v1/scan-zones
// @Summary      List scan zones
// @Description  Every scan zone of the tenant with its ranges and assigned sensors
// @Tags         Scan Zones
// @Produce      json
// @Success      200  {object}  ScanZoneListResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones [get]
func (h *ScanZoneHandler) List(w http.ResponseWriter, r *http.Request) {
	zones, err := h.service.ListZones(r.Context(), middleware.GetTenantID(r.Context()))
	if err != nil {
		h.handleError(w, err)
		return
	}
	resp := ScanZoneListResponse{Data: make([]ScanZoneResponse, 0, len(zones)), Total: len(zones)}
	for _, z := range zones {
		resp.Data = append(resp.Data, toScanZoneResponse(z))
	}
	writeScanZoneJSON(w, http.StatusOK, resp)
}

// Get handles GET /api/v1/scan-zones/{id}
// @Summary      Get scan zone
// @Tags         Scan Zones
// @Produce      json
// @Param        id   path      string  true  "Scan zone ID"
// @Success      200  {object}  ScanZoneResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/{id} [get]
func (h *ScanZoneHandler) Get(w http.ResponseWriter, r *http.Request) {
	z, err := h.service.GetZone(r.Context(), middleware.GetTenantID(r.Context()), chi.URLParam(r, "id"))
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeScanZoneJSON(w, http.StatusOK, toScanZoneResponse(z))
}

// Create handles POST /api/v1/scan-zones
// @Summary      Create scan zone
// @Description  Ranges are validated and normalized: no overlap with the built-in deny list (loopback, link-local/metadata, multicast, unspecified), IPv4 no wider than /8, IPv6 no wider than /32, at most 256 ranges. Only the default zone may have no ranges.
// @Tags         Scan Zones
// @Accept       json
// @Produce      json
// @Param        body  body      CreateScanZoneRequest  true  "Scan zone"
// @Success      201   {object}  ScanZoneResponse
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error  "name taken, or a default zone already exists"
// @Security     BearerAuth
// @Router       /scan-zones [post]
func (h *ScanZoneHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req CreateScanZoneRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	actx := buildScanZoneAuditContext(r)
	z, err := h.service.CreateZone(r.Context(), scanzoneapp.CreateInput{
		TenantID:    actx.TenantID,
		Name:        req.Name,
		Description: req.Description,
		IsDefault:   req.IsDefault,
		Ranges:      req.Ranges,
		CreatedBy:   actx.ActorID,
	}, actx)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeScanZoneJSON(w, http.StatusCreated, h.withSameRangeZones(r, z))
}

// Update handles PATCH /api/v1/scan-zones/{id}
// @Summary      Update scan zone
// @Description  Omitted fields are unchanged. New ranges apply to the next scan trigger; jobs already routed keep their zone.
// @Tags         Scan Zones
// @Accept       json
// @Produce      json
// @Param        id    path      string                 true  "Scan zone ID"
// @Param        body  body      UpdateScanZoneRequest  true  "Changes"
// @Success      200   {object}  ScanZoneResponse
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/{id} [patch]
func (h *ScanZoneHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req UpdateScanZoneRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	actx := buildScanZoneAuditContext(r)
	z, err := h.service.UpdateZone(r.Context(), scanzoneapp.UpdateInput{
		TenantID:    actx.TenantID,
		ZoneID:      chi.URLParam(r, "id"),
		Name:        req.Name,
		Description: req.Description,
		IsDefault:   req.IsDefault,
		Ranges:      req.Ranges,
	}, actx)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeScanZoneJSON(w, http.StatusOK, h.withSameRangeZones(r, z))
}

// withSameRangeZones is the response of a saved zone with the warning list
// (SameRangeZones). The zone was just saved: a failed lookup only drops the
// warning, it does not fail the request.
func (h *ScanZoneHandler) withSameRangeZones(r *http.Request, z *scanzone.Zone) ScanZoneResponse {
	out := toScanZoneResponse(z)
	same, err := h.service.SameRangeZones(r.Context(), z)
	if err != nil {
		h.logger.Warn("scan zone: same-range lookup failed", "error", logger.SanitizeError(err))
		return out
	}
	for _, o := range same {
		out.SameRangeZones = append(out.SameRangeZones, ScanZoneRef{ID: o.ID.String(), Name: o.Name})
	}
	return out
}

// Delete handles DELETE /api/v1/scan-zones/{id}
// @Summary      Delete scan zone
// @Description  Refused with 409 while jobs routed to the zone are queued or running.
// @Tags         Scan Zones
// @Param        id   path  string  true  "Scan zone ID"
// @Success      204
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/{id} [delete]
func (h *ScanZoneHandler) Delete(w http.ResponseWriter, r *http.Request) {
	actx := buildScanZoneAuditContext(r)
	if err := h.service.DeleteZone(r.Context(), actx.TenantID, chi.URLParam(r, "id"), actx); err != nil {
		h.handleError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AssignSensor handles PUT /api/v1/scan-zones/{id}/sensors/{sensorId}
// @Summary      Assign a sensor to a scan zone
// @Description  Idempotent. The sensor must belong to the same tenant; platform sensors cannot be assigned.
// @Tags         Scan Zones
// @Produce      json
// @Param        id        path      string  true  "Scan zone ID"
// @Param        sensorId  path      string  true  "Sensor ID"
// @Success      200       {object}  ScanZoneResponse
// @Failure      401       {object}  apierror.Error
// @Failure      403       {object}  apierror.Error
// @Failure      404       {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/{id}/sensors/{sensorId} [put]
func (h *ScanZoneHandler) AssignSensor(w http.ResponseWriter, r *http.Request) {
	actx := buildScanZoneAuditContext(r)
	z, err := h.service.AssignSensor(r.Context(), actx.TenantID, chi.URLParam(r, "id"), chi.URLParam(r, "sensorId"), actx)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeScanZoneJSON(w, http.StatusOK, toScanZoneResponse(z))
}

// UnassignSensor handles DELETE /api/v1/scan-zones/{id}/sensors/{sensorId}
// @Summary      Remove a sensor from a scan zone
// @Description  Jobs of the zone still queued for that sensor go back to the zone's pool.
// @Tags         Scan Zones
// @Param        id        path  string  true  "Scan zone ID"
// @Param        sensorId  path  string  true  "Sensor ID"
// @Success      204
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/{id}/sensors/{sensorId} [delete]
func (h *ScanZoneHandler) UnassignSensor(w http.ResponseWriter, r *http.Request) {
	actx := buildScanZoneAuditContext(r)
	if err := h.service.UnassignSensor(r.Context(), actx.TenantID, chi.URLParam(r, "id"), chi.URLParam(r, "sensorId"), actx); err != nil {
		h.handleError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Coverage handles GET /api/v1/scan-zones/coverage
// @Summary      Scan zone coverage
// @Description  How inventory IP addresses fall into zones (outside_private are skipped by scans), per-zone sensor health, and warnings such as private ranges without a healthy sensor.
// @Tags         Scan Zones
// @Produce      json
// @Success      200  {object}  ScanZoneCoverageResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scan-zones/coverage [get]
func (h *ScanZoneHandler) Coverage(w http.ResponseWriter, r *http.Request) {
	cov, err := h.service.Coverage(r.Context(), middleware.GetTenantID(r.Context()))
	if err != nil {
		h.handleError(w, err)
		return
	}
	resp := ScanZoneCoverageResponse{
		InventoryAddresses: cov.InventoryAddresses,
		InZones:            cov.InZones,
		OutsidePublic:      cov.OutsidePublic,
		OutsidePrivate:     cov.OutsidePrivate,
		HasDefaultZone:     cov.HasDefaultZone,
		Zones:              make([]ScanZoneCoverageZone, 0, len(cov.Zones)),
		Warnings:           make([]ScanZoneCoverageWarning, 0, len(cov.Warnings)),
	}
	for _, z := range cov.Zones {
		resp.Zones = append(resp.Zones, ScanZoneCoverageZone{
			ZoneID:          z.ZoneID.String(),
			Name:            z.Name,
			IsDefault:       z.IsDefault,
			HasPrivateRange: z.HasPrivateRange,
			AssignedSensors: z.AssignedSensors,
			HealthySensors:  z.HealthySensors,
			PausedSensors:   z.PausedSensors,
			Addresses:       z.Addresses,
		})
	}
	for _, wn := range cov.Warnings {
		resp.Warnings = append(resp.Warnings, ScanZoneCoverageWarning(wn))
	}
	writeScanZoneJSON(w, http.StatusOK, resp)
}

// Preview handles POST /api/v1/scan-zones/preview
// @Summary      Preview scan zone routing
// @Description  For a scan about to be created: which targets go to which zone and sensor, which scope excludes, and which are not scanned and why. Computed with the trigger's routing code; creates nothing. Hostnames are resolved now, as at trigger time. What a trigger would refuse is reported in `error` (NO_TARGETS, ALL_TARGETS_EXCLUDED, NO_ZONE_COVERAGE, ZONE_SPLIT_REQUIRED, TOO_MANY_JOBS, INVALID_TARGET).
// @Tags         Scan Zones
// @Accept       json
// @Produce      json
// @Param        body  body      ScanZonePreviewRequest  true  "Scan targets and settings"
// @Success      200   {object}  scanapp.ZoneRoutingPreview
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error  "scan zone or asset group not in this tenant"
// @Security     BearerAuth
// @Router       /scan-zones/preview [post]
func (h *ScanZoneHandler) Preview(w http.ResponseWriter, r *http.Request) {
	var req ScanZonePreviewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "asset_group_ids", &req.AssetGroupIDs, maxSettingRequestIDs) {
		return
	}
	in := scanapp.ZoneRoutingPreviewInput{
		TenantID:      middleware.GetTenantID(r.Context()),
		UserID:        middleware.GetUserID(r.Context()),
		Targets:       req.Targets,
		AssetGroupIDs: req.AssetGroupIDs,
		ScanType:      req.ScanType,
		ScannerName:   req.ScannerName,
		TargetsPerJob: req.TargetsPerJob,
	}
	if req.ScanZoneID != nil {
		in.ScanZoneID = *req.ScanZoneID
	}
	if req.TargetOptions != nil {
		in.TargetOptions = *req.TargetOptions
	}
	out, err := h.preview.PreviewZoneRouting(r.Context(), in)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) && !errors.Is(err, scanzone.ErrZoneNotFound) {
			apierror.NotFound("Asset group").WriteJSON(w)
			return
		}
		h.handleError(w, h.readerNames.previewRefusal(r.Context(), in.TenantID, req.AssetGroupIDs, err))
		return
	}
	if err := h.readerNames.forPreview(r.Context(), in.TenantID, req.Targets, req.AssetGroupIDs, out); err != nil {
		h.handleError(w, fmt.Errorf("limit the preview to the reader's data scope: %w", err))
		return
	}
	writeScanZoneJSON(w, http.StatusOK, out)
}

func (h *ScanZoneHandler) handleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scanzone.ErrSensorNotFound):
		apierror.NotFound("Sensor").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Scan zone").WriteJSON(w)
	case errors.Is(err, shared.ErrAlreadyExists), errors.Is(err, shared.ErrConflict):
		apierror.New(http.StatusConflict, scanZoneErrorCode(err, apierror.CodeConflict),
			cleanErrorMessage(err, "Scan zone conflict")).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.New(http.StatusBadRequest, scanZoneErrorCode(err, apierror.CodeBadRequest),
			cleanErrorMessage(err, "Invalid scan zone")).WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}

// scanZoneErrorCodes are the domain error codes the scan-zone contract
// (docs/architecture/scan-zones.md) promises in the error body's `code`, so a
// client can tell a duplicate name from a second default zone, or explain why
// a trigger was refused. Other domain codes keep the generic HTTP code.
var scanZoneErrorCodes = map[string]bool{
	"ZONE_NAME_TAKEN":         true,
	"DEFAULT_ZONE_EXISTS":     true,
	"ZONE_IN_USE":             true,
	"TOO_MANY_ZONES":          true,
	"SCAN_ZONE_NOT_FOUND":     true,
	"NO_ZONE_COVERAGE":        true,
	"ZONE_SPLIT_REQUIRED":     true,
	"TOO_MANY_JOBS":           true,
	"NO_TARGETS":              true,
	"ALL_TARGETS_EXCLUDED":    true,
	"PLATFORM_SENSOR_REFUSED": true,
	"SENSOR_POLICY_REFUSED":   true,
	"SENSOR_OPT_IN_DISABLED":  true,
	// Tool and sensor refusals at trigger time
	// (docs/architecture/tool-availability.md).
	"NO_SENSOR_FOR_TOOL":  true,
	"NO_SENSOR_AVAILABLE": true,
	"TOOL_NOT_FOUND":      true,
	"TOOL_DISABLED":       true,
	"TOOL_NOT_SCANNER":    true,
	// No step of a workflow can run (docs/architecture/scan-stages.md).
	"NO_RUNNABLE_STEPS": true,
	// Scan ownership (docs/architecture/scan-ownership.md).
	"SCAN_HAS_NO_OWNER":   true,
	"SCAN_OWNER_INACTIVE": true,
	"SCAN_OWNER_REQUIRED": true,
	"SCAN_OWNER_ACTIVE":   true,
	// A scan that chooses its targets by tag or filter
	// (docs/architecture/asset-selection.md).
	"SELECTION_NO_MATCH":        true,
	"SELECTION_TOO_LARGE":       true,
	"SELECTION_INVALID":         true,
	"SELECTION_OWNER_NO_ACCESS": true,
	"SELECTION_EDIT_REFUSED":    true,
	// A clone that would show names outside the caller's data scope
	// (docs/architecture/scan-run-names.md).
	"SCAN_CLONE_NAMES_HIDDEN": true,
	// Managed scans are read-only through the scan API.
	"SCAN_MANAGED_BY_POLICY": true,
	"SCAN_OWNER_CHANGED":     true,
	// Target refusals at trigger time (docs/architecture/scan-targets.md):
	// without their code the console cannot say what to fix.
	"ALL_TARGETS_UNCONFIRMED":       true,
	"NO_COMPATIBLE_TARGETS":         true,
	"TIER_EXCEEDS":                  true,
	"INTERNAL_TARGET_OUTSIDE_ZONES": true,
	"NO_RESOLVING_TARGETS":          true,
	"TARGET_NOT_ONE_VALUE":          true,
	"INTENSITY_EXCEEDED":            true,
	"LIVENESS_NEEDS_HOST_DISCOVERY": true,
	// Large range targets (docs/rfcs/RFC-151-large-range-targets.md): the
	// console and API callers need the code to confirm or switch mode.
	"LARGE_RANGE_NEEDS_LIVENESS": true,
	"LARGE_RANGE_UNCONFIRMED":    true,
	// Scan approval (docs/architecture/scan-approval.md): a
	// governed scan's run is refused until it is approved.
	"SCAN_APPROVAL_REQUIRED": true,
	"SCAN_APPROVAL_PENDING":  true,
	// A trigger context that sets a platform-owned key.
	"TRIGGER_CONTEXT_REFUSED": true,
}

// scanZoneErrorCode returns the contract code carried by err, or fallback.
func scanZoneErrorCode(err error, fallback apierror.Code) apierror.Code {
	var de *shared.DomainError
	if errors.As(err, &de) && scanZoneErrorCodes[de.Code] {
		return apierror.Code(de.Code)
	}
	return fallback
}

func writeScanZoneJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func buildScanZoneAuditContext(r *http.Request) auditapp.AuditContext {
	// The TCP peer, or the forwarded client only when that peer is a trusted
	// proxy. Reading X-Forwarded-For directly let any caller choose the IP
	// recorded in the audit log.
	clientIP := getClientIP(r)
	return auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: middleware.GetUsername(r.Context()),
		ActorIP:    clientIP,
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
}
