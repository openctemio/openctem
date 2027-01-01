package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/asset"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssetImportHandler handles bulk asset import endpoints.
type AssetImportHandler struct {
	service      *asset.AssetImportService
	logger       *logger.Logger
	auditService *auditapp.AuditService
	tagGovernor  TagGovernor
}

// SetAuditService wires the audit logger: every import records who imported
// what and how many assets it created or updated.
func (h *AssetImportHandler) SetAuditService(svc *auditapp.AuditService) {
	h.auditService = svc
}

// auditImport records an import (counts only, never row data). One that
// stopped before the last row is recorded as failed.
func (h *AssetImportHandler) auditImport(r *http.Request, source string, result *asset.AssetImportResult) {
	if h.auditService == nil || result == nil {
		return
	}
	event := auditapp.NewSuccessEvent(auditdom.ActionAssetImported, auditdom.ResourceTypeAsset, "")
	message := "Assets imported from " + source
	if result.Unfinished {
		event = auditapp.NewFailureEvent(auditdom.ActionAssetImported, auditdom.ResourceTypeAsset, "",
			errors.New("the import stopped before the last row"))
		message = "Assets partly imported from " + source
	}
	event = event.
		WithMessage(message).
		WithSeverity(auditdom.SeverityForAction(auditdom.ActionAssetImported)).
		WithMetadata("source", source).
		WithMetadata("created", result.AssetsCreated).
		WithMetadata("updated", result.AssetsUpdated).
		WithMetadata("skipped", result.AssetsSkipped).
		WithMetadata("failed", result.RowsFailed).
		WithMetadata("conflicts", result.ConflictsTotal).
		WithMetadata("errors", len(result.Errors))
	auditapp.RecordOrWarn(r.Context(), h.logger, h.auditService, importAuditContext(r), event)
}

// auditImportedUpdates records the change of existing assets, one entry per
// asset as an edit of it does (field names only), written together.
func (h *AssetImportHandler) auditImportedUpdates(r *http.Request, source string, changes []asset.ImportedChange) {
	if h.auditService == nil {
		return
	}
	events := make([]auditapp.AuditEvent, len(changes))
	for i, c := range changes {
		events[i] = auditapp.NewSuccessEvent(auditdom.ActionAssetUpdated, auditdom.ResourceTypeAsset, c.AssetID.String()).
			WithResourceName(c.Name).
			WithMessage("Asset updated by an import").
			WithSeverity(auditdom.SeverityForAction(auditdom.ActionAssetUpdated)).
			WithMetadata("source", source).
			WithMetadata("fields", c.Fields)
	}
	// What was written is recorded even when the caller has gone away.
	ctx := context.WithoutCancel(r.Context())
	for i, err := range h.auditService.LogEvents(ctx, importAuditContext(r), events) {
		if err != nil {
			h.logger.Warn("audit event was not recorded",
				"action", string(events[i].Action),
				"resource_id", events[i].ResourceID,
				"error", logger.SanitizeError(err))
		}
	}
}

func importAuditContext(r *http.Request) auditapp.AuditContext {
	return auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
}

// NewAssetImportHandler creates a new AssetImportHandler.
func NewAssetImportHandler(svc *asset.AssetImportService, log *logger.Logger) *AssetImportHandler {
	return &AssetImportHandler{service: svc, logger: log}
}

// MaxAssetCSVImportBody bounds the CSV body of POST /assets/import/csv. The
// route declares it as its body limit, which replaces the global one.
const MaxAssetCSVImportBody = 50 << 20

// ImportCSV handles POST /api/v1/assets/import/csv
// @Summary      Import assets from CSV
// @Description  Imports assets from a CSV body (at most 50 MB and 100000 rows; a longer file is refused and nothing is written). Columns: name, type, sub_type, description, tags (separated by ;, or by , in a cell without ;), properties (a JSON object), criticality, owner; other columns are listed in columns_ignored. A row whose asset exists fills its empty description, missing properties and owner and adds its tags; it never writes over a value, and each differing value is listed in conflicts. Every row is counted as created, updated, skipped (nothing to add) or failed. Assets outside the caller's data scope and new assets a scope exclusion covers are not written. An import that runs out of request time answers 503 IMPORT_UNFINISHED with what it wrote; sending the same file again continues. Needs assets:write and assets:import.
// @Tags         Assets
// @Accept       text/csv
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  asset.AssetImportResult
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      413  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error  "IMPORT_UNFINISHED; details holds the counts"
// @Router       /assets/import/csv [post]
func (h *AssetImportHandler) ImportCSV(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	r.Body = http.MaxBytesReader(w, r.Body, MaxAssetCSVImportBody)

	// A row that sets a tag a rule reads needs the permission of that rule.
	guard := func(tags []string) error {
		if _, refusal := checkTagChange(r.Context(), h.tagGovernor, tenantID, nil, tags); refusal != nil {
			refusal.logUnreadable(h.logger, tenantID)
			return fmt.Errorf("%s", refusal.message)
		}
		return nil
	}
	result, err := h.service.ImportCSVAssetsWith(r.Context(), tenantID, r.Body, asset.ImportOptions{
		Guard:   guard,
		ActorID: middleware.GetUserID(r.Context()),
		Updated: func(changes []asset.ImportedChange) {
			h.auditImportedUpdates(r, "csv", changes)
		},
	})
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			apierror.New(http.StatusRequestEntityTooLarge, apierror.CodeBadRequest,
				"The file is larger than 50 MB; nothing was imported").WriteJSON(w)
			return
		}
		apierror.WriteServiceError(w, h.logger, err, "Asset")
		return
	}
	h.auditImport(r, "csv", result)

	if result.Unfinished {
		writeImportUnfinished(w, result)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(result)
}

// writeImportUnfinished answers an import that ran out of request time: an
// error, so that no caller takes it for the whole file, with what was written.
func writeImportUnfinished(w http.ResponseWriter, result *asset.AssetImportResult) {
	w.Header().Set("Retry-After", "1")
	apierror.New(http.StatusServiceUnavailable, apierror.CodeImportUnfinished, fmt.Sprintf(
		"The import stopped before the end of the file: %d rows handled, %d assets created, %d updated. Send the same file again to continue.",
		result.RowsRead, result.AssetsCreated, result.AssetsUpdated,
	)).WithDetails(result).WriteJSON(w)
}
