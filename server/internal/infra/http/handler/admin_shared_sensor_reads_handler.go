package handler

// The console's reads of what a shared sensor registered
// (docs/specs/shared-sensor-manifest.md). The answers are those of the
// organization's sensor page.

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

// SharedManifest handles GET /api/v1/admin/shared-sensors/{sensor_id}/manifest
// @Summary      Shared sensor manifest
// @Description  The manifest a shared sensor currently declares. Needs platform.sensors.read. 404 when it registered none, or the sensor is not a shared one.
// @Tags         Admin System
// @Produce      json
// @Param        sensor_id  path      string  true  "Sensor ID"
// @Success      200  {object}  SensorManifestResponse
// @Failure      404  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /admin/shared-sensors/{sensor_id}/manifest [get]
func (h *SensorHandler) SharedManifest(w http.ResponseWriter, r *http.Request) {
	v, err := h.service.SharedCurrentManifest(r.Context(), chi.URLParam(r, "sensor_id"))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toSensorManifestResponse(*v, v.Digest))
}

// SharedConfigReport handles GET /api/v1/admin/shared-sensors/{sensor_id}/config-report
// @Summary      Shared sensor setup checklist
// @Description  A shared sensor's config report, as on an organization's sensor page: checks explained from the platform catalog and the settings it declares (never a value). Needs platform.sensors.read. 404 when the sensor is not a shared one.
// @Tags         Admin System
// @Produce      json
// @Param        sensor_id  path      string  true  "Sensor ID"
// @Success      200  {object}  SensorConfigReportResponse
// @Failure      404  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /admin/shared-sensors/{sensor_id}/config-report [get]
func (h *SensorHandler) SharedConfigReport(w http.ResponseWriter, r *http.Request) {
	v, err := h.service.SharedConfigReport(r.Context(), chi.URLParam(r, "sensor_id"))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toSensorConfigReportResponse(v))
}
