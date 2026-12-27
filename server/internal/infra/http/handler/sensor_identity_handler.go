package handler

// Key-bound identity management (docs/rfcs/RFC-052-sensor-pairing-and-authorization.md):
// the organization's identity policy (D-4) and a sensor's signing keys.

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

// SensorIdentityPolicy is the organization's sensor identity policy.
type SensorIdentityPolicy struct {
	// BearerKeysAllowed: new sensors may be created with an API key
	// (octs_). False: pairing (key-bound identity) only.
	BearerKeysAllowed bool `json:"bearer_keys_allowed"`
	// KeyBindRequiresApproval: a bearer-key sensor may not bind its own
	// signing key; an administrator re-pairs it. False
	// (default): self-binding allowed, audited.
	KeyBindRequiresApproval bool `json:"key_bind_requires_approval"`
	// ShortInstallAllowed: Add sensor offers the one-line install command,
	// which pipes a script to a shell (default). False: it shows every step.
	ShortInstallAllowed bool `json:"short_install_allowed"`
}

// SensorIdentityPolicyUpdate changes the fields it carries; an omitted
// field is unchanged.
type SensorIdentityPolicyUpdate struct {
	BearerKeysAllowed       *bool `json:"bearer_keys_allowed,omitempty"`
	KeyBindRequiresApproval *bool `json:"key_bind_requires_approval,omitempty"`
	ShortInstallAllowed     *bool `json:"short_install_allowed,omitempty"`
}

// GetIdentityPolicy godoc
// @Summary      Get the sensor identity policy
// @Tags         Sensors
// @Produce      json
// @Success      200  {object}  SensorIdentityPolicy
// @Security     BearerAuth
// @Router       /sensors/identity-policy [get]
func (h *SensorHandler) GetIdentityPolicy(w http.ResponseWriter, r *http.Request) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	p, err := h.identityPolicy(r, tid)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (h *SensorHandler) identityPolicy(r *http.Request, tid shared.ID) (SensorIdentityPolicy, error) {
	allowed, err := h.service.BearerKeysAllowed(r.Context(), tid)
	if err != nil {
		return SensorIdentityPolicy{}, err
	}
	approval, err := h.service.KeyBindRequiresApproval(r.Context(), tid)
	if err != nil {
		return SensorIdentityPolicy{}, err
	}
	short, err := h.service.ShortInstallAllowed(r.Context(), tid)
	if err != nil {
		return SensorIdentityPolicy{}, err
	}
	return SensorIdentityPolicy{BearerKeysAllowed: allowed, KeyBindRequiresApproval: approval, ShortInstallAllowed: short}, nil
}

// SetIdentityPolicy godoc
// @Summary      Set the sensor identity policy
// @Description  Requiring key-bound identity or approval of sensor key binds narrows (sensors:grant:narrow); allowing bearer keys or self-binding again widens (sensors:grant:widen, with a recent re-authentication). Withholding the one-line install command narrows, offering it again widens. Omitted fields are unchanged. Audited at high severity.
// @Tags         Sensors
// @Accept       json
// @Produce      json
// @Param        body  body      SensorIdentityPolicyUpdate  true  "Policy fields to change"
// @Success      200   {object}  SensorIdentityPolicy
// @Failure      403   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/identity-policy [put]
func (h *SensorHandler) SetIdentityPolicy(w http.ResponseWriter, r *http.Request) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	var req SensorIdentityPolicyUpdate
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	widens := (req.BearerKeysAllowed != nil && *req.BearerKeysAllowed) ||
		(req.KeyBindRequiresApproval != nil && !*req.KeyBindRequiresApproval) ||
		(req.ShortInstallAllowed != nil && *req.ShortInstallAllowed)
	need := permission.SensorsGrantNarrow
	if widens {
		need = permission.SensorsGrantWiden
	}
	if !middleware.HasPermission(r.Context(), string(need)) {
		apierror.Forbidden("Allowing bearer-key sensors, self-bound sensor keys or the one-line install command needs the permission to widen sensor grants").WriteJSON(w)
		return
	}
	actx := *h.buildAuditContext(r)
	if req.BearerKeysAllowed != nil {
		err = h.service.SetBearerKeysAllowed(r.Context(), actx, tid, *req.BearerKeysAllowed)
	}
	if err == nil && req.KeyBindRequiresApproval != nil {
		err = h.service.SetKeyBindRequiresApproval(r.Context(), actx, tid, *req.KeyBindRequiresApproval)
	}
	if err == nil && req.ShortInstallAllowed != nil {
		err = h.service.SetShortInstallAllowed(r.Context(), actx, tid, *req.ShortInstallAllowed)
	}
	if err != nil {
		if writeStepUpError(w, err) {
			return
		}
		h.handleServiceError(w, err)
		return
	}
	p, err := h.identityPolicy(r, tid)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// SensorSigningKeyResponse is one public key of a key-bound sensor.
type SensorSigningKeyResponse struct {
	ID            string     `json:"id"`
	Fingerprint   string     `json:"fingerprint"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	ActivatedAt   *time.Time `json:"activated_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP    string     `json:"last_used_ip,omitempty"`
}

// ListSigningKeys godoc
// @Summary      List a sensor's signing keys
// @Tags         Sensors
// @Produce      json
// @Param        id   path      string  true  "Sensor ID"
// @Success      200  {array}   SensorSigningKeyResponse
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/{id}/keys [get]
func (h *SensorHandler) ListSigningKeys(w http.ResponseWriter, r *http.Request) {
	tid, sid, ok := h.tenantAndSensor(w, r)
	if !ok {
		return
	}
	keys, err := h.service.ListSigningKeys(r.Context(), tid, sid)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	out := make([]SensorSigningKeyResponse, 0, len(keys))
	for _, k := range keys {
		item := SensorSigningKeyResponse{ID: k.ID.String(), Fingerprint: pairing.KeyFingerprint(k.Thumbprint), Status: string(k.Status),
			CreatedAt: k.CreatedAt, ActivatedAt: k.ActivatedAt, RevokedAt: k.RevokedAt, RevokedReason: k.RevokedReason, LastUsedAt: k.LastUsedAt}
		if k.LastUsedIP != nil {
			item.LastUsedIP = k.LastUsedIP.String()
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// RevokeSigningKey godoc
// @Summary      Revoke one signing key of a sensor
// @Description  Effective on the sensor's next request. The sensor must be re-paired to work again.
// @Tags         Sensors
// @Param        id     path  string  true  "Sensor ID"
// @Param        key_id path  string  true  "Key ID"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/{id}/keys/{key_id}/revoke [post]
func (h *SensorHandler) RevokeSigningKey(w http.ResponseWriter, r *http.Request) {
	tid, sid, ok := h.tenantAndSensor(w, r)
	if !ok {
		return
	}
	kid, err := shared.IDFromString(chi.URLParam(r, "key_id"))
	if err != nil {
		apierror.NotFound("Key").WriteJSON(w)
		return
	}
	if err := h.service.RevokeSigningKey(r.Context(), *h.buildAuditContext(r), tid, sid, kid); err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *SensorHandler) tenantAndSensor(w http.ResponseWriter, r *http.Request) (shared.ID, shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("").WriteJSON(w)
		return shared.ID{}, shared.ID{}, false
	}
	sid, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Sensor").WriteJSON(w)
		return shared.ID{}, shared.ID{}, false
	}
	return tid, sid, true
}
