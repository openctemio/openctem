package handler

// Interactive sensor pairing (docs/rfcs/RFC-052-sensor-pairing-and-authorization.md
// §4). Sensor plane: /api/v2/sensor/pairing*, no bearer key, every request
// signed by the key being paired. User plane: /api/v1/sensor-pairings/*.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/sensorgrant"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

// maxPairingBody bounds every pairing request body.
const maxPairingBody = 16 << 10

// PairingNonces spends request nonces (the sensor service's store).
type PairingNonces interface {
	UseNonce(ctx context.Context, keyID, nonce string) error
}

// PairingStartBudget charges a start request whose signature verified to
// its budget. credential is what the start presents: "code:<code>",
// "token:<enrollment token>", or "" for a start without either. ok false
// refuses the start; retryAfter is when the budget holds a token again.
type PairingStartBudget interface {
	ChargeStart(r *http.Request, credential string) (retryAfter time.Duration, ok bool)
}

// SensorPairingHandler serves both planes of pairing.
type SensorPairingHandler struct {
	svc    *sensorpairing.Service
	nonces PairingNonces
	log    *logger.Logger
	now    func() time.Time
	budget PairingStartBudget
}

// pairingKeyBusyRetry is the Retry-After (seconds) of a start whose key has
// another open request.
const pairingKeyBusyRetry = 30

// SetStartBudget sets the budget verified start requests are charged to.
func (h *SensorPairingHandler) SetStartBudget(b PairingStartBudget) { h.budget = b }

// startCredential is the credential a start is budgeted by: the pairing
// code (canonical form when it parses) or the enrollment token. Whether the
// code or token exists is never looked at here, so the budget answer
// cannot tell a caller whether a code it guessed is open.
func startCredential(req pairing.StartRequest) string {
	switch {
	case req.EnrollmentToken != "":
		return "token:" + req.EnrollmentToken
	case req.Code != "":
		if c, err := pairing.NormalizeCode(req.Code); err == nil {
			return "code:" + c
		}
		return "code:" + req.Code
	}
	return ""
}

// NewSensorPairingHandler creates the handler.
func NewSensorPairingHandler(svc *sensorpairing.Service, nonces PairingNonces, log *logger.Logger) *SensorPairingHandler {
	return &SensorPairingHandler{svc: svc, nonces: nonces, log: log.With("handler", "sensor-pairing"), now: time.Now}
}

// ---------------------------------------------------------------------------
// Sensor plane
// ---------------------------------------------------------------------------

// verifyWithKey checks the request signature with pub (window, keyid,
// signature, nonce, body digest) and returns the verified body.
func (h *SensorPairingHandler) verifyWithKey(r *http.Request, pub ed25519.PublicKey) ([]byte, error) {
	p, err := sensorsig.Parse(r.Header)
	if err != nil {
		return nil, errSignedRefused
	}
	// A clock skew is reported only for a signature that verifies with the
	// key (as for every signed sensor request, authenticateSigned).
	now := h.now()
	windowErr := p.CheckWindow(now)
	if windowErr != nil && !errors.Is(windowErr, sensorsig.ErrExpired) {
		return nil, errSignedRefused
	}
	if p.Verify(r, pub) != nil {
		return nil, errSignedRefused
	}
	if windowErr != nil {
		return nil, &clockSkewError{now: now, offset: p.ClockOffset(now), keyID: p.Params.KeyID}
	}
	if h.nonces.UseNonce(r.Context(), p.Params.KeyID, p.Params.Nonce) != nil {
		return nil, errSignedRefused
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPairingBody+1))
	if err != nil || len(body) > maxPairingBody {
		return nil, errSignedRefused
	}
	if !p.CoversDigest() {
		if len(body) > 0 {
			return nil, errSignedRefused
		}
		return body, nil
	}
	if sensorsig.VerifyContentDigest(r.Header.Get(sensorsig.HeaderContentDigest), body) != nil {
		return nil, errSignedRefused
	}
	return body, nil
}

// keyIDOf is the keyid of the request signature ("" when there is none).
func keyIDOf(r *http.Request) string {
	p, err := sensorsig.Parse(r.Header)
	if err != nil {
		return ""
	}
	return p.Params.KeyID
}

// Start begins a pairing (sensor plane, documented in
// api/openapi/sensor-protocol-v2.yaml). The request is RFC 9421-signed with
// the key being paired; the answer has the same shape whether or not a
// reverse-mode code matched (RFC-052 §4.4).
func (h *SensorPairingHandler) Start(w http.ResponseWriter, r *http.Request) {
	// The key comes from the body, so the body is read first (bounded) and
	// the signature is then verified with that key before anything else.
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPairingBody+1))
	if err != nil || len(raw) > maxPairingBody {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	var req pairing.StartRequest
	if decodeStrict(raw, &req) != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	pub, err := pairing.DecodeKey(req.PublicKey)
	if err != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if keyIDOf(r) != sensorsig.Thumbprint(pub) {
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return
	}
	if _, err := h.verifyWithKey(r, pub); err != nil {
		if ce := asClockSkew(err, h.log, r); ce != nil {
			// The signature verified with the key in the body: the console
			// that made the code may hear about the wrong clock.
			if req.Code != "" {
				h.svc.RecordRefusal(r.Context(), sensorpairing.Refusal{Code: req.Code, PublicKey: pub,
					SourceIP: net.ParseIP(getClientIP(r)), Reason: sensordom.RefusalClockSkew, ClockSkew: ce.offset})
			}
			protov2.NewProblem(protov2.ProblemClockSkew).WithClock(ce.now, ce.offset).Write(w)
			return
		}
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return
	}
	// Only a start whose signature verified reaches its budget: a refused
	// one (bad signature, clock skew, malformed body) spent only the
	// per-address entry budget of the route.
	if h.budget != nil {
		if wait, ok := h.budget.ChargeStart(r, startCredential(req)); !ok {
			if req.Code != "" {
				h.svc.RecordRefusal(r.Context(), sensorpairing.Refusal{Code: req.Code, PublicKey: pub,
					SourceIP: net.ParseIP(getClientIP(r)), Reason: sensordom.RefusalRateLimited, RetryAfter: wait})
			}
			w.Header().Set("Retry-After", strconv.Itoa(middleware.JitteredRetryAfter(wait)))
			protov2.NewProblem(protov2.ProblemRateLimited).Write(w)
			return
		}
	}
	resp, err := h.svc.Start(r.Context(), sensorpairing.StartInput{Request: req, PublicKey: pub, SourceIP: net.ParseIP(getClientIP(r))})
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, resp)
	case errors.Is(err, sensorpairing.ErrInvalid):
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
	case errors.Is(err, sensorpairing.ErrEnrollmentRefused):
		// One answer for a malformed, unknown, expired or used token.
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
	case errors.Is(err, sensorpairing.ErrCapacity):
		w.Header().Set("Retry-After", "60")
		protov2.NewProblem(protov2.ProblemUnavailable).Write(w)
	case errors.Is(err, sensorpairing.ErrKeyRegistered):
		// Told only to the key's holder (the signature verified): a key an
		// approval registered never pairs again, with any code.
		protov2.NewProblem(protov2.ProblemPairingKeyRegistered).Write(w)
	case errors.Is(err, sensorpairing.ErrKeyBusy):
		w.Header().Set("Retry-After", strconv.Itoa(pairingKeyBusyRetry))
		protov2.NewProblem(protov2.ProblemPairingKeyBusy).Write(w)
	case errors.Is(err, sensorpairing.ErrOrganizationRequired):
		protov2.NewProblem(protov2.ProblemPairingOrganizationRequired).Write(w)
	default:
		h.log.Error("start pairing", "error", logger.SanitizeError(err))
		protov2.NewProblem(protov2.ProblemInternal).Write(w)
	}
}

// pairingRequest reads the pairing id, finds the request bound to the
// signing key and verifies the signature. ok is false when a problem was
// written: every mismatch is the same 404.
func (h *SensorPairingHandler) pairingRequest(w http.ResponseWriter, r *http.Request) (shared.ID, string, []byte, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, "pairing_id"))
	kid := keyIDOf(r)
	if err != nil || kid == "" {
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
		return shared.ID{}, "", nil, false
	}
	pub, err := h.svc.PublicKeyFor(r.Context(), id, kid)
	if err != nil {
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
		return shared.ID{}, "", nil, false
	}
	body, err := h.verifyWithKey(r, pub)
	if writeClockSkew(w, r, err, h.log) {
		return shared.ID{}, "", nil, false
	}
	if err != nil {
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
		return shared.ID{}, "", nil, false
	}
	return id, kid, body, true
}

// Reveal stores the sensor nonce (PUT /pairings/{pairing_id}/nonce).
func (h *SensorPairingHandler) Reveal(w http.ResponseWriter, r *http.Request) {
	id, kid, body, ok := h.pairingRequest(w, r)
	if !ok {
		return
	}
	var req pairing.RevealRequest
	if decodeStrict(body, &req) != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	switch err := h.svc.Reveal(r.Context(), id, kid, req); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, sensorpairing.ErrInvalid):
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
	default:
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
	}
}

// Status is the sensor's poll (GET /pairings/{pairing_id}).
func (h *SensorPairingHandler) Status(w http.ResponseWriter, r *http.Request) {
	id, kid, _, ok := h.pairingRequest(w, r)
	if !ok {
		return
	}
	resp, err := h.svc.Status(r.Context(), id, kid)
	if err != nil {
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// Confirm is the sensor's signed acceptance of its identity
// (POST /pairings/{pairing_id}/complete); the key becomes active.
func (h *SensorPairingHandler) Confirm(w http.ResponseWriter, r *http.Request) {
	id, kid, body, ok := h.pairingRequest(w, r)
	if !ok {
		return
	}
	var req pairing.ConfirmRequest
	if decodeStrict(body, &req) != nil {
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
		return
	}
	resp, err := h.svc.Confirm(r.Context(), id, kid, req)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, resp)
	case errors.Is(err, sensorpairing.ErrInvalid):
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
	default:
		protov2.NewProblem(protov2.ProblemPairingNotFound).Write(w)
	}
}

// PairingKey is the sensor-plane key a pairing route is limited by: the
// pairing id in the path, in canonical form, or "" when it is not an id.
// The raw path segment is never a key: it is chosen by an unauthenticated
// caller and may be up to the URL limit long, and every key is kept by the
// limiter for its idle window.
func PairingKey(r *http.Request) string {
	id, err := shared.IDFromString(chi.URLParam(r, "pairing_id"))
	if err != nil {
		return ""
	}
	return id.String()
}

// ---------------------------------------------------------------------------
// User plane
// ---------------------------------------------------------------------------

func (h *SensorPairingHandler) actor(r *http.Request) (sensorpairing.Actor, bool) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		return sensorpairing.Actor{}, false
	}
	uid := middleware.GetLocalUserID(r.Context())
	if uid.IsZero() {
		if uid, err = shared.IDFromString(middleware.GetUserID(r.Context())); err != nil {
			return sensorpairing.Actor{}, false
		}
	}
	return sensorpairing.Actor{TenantID: tid, UserID: uid, SessionID: middleware.GetSessionID(r.Context()),
		Email: auditActorEmail(r.Context()), IP: getClientIP(r), UserAgent: r.UserAgent(),
		CanWiden:      middleware.HasPermission(r.Context(), string(permission.SensorsGrantWiden)),
		CanWriteZones: middleware.HasPermission(r.Context(), string(permission.ScanZonesWrite))}, true
}

func (h *SensorPairingHandler) writeUserError(w http.ResponseWriter, err error) {
	if WriteLimitError(w, err) {
		return
	}
	switch {
	case errors.Is(err, sensorpairing.ErrNotFound):
		apierror.NotFound("Pairing request").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrReplaced):
		apierror.New(http.StatusConflict, "PAIRING_REPLACED", "The sensor asked again. Check the new code.").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrFingerprintRequired):
		apierror.New(http.StatusBadRequest, "FINGERPRINT_NOT_CONFIRMED", "Pick the fingerprint the sensor shows before approving").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrFingerprintMismatch):
		apierror.New(http.StatusConflict, "FINGERPRINT_MISMATCH", "The fingerprint you picked is not the one the sensor shows, so the request was closed; every administrator was told").WriteJSON(w)
	case errors.Is(err, authapp.ErrStepUpRequired):
		apierror.New(http.StatusForbidden, "STEP_UP_REQUIRED", "Re-authenticate to approve a sensor").WriteJSON(w)
	case errors.Is(err, authapp.ErrStepUpFailed), errors.Is(err, authapp.ErrAccountLocked):
		apierror.New(http.StatusForbidden, "STEP_UP_FAILED", "Re-authentication failed").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrRepairNotAcknowledged):
		apierror.New(http.StatusConflict, "REPAIR_NOT_ACKNOWLEDGED", "This request replaces the key of an existing sensor (or adds a new one); review it again and confirm which").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrOrganizationMismatch):
		apierror.New(http.StatusConflict, "ORGANIZATION_MISMATCH", "The organization changed since the review; review the request again in the organization the sensor is meant for").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrLookupLocked):
		apierror.TooManyRequests("Too many failed pairing code lookups; try again later").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrTrustNotAllowed):
		apierror.New(http.StatusBadRequest, "TRUST_NOT_ALLOWED", "This sensor cannot be trusted at approval (a code the sensor started, an enrollment token, a re-pair, or a profile with credentials or push ingest); approve it and promote it afterwards").WriteJSON(w)
	case errors.Is(err, sensorgrant.ErrWidenForbidden):
		apierror.Forbidden("Trusting a sensor needs the sensors:grant:widen permission").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrZonesForbidden):
		apierror.Forbidden("Setting up a sensor's networks needs the sensors:zones:write permission").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrRangesInvalid):
		apierror.New(http.StatusBadRequest, "INVALID_RANGES", "The networks must be private ranges (inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7, at most /8, outside loopback, link-local and reserved space), for a profile that scans zones, within the organization's zone limit").WriteJSON(w)
	case errors.Is(err, scanzone.ErrZoneNameTaken):
		apierror.Conflict("A scan zone with that name was created meanwhile; approve again").WriteJSON(w)
	case middleware.WriteStepUpError(w, err, authapp.StepUpWindow):
	case errors.Is(err, sensorpairing.ErrInvalid), errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("Invalid pairing request").WriteJSON(w)
	case errors.Is(err, sensorpairing.ErrCapacity):
		apierror.ServiceUnavailable("Too many open pairing requests; try again later").WriteJSON(w)
	default:
		h.log.Error("sensor pairing", "error", logger.SanitizeError(err))
		apierror.InternalServerError("pairing failed").WriteJSON(w)
	}
}

// PairingLookupRequest is the body of POST /api/v1/sensor-pairings/lookup.
type PairingLookupRequest struct {
	Code string `json:"code"`
}

// Lookup godoc
// @Summary      Look up a pairing code
// @Description  Returns the open pairing request with this code: the SAS fingerprint, key fingerprint, host facts and source address to compare. One 404 for unknown, expired, used and foreign codes.
// @Tags         sensor-pairing
// @Accept       json
// @Produce      json
// @Param        body  body      PairingLookupRequest  true  "Code shown by the sensor"
// @Success      200   {object}  sensorpairing.View
// @Failure      404   {object}  apierror.Error
// @Failure      429   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensor-pairings/lookup [post]
func (h *SensorPairingHandler) Lookup(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(r)
	if !ok {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	var req PairingLookupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	v, err := h.svc.Lookup(r.Context(), a, req.Code)
	if err != nil {
		h.writeUserError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// PairingExpectRequest is the body of POST /api/v1/sensor-pairings/expectations.
type PairingExpectRequest struct {
	Name         string   `json:"name"`
	ZoneIDs      []string `json:"zone_ids"`
	GrantProfile string   `json:"grant_profile"`
	// RepairSensorID makes the code a re-pair of that sensor of the
	// organization (it keeps its name, zones and grant; name, zone_ids and
	// grant_profile must then be empty).
	RepairSensorID string `json:"repair_sensor_id"`
	// RepairReason is required with repair_sensor_id: lost_identity,
	// host_moved, key_compromised or install_method.
	RepairReason string `json:"repair_reason"`
}

// Expect godoc
// @Summary      Create a pairing code for a new sensor (reverse pairing)
// @Description  Returns a single-use code (10 minutes) to run as `openctemio-sensor pair <CODE>` on the host. With repair_sensor_id and repair_reason the code re-pairs that sensor (a new key, same registration); a newer re-pair code of the same sensor closes the earlier ones.
// @Tags         sensor-pairing
// @Accept       json
// @Produce      json
// @Param        body  body      PairingExpectRequest  true  "Pairing code to create"
// @Success      201   {object}  sensorpairing.View
// @Failure      400   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensor-pairings/expectations [post]
func (h *SensorPairingHandler) Expect(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(r)
	if !ok {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	var req PairingExpectRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "zone_ids", &req.ZoneIDs, maxSettingRequestIDs) {
		return
	}
	in := sensorpairing.ExpectInput{Name: req.Name, Profile: req.GrantProfile, RepairReason: req.RepairReason}
	var err error
	if in.ZoneIDs, err = parseIDs(req.ZoneIDs); err != nil {
		apierror.BadRequest("Invalid zone id").WriteJSON(w)
		return
	}
	if req.RepairSensorID != "" {
		id, err := shared.IDFromString(req.RepairSensorID)
		if err != nil {
			apierror.BadRequest("Invalid sensor id").WriteJSON(w)
			return
		}
		in.RepairSensorID = &id
	}
	v, err := h.svc.Expect(r.Context(), a, in)
	if err != nil {
		h.writeUserError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

// GetExpectation godoc
// @Summary      Get a pairing request of the organization
// @Description  A reverse-mode expectation (once the sensor connected: its SAS fingerprint, host facts and source address), or a request this organization approved or denied.
// @Tags         sensor-pairing
// @Produce      json
// @Param        id   path      string  true  "Pairing id"
// @Success      200  {object}  sensorpairing.View
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensor-pairings/expectations/{id} [get]
func (h *SensorPairingHandler) GetExpectation(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(r)
	if !ok {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Pairing request").WriteJSON(w)
		return
	}
	v, err := h.svc.GetExpectation(r.Context(), a, id)
	if err != nil {
		h.writeUserError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// PairingApproveRequest is the body of POST /api/v1/sensor-pairings/{id}/approve.
type PairingApproveRequest struct {
	// Code is the code the approver entered (default mode; not needed for
	// an expectation of this organization).
	Code string `json:"code"`
	// Fingerprint is the fingerprint the approver picked from the review's
	// fingerprint_choices: the one the host shows.
	Fingerprint string `json:"fingerprint"`
	// OrganizationID is the organization the review showed
	// (View.organization_id); it must be the session's.
	OrganizationID string              `json:"organization_id"`
	StepUp         authapp.StepUpProof `json:"step_up"`
	Name           string              `json:"name"`
	Type           string              `json:"type"`
	ZoneIDs        []string            `json:"zone_ids"`
	GrantProfile   string              `json:"grant_profile"`
	// RepairSensorID must name the sensor the request re-pairs
	// (View.repair_sensor_id), and be empty when it adds a sensor; else 409
	// REPAIR_NOT_ACKNOWLEDGED. A re-pair ignores name, type, zone_ids and
	// grant_profile: the sensor keeps its registration and grant.
	RepairSensorID string `json:"repair_sensor_id"`
	// Trusted makes the new sensor Trusted at once (active scanning, or for
	// a collector its asset reports). Only for a request that attached to
	// this organization's console code (view.trust_eligible), a profile
	// without credentials (internal-network-scanner, easm-external,
	// scan-connector, ai-worker, collector), and an approver with
	// sensors:grant:widen; else 400 TRUST_NOT_ALLOWED or 403. The console
	// ticks it by default for those profiles. Audited and notified like a
	// promotion.
	Trusted bool `json:"trusted"`
	// Ranges are the private networks the sensor scans (CIDRs, addresses or
	// a-b ranges inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or
	// fc00::/7). A scan zone with exactly these ranges gets the sensor, else
	// a new zone "<name> networks" is created with it, in the approval's
	// transaction. Needs sensors:zones:write (403) and a profile that scans
	// zones; 400 INVALID_RANGES otherwise.
	Ranges []string `json:"ranges"`
	// Position is where the new sensor stands: inside (the network it scans)
	// or outside (on the internet). Omitted leaves it not known, which never
	// counts as the view from outside. Refused with 400 on a re-pair.
	Position string `json:"position,omitempty" enums:"inside,outside"`
}

// Approve godoc
// @Summary      Approve a sensor pairing
// @Description  Binds the sensor's key to this organization: a new sensor, or the registration being re-paired (its earlier keys revoked). Needs fingerprint (the one of the review's fingerprint_choices the host shows; any other closes the request, 409 FINGERPRINT_MISMATCH), organization_id equal to the session's organization (409 ORGANIZATION_MISMATCH otherwise) and step-up re-authentication (TOTP, else password, else a sign-in younger than 10 minutes). Audited at high severity; every administrator is notified. With trusted the sensor starts Trusted (console-started requests and profiles without credentials or push only, sensors:grant:widen; audited as a promotion). With ranges the sensor joins the zone of exactly those private networks, or a new one, in the same transaction (sensors:zones:write).
// @Tags         sensor-pairing
// @Accept       json
// @Produce      json
// @Param        id    path      string                 true  "Pairing id"
// @Param        body  body      PairingApproveRequest  true  "Approval"
// @Success      200   {object}  sensorpairing.View
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensor-pairings/{id}/approve [post]
func (h *SensorPairingHandler) Approve(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(r)
	if !ok {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Pairing request").WriteJSON(w)
		return
	}
	var req PairingApproveRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "zone_ids", &req.ZoneIDs, maxSettingRequestIDs) {
		return
	}
	zones, err := parseIDs(req.ZoneIDs)
	if err != nil {
		apierror.BadRequest("Invalid zone id").WriteJSON(w)
		return
	}
	v, err := h.svc.Approve(r.Context(), a, id, sensorpairing.ApproveInput{
		Code: req.Code, Fingerprint: req.Fingerprint, OrganizationID: req.OrganizationID, StepUp: req.StepUp, Name: req.Name,
		Type: sensordom.SensorType(req.Type), ZoneIDs: zones, Profile: req.GrantProfile, RepairSensorID: req.RepairSensorID,
		Trusted: req.Trusted, Ranges: req.Ranges, Position: sensordom.Position(req.Position),
	})
	if err != nil {
		h.writeUserError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// PairingRejectRequest is the body of POST /api/v1/sensor-pairings/{id}/reject.
type PairingRejectRequest struct {
	// Code is the code the approver entered (default mode); a request no
	// organization claimed yet is rejected only with it.
	Code string `json:"code"`
}

// Deny godoc
// @Summary      Reject a sensor pairing request
// @Description  Rejects an open request of this organization, or an unclaimed request whose code is given (the id alone is not enough).
// @Tags         sensor-pairing
// @Accept       json
// @Param        id    path  string                true   "Pairing id"
// @Param        body  body  PairingRejectRequest  false  "Code entered (default mode)"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensor-pairings/{id}/reject [post]
func (h *SensorPairingHandler) Deny(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(r)
	if !ok {
		apierror.Unauthorized("").WriteJSON(w)
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Pairing request").WriteJSON(w)
		return
	}
	var req PairingRejectRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			apierror.BadRequest("Invalid request body").WriteJSON(w)
			return
		}
	}
	if err := h.svc.Deny(r.Context(), a, id, req.Code); err != nil {
		h.writeUserError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// UserKey is the per-user limiter key of the user-plane pairing routes.
func UserKey(r *http.Request) string { return middleware.GetUserID(r.Context()) }

func parseIDs(in []string) ([]shared.ID, error) {
	out := make([]shared.ID, 0, len(in))
	for _, s := range in {
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}
