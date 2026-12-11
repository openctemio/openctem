package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ioc"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// maxIOCRequestBody caps the JSON body size on IOC Create. Prevents a
// malicious client from exhausting memory with a giant body before
// json.Decode fails.
const maxIOCRequestBody = 64 * 1024 // 64 KB — an IOC is tiny

// FindingTenantChecker is the narrow surface IOCHandler needs to verify
// that a user-supplied source_finding_id actually belongs to the
// caller's tenant. *postgres.FindingRepository satisfies this; a nil
// checker skips the check (tests only).
type FindingTenantChecker interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
}

// IOCMatchLister is the narrow read surface for the IOC match log.
// *postgres.IOCRepository satisfies it. Kept separate from
// ioc.Repository because MatchDetail is a read-only projection (finding
// title joined in) that the correlator's Repository contract has no
// reason to carry. A nil lister makes GET /iocs/{id}/matches return an
// empty page rather than panic (tests / not-yet-wired deployments).
type IOCMatchLister interface {
	ListMatchesByIOC(ctx context.Context, tenantID, iocID shared.ID, limit, offset int, scope *shared.DataScope) ([]ioc.MatchDetail, error)
	ListMatchesByTenant(ctx context.Context, tenantID shared.ID, limit, offset int, scope *shared.DataScope) ([]ioc.MatchDetail, error)
}

// IOCHandler exposes CRUD for the tenant's indicator-of-compromise
// catalogue. The read/write permissions are reused from threat_intel
// because an IOC is, semantically, a piece of threat intel the
// tenant wants correlated against runtime telemetry.
type IOCHandler struct {
	repo     ioc.Repository
	findings FindingTenantChecker // optional — skip cross-tenant verify in unit tests
	matches  IOCMatchLister       // optional — nil serves an empty match page
	// dataScope applies the caller's data scope and pentest campaign
	// visibility to the findings a match names and an indicator links to.
	dataScope *datascope.Enforcer
	logger    *logger.Logger
}

// NewIOCHandler wires the repo.
func NewIOCHandler(repo ioc.Repository, log *logger.Logger) *IOCHandler {
	return &IOCHandler{
		repo:   repo,
		logger: log.With("handler", "ioc"),
	}
}

// SetFindingChecker wires the tenant-scoped finding lookup that
// validates source_finding_id on Create. Callers SHOULD set this
// outside of unit tests — without it, a client can submit a
// source_finding_id pointing at another tenant's finding, and the
// B6 correlator would then reopen that other tenant's finding on
// the attacker's runtime event (cross-tenant write).
func (h *IOCHandler) SetFindingChecker(c FindingTenantChecker) {
	h.findings = c
}

// SetDataScope wires the data scope enforcer.
func (h *IOCHandler) SetDataScope(e *datascope.Enforcer) { h.dataScope = e }

// matchScope is the caller's data scope for a match list, with the finding
// viewer recorded on the returned context for the pentest rule.
func (h *IOCHandler) matchScope(ctx context.Context, tenantID shared.ID) (context.Context, *shared.DataScope, error) {
	if h.dataScope == nil {
		return ctx, nil, nil
	}
	scope, err := h.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return ctx, nil, err
	}
	return h.dataScope.WithFindingViewer(ctx), scope, nil
}

// SetMatchLister wires the read-only IOC match log lister that backs
// GET /iocs/{id}/matches. Optional — a nil lister makes that endpoint
// return an empty page instead of panicking.
func (h *IOCHandler) SetMatchLister(l IOCMatchLister) {
	h.matches = l
}

// iocCreateRequest is the wire format for POST /iocs.
type iocCreateRequest struct {
	Type            string `json:"type"`
	Value           string `json:"value"`
	Source          string `json:"source,omitempty"`            // scan_finding | threat_feed | manual (default manual)
	SourceFindingID string `json:"source_finding_id,omitempty"` // optional — links reopen target
	Confidence      *int   `json:"confidence,omitempty"`        // 0-100, default 75
}

// iocResponse is what we emit back to clients.
type iocResponse struct {
	ID              string  `json:"id"`
	TenantID        string  `json:"tenant_id"`
	Type            string  `json:"type"`
	Value           string  `json:"value"`
	Normalized      string  `json:"normalized"`
	Source          string  `json:"source,omitempty"`
	SourceFindingID *string `json:"source_finding_id,omitempty"`
	Active          bool    `json:"active"`
	Confidence      int     `json:"confidence"`
	FirstSeenAt     string  `json:"first_seen_at"`
	LastSeenAt      string  `json:"last_seen_at"`
}

// Create handles POST /iocs.
func (h *IOCHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}

	// Cap body size before Decode so a malicious client can't OOM the
	// process with a giant body. MaxBytesReader returns an error on
	// Decode once the limit is hit.
	r.Body = http.MaxBytesReader(w, r.Body, maxIOCRequestBody)
	var req iocCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid JSON body").WriteJSON(w)
		return
	}

	source := ioc.Source(req.Source)
	if source == "" {
		source = ioc.SourceManual
	}
	ind, err := ioc.NewIndicator(tenantID, ioc.Type(req.Type), req.Value, source)
	if err != nil {
		switch {
		case errors.Is(err, ioc.ErrInvalidType):
			apierror.BadRequest("invalid ioc type").WriteJSON(w)
		case errors.Is(err, ioc.ErrInvalidSource):
			apierror.BadRequest("source must be scan_finding, threat_feed or manual").WriteJSON(w)
		case errors.Is(err, ioc.ErrEmptyValue):
			apierror.BadRequest("value is required").WriteJSON(w)
		case errors.Is(err, ioc.ErrInvalidValueFormat):
			apierror.BadRequest("value does not match the format required by this type").WriteJSON(w)
		default:
			apierror.BadRequest(err.Error()).WriteJSON(w)
		}
		return
	}
	if req.Confidence != nil {
		if *req.Confidence < 0 || *req.Confidence > 100 {
			apierror.BadRequest("confidence must be between 0 and 100").WriteJSON(w)
			return
		}
		ind.Confidence = *req.Confidence
	}
	if req.SourceFindingID != "" {
		fid, err := shared.IDFromString(req.SourceFindingID)
		if err != nil {
			apierror.BadRequest("invalid source_finding_id").WriteJSON(w)
			return
		}
		// Cross-tenant guard. Without this a client from tenant A could
		// submit an IOC pointing at a finding in tenant B; the B6
		// correlator would then reopen tenant B's finding when tenant A
		// reported a matching runtime event. Must verify the finding
		// actually belongs to the caller.
		if h.findings != nil {
			_, err := h.findings.GetByID(r.Context(), tenantID, fid)
			// The finding must also be one the caller may see (data scope,
			// assignee, pentest campaign): the correlator reopens it when a
			// runtime event matches. Out of reach answers like not found.
			if err == nil && h.dataScope != nil {
				if err = h.dataScope.AssertFinding(r.Context(), tenantID, fid); err == nil {
					err = h.dataScope.AssertFindingCampaign(r.Context(), tenantID, fid)
				}
			}
			if err != nil {
				if errors.Is(err, shared.ErrNotFound) {
					apierror.NotFound("source_finding_id not found in this tenant").WriteJSON(w)
					return
				}
				h.logger.Error("ioc create: verify source finding failed",
					"tenant_id", tenantID.String(),
					"finding_id", fid.String(),
					"error", err,
				)
				apierror.InternalServerError("failed to verify source_finding_id").WriteJSON(w)
				return
			}
		}
		ind.SourceFindingID = &fid
	}

	// The same indicator (type and normalized value) is one indicator: a second
	// add is answered with the one that exists, never a second "created" with
	// an id nothing stores. The first record keeps its own source and
	// confidence.
	cand := []ioc.Candidate{{Type: ind.Type, Normalized: ind.Normalized}}
	if existing, err := h.repo.FindActiveByValues(r.Context(), tenantID, cand); err == nil && len(existing) > 0 {
		apierror.Conflict("This indicator already exists.").
			WithDetails(map[string]string{"existing_id": existing[0].ID.String()}).WriteJSON(w)
		return
	}

	if err := h.repo.Create(r.Context(), ind); err != nil {
		h.logger.Error("create ioc failed",
			"tenant_id", tenantID.String(),
			"error", err,
		)
		apierror.InternalServerError("failed to create indicator").WriteJSON(w)
		return
	}

	// An earlier, switched-off indicator of the same value is switched on again
	// by Create: answer with the row that is stored, not the unsaved copy.
	if stored, err := h.repo.FindActiveByValues(r.Context(), tenantID, cand); err == nil && len(stored) > 0 {
		ind = stored[0]
	}
	writeIOCResponse(w, http.StatusCreated, ind)
}

// maxIOCPage caps per_page on the indicator lists.
const maxIOCPage = 200

// List handles GET /iocs.
func (h *IOCHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}

	// Pagination: page / per_page (default 50, max 200: the indicators
	// panel loads the set it filters).
	paging, ok := listPageMax(w, r, 50, maxIOCPage)
	if !ok {
		return
	}
	limit, offset := paging.Limit(), paging.Offset()

	items, err := h.repo.ListByTenant(r.Context(), tenantID, limit, offset)
	if err != nil {
		h.logger.Error("list iocs failed",
			"tenant_id", tenantID.String(),
			"error", err,
		)
		apierror.InternalServerError("failed to list indicators").WriteJSON(w)
		return
	}

	out := make([]iocResponse, 0, len(items))
	for _, ind := range items {
		out = append(out, toIOCResponse(ind))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"items":    out,
		"page":     paging.Page,
		"per_page": paging.PerPage,
	})
}

// Get handles GET /iocs/{id}.
func (h *IOCHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid id").WriteJSON(w)
		return
	}

	ind, err := h.repo.GetByID(r.Context(), tenantID, id)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("Indicator").WriteJSON(w)
			return
		}
		h.logger.Error("get ioc failed",
			"tenant_id", tenantID.String(),
			"id", id.String(),
			"error", err,
		)
		apierror.InternalServerError("failed to load indicator").WriteJSON(w)
		return
	}
	writeIOCResponse(w, http.StatusOK, ind)
}

// iocMatchResponse is one row of the IOC match log — the audit trail of
// runtime telemetry hits that reopened (or would have reopened) a
// finding. This is the runtime-reopen signal the UI surfaces per IOC.
type iocMatchResponse struct {
	ID               string  `json:"id"`
	IOCID            string  `json:"ioc_id"`
	IOCType          string  `json:"ioc_type,omitempty"`  // populated by the tenant-wide feed
	IOCValue         string  `json:"ioc_value,omitempty"` // populated by the tenant-wide feed
	TelemetryEventID *string `json:"telemetry_event_id,omitempty"`
	FindingID        *string `json:"finding_id,omitempty"`
	FindingTitle     string  `json:"finding_title,omitempty"`
	Reopened         bool    `json:"reopened"`
	MatchedAt        string  `json:"matched_at"`
}

// Matches handles GET /iocs/{id}/matches. Returns the tenant-scoped
// match log for one indicator, newest first. Verifies the IOC belongs
// to the caller first (404 otherwise) so this endpoint can't be used to
// probe another tenant's indicator ids.
func (h *IOCHandler) Matches(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid id").WriteJSON(w)
		return
	}

	// Ownership check — reuse the tenant-scoped GetByID so a caller can
	// only read matches for an indicator in their own tenant.
	if _, err := h.repo.GetByID(r.Context(), tenantID, id); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("Indicator").WriteJSON(w)
			return
		}
		h.logger.Error("ioc matches: load indicator failed",
			"tenant_id", tenantID.String(),
			"id", id.String(),
			"error", err,
		)
		apierror.InternalServerError("failed to load indicator").WriteJSON(w)
		return
	}

	paging, ok := listPageMax(w, r, 50, maxIOCPage)
	if !ok {
		return
	}
	limit, offset := paging.Limit(), paging.Offset()

	out := make([]iocMatchResponse, 0)
	if h.matches != nil {
		ctx, scope, err := h.matchScope(r.Context(), tenantID)
		if err != nil {
			apierror.InternalServerError("failed to list matches").WriteJSON(w)
			return
		}
		rows, err := h.matches.ListMatchesByIOC(ctx, tenantID, id, limit, offset, scope)
		if err != nil {
			h.logger.Error("list ioc matches failed",
				"tenant_id", tenantID.String(),
				"id", id.String(),
				"error", err,
			)
			apierror.InternalServerError("failed to list matches").WriteJSON(w)
			return
		}
		for _, m := range rows {
			out = append(out, toIOCMatchResponse(m))
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"items":    out,
		"page":     paging.Page,
		"per_page": paging.PerPage,
	})
}

func toIOCMatchResponse(m ioc.MatchDetail) iocMatchResponse {
	resp := iocMatchResponse{
		ID:           m.ID.String(),
		IOCID:        m.IOCID.String(),
		IOCType:      string(m.IOCType),
		IOCValue:     m.IOCValue,
		FindingTitle: m.FindingTitle,
		Reopened:     m.Reopened,
		MatchedAt:    m.MatchedAt.Format(timeRFC3339),
	}
	if m.TelemetryEventID != nil {
		s := m.TelemetryEventID.String()
		resp.TelemetryEventID = &s
	}
	if m.FindingID != nil {
		s := m.FindingID.String()
		resp.FindingID = &s
	}
	return resp
}

// RecentMatches handles GET /iocs/matches. Returns the tenant-wide IOC match
// log, newest first — the Detect/Respond feed showing which runtime detections
// fired across all indicators and which findings they auto-reopened. Distinct
// from GET /iocs/{id}/matches, which is scoped to one indicator.
func (h *IOCHandler) RecentMatches(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}

	paging, ok := listPageMax(w, r, 50, maxIOCPage)
	if !ok {
		return
	}
	limit, offset := paging.Limit(), paging.Offset()

	out := make([]iocMatchResponse, 0)
	if h.matches != nil {
		ctx, scope, err := h.matchScope(r.Context(), tenantID)
		if err != nil {
			apierror.InternalServerError("failed to list matches").WriteJSON(w)
			return
		}
		rows, err := h.matches.ListMatchesByTenant(ctx, tenantID, limit, offset, scope)
		if err != nil {
			h.logger.Error("list tenant ioc matches failed",
				"tenant_id", tenantID.String(),
				"error", err,
			)
			apierror.InternalServerError("failed to list matches").WriteJSON(w)
			return
		}
		for _, m := range rows {
			out = append(out, toIOCMatchResponse(m))
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"items":    out,
		"page":     paging.Page,
		"per_page": paging.PerPage,
	})
}

// Delete handles DELETE /iocs/{id}. Soft-deactivates the indicator —
// match history in ioc_matches is preserved for the audit trail.
func (h *IOCHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantFromContext(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid id").WriteJSON(w)
		return
	}
	if err := h.repo.Deactivate(r.Context(), tenantID, id); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("Indicator").WriteJSON(w)
			return
		}
		h.logger.Error("deactivate ioc failed",
			"tenant_id", tenantID.String(),
			"id", id.String(),
			"error", err,
		)
		apierror.InternalServerError("failed to deactivate indicator").WriteJSON(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// tenantFromContext resolves the tenant from the authenticated JWT.
// Writes 401 + returns ok=false when missing so callers can early-
// return with `if !ok { return }`.
func tenantFromContext(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid := middleware.GetTenantID(r.Context())
	if tid == "" {
		apierror.Unauthorized("tenant context required").WriteJSON(w)
		return shared.ID{}, false
	}
	id, err := shared.IDFromString(tid)
	if err != nil {
		apierror.BadRequest("invalid tenant context").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func writeIOCResponse(w http.ResponseWriter, status int, ind *ioc.Indicator) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(toIOCResponse(ind))
}

func toIOCResponse(ind *ioc.Indicator) iocResponse {
	resp := iocResponse{
		ID:          ind.ID.String(),
		TenantID:    ind.TenantID.String(),
		Type:        string(ind.Type),
		Value:       ind.Value,
		Normalized:  ind.Normalized,
		Source:      string(ind.Source),
		Active:      ind.Active,
		Confidence:  ind.Confidence,
		FirstSeenAt: ind.FirstSeenAt.Format(timeRFC3339),
		LastSeenAt:  ind.LastSeenAt.Format(timeRFC3339),
	}
	if ind.SourceFindingID != nil {
		s := ind.SourceFindingID.String()
		resp.SourceFindingID = &s
	}
	return resp
}

// timeRFC3339 is the ISO-8601 subset our API emits everywhere.
const timeRFC3339 = "2006-01-02T15:04:05Z07:00"
