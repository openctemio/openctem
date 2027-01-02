package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/controllowering"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ControlLoweringService is the notice period of compensating controls.
type ControlLoweringService interface {
	State(ctx context.Context, tenantID shared.ID) (controllowering.State, error)
	Impact(ctx context.Context, tenantID shared.ID) (*findingapp.ControlLoweringImpact, error)
	ApplyNow(ctx context.Context, tenantID shared.ID) (bool, error)
}

// ControlLoweringHandler serves the notice period of compensating controls
// (docs/specs/compensating-controls-and-priority.md).
type ControlLoweringHandler struct {
	configAuditor
	service ControlLoweringService
	logger  *logger.Logger

	// The counts read every open finding on a protected asset, so they are
	// kept for a minute per organization.
	mu     sync.Mutex
	counts map[shared.ID]countedImpact
	flight singleflight.Group
}

type countedImpact struct {
	at     time.Time
	impact *findingapp.ControlLoweringImpact
}

const impactKeptFor = time.Minute

func (h *ControlLoweringHandler) impact(ctx context.Context, tenantID shared.ID) (*findingapp.ControlLoweringImpact, error) {
	if c, ok := h.cached(tenantID); ok {
		return c, nil
	}
	// One count per organization at a time; other organizations do not wait.
	v, err, _ := h.flight.Do(tenantID.String(), func() (any, error) {
		if c, ok := h.cached(tenantID); ok {
			return c, nil
		}
		// Shared by every waiting request, so one leaving does not end it.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), impactKeptFor)
		defer cancel()
		impact, err := h.service.Impact(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.counts[tenantID] = countedImpact{at: time.Now(), impact: impact}
		return impact, nil
	})
	if err != nil {
		return nil, err
	}
	impact, _ := v.(*findingapp.ControlLoweringImpact)
	return impact, nil
}

func (h *ControlLoweringHandler) cached(tenantID shared.ID) (*findingapp.ControlLoweringImpact, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.counts[tenantID]
	if !ok || time.Since(c.at) >= impactKeptFor {
		return nil, false
	}
	return c.impact, true
}

// NewControlLoweringHandler creates the handler.
func NewControlLoweringHandler(service ControlLoweringService, log *logger.Logger) *ControlLoweringHandler {
	return &ControlLoweringHandler{service: service, logger: log, counts: map[shared.ID]countedImpact{}}
}

// ControlLoweringResponse is the state of the notice period. EndsAt is absent
// when there is nothing to show: no notice period, or it has ended.
type ControlLoweringResponse struct {
	Pending bool                              `json:"pending"`
	EndsAt  *time.Time                        `json:"ends_at,omitempty"`
	Impact  *findingapp.ControlLoweringImpact `json:"impact,omitempty"`
}

// Get handles GET /api/v1/sla-policies/control-lowering. The counts cover the
// whole organization, so only a person who may write SLA settings gets them.
// @Summary      Get the notice period of compensating controls
// @Description  Tells until when compensating controls still lower finding priority. The counts of what changes come only with permission to write SLA policies.
// @Tags         SLA Policies
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  ControlLoweringResponse
// @Failure      401  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /sla-policies/control-lowering [get]
func (h *ControlLoweringHandler) Get(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(ctx))
	if err != nil {
		h.fail(w, err)
		return
	}
	state, err := h.service.State(ctx, tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := ControlLoweringResponse{Pending: state.Pending(time.Now())}
	if out.Pending {
		out.EndsAt = state.EndsAt
		if middleware.HasPermission(ctx, permission.SLAWrite.String()) {
			if out.Impact, err = h.impact(ctx, tenantID); err != nil {
				h.fail(w, err)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// Apply handles POST /api/v1/sla-policies/control-lowering/apply. It ends the
// notice period now; there is no way back and no way to postpone it. A second
// call changes nothing.
// @Summary      End the notice period of compensating controls
// @Description  Compensating controls stop lowering finding priority now instead of at the end date. This cannot be undone. Needs a step-up.
// @Tags         SLA Policies
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  ControlLoweringResponse
// @Failure      401  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /sla-policies/control-lowering/apply [post]
func (h *ControlLoweringHandler) Apply(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(ctx))
	if err != nil {
		h.fail(w, err)
		return
	}
	// The counts at the moment of the decision, for the audit record.
	var counts *findingapp.ControlLoweringImpact
	if state, err := h.service.State(ctx, tenantID); err == nil && state.Pending(time.Now()) {
		counts, _ = h.impact(ctx, tenantID)
	}
	applied, err := h.service.ApplyNow(ctx, tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	if applied {
		event := auditapp.NewSuccessEvent(auditdom.ActionSLAPolicyUpdated, auditdom.ResourceTypeSettings, "control-lowering").
			WithSeverity(auditdom.SeverityMedium).
			WithMessage("Compensating controls no longer lower finding priority (applied early)")
		if counts != nil {
			event = event.WithMetadata("findings_raised", counts.Raised).
				WithMetadata("raised_to_p0", counts.ToP0).WithMetadata("raised_to_p1", counts.ToP1)
		}
		recordConfigAudit(ctx, h.audit, h.logger, configAuditContext(r), event)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ControlLoweringResponse{})
}

func (h *ControlLoweringHandler) fail(w http.ResponseWriter, err error) {
	h.logger.Error("control lowering", "error", logger.SanitizeError(err))
	apierror.InternalServerError("request failed").WriteJSON(w)
}
