package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AdminOverviewHandler serves the console's attention queue (Console >
// Overview, RFC-022): what needs a platform administrator now. Any admin role
// reads it. It returns counts and the names of a few organizations that need
// an owner; nothing from inside an organization, and no administrator emails
// (the roster stays super-admin only).
type AdminOverviewHandler struct {
	readCounts func(ctx context.Context, now time.Time) (postgres.AdminOverviewCounts, error)
	readOps    func(ctx context.Context) (postgres.OpsSnapshot, error)
	admins     adminActiveLister
	// readApprovals counts what waits for one platform owner's decision (nil: not counted).
	readApprovals approvalsReader
	// countAIRefused counts the live automations whose owner may not ask the AI (nil: not counted).
	countAIRefused func(ctx context.Context) (int, error)
	// shippedSchema is the newest migration this binary ships (0: unknown).
	shippedSchema int64
	now           func() time.Time
	logger        *logger.Logger
}

type adminActiveLister interface {
	ListActive(ctx context.Context) ([]*admin.AdminUser, error)
}

// NewAdminOverviewHandler creates the handler.
func NewAdminOverviewHandler(
	readCounts func(ctx context.Context, now time.Time) (postgres.AdminOverviewCounts, error),
	readOps func(ctx context.Context) (postgres.OpsSnapshot, error),
	admins adminActiveLister,
	shippedSchema int64,
	log *logger.Logger,
) *AdminOverviewHandler {
	return &AdminOverviewHandler{
		readCounts: readCounts, readOps: readOps, admins: admins,
		shippedSchema: shippedSchema, now: time.Now,
		logger: log.With("handler", "admin_overview"),
	}
}

// approvalsReader counts the approval requests that wait for one platform
// owner's decision, and gives the age of the oldest in seconds.
type approvalsReader func(ctx context.Context, adminID string, now time.Time) (int64, float64, error)

// mayEverApprove says whether a can decide on approval requests, now or after
// elevating: by the administrator's own role, not the acting one, so a
// read-only session learns that something waits.
func mayEverApprove(a *admin.AdminUser) bool {
	return a != nil && a.MaxRole() == admin.AdminRoleSuperAdmin && !a.IsBreakGlass()
}

// WithApprovals counts the approval requests that wait for the caller.
func (h *AdminOverviewHandler) WithApprovals(read approvalsReader) *AdminOverviewHandler {
	h.readApprovals = read
	return h
}

// aiRefusedCountLimit bounds that count: it must not cost the caller the rest
// of the overview.
const aiRefusedCountLimit = 2 * time.Second

// WithAIAutomationsRefused counts the live automations that ask the AI and
// whose owner may not. A number of the whole installation, no names.
func (h *AdminOverviewHandler) WithAIAutomationsRefused(count func(ctx context.Context) (int, error)) *AdminOverviewHandler {
	h.countAIRefused = count
	return h
}

// aiAutomationsRefused is nil when the number is not known.
func (h *AdminOverviewHandler) aiAutomationsRefused(ctx context.Context) *int {
	if h.countAIRefused == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, aiRefusedCountLimit)
	defer cancel()
	n, err := h.countAIRefused(ctx)
	if err != nil {
		h.logger.Warn("count automations whose owner may not ask the AI", "error", err)
		return nil
	}
	return &n
}

// AdminOverviewOrgRef names one organization in an attention item.
type AdminOverviewOrgRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AdminOverviewOrganizations is the organization part of the overview.
type AdminOverviewOrganizations struct {
	Total              int64                 `json:"total"`
	WithoutOwner       int64                 `json:"without_owner"`
	WithoutOwnerSample []AdminOverviewOrgRef `json:"without_owner_sample"`
}

// AdminOverviewSecurity is the administrator-security part of the overview.
type AdminOverviewSecurity struct {
	BreakGlassSignIns7d    int64 `json:"break_glass_sign_ins_7d"`
	FailedAdminActions24h  int64 `json:"failed_admin_actions_24h"`
	SignupBursts24h        int64 `json:"signup_bursts_24h"`
	BreakGlassTestsOverdue int   `json:"break_glass_tests_overdue"`
}

// AdminOverviewSensors counts the active platform sensors by health.
type AdminOverviewSensors struct {
	Total   int64 `json:"total"`
	Online  int64 `json:"online"`
	Offline int64 `json:"offline"`
}

// AdminOverviewRequests counts what waits in the Requests inbox.
type AdminOverviewRequests struct {
	AccessPending       int64 `json:"access_pending"`
	AccessOldestSeconds int64 `json:"access_oldest_pending_seconds"`
	// ApprovalsWaiting counts other owners' requests that the caller may
	// approve (after elevating); 0 for anyone who is not a platform owner and
	// for an emergency-access account, which cannot approve.
	ApprovalsWaiting       int64 `json:"approvals_waiting"`
	ApprovalsOldestSeconds int64 `json:"approvals_oldest_pending_seconds"`
}

// AdminOverviewPlatform is the platform-health part of the overview.
type AdminOverviewPlatform struct {
	SchemaVersion        int64                `json:"schema_version"`
	SchemaShipped        int64                `json:"schema_shipped"`
	SchemaDirty          bool                 `json:"schema_dirty"`
	SchemaKnown          bool                 `json:"schema_known"`
	PlatformSensors      AdminOverviewSensors `json:"platform_sensors"`
	CommandsPending      int64                `json:"commands_pending"`
	CommandOldestSeconds int64                `json:"command_oldest_pending_seconds"`
	ScanRunsPastDeadline int64                `json:"scan_runs_past_deadline"`
	OutboxFailed         int64                `json:"outbox_failed"`
	OutboxDead           int64                `json:"outbox_dead"`
	// AIAutomationsOwnerRefused counts live automations whose AI step is
	// refused because of their owner; null when it could not be counted.
	AIAutomationsOwnerRefused *int `json:"ai_automations_owner_refused"`
}

// AdminOverviewResponse is GET /api/v1/admin/overview.
type AdminOverviewResponse struct {
	Organizations AdminOverviewOrganizations `json:"organizations"`
	Security      AdminOverviewSecurity      `json:"security"`
	Requests      AdminOverviewRequests      `json:"requests"`
	Platform      AdminOverviewPlatform      `json:"platform"`
	GeneratedAt   time.Time                  `json:"generated_at"`
}

// Get returns the attention counts.
//
// @Summary      Console overview (attention queue)
// @Description  Counts a platform administrator should act on: organizations without an owner, emergency-access sign-ins, failed administrator actions, overdue break-glass tests, schema drift, offline platform sensors, stuck work, automations whose AI step is refused because of their owner. Any admin role.
// @Tags         Admin
// @Produce      json
// @Success      200  {object}  AdminOverviewResponse
// @Router       /admin/overview [get]
func (h *AdminOverviewHandler) Get(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := h.now()

	counts, err := h.readCounts(ctx, now)
	if err != nil {
		h.logger.Error("read overview counts", "error", err)
		apierror.InternalServerError("could not read the overview").WriteJSON(w)
		return
	}
	ops, err := h.readOps(ctx)
	if err != nil {
		h.logger.Error("read platform counts", "error", err)
		apierror.InternalServerError("could not read the overview").WriteJSON(w)
		return
	}
	overdue := 0
	if h.admins != nil {
		active, err := h.admins.ListActive(ctx)
		if err != nil {
			h.logger.Error("list administrators", "error", err)
			apierror.InternalServerError("could not read the overview").WriteJSON(w)
			return
		}
		for _, a := range active {
			if a.BreakGlassTestOverdue(now) {
				overdue++
			}
		}
	}

	resp := buildAdminOverview(counts, ops, overdue, h.shippedSchema, now)
	resp.Platform.AIAutomationsOwnerRefused = h.aiAutomationsRefused(ctx)
	if me := middleware.GetAdminUser(ctx); h.readApprovals != nil && mayEverApprove(me) {
		waiting, oldest, err := h.readApprovals(ctx, me.ID().String(), now)
		if err != nil {
			h.logger.Error("read waiting approvals", "error", err)
			apierror.InternalServerError("could not read the overview").WriteJSON(w)
			return
		}
		resp.Requests.ApprovalsWaiting, resp.Requests.ApprovalsOldestSeconds = waiting, int64(oldest)
	}
	writeJSON(w, http.StatusOK, resp)
}

func buildAdminOverview(c postgres.AdminOverviewCounts, ops postgres.OpsSnapshot, overdue int, shipped int64, now time.Time) AdminOverviewResponse {
	sample := make([]AdminOverviewOrgRef, 0, len(c.OrganizationsWithoutOwnerSample))
	for _, o := range c.OrganizationsWithoutOwnerSample {
		sample = append(sample, AdminOverviewOrgRef(o))
	}
	var sensors AdminOverviewSensors
	for _, s := range ops.Sensors {
		if !s.Platform {
			continue
		}
		sensors.Total += s.Count
		switch s.Health {
		case "online":
			sensors.Online += s.Count
		case "offline", "stale", "error":
			sensors.Offline += s.Count
		}
	}
	return AdminOverviewResponse{
		Organizations: AdminOverviewOrganizations{
			Total: c.Organizations, WithoutOwner: c.OrganizationsWithoutOwner, WithoutOwnerSample: sample,
		},
		Security: AdminOverviewSecurity{
			BreakGlassSignIns7d:    c.BreakGlassSignIns7d,
			FailedAdminActions24h:  c.FailedAdminActions24h,
			SignupBursts24h:        c.SignupBursts24h,
			BreakGlassTestsOverdue: overdue,
		},
		Requests: AdminOverviewRequests{
			AccessPending: c.AccessRequestsPending, AccessOldestSeconds: int64(c.AccessRequestOldestPendSec),
		},
		Platform: AdminOverviewPlatform{
			SchemaVersion:        ops.SchemaVersion,
			SchemaShipped:        shipped,
			SchemaDirty:          ops.SchemaDirty,
			SchemaKnown:          ops.SchemaKnown,
			PlatformSensors:      sensors,
			CommandsPending:      ops.CommandsPending,
			CommandOldestSeconds: int64(ops.CommandOldestPendingSecs),
			ScanRunsPastDeadline: ops.ScanRunsPastDeadline,
			OutboxFailed:         ops.OutboxFailed,
			OutboxDead:           ops.OutboxDead,
		},
		GeneratedAt: now.UTC(),
	}
}
