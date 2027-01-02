package handler

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	modulesvc "github.com/openctemio/openctem/server/internal/app/module"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// BootstrapHandler handles the bootstrap endpoint that returns all initial data
// needed after login in a single API call.
type BootstrapHandler struct {
	permCacheSvc   *accesscontrol.PermissionCacheService
	permVersionSvc *accesscontrol.PermissionVersionService
	moduleSvc      *modulesvc.ModuleService
	tenantSvc      *tenantapp.TenantService
	session        BootstrapSession
	logger         *logger.Logger
	// etagKey keys the modules ETag MAC (WithModulesETagKey).
	etagKey []byte
}

// WithModulesETagKey sets the server secret the modules ETag is a MAC under.
// Without one a random per-process key is used: ETags are still bound to
// the user, they only stop matching across restarts and replicas.
func (h *BootstrapHandler) WithModulesETagKey(key []byte) *BootstrapHandler {
	h.etagKey = key
	return h
}

// modulesETag is base64url(HMAC-SHA256(key, tenant, user, admin, versions))
// truncated to 128 bits, quoted.
func (h *BootstrapHandler) modulesETag(tenantID, userID string, isAdmin bool, moduleToken string, permVersion int) string {
	key := h.etagKey
	if len(key) == 0 {
		key = processETagKey()
	}
	mac := hmac.New(sha256.New, key)
	// NUL-separated: ids and decimal numbers never contain NUL.
	_, _ = fmt.Fprintf(mac, "modules\x00%s\x00%s\x00%t\x00%s\x00%d", tenantID, userID, isAdmin, moduleToken, permVersion)
	return `"` + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]) + `"`
}

// modulesETagInfo labels the modules ETag key so it is never the session
// signing key it is derived from.
const modulesETagInfo = "openctem modules etag v1"

// DeriveModulesETagKey derives the modules ETag key from the session secret
// (HKDF-SHA256). Empty secret: nil (the per-process fallback is used).
func DeriveModulesETagKey(sessionSecret string) []byte {
	if sessionSecret == "" {
		return nil
	}
	k, err := hkdf.Key(sha256.New, []byte(sessionSecret), nil, modulesETagInfo, 32)
	if err != nil {
		return nil
	}
	return k
}

// processETagKey is the fallback ETag key, random per process.
var processETagKey = sync.OnceValue(func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k) // crypto/rand.Read never fails on supported platforms
	return k
})

// WithSession wires the session parts of the bootstrap (profile,
// memberships, organization policy, badge counts).
func (h *BootstrapHandler) WithSession(s BootstrapSession) *BootstrapHandler {
	h.session = s
	return h
}

// NewBootstrapHandler creates a new bootstrap handler.
func NewBootstrapHandler(
	permCacheSvc *accesscontrol.PermissionCacheService,
	permVersionSvc *accesscontrol.PermissionVersionService,
	moduleSvc *modulesvc.ModuleService,
	tenantSvc *tenantapp.TenantService,
	log *logger.Logger,
) *BootstrapHandler {
	return &BootstrapHandler{
		permCacheSvc:   permCacheSvc,
		permVersionSvc: permVersionSvc,
		moduleSvc:      moduleSvc,
		tenantSvc:      tenantSvc,
		logger:         log,
	}
}

// =============================================================================
// Response Types
// =============================================================================

// BootstrapResponse combines all initial data needed after login.
//
// It is the one session read of the app shell: everything every page needs
// (who the caller is, which organizations they belong to, what they may do,
// which modules are on, the sidebar badge counts) comes in this response, so
// no page load asks for them separately. Every field is the caller's own:
// their profile, their memberships, their permissions in the token's tenant,
// and counts computed with the request context (so data scope applies).
type BootstrapResponse struct {
	Permissions BootstrapPermissions    `json:"permissions"`
	Modules     *TenantModulesResponse  `json:"modules,omitempty"`
	RiskLevels  *tenant.RiskLevelConfig `json:"risk_levels,omitempty"`
	// TimeZone is the organization's time zone (an IANA name), so due dates
	// read the same for every member. The one general setting sent here.
	TimeZone string `json:"time_zone,omitempty"`
	// User is the caller's profile, as GET /users/me returns it.
	User *UserResponse `json:"user,omitempty"`
	// Tenants are the caller's memberships, as GET /users/me/tenants
	// returns them (the organization switcher).
	Tenants []TenantMembershipResponse `json:"tenants,omitempty"`
	// TenantCreationMode is the installation's organization policy
	// ("self_service" or "admin_only"), as GET /auth/providers reports it.
	TenantCreationMode string `json:"tenant_creation_mode,omitempty"`
	// EmailDelivery reports whether this server can send email, as GET
	// /auth/providers reports it (an installation capability, no tenant
	// data). Sent as an explicit true or false so pages that switch to the
	// copy-the-link flows need no extra request; absent when not wired.
	EmailDelivery *bool `json:"email_delivery,omitempty"`
	// Badges are the sidebar and header counts.
	Badges *BootstrapBadges `json:"badges,omitempty"`
	// OwnershipInvitations is the caller's open ownership invitations, as
	// GET /me/ownership-invitations returns them (the caller's own account
	// only), for the app shell's banner.
	OwnershipInvitations *OwnerInvitationListResponse `json:"ownership_invitations,omitempty"`
	// Announcements are the platform notices shown now, as GET
	// /announcements returns them in `data`. Platform-wide, not per tenant.
	Announcements *[]AnnouncementResponse `json:"announcements,omitempty"`
	// LimitsApply: a limit or module deny applies to the organization (owners
	// and admins only; the settings rail lists Usage & limits then). Absent
	// otherwise.
	LimitsApply bool `json:"limits_apply,omitempty"`
	// WorkEmailNotice: personal email is off since an upgrade and nobody has
	// decided yet, so this caller, who may decide, sees the shell's notice.
	// Only the answer, never the setting; absent for everybody else and once
	// decided. The setting is GET /organization/settings/work-email.
	WorkEmailNotice bool `json:"work_email_notice,omitempty"`
	// Pins is the GET /me/pins body (the sidebar's Pinned section, with its
	// live counts), so the sidebar sends no request of its own per page.
	Pins *NavPinsResponse `json:"pins,omitempty"`
	// SupportAccess is the active platform support grants, as GET
	// /organization/support-access/active returns them (the banner). Only for
	// callers with team:read, like that endpoint.
	SupportAccess *SupportActiveResponse `json:"support_access,omitempty"`
	// AIConfig is the AI setup summary, as GET /findings/ai-triage/config
	// returns it (mode, provider, model, availability; never a secret). Only
	// with findings:read and ai:runs:read and the ai_triage module on.
	AIConfig any `json:"ai_config,omitempty"`
	// Assistant is the body of GET /assistant/status: whether the shell shows
	// the assistant. Only for a person's own session.
	Assistant *AssistantStatusResponse `json:"assistant,omitempty"`
	// SLA is the windows that govern the organization's assets, so no page asks
	// for them per asset. Only with assets:read.
	SLA *BootstrapSLA `json:"sla,omitempty"`
}

// BootstrapBadges are the counts the app shell shows on every page. A count
// the caller may not read (missing permission or module) is omitted.
type BootstrapBadges struct {
	// UnreadNotifications is the caller's unread in-app notifications, as
	// GET /notifications/unread-count returns it.
	UnreadNotifications *int `json:"unread_notifications,omitempty"`
	// EASMReview is the external-surface review queue (needs review and
	// candidates), as GET /easm/candidates reports in `total`.
	EASMReview *int `json:"easm_review,omitempty"`
	// PendingApprovals is the finding approval requests waiting for a
	// decision under the caller's data scope, as GET /approvals reports in
	// `status_counts.pending`. Only for approvers (findings:approve).
	PendingApprovals *int `json:"pending_approvals,omitempty"`
	// ReadyToClose is the Ready to close queue (pending closure proposals
	// under the caller's data scope), as GET /findings/closure/proposals
	// reports in `total`. Only for verifiers (findings:verify).
	ReadyToClose *int `json:"ready_to_close,omitempty"`
}

// BootstrapSession supplies the session parts of the bootstrap. Each source
// is optional; a missing one leaves its field out.
type BootstrapSession struct {
	// Me is UserHandler.MeResponse (the /users/me body).
	Me func(ctx context.Context, u *user.User) UserResponse
	// MyTenants is UserHandler.MyTenantsResponse (the /users/me/tenants body).
	MyTenants func(ctx context.Context, userID shared.ID) ([]TenantMembershipResponse, error)
	// UnreadCount is the notification service's GetUnreadCount.
	UnreadCount func(ctx context.Context, tenantID, userID shared.ID) (int, error)
	// EASMReviewCount is EASMHandler.ReviewCount (nil when the review queue
	// is not wired).
	EASMReviewCount func(ctx context.Context, tenantID shared.ID) (int, error)
	// PendingApprovalCount is the number of approvals waiting for the
	// request's caller to decide (`to_decide` of GET /approvals?queue=review;
	// data scope from ctx); nil when approvals are not wired.
	PendingApprovalCount func(ctx context.Context, tenantID shared.ID) (int, error)
	// ReadyToCloseCount is the total of GET /findings/closure/proposals for
	// the request's caller (data scope from ctx); nil when not wired.
	ReadyToCloseCount func(ctx context.Context, tenantID shared.ID) (int, error)
	// TenantCreationMode reports the current organization policy (the sign-up
	// policy when it is configured, else the configured mode).
	TenantCreationMode func(ctx context.Context) string
	// EmailDelivery reports whether this server can send email (the same
	// source as GET /auth/providers email_delivery).
	EmailDelivery func() bool
	// OwnershipInvitations is UserHandler.MyOwnerInvitationsResponse (the
	// /me/ownership-invitations body for the request's own account).
	OwnershipInvitations func(ctx context.Context, userID shared.ID) (*OwnerInvitationListResponse, error)
	// Announcements is AnnouncementHandler.ActiveResponses (the
	// /announcements body).
	Announcements func(ctx context.Context) ([]AnnouncementResponse, error)
	// LimitsApply reports whether a limit or deny applies to the
	// organization (entitlement.Service.Applies; no usage is counted).
	LimitsApply func(ctx context.Context, tenantID shared.ID) (bool, error)
	// WorkEmailNotice reports whether the organization's administrators still
	// have to decide about personal email (workmail.Service.NoticeDue); nil
	// when it is not wired.
	WorkEmailNotice func(ctx context.Context, tenantID shared.ID) (bool, error)
	// Pins is NavPinHandler.Response (the /me/pins body for the request's
	// own caller, counts computed in the caller's data scope).
	Pins func(r *http.Request) (*NavPinsResponse, error)
	// SupportAccess is SupportAccessHandler.ActiveResponse; nil when support
	// access is not wired.
	SupportAccess func(ctx context.Context, tenantID shared.ID) (*SupportActiveResponse, error)
	// AIConfig is the body of GET /findings/ai-triage/config for the tenant
	// (AITriageService.GetAIConfig); nil when AI triage is not wired.
	AIConfig func(ctx context.Context, tenantID shared.ID) (any, error)
	// Assistant is the assistant's status for the tenant; nil when the
	// assistant is not wired.
	Assistant func(ctx context.Context, tenantID string) (AssistantStatusResponse, error)
	// SLA is SLAHandler.BootstrapPart; nil when SLA is not wired.
	SLA func(ctx context.Context, tenantID shared.ID) (*BootstrapSLA, error)
}

// BootstrapPermissions contains user permissions and version.
type BootstrapPermissions struct {
	List    []string `json:"list"`
	Version int      `json:"version"`
}

// TenantModulesResponse represents the modules available to a tenant.
type TenantModulesResponse struct {
	ModuleIDs  []string                             `json:"module_ids"`
	Modules    []LicensingModuleResponse            `json:"modules"`
	SubModules map[string][]LicensingModuleResponse `json:"sub_modules,omitempty"`
	// EventTypes was declared here but never assigned by buildModulesResponse,
	// so it never appeared on the wire. The notification event-type catalog
	// is served by GET /me/event-types, which has the label/description/category
	// metadata a caller actually needs. Removed rather than populated: a
	// bare []string here would be a second, thinner copy of that catalog.
	ComingSoonModuleIDs []string `json:"coming_soon_module_ids,omitempty"`
	BetaModuleIDs       []string `json:"beta_module_ids,omitempty"`
	// NotEntitledModuleIDs are modules not available for the organization: a
	// page of one says "not available for this organization", not "turned
	// off".
	NotEntitledModuleIDs []string `json:"not_entitled_module_ids,omitempty"`
	// ReadOnlyModules are modules the organization lost recently, with the end
	// of their read-only grace: pages read, writes are refused.
	ReadOnlyModules map[string]time.Time `json:"read_only_modules,omitempty"`
}

// LicensingModuleResponse represents a module in the response.
type LicensingModuleResponse struct {
	ID             string  `json:"id"`
	Slug           string  `json:"slug"`
	Name           string  `json:"name"`
	Description    string  `json:"description,omitempty"`
	Icon           string  `json:"icon,omitempty"`
	Category       string  `json:"category"`
	DisplayOrder   int     `json:"display_order"`
	IsActive       bool    `json:"is_active"`
	ReleaseStatus  string  `json:"release_status"`
	ParentModuleID *string `json:"parent_module_id,omitempty"`
}

// =============================================================================
// Shared Helper
// =============================================================================

// buildModulesResponse builds the TenantModulesResponse from enabled modules output.
// It processes top-level modules and their sub-modules, applying permission filtering
// and organizing sub-modules by parent ID.
func (h *BootstrapHandler) buildModulesResponse(
	enabledModules *modulesvc.GetTenantEnabledModulesOutput,
	userPermissions []string,
	isAdmin bool,
) *TenantModulesResponse {
	// Filter top-level modules based on user's permissions
	filteredModules := module.FilterModulesByPermissions(enabledModules.Modules, userPermissions, isAdmin)

	// Build a set of filtered top-level module IDs for sub-module inclusion
	filteredSet := make(map[string]bool, len(filteredModules))
	for _, m := range filteredModules {
		filteredSet[m.ID()] = true
	}

	modulesResp := make([]LicensingModuleResponse, 0, len(filteredModules))
	moduleIDs := make([]string, 0, len(filteredModules)+len(enabledModules.SubModules))
	comingSoonIDs := make([]string, 0)
	betaIDs := make([]string, 0)
	subModulesMap := make(map[string][]LicensingModuleResponse)

	// Process top-level modules
	for _, m := range filteredModules {
		moduleResp := toLicensingModuleResponse(m)
		modulesResp = append(modulesResp, moduleResp)
		moduleIDs = append(moduleIDs, m.ID())

		if m.IsComingSoon() {
			comingSoonIDs = append(comingSoonIDs, m.ID())
		} else if m.IsBeta() {
			betaIDs = append(betaIDs, m.ID())
		}
	}

	// Process sub-modules from GetTenantEnabledModules output.
	// enabledModules.SubModules already has disabled sub-modules filtered out.
	// Only include sub-modules whose parent passed permission filtering.
	for parentID, subs := range enabledModules.SubModules {
		if !filteredSet[parentID] {
			continue
		}
		subResps := make([]LicensingModuleResponse, 0, len(subs))
		for _, sub := range subs {
			subResp := toLicensingModuleResponse(sub)
			subResps = append(subResps, subResp)
			moduleIDs = append(moduleIDs, sub.ID())

			if sub.IsComingSoon() {
				comingSoonIDs = append(comingSoonIDs, sub.ID())
			} else if sub.IsBeta() {
				betaIDs = append(betaIDs, sub.ID())
			}
		}
		if len(subResps) > 0 {
			subModulesMap[parentID] = subResps
		}
	}

	return &TenantModulesResponse{
		ModuleIDs:            moduleIDs,
		Modules:              modulesResp,
		SubModules:           subModulesMap,
		ComingSoonModuleIDs:  comingSoonIDs,
		BetaModuleIDs:        betaIDs,
		NotEntitledModuleIDs: enabledModules.NotEntitledModuleIDs,
		ReadOnlyModules:      enabledModules.ReadOnlyModules,
	}
}

// toLicensingModuleResponse converts a module domain object to response DTO.
func toLicensingModuleResponse(m *module.Module) LicensingModuleResponse {
	return LicensingModuleResponse{
		ID:             m.ID(),
		Slug:           m.Slug(),
		Name:           m.Name(),
		Description:    m.Description(),
		Icon:           m.Icon(),
		Category:       m.Category(),
		DisplayOrder:   m.DisplayOrder(),
		IsActive:       m.IsActive(),
		ReleaseStatus:  string(m.ReleaseStatus()),
		ParentModuleID: m.ParentModuleID(),
	}
}

// =============================================================================
// Bootstrap Endpoint
// =============================================================================

// Bootstrap returns all initial data needed after login in a single API call.
//
// @Summary      Bootstrap initial data
// @Description  Returns all initial data needed after login: permissions and modules.
// @Tags         Bootstrap
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  BootstrapResponse
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /me/bootstrap [get]
func (h *BootstrapHandler) Bootstrap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get user and tenant from context
	userID := middleware.GetUserID(ctx)
	tenantID := middleware.MustGetTenantID(ctx)
	isAdmin := middleware.IsAdmin(ctx)

	if userID == "" || tenantID == "" {
		apierror.Unauthorized("User or tenant context not found").WriteJSON(w)
		return
	}

	var (
		permissions []string
		permVersion int
		mu          sync.Mutex
	)

	g, gctx := errgroup.WithContext(ctx)

	// Fetch permissions (always required)
	g.Go(func() error {
		perms, err := h.permCacheSvc.GetPermissionsWithFallback(gctx, tenantID, userID)
		if err != nil {
			h.logger.Error("bootstrap: failed to get permissions",
				"user_id", userID,
				"tenant_id", tenantID,
				"error", err,
			)
			return err
		}
		version := h.permVersionSvc.Get(gctx, tenantID, userID)

		// Sort permissions for consistency
		sort.Strings(perms)

		mu.Lock()
		permissions = perms
		permVersion = version
		mu.Unlock()
		return nil
	})

	// Wait for all goroutines
	if err := g.Wait(); err != nil {
		h.logger.Error("bootstrap: failed", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}

	// Get enabled modules for tenant
	enabledModules, err := h.moduleSvc.GetTenantEnabledModules(ctx, tenantID)
	if err != nil {
		h.logger.Error("bootstrap: failed to get enabled modules",
			"tenant_id", tenantID,
			"error", err,
		)
		apierror.InternalError(err).WriteJSON(w)
		return
	}

	userPermissions := permissions
	if isAdmin {
		userPermissions = nil // Admin sees all
	}

	// Risk levels and the time zone come from one read of the tenant row.
	var riskLevels *tenant.RiskLevelConfig
	var timeZone string
	if h.tenantSvc != nil {
		shell, err := h.tenantSvc.GetShellSettings(ctx, tenantID)
		if err != nil {
			h.logger.Warn("bootstrap: failed to get organization settings", "error", err)
		} else {
			riskLevels, timeZone = &shell.RiskLevels, shell.TimeZone
		}
	}

	// Build response
	resp := BootstrapResponse{
		Permissions: BootstrapPermissions{
			// Both spellings of the renamed ones (permission_handler.go).
			List:    aiperm.WithBothSpellings(permissions),
			Version: permVersion,
		},
		Modules:    h.buildModulesResponse(enabledModules, userPermissions, isAdmin),
		RiskLevels: riskLevels,
		TimeZone:   timeZone,
	}
	h.addSession(r, &resp, tenantID, userID)

	// Per-user, per-session data: never stored by a shared cache, and not
	// reused by the browser either (it is read once per page load).
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Cookie, Authorization")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		h.logger.Error("bootstrap: failed to encode response", "error", err)
	}
}

// addSession fills the session parts of the bootstrap. They are best effort:
// a failing part is logged and left out, and the client falls back to the
// endpoint it replaces, so one slow or broken count never blocks the shell.
// The parts run concurrently; each reads only the caller's own data.
func (h *BootstrapHandler) addSession(r *http.Request, resp *BootstrapResponse, tenantIDStr, userIDStr string) {
	ctx := r.Context()
	if h.session.TenantCreationMode != nil {
		resp.TenantCreationMode = h.session.TenantCreationMode(ctx)
	}
	if h.session.EmailDelivery != nil {
		v := h.session.EmailDelivery()
		resp.EmailDelivery = &v
	}
	tenantID, terr := shared.IDFromString(tenantIDStr)
	userID, uerr := shared.IDFromString(userIDStr)
	if terr != nil || uerr != nil {
		return
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		badges  BootstrapBadges
		hasBadg bool
	)
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	// The profile is the synced user of this request, and only when it is the
	// token's own user.
	if u := middleware.GetLocalUser(ctx); h.session.Me != nil && u != nil && u.ID() == userID {
		run(func() {
			me := h.session.Me(ctx, u)
			mu.Lock()
			resp.User = &me
			mu.Unlock()
		})
	}
	if h.session.OwnershipInvitations != nil {
		run(func() {
			inv, err := h.session.OwnershipInvitations(ctx, userID)
			if err != nil {
				h.logger.Warn("bootstrap: ownership invitations unavailable", "error", err)
				return
			}
			mu.Lock()
			resp.OwnershipInvitations = inv
			mu.Unlock()
		})
	}
	if h.session.MyTenants != nil {
		run(func() {
			tenants, err := h.session.MyTenants(ctx, userID)
			if err != nil {
				h.logger.Warn("bootstrap: memberships unavailable", "error", err)
				return
			}
			mu.Lock()
			resp.Tenants = tenants
			mu.Unlock()
		})
	}
	if h.session.UnreadCount != nil {
		run(func() {
			n, err := h.session.UnreadCount(ctx, tenantID, userID)
			if err != nil {
				h.logger.Warn("bootstrap: unread count unavailable", "error", err)
				return
			}
			mu.Lock()
			badges.UnreadNotifications = &n
			hasBadg = true
			mu.Unlock()
		})
	}
	// The same gates as GET /easm/candidates: assets:read and the
	// attack_surface module on for the tenant.
	if h.session.EASMReviewCount != nil &&
		middleware.HasPermission(ctx, permission.AssetsRead.String()) &&
		resp.Modules != nil && slices.Contains(resp.Modules.ModuleIDs, module.ModuleAttackSurface) {
		run(func() {
			n, err := h.session.EASMReviewCount(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: review count unavailable", "error", err)
				return
			}
			mu.Lock()
			badges.EASMReview = &n
			hasBadg = true
			mu.Unlock()
		})
	}
	if h.session.LimitsApply != nil && middleware.IsAdmin(ctx) {
		run(func() {
			applies, err := h.session.LimitsApply(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: limits unavailable", "error", err)
				return
			}
			mu.Lock()
			resp.LimitsApply = applies
			mu.Unlock()
		})
	}
	// The same gates as PUT /organization/settings/work-email, which is what
	// the notice's buttons send. Nothing is read for anybody else.
	if h.session.WorkEmailNotice != nil && middleware.IsAdmin(ctx) &&
		middleware.HasPermission(ctx, permission.SettingsWrite.String()) {
		run(func() {
			due, err := h.session.WorkEmailNotice(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: personal email notice unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.WorkEmailNotice = due
			mu.Unlock()
		})
	}
	// Only approvers see the inbox badge (the web asks for it only with
	// findings:approve), and only with the findings module on. The count
	// comes from the same service call as GET /approvals, with this
	// request's context, so a restricted member counts only approvals for
	// findings in their data scope.
	if h.session.PendingApprovalCount != nil &&
		middleware.HasPermission(ctx, permission.FindingsApprove.String()) &&
		resp.Modules != nil && slices.Contains(resp.Modules.ModuleIDs, module.ModuleFindings) {
		run(func() {
			n, err := h.session.PendingApprovalCount(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: pending approval count unavailable", "error", err)
				return
			}
			mu.Lock()
			badges.PendingApprovals = &n
			hasBadg = true
			mu.Unlock()
		})
	}
	// The Ready to close badge: verifiers only, findings module on, counted
	// in the caller's data scope like the queue itself.
	if h.session.ReadyToCloseCount != nil &&
		middleware.HasPermission(ctx, permission.FindingsVerify.String()) &&
		resp.Modules != nil && slices.Contains(resp.Modules.ModuleIDs, module.ModuleFindings) {
		run(func() {
			n, err := h.session.ReadyToCloseCount(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: ready to close count unavailable", "error", err)
				return
			}
			mu.Lock()
			badges.ReadyToClose = &n
			hasBadg = true
			mu.Unlock()
		})
	}
	// The same gates as GET /organization/support-access/active (team:read).
	if h.session.SupportAccess != nil && middleware.HasPermission(ctx, permission.TeamRead.String()) {
		run(func() {
			out, err := h.session.SupportAccess(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: support access unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.SupportAccess = out
			mu.Unlock()
		})
	}
	// The same gates as GET /findings/ai-triage/config: findings:read and
	// ai:runs:read, and the ai_triage module on for the tenant.
	if h.session.AIConfig != nil &&
		middleware.HasPermission(ctx, permission.FindingsRead.String()) &&
		middleware.HasPermission(ctx, permission.AITriageRead.String()) &&
		resp.Modules != nil && slices.Contains(resp.Modules.ModuleIDs, module.ModuleAITriage) {
		run(func() {
			cfg, err := h.session.AIConfig(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: AI setup unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.AIConfig = cfg
			mu.Unlock()
		})
	}
	// The same gate as GET /assistant/status: the person's own session.
	if h.session.Assistant != nil && sessionCaller(ctx) {
		run(func() {
			st, err := h.session.Assistant(ctx, tenantID.String())
			if err != nil {
				h.logger.Warn("bootstrap: assistant status unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.Assistant = &st
			mu.Unlock()
		})
	}
	// The same gate as GET /assets/{id}/sla-policy: assets:read.
	if h.session.SLA != nil && middleware.HasPermission(ctx, permission.AssetsRead.String()) {
		run(func() {
			out, err := h.session.SLA(ctx, tenantID)
			if err != nil {
				h.logger.Warn("bootstrap: SLA windows unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.SLA = out
			mu.Unlock()
		})
	}
	if h.session.Announcements != nil {
		run(func() {
			list, err := h.session.Announcements(ctx)
			if err != nil {
				h.logger.Warn("bootstrap: announcements unavailable", "error", err)
				return
			}
			mu.Lock()
			resp.Announcements = &list
			mu.Unlock()
		})
	}
	if h.session.Pins != nil {
		run(func() {
			pins, err := h.session.Pins(r)
			if err != nil {
				h.logger.Warn("bootstrap: pins unavailable", "error", logger.SanitizeError(err))
				return
			}
			mu.Lock()
			resp.Pins = pins
			mu.Unlock()
		})
	}
	wg.Wait()
	if hasBadg {
		resp.Badges = &badges
	}
}

// =============================================================================
// Tenant Modules Endpoint
// =============================================================================

// GetTenantModules returns the modules available to the current tenant.
//
// @Summary      Get tenant modules
// @Description  Returns the modules available to the current tenant based on their subscription.
// @Tags         Modules
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  TenantModulesResponse
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /me/modules [get]
func (h *BootstrapHandler) GetTenantModules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Get user and tenant from context
	userID := middleware.GetUserID(ctx)
	tenantID := middleware.MustGetTenantID(ctx)
	isAdmin := middleware.IsAdmin(ctx)

	if tenantID == "" {
		apierror.Unauthorized("Tenant context not found").WriteJSON(w)
		return
	}

	// Get user's permissions for filtering
	var userPermissions []string
	if !isAdmin && h.permCacheSvc != nil && userID != "" {
		perms, err := h.permCacheSvc.GetPermissionsWithFallback(ctx, tenantID, userID)
		if err != nil {
			h.logger.Warn("failed to get permissions from cache",
				"user_id", userID,
				"tenant_id", tenantID,
				"error", err,
			)
		} else {
			userPermissions = perms
		}
	}

	// The ETag stands for this caller's payload: tenant module version,
	// the user's permission version and admin flag, for this tenant and
	// this user. It is a MAC under a server secret so it reveals none of
	// them and cannot be matched by another user, even one in the same
	// tenant with the same counters (a shared browser profile sends the
	// previous user's ETag).
	moduleToken := h.moduleSvc.ETagToken(ctx, tenantID)
	permVersion := 0
	if h.permVersionSvc != nil && userID != "" {
		permVersion = h.permVersionSvc.Get(ctx, tenantID, userID)
	}
	etag := h.modulesETag(tenantID, userID, isAdmin, moduleToken, permVersion)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Add("Vary", "Authorization, Cookie")
	if inm := r.Header.Get("If-None-Match"); inm != "" && subtle.ConstantTimeCompare([]byte(inm), []byte(etag)) == 1 {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	// Get enabled modules for tenant
	enabledModules, err := h.moduleSvc.GetTenantEnabledModules(ctx, tenantID)
	if err != nil {
		h.logger.Error("failed to get tenant modules",
			"tenant_id", tenantID,
			"error", err,
		)
		apierror.InternalError(err).WriteJSON(w)
		return
	}

	resp := h.buildModulesResponse(enabledModules, userPermissions, isAdmin)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		h.logger.Error("failed to encode modules response", "error", err)
	}
}

// =============================================================================
// Tenant Notification Event Types Endpoint
// =============================================================================

// NotificationEventTypeResponse is one entry of the notification event-type
// catalog. It mirrors integration.EventTypeInfo so a client can render the
// label, description and grouping without maintaining its own mapping.
type NotificationEventTypeResponse struct {
	Type           string `json:"type" example:"sla_breach"`
	Category       string `json:"category" example:"finding"`
	Label          string `json:"label" example:"SLA Breached"`
	Description    string `json:"description" example:"Finding missed its SLA remediation deadline"`
	RequiredModule string `json:"required_module,omitempty" example:"findings"`
	// DefaultEnabled reports whether a notification integration created with the
	// defaults receives this event type. enabled_event_types is an opt-in
	// whitelist, so this is the difference between "delivered" and "silently
	// dropped" for a channel the operator never customized.
	DefaultEnabled bool `json:"default_enabled"`
}

// NotificationEventCategoryResponse is a category with its display label, so
// clients group and title the catalog from the server's vocabulary.
type NotificationEventCategoryResponse struct {
	Category string `json:"category" example:"finding"`
	Label    string `json:"label" example:"Finding Events"`
}

// TenantEventTypesResponse is the notification event-type catalog available
// to the current tenant.
type TenantEventTypesResponse struct {
	EventTypes []NotificationEventTypeResponse     `json:"event_types"`
	Categories []NotificationEventCategoryResponse `json:"categories"`
	// DefaultEnabled is the subset of EventTypes that is on by default, as a
	// plain list so a client can seed a new channel's form without filtering.
	DefaultEnabled []string `json:"default_enabled"`
	TotalCount     int      `json:"total_count"`
}

// GetTenantEventTypes returns the notification event types available to the
// current tenant.
//
// integration.AllEventTypes() is the registry the outbox actually routes on,
// but it had no HTTP consumer, so every client that needed the catalog kept
// a hand-written copy that drifted from it. This is that missing consumer.
//
// Filtering is by the tenant's enabled modules, deliberately NOT by the
// caller's permissions: enabled_event_types is tenant-level configuration and
// nothing validates it on write, so hiding a type from one admin would let
// them erase it for everyone the next time they saved the channel.
//
// @Summary      Get tenant notification event types
// @Description  Returns the notification event types available to the current tenant, filtered by the tenant's enabled modules, with the subset enabled by default.
// @Tags         Modules
// @Produce      json
// @Param        If-None-Match  header  string  false  "ETag from previous response"
// @Security     BearerAuth
// @Success      200  {object}  TenantEventTypesResponse
// @Success      304  {string}  string  "Not Modified - catalog unchanged"
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Router       /me/event-types [get]
func (h *BootstrapHandler) GetTenantEventTypes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	tenantID := middleware.MustGetTenantID(ctx)
	if tenantID == "" {
		apierror.Unauthorized("Tenant context not found").WriteJSON(w)
		return
	}

	// The catalog is a pure function of (registry, tenant module set), so the
	// module version alone is a sound cache key — unlike /me/modules it does
	// not vary with the caller's permissions.
	etag := fmt.Sprintf(`"t%s-e%s"`, tenantID[:8], h.moduleSvc.ETagToken(ctx, tenantID))
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	enabledModules, err := h.moduleSvc.GetTenantEnabledModules(ctx, tenantID)
	if err != nil {
		h.logger.Error("failed to get tenant modules for event types",
			"tenant_id", tenantID,
			"error", err,
		)
		apierror.InternalError(err).WriteJSON(w)
		return
	}

	resp := buildEventTypesResponse(enabledModules.ModuleIDs)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		h.logger.Error("failed to encode event types response", "error", err)
	}
}

// buildEventTypesResponse projects the domain registry onto the wire shape for
// the given set of enabled module IDs.
func buildEventTypesResponse(enabledModuleIDs []string) *TenantEventTypesResponse {
	available := integrationdom.GetEventTypesByModules(enabledModuleIDs)

	defaultSet := make(map[integrationdom.EventType]bool)
	for _, et := range integrationdom.DefaultEnabledEventTypes() {
		defaultSet[et] = true
	}

	eventTypes := make([]NotificationEventTypeResponse, 0, len(available))
	defaults := make([]string, 0, len(defaultSet))
	presentCategories := make(map[integrationdom.EventCategory]bool, len(available))

	for _, info := range available {
		eventTypes = append(eventTypes, NotificationEventTypeResponse{
			Type:           string(info.Type),
			Category:       string(info.Category),
			Label:          info.Label,
			Description:    info.Description,
			RequiredModule: info.RequiredModule,
			DefaultEnabled: defaultSet[info.Type],
		})
		presentCategories[info.Category] = true
		if defaultSet[info.Type] {
			defaults = append(defaults, string(info.Type))
		}
	}

	// Only categories that actually have an available event type, so a client
	// does not render an empty "Scan Events" heading for a tenant without the
	// scans module.
	categories := make([]NotificationEventCategoryResponse, 0, len(presentCategories))
	for _, c := range integrationdom.AllEventCategories() {
		if presentCategories[c.Category] {
			categories = append(categories, NotificationEventCategoryResponse{
				Category: string(c.Category),
				Label:    c.Label,
			})
		}
	}

	return &TenantEventTypesResponse{
		EventTypes:     eventTypes,
		Categories:     categories,
		DefaultEnabled: defaults,
		TotalCount:     len(eventTypes),
	}
}
