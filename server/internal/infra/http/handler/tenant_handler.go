package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/app/onboarding"
	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	slaapp "github.com/openctemio/openctem/server/internal/app/sla"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	moduleTypes "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/scanident"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/emaildomain"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// recalculateCooldown is the minimum interval between recalculations per tenant.
const recalculateCooldown = 5 * time.Minute

// recalculateLastRun tracks the last recalculation time per tenant ID.
var recalculateLastRun sync.Map

// TenantHandler handles tenant-related HTTP requests.
// Note: "Team" is the UI-facing name for tenants.
type TenantHandler struct {
	// deletions schedules a deletion with a grace period
	// (docs/architecture/organization-deletion.md).
	deletions       *orgdeletion.Service
	service         *tenantapp.TenantService
	roleService     *accesscontrol.RoleService
	assetService    *assetapp.AssetService
	priorityPreview PriorityImpactPreviewer
	slaDeadlines    SLADeadlineSource
	scoringVersions ScoringVersionReader
	previewLimit    *tenantRateLimiter
	moduleService   *module.ModuleService
	// announceApprovals tells the approvers about a level change made
	// through the second person settings (optional).
	announceApprovals ApprovalChangeAnnouncer
	lifecycleWorker   *assetapp.AssetLifecycleWorker
	validator         *validator.Validator
	logger            *logger.Logger
	// selfServiceCreation allows POST /tenants when no sign-up policy is
	// wired (SIGNUP_MODE=open). Off by default: organizations are then created by the
	// platform administrator only.
	selfServiceCreation bool
	// signupPolicy, when wired, replaces selfServiceCreation: the console
	// sign-up setting, read on each request.
	signupPolicy signupdom.PolicySource
	// scanIdentity answers the platform layer of the scan identification
	// markers the settings page shows (optional).
	scanIdentity PlatformScanIdentitySource
	// leakedSecretDefault answers the platform default of leaked secret
	// value storage the credential settings page shows (optional).
	leakedSecretDefault LeakedSecretDefaultSource
	// selfServiceLimits: the instance's self-service default limits and the
	// per-person organization cap (none unless an operator set them).
	selfServiceLimits auth.SelfServiceLimits
	// signupDomains: a claimed domain may block new organizations for
	// accounts on it.
	signupDomains signupdom.DomainPolicySource
	// domains, domainAudit: Settings > Domains (domain_signup_policy_handler.go).
	domains     *domainverify.Service
	domainAudit *auditsvc.AuditService
	// domainCapture tells existing accounts on a domain that the
	// organization now manages it (first time sso_required or
	// block_new_workspaces turns on). Nil: not sent.
	domainCapture func(ctx context.Context, vd *verifieddomain.VerifiedDomain)
	// joinRequests: the organization's inbox of requests to join.
	joinRequests *onboarding.Service
	// licenseEvaluator re-evaluates the inventory after a license policy
	// change (nil: not evaluated until the next package write).
	licenseEvaluator LicensePolicyEvaluator
	// provisioning creates accounts on behalf of organization administrators.
	// Nil disables POST /tenants/{tenant}/users.
	provisioning *tenantapp.UserProvisioningService
	// invalidateSecurityPolicy drops the IP-allowlist gate's cached policy for
	// an organization after its security settings change.
	invalidateSecurityPolicy func(tenantID string)
}

// SetUserProvisioning wires administrator-created accounts.
func (h *TenantHandler) SetUserProvisioning(svc *tenantapp.UserProvisioningService) {
	h.provisioning = svc
}

// SetSecurityPolicyInvalidator wires the IP-allowlist gate's cache invalidation.
func (h *TenantHandler) SetSecurityPolicyInvalidator(fn func(tenantID string)) {
	h.invalidateSecurityPolicy = fn
}

// SetSelfServiceTenantCreation lets signed-in users create organizations
// (SIGNUP_MODE=open). Without it POST /tenants is refused.
func (h *TenantHandler) SetSelfServiceTenantCreation(enabled bool) {
	h.selfServiceCreation = enabled
}

// PlatformScanIdentitySource returns the platform layer of the scan
// identification markers (*scanidentity.Service).
type PlatformScanIdentitySource interface {
	PlatformLayer(ctx context.Context) (scanident.PlatformLayer, error)
}

// SetScanIdentity wires the platform layer the security settings show.
func (h *TenantHandler) SetScanIdentity(src PlatformScanIdentitySource) { h.scanIdentity = src }

// PlatformScanIdentificationResponse is the platform layer as an
// organization sees it: the values its jobs carry under its own.
type PlatformScanIdentificationResponse struct {
	UserAgent         string             `json:"user_agent"`
	UserAgents        []string           `json:"user_agents"`
	UserAgentEnforced bool               `json:"user_agent_enforced"`
	Headers           []scanident.Header `json:"headers"`
	Query             *scanident.Query   `json:"query,omitempty"`
	QueryEnforced     bool               `json:"query_enforced"`
	// IdentificationRequired: the platform requires identification on
	// every organization's scans; the organization cannot turn it off.
	IdentificationRequired bool `json:"identification_required"`
}

// platformScanIdentification reads the platform layer (nil: none wired, or
// it could not be read; the page then shows the organization's layer only).
func (h *TenantHandler) platformScanIdentification(ctx context.Context) *PlatformScanIdentificationResponse {
	if h.scanIdentity == nil {
		return nil
	}
	l, err := h.scanIdentity.PlatformLayer(ctx)
	if err != nil {
		h.logger.Warn("platform scan identification not read", "error", logger.SanitizeError(err))
		return nil
	}
	return &PlatformScanIdentificationResponse{UserAgent: l.UserAgent, UserAgents: nonNilStrings(l.UserAgents),
		UserAgentEnforced: l.UserAgentEnforced, Headers: nonNilHeaders(l.Headers), Query: l.Query, QueryEnforced: l.QueryEnforced,
		IdentificationRequired: l.IdentificationRequired}
}

func nonNilHeaders(hs []scanident.Header) []scanident.Header {
	if hs == nil {
		return []scanident.Header{}
	}
	return hs
}

// SetSelfServiceLimits wires the self-service default limits.
func (h *TenantHandler) SetSelfServiceLimits(l auth.SelfServiceLimits) { h.selfServiceLimits = l }

// SetSignupPolicy makes POST /tenants follow the console sign-up policy.
func (h *TenantHandler) SetSignupPolicy(p signupdom.PolicySource) {
	h.signupPolicy = p
}

// SetSignupDomainPolicy wires the per-domain sign-up policy of claimed
// domains.
func (h *TenantHandler) SetSignupDomainPolicy(src signupdom.DomainPolicySource) {
	h.signupDomains = src
}

// selfServiceAllowed reports whether a signed-in user may create an
// organization: the policy in force, and the user's domain does not block it.
func (h *TenantHandler) selfServiceAllowed(r *http.Request) bool {
	p := signupdom.Default()
	switch {
	case h.signupPolicy != nil:
		p = h.signupPolicy.Current(r.Context())
	case h.selfServiceCreation:
		p = signupdom.Policy{Mode: signupdom.ModeSelfService}
	}
	id := signupdom.Identity{Intent: signupdom.IntentOrganization}
	if u := middleware.GetLocalUser(r.Context()); u != nil {
		facts, err := signupdom.FactsForEmail(r.Context(), h.signupDomains, u.Email())
		if err != nil {
			h.logger.Warn("domain sign-up policy unreadable; organization creation refused", "error", err)
			return false
		}
		id = facts.Apply(id)
	}
	return signupdom.Admit(p, id).Admitted()
}

// NewTenantHandler creates a new tenant handler.
func NewTenantHandler(svc *tenantapp.TenantService, v *validator.Validator, log *logger.Logger) *TenantHandler {
	return &TenantHandler{
		service:      svc,
		validator:    v,
		logger:       log,
		previewLimit: newTenantRateLimiter(scoringPreviewPerMinute, scoringPreviewBurst),
	}
}

// SetRoleService sets the role service for fetching RBAC roles.
func (h *TenantHandler) SetRoleService(svc *accesscontrol.RoleService) {
	h.roleService = svc
}

// SetAssetService sets the asset service for risk scoring operations.
func (h *TenantHandler) SetAssetService(svc *assetapp.AssetService) {
	h.assetService = svc
}

// PriorityImpactPreviewer previews a change of the settings that feed finding
// priority over the tenant's open findings (read-only).
type PriorityImpactPreviewer interface {
	LastModelChange(ctx context.Context, tenantID shared.ID, r findingapp.ModelChangeReader) (*scoring.LastModelChange, error)
	PreviewOwnershipFloor(ctx context.Context, tenantID shared.ID, enabled bool, deadline findingapp.DeadlineFor) (*findingapp.PriorityImpact, error)
}

// SLADeadlineSource resolves a tenant's SLA deadlines from its policies.
type SLADeadlineSource interface {
	SLADeadlineFunc(ctx context.Context, tenantID string) (slaapp.DeadlineFunc, error)
}

// ScoringVersionReader reads a tenant's current scoring version and what the
// newest priority model changed.
type ScoringVersionReader interface {
	findingapp.ModelChangeReader
	CurrentVersion(ctx context.Context, tenantID shared.ID, kind scoring.Kind) (int64, error)
}

// SetScoringPreview wires the finding-priority preview, the SLA deadlines it
// counts and the version source of the risk scoring settings routes.
func (h *TenantHandler) SetScoringPreview(p PriorityImpactPreviewer, sla SLADeadlineSource, v ScoringVersionReader) {
	h.priorityPreview = p
	h.slaDeadlines = sla
	h.scoringVersions = v
}

// SetModuleService sets the module service for module management.
func (h *TenantHandler) SetModuleService(svc *module.ModuleService) {
	h.moduleService = svc
}

// SetAssetLifecycleWorker wires the lifecycle worker used by the
// POST /settings/asset-lifecycle/dry-run endpoint. Optional: when
// nil the dry-run endpoint returns 503.
func (h *TenantHandler) SetAssetLifecycleWorker(w *assetapp.AssetLifecycleWorker) {
	h.lifecycleWorker = w
}

// =============================================================================
// Response Types
// =============================================================================

// TenantResponse represents a tenant in API responses.
type TenantResponse struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	LogoURL     string `json:"logo_url,omitempty"`
	// Region is the organization's data region, fixed at creation; empty
	// for organizations from before regions were named.
	Region    string    `json:"region,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TenantWithRoleResponse represents a tenant with the user's role.
type TenantWithRoleResponse struct {
	TenantResponse
	Role     rolekey.Key `json:"role" swaggertype:"string"`
	JoinedAt time.Time   `json:"joined_at"`
	// The caller's own membership. Kind is "internal" or
	// "external"; AccessExpiresAt is when an external membership ends.
	// BlockedReason, when set, says why the organization cannot be opened:
	// suspended, expired, home_access_ended, home_domain_lapsed,
	// trust_revoked or personal_accounts_blocked.
	Kind            string     `json:"kind"`
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	BlockedReason   string     `json:"blocked_reason,omitempty"`
}

// MemberResponse represents a tenant member in API responses.
type MemberResponse struct {
	ID        string      `json:"id"`
	UserID    string      `json:"user_id"`
	Role      rolekey.Key `json:"role" swaggertype:"string"`
	InvitedBy string      `json:"invited_by,omitempty"`
	JoinedAt  time.Time   `json:"joined_at"`
}

// MemberWithUserResponse represents a member with user details.
type MemberWithUserResponse struct {
	ID        string      `json:"id"`
	UserID    string      `json:"user_id"`
	Role      rolekey.Key `json:"role" swaggertype:"string"`
	InvitedBy string      `json:"invited_by,omitempty"`
	JoinedAt  time.Time   `json:"joined_at"`
	// Email and LastLoginAt are included only for owners and admins of the
	// tenant; other members get ids, names and avatars (enough for pickers).
	Email       string     `json:"email,omitempty"`
	Name        string     `json:"name"`
	AvatarURL   string     `json:"avatar_url,omitempty"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// MFAStatus ("enabled" | "disabled" | "idp") is included only for owners
	// and admins of the tenant.
	MFAStatus string `json:"mfa_status,omitempty"`
	// PendingSetup is true for an account an administrator created whose
	// owner has not set a password or signed in yet.
	PendingSetup bool `json:"pending_setup"`
	// RBAC roles (included when ?include=roles)
	RBACRoles []MemberRBACRoleResponse `json:"rbac_roles,omitempty"`
	// External members. Kind is "internal" or "external".
	// HomeOrganization names the organization that manages an external
	// member's address (empty when none does). AccessExpiresAt and
	// SuspendedReason ("expired") are included only for owners and admins.
	Kind             string     `json:"kind"`
	HomeOrganization string     `json:"home_organization,omitempty"`
	AccessExpiresAt  *time.Time `json:"access_expires_at,omitempty"`
	SuspendedReason  string     `json:"suspended_reason,omitempty"`
	// DomainLapsed: the member's email domain lost its verified SSO proof in
	// this organization (owners and admins only).
	DomainLapsed bool `json:"domain_lapsed,omitempty"`
	// Personal: an external member with a consumer address (gmail.com, ...)
	// that no organization manages (owners and admins only).
	Personal bool `json:"personal,omitempty"`
	// ServiceAccount: the member is an organization-owned service account,
	// not a person (a picker marks it; the member directory leaves it out
	// with account=person).
	ServiceAccount bool `json:"service_account,omitempty"`
}

// MemberRBACRoleResponse represents a simplified RBAC role in member response.
type MemberRBACRoleResponse struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Slug     string `json:"slug"`
	IsSystem bool   `json:"is_system"`
}

// MemberStatsResponse represents member statistics.
type MemberStatsResponse struct {
	TotalMembers   int            `json:"total_members"`
	ActiveMembers  int            `json:"active_members"`
	PendingInvites int            `json:"pending_invites"`
	RoleCounts     map[string]int `json:"role_counts"`
}

// InvitationResponse represents an invitation in API responses.
type InvitationResponse struct {
	ID          string      `json:"id"`
	Email       string      `json:"email"`
	Role        rolekey.Key `json:"role" swaggertype:"string"` // Deprecated: always "member", use RoleIDs instead
	RoleIDs     []string    `json:"role_ids"`                  // RBAC role IDs assigned to invitation
	Token       string      `json:"token,omitempty"`
	InvitedBy   string      `json:"invited_by"`
	InviterName string      `json:"inviter_name,omitempty"`
	ExpiresAt   time.Time   `json:"expires_at"`
	CreatedAt   time.Time   `json:"created_at"`
	Pending     bool        `json:"pending"`
	// AccessExpiresAt is when an external invitee's access will end.
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	// LookalikeOf lists members whose address reaches the same mailbox once
	// dots and +tags are ignored: a warning, never a merge (create only).
	LookalikeOf []string `json:"lookalike_of,omitempty"`
	// MemberKind is internal or external, as classified at creation;
	// Privileged: the roles are above member for an outside invitee, so the
	// member will need two-factor.
	MemberKind string `json:"member_kind"`
	Privileged bool   `json:"privileged"`
	// LastSentAt and ResendCount: resends are limited.
	LastSentAt  time.Time `json:"last_sent_at"`
	ResendCount int       `json:"resend_count"`
	// GroupIDs: the teams the invitee joins at acceptance.
	GroupIDs []string `json:"group_ids"`
}

// =============================================================================
// Request Types
// =============================================================================

// CreateTenantRequest represents the request to create a tenant.
type CreateTenantRequest struct {
	Name        string `json:"name" validate:"required,min=2,max=100"`
	Slug        string `json:"slug" validate:"required,min=3,max=100,slug"`
	Description string `json:"description" validate:"max=500"`
	// ModulePresetID optionally binds a module preset at creation time.
	// Empty = no preset applied (every active catalog module is on by
	// default, i.e. ctem_full-equivalent — kept for backward compat).
	// Valid values match pkg/domain/module/presets.go (e.g.
	// "vm_essentials", "asset_inventory", "bug_bounty").
	ModulePresetID string `json:"module_preset_id,omitempty" validate:"omitempty,max=64"`
}

// UpdateTenantRequest represents the request to update a tenant.
type UpdateTenantRequest struct {
	Name        *string `json:"name" validate:"omitempty,min=2,max=100"`
	Slug        *string `json:"slug" validate:"omitempty,min=3,max=100,slug"`
	Description *string `json:"description" validate:"omitempty,max=500"`
	LogoURL     *string `json:"logo_url" validate:"omitempty,url,max=500"`
}

// UpdateMemberRoleRequest represents the request to update a member's role.
type UpdateMemberRoleRequest struct {
	Role rolekey.Key `json:"role" validate:"required,oneof=admin member remediation_lead remediator viewer fix_lead fixer" swaggertype:"string"`
}

// CreateInvitationRequest represents the request to create an invitation.
// Note: In simplified model, all invited users are "member". Permissions come from RBAC roles.
type CreateInvitationRequest struct {
	Email   string   `json:"email" validate:"required,email,max=254"`
	RoleIDs []string `json:"role_ids" validate:"required,min=1,max=10"` // RBAC roles to assign (required, max 10)
	// AccessExpiresAt ends the access of an invitee outside the organization.
	// Required for someone no organization manages; defaults to
	// 90 days when omitted; at most 365 days. Ignored for an internal invitee.
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	// AccessReason says why the external invitee gets access (shown to admins).
	AccessReason string `json:"access_reason,omitempty" validate:"max=500"`
	// GroupIDs adds the invitee to these teams (data access) when they accept:
	// at most 20, each one the inviter may add a member to, checked again at
	// acceptance.
	GroupIDs []string `json:"group_ids,omitempty" validate:"max=20"`
}

// UpdateMemberAccessRequest sets when an external member's access ends.
type UpdateMemberAccessRequest struct {
	// ExpiresAt: at most 365 days from now; may be omitted only for someone
	// another organization manages.
	ExpiresAt *time.Time `json:"expires_at"`
	Reason    string     `json:"reason" validate:"max=500"`
}

// MemberAccessResponse is an external member's access after a change.
type MemberAccessResponse struct {
	ID              string     `json:"id"`
	Kind            string     `json:"kind"`
	Status          string     `json:"status"`
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	AccessReason    string     `json:"access_reason,omitempty"`
}

// =============================================================================
// Response Converters
// =============================================================================

func toTenantResponse(t *tenant.Tenant) TenantResponse {
	// Any member can read this response, so it carries the profile only:
	// the security policy (IP allowlist, allowed domains), AI and risk
	// configuration are read through GET /settings by those allowed to.
	return TenantResponse{
		ID:          t.ID().String(),
		Name:        t.Name(),
		Slug:        t.Slug(),
		Description: t.Description(),
		LogoURL:     t.LogoURL(),
		Region:      t.Region(),
		CreatedAt:   t.CreatedAt(),
		UpdatedAt:   t.UpdatedAt(),
	}
}

func toTenantWithRoleResponse(twr *tenant.TenantWithRole) TenantWithRoleResponse {
	return TenantWithRoleResponse{
		TenantResponse:  toTenantResponse(twr.Tenant),
		Role:            rolekey.Key(twr.Role),
		JoinedAt:        twr.JoinedAt,
		Kind:            string(memberKindOrInternal(twr.Kind)),
		AccessExpiresAt: twr.ExpiresAt,
		BlockedReason:   twr.BlockedReason(),
	}
}

func toMemberResponse(m *tenant.Membership) MemberResponse {
	var invitedBy string
	if m.InvitedBy() != nil {
		invitedBy = m.InvitedBy().String()
	}
	return MemberResponse{
		ID:        m.ID().String(),
		UserID:    m.UserID().String(),
		Role:      rolekey.Key(m.Role()),
		InvitedBy: invitedBy,
		JoinedAt:  m.JoinedAt(),
	}
}

// InvitationListItem is a pending invitation in the list. It has no token:
// tokens are stored hashed, so the list could only return the hash, which is
// not a usable link. The raw token is returned once, by the create call.
type InvitationListItem struct {
	ID        string      `json:"id"`
	Email     string      `json:"email"`
	Role      rolekey.Key `json:"role" swaggertype:"string"`
	RoleIDs   []string    `json:"role_ids"`
	InvitedBy string      `json:"invited_by"`
	ExpiresAt time.Time   `json:"expires_at"`
	CreatedAt time.Time   `json:"created_at"`
	Pending   bool        `json:"pending"`
	// MemberKind, Privileged, AccessExpiresAt, LastSentAt, ResendCount: see
	// InvitationResponse.
	MemberKind      string     `json:"member_kind"`
	Privileged      bool       `json:"privileged"`
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	LastSentAt      time.Time  `json:"last_sent_at"`
	ResendCount     int        `json:"resend_count"`
}

// InvitationListResponse is the body of GET /tenants/{tenant}/invitations.
type InvitationListResponse struct {
	Data  []InvitationListItem `json:"data"`
	Total int                  `json:"total"`
}

func toInvitationListItem(inv *tenant.Invitation) InvitationListItem {
	r := toInvitationResponse(inv, false)
	return InvitationListItem{
		ID: r.ID, Email: r.Email, Role: r.Role, RoleIDs: r.RoleIDs, InvitedBy: r.InvitedBy,
		ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt, Pending: r.Pending,
		MemberKind: r.MemberKind, Privileged: r.Privileged, AccessExpiresAt: r.AccessExpiresAt,
		LastSentAt: r.LastSentAt, ResendCount: r.ResendCount,
	}
}

func toInvitationResponse(inv *tenant.Invitation, includeToken bool) InvitationResponse {
	roleIDs := inv.RoleIDs()
	if roleIDs == nil {
		roleIDs = []string{}
	}
	resp := InvitationResponse{
		ID:        inv.ID().String(),
		Email:     inv.Email(),
		Role:      rolekey.Key(inv.Role()),
		RoleIDs:   roleIDs,
		InvitedBy: inv.InvitedBy().String(),
		ExpiresAt: inv.ExpiresAt(),
		CreatedAt: inv.CreatedAt(),
		Pending:   inv.IsPending(),

		AccessExpiresAt: inv.Access().ExpiresAt,
		MemberKind:      string(inv.InviteeInfo().Kind),
		Privileged:      inv.InviteeInfo().Privileged,
		LastSentAt:      inv.LastSentAt(),
		ResendCount:     inv.ResendCount(),
		GroupIDs:        nonNilIDs(inv.GroupIDs()),
	}
	if includeToken {
		resp.Token = inv.Token()
	}
	return resp
}

// =============================================================================
// Helpers
// =============================================================================

// nonNilIDs answers an empty list instead of null.
func nonNilIDs(ids []string) []string {
	if ids == nil {
		return []string{}
	}
	return ids
}

// buildAuditContext builds an app.AuditContext from the HTTP request.
func (h *TenantHandler) buildAuditContext(r *http.Request) auditsvc.AuditContext {
	actx := auditsvc.AuditContext{
		ActorIP:   getClientIP(r),
		UserAgent: r.UserAgent(),
		RequestID: middleware.GetRequestID(r.Context()),
	}

	// Set actor info if available
	if localUser := middleware.GetLocalUser(r.Context()); localUser != nil {
		actx.ActorID = localUser.ID().String()
		actx.ActorEmail = localUser.Email()
	}

	// The organization in the address, or the session's on routes without one.
	actx.TenantID = middleware.GetTenantID(r.Context())
	if tenantID := middleware.GetTeamID(r.Context()); !tenantID.IsZero() {
		actx.TenantID = tenantID.String()
	}

	return actx
}

// =============================================================================
// Error Handlers
// =============================================================================

func (h *TenantHandler) handleValidationError(w http.ResponseWriter, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		apiErrors := make([]apierror.ValidationError, len(validationErrors))
		for i, ve := range validationErrors {
			apiErrors[i] = apierror.ValidationError{
				Field:   ve.Field,
				Message: ve.Message,
			}
		}
		apierror.ValidationFailed("Validation failed", apiErrors).WriteJSON(w)
		return
	}
	apierror.BadRequest("Validation error").WriteJSON(w)
}

// codeInvitationsTooManyOpen refuses an invitation of an organization at its
// limit of open invitations; the invite dialog words it with the counts.
const codeInvitationsTooManyOpen apierror.Code = "INVITATIONS_TOO_MANY_OPEN"

// writeOpenInvitationsError answers an invitation refused because too many
// already wait for an answer: 409 with how many are open and the limit.
func writeOpenInvitationsError(w http.ResponseWriter, err error) bool {
	var full *tenant.OpenInvitationsError
	if !errors.As(err, &full) {
		return false
	}
	apierror.New(http.StatusConflict, codeInvitationsTooManyOpen,
		full.Count()+". Close some on the Members page, or wait until they expire.").
		WithDetails(map[string]int{"open": full.Open, "limit": full.Limit}).WriteJSON(w) //nolint:goconst // a detail key, not a query parameter
	return true
}

func (h *TenantHandler) handleServiceError(w http.ResponseWriter, err error) {
	if WriteLimitError(w, err) || writeOpenInvitationsError(w, err) {
		return
	}
	if writeStepUpError(w, err) {
		return
	}
	// Module toggle rejections carry a structured ToggleError so the
	// UI can render a dependency-aware confirmation dialog without
	// regex-ing the error message. Detect it BEFORE the generic
	// shared.ErrValidation branch collapses it into a string.
	var toggleErr *module.ToggleError
	if errors.As(err, &toggleErr) {
		writeToggleErrorJSON(w, toggleErr)
		return
	}
	var conflict *tenant.SettingsConflictError
	if errors.As(err, &conflict) {
		writeSettingsConflict(w, conflict)
		return
	}
	if errors.Is(err, tenant.ErrSettingsSectionCorrupt) {
		// The service already logged the tenant and section; the error text can
		// carry stored values, so it is not logged here.
		h.logger.Error("settings section unreadable")
		apierror.InternalServerError("These settings could not be read. Contact your platform administrator.").WriteJSON(w)
		return
	}
	if errors.Is(err, stepup.ErrBelowFloor) {
		apierror.New(http.StatusUnprocessableEntity, apierror.Code("STEP_UP_POLICY_BELOW_FLOOR"),
			"Critical actions ask every time or once per 10 minutes. They cannot be turned off or given a longer window.").WriteJSON(w)
		return
	}
	if errors.Is(err, tenantapp.ErrSetUpYourTwoFactorFirst) {
		apierror.New(http.StatusConflict, apierror.CodeTwoFactorSetUpYoursFirst, "").WriteJSON(w)
		return
	}
	if errors.Is(err, tenantapp.ErrMFABelowPlatformFloor) {
		apierror.New(http.StatusUnprocessableEntity, apierror.Code("MFA_BELOW_PLATFORM_FLOOR"),
			"The platform requires two-factor authentication at least for administrators. An organization can require more, not less.").WriteJSON(w)
		return
	}
	if writeAuthTableError(w, err) {
		return
	}
	if errors.Is(err, tenantapp.ErrStoredFilesNotErased) {
		// The service logged the cause (it can name storage endpoints).
		apierror.ServiceUnavailable("The organization was not deleted: its stored files could not be deleted. " +
			"Try again later. If the organization stores attachments in its own bucket, check that bucket's access keys in the storage settings.").WriteJSON(w)
		return
	}
	switch {
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Tenant").WriteJSON(w)
	case errors.Is(err, shared.ErrAlreadyExists):
		apierror.Conflict("Tenant already exists").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		msg := err.Error()
		if idx := strings.Index(msg, ": "); idx != -1 {
			msg = msg[idx+2:]
		}
		apierror.Forbidden(msg).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		// Extract just the message without the wrapped error prefix
		msg := err.Error()
		if idx := strings.Index(msg, ": "); idx != -1 {
			msg = msg[idx+2:]
		}
		apierror.BadRequest(msg).WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}

// writeToggleErrorJSON serialises a module.ToggleError as the 400
// body. The shape matches pkg/apierror's apierror.Error contract —
// UI's parseErrorResponse reads `code`, `message`, `details` — so
// blocker/required info is nested under `details` where the UI can
// consume it via err.details.blockers.
func writeToggleErrorJSON(w http.ResponseWriter, e *module.ToggleError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    "module_dependency_violation",
		"message": e.Error(),
		"details": map[string]any{
			"module_id":   e.ModuleID,
			"module_name": e.ModuleName,
			"action":      e.Action,
			"blockers":    e.Blockers,
			"required":    e.Required,
		},
	})
}

// =============================================================================
// Tenant Handlers
// =============================================================================

// Create handles POST /api/v1/tenants
func (h *TenantHandler) Create(w http.ResponseWriter, r *http.Request) {
	if !h.selfServiceAllowed(r) {
		apierror.Forbidden("Organizations are created by the application administrator").WriteJSON(w)
		return
	}
	userID := middleware.GetLocalUserID(r.Context())
	if userID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}

	var req CreateTenantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	// An unknown preset used to be accepted and silently ignored (the
	// organization got every module). Refuse it before anything is created.
	if req.ModulePresetID != "" && moduleTypes.FindPreset(req.ModulePresetID) == nil {
		apierror.BadRequest("Unknown module preset: " + req.ModulePresetID).WriteJSON(w)
		return
	}

	input := tenantapp.CreateTenantInput{
		Name:        req.Name,
		Slug:        req.Slug,
		Description: req.Description,
	}
	// The instance's self-service default limits and per-person cap; none
	// unless an operator set them.
	if h.selfServiceLimits != nil {
		if err := h.selfServiceLimits.CheckOrgsPerUser(r.Context(), userID); err != nil {
			if !WriteLimitError(w, err) {
				h.handleServiceError(w, err)
			}
			return
		}
		d, _, err := h.selfServiceLimits.SelfServiceDefaults(r.Context())
		if err != nil {
			h.logger.Error("read self-service default limits", "error", err)
			apierror.ServiceUnavailable("Organization limits could not be read; try again").WriteJSON(w)
			return
		}
		input.InitialLimits = d
		// Enforced again inside the creation transaction, under a lock per
		// person, so parallel requests cannot each pass the check above.
		if capOwned := d.Get(limits.OrgsPerUser); capOwned != limits.Unlimited {
			input.MaxOwnedOrganizations = &capOwned
		}
	}

	actx := h.buildAuditContext(r)
	t, err := h.service.CreateTenant(r.Context(), input, userID, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	// Apply the chosen module preset if one was picked during creation.
	// Failures are logged but do NOT abort the tenant creation — the
	// admin can always apply the preset later from Settings → Modules.
	// This keeps the onboarding flow resilient when a preset validation
	// hiccups on an unusual deployment.
	if req.ModulePresetID != "" && h.moduleService != nil {
		presetActx := actx
		presetActx.TenantID = t.ID().String()
		if _, presetErr := h.moduleService.ApplyPreset(r.Context(), t.ID().String(), req.ModulePresetID, presetActx); presetErr != nil {
			h.logger.Warn("failed to apply module preset during tenant creation",
				"tenant_id", t.ID().String(), "preset_id", req.ModulePresetID, "error", presetErr)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(toTenantResponse(t))
}

// List handles GET /api/v1/tenants (lists user's tenants)
func (h *TenantHandler) List(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetLocalUserID(r.Context())
	if userID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}

	tenants, err := h.service.ListUserTenants(r.Context(), userID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	response := make([]TenantWithRoleResponse, len(tenants))
	for i, t := range tenants {
		response[i] = toTenantWithRoleResponse(t)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data":  response,
		"total": len(response),
	})
}

// Get handles GET /api/v1/tenants/{tenant}
func (h *TenantHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantParam := r.PathValue("tenant")
	if tenantParam == "" {
		apierror.BadRequest("Tenant ID or slug is required").WriteJSON(w)
		return
	}

	var t *tenant.Tenant
	var err error

	// Try to parse as UUID first
	if tenantID, parseErr := shared.IDFromString(tenantParam); parseErr == nil {
		t, err = h.service.GetTenant(r.Context(), tenantID.String())
	} else {
		t, err = h.service.GetTenantBySlug(r.Context(), tenantParam)
	}

	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toTenantResponse(t))
}

// Update handles PATCH /api/v1/tenants/{tenant}
func (h *TenantHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req UpdateTenantRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := tenantapp.UpdateTenantInput{
		Name:        req.Name,
		Slug:        req.Slug,
		Description: req.Description,
		LogoURL:     req.LogoURL,
		// Renaming the slug is owner-only; the service compares it with the
		// stored slug, so admins saving name/description are unaffected.
		CallerIsOwner: middleware.GetTeamRole(r.Context()) == tenant.RoleOwner,
	}

	t, err := h.service.UpdateTenant(r.Context(), tenantID.String(), input, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toTenantResponse(t))
}

// Delete handles DELETE /api/v1/tenants/{tenant}: an owner's request to
// delete the organization. It is scheduled, not carried out: from the next
// request on the organization is refused to every credential, and it is
// deleted when the grace period ends unless an owner cancels
// (docs/architecture/organization-deletion.md).
//
// @Summary      Schedule the organization's deletion (owner)
// @Description  The organization is closed at once and deleted after the grace period (14 days); an owner can cancel until then. Owner, team:delete, recent sign-in.
// @Tags         Tenants
// @Produce      json
// @Param        tenant  path  string  true  "Organization id or slug"
// @Success      202  {object}  OrganizationDeletionResponse
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "Not active"
// @Security     BearerAuth
// @Router       /tenants/{tenant} [delete]
func (h *TenantHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	userID := middleware.GetLocalUserID(r.Context())
	if userID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	if h.deletions == nil {
		apierror.ServiceUnavailable("Organization deletion is not available").WriteJSON(w)
		return
	}
	due, err := h.deletions.Schedule(r.Context(), h.buildAuditContext(r), tenantID, userID)
	if err != nil {
		writeDeletionError(w, err, h.logger)
		return
	}
	writeJSON(w, http.StatusAccepted, OrganizationDeletionResponse{Status: "pending_deletion", DeletionDueAt: &due})
}

// =============================================================================
// Member Handlers
// =============================================================================

// ListMembers handles GET /api/v1/tenants/{tenant}/members
// Query parameters:
//   - include: comma-separated list (user, roles)
//   - search: search term for name or email (requires include=user); name
//     only for callers who are not an owner or admin
//
// Member emails and last sign-in are owner/admin only (owner decision
// 2026-10-02): other members get ids, names, avatars and roles, which is what
// the assignee and owner pickers need.
//   - status: active | suspended (membership status); empty = any
//   - role: owner | admin | member | viewer (effective system role); empty = any
//   - user_ids: comma-separated user ids (at most 100); only those of them that
//     are members of this organization are returned. Used by the people chip.
//   - account: person | service (who the member is); empty = both. The
//     member directory asks for people: service accounts have their own page.
//   - two_factor: to_do lists only the people who have to set up two-factor
//     under the rule named by rule (everyone, the default, or admins); with
//     sso_require_mfa_evidence it is judged as if the organization's identity
//     provider had to prove it. Owners and administrators only: anybody else
//     gets 403, never an unfiltered list.
//   - page: 1-based page (default 1)
//   - per_page: page size (default 100, max 500)
//   - status: active | suspended | offboarded | all. Default: active and
//     suspended (offboarded tombstones are left out, so pickers never offer
//     a person who left; pickers pass status=active to leave out disabled
//     members too).
func (h *TenantHandler) ListMembers(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	// Parse include parameter (supports: user, roles, or both: user,roles)
	includeParam := r.URL.Query().Get("include")
	includes := make(map[string]bool)
	if includeParam != "" {
		for _, inc := range strings.Split(includeParam, ",") {
			includes[strings.TrimSpace(inc)] = true
		}
	}

	includeUser := includes["user"]
	includeRoles := includes["roles"]

	// Owners and admins see the member directory (emails, last sign-in,
	// second-factor status); everyone else sees names only.
	callerRole := middleware.GetTeamRole(r.Context())
	showDirectory := callerRole == tenant.RoleOwner || callerRole == tenant.RoleAdmin

	// The list is always paged (page, per_page): the default page protects
	// the API from returning every member of a 50k-member organization in
	// one response. per_page goes up to tenant.MaxMemberSearchLimit.
	const defaultMemberPage = 100
	search := r.URL.Query().Get("search")
	statusFilter := r.URL.Query().Get("status")
	switch statusFilter {
	case "", tenant.MemberFilterAll, string(tenant.MemberStatusActive),
		string(tenant.MemberStatusSuspended), string(tenant.MemberStatusOffboarded):
	default:
		apierror.BadRequest("status must be active, suspended, offboarded or all").WriteJSON(w)
		return
	}
	paging, ok := listPageMax(w, r, defaultMemberPage, tenant.MaxMemberSearchLimit)
	if !ok {
		return
	}
	limit, offset := paging.Limit(), paging.Offset()

	userIDs, ok := parseMemberUserIDs(w, r.URL.Query().Get("user_ids"))
	if !ok {
		return
	}
	account := r.URL.Query().Get("account")
	switch account {
	case "", tenant.MemberAccountPerson, tenant.MemberAccountService:
	default:
		apierror.BadRequest("account must be person or service").WriteJSON(w)
		return
	}

	twoFactor, rule := r.URL.Query().Get("two_factor"), r.URL.Query().Get("rule")
	if twoFactor != "" && !showDirectory {
		apierror.Forbidden("Only owners and administrators can see who has two-factor set up").WriteJSON(w)
		return
	}
	switch {
	case twoFactor != "" && twoFactor != tenant.MemberTwoFactorToDo:
		apierror.BadRequest("two_factor must be to_do").WriteJSON(w)
		return
	case rule != "" && rule != tenant.TwoFactorRuleEveryone && rule != tenant.TwoFactorRuleAdmins:
		apierror.BadRequest("rule must be everyone or admins").WriteJSON(w)
		return
	}
	providerProof := parseQueryBool(r.URL.Query().Get("sso_require_mfa_evidence"))

	if includeUser {
		// Always paginate when include=user. The legacy unpaginated
		// path was a memory hazard for large tenants.
		filters := tenant.MemberSearchFilters{
			Search:         search,
			SearchNameOnly: !showDirectory,
			Limit:          limit,
			Offset:         offset,
			Status:         statusFilter,
			Role:           rolekey.Stored(r.URL.Query().Get("role")),
			Kind:           memberKindFilter(r.URL.Query().Get("kind")),
			Account:        account,
			UserIDs:        userIDs,
			TwoFactor:      twoFactor, TwoFactorRule: rule, TwoFactorProviderProof: providerProof,
		}
		result, err := h.service.SearchMembersWithUserInfo(r.Context(), tenantID.String(), filters)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		members := result.Members
		total := result.Total

		response := make([]MemberWithUserResponse, len(members))
		for i, m := range members {
			var invitedBy string
			if m.InvitedBy != nil {
				invitedBy = m.InvitedBy.String()
			}
			response[i] = MemberWithUserResponse{
				ID:           m.ID.String(),
				UserID:       m.UserID.String(),
				Role:         rolekey.Key(m.Role),
				InvitedBy:    invitedBy,
				JoinedAt:     m.JoinedAt,
				Name:         m.Name,
				AvatarURL:    m.AvatarURL,
				Status:       m.Status,
				PendingSetup: m.PendingSetup,
				Kind:         string(memberKindOrInternal(m.Kind)),
				// Who it is, not a contact detail: every caller may see it.
				ServiceAccount: m.ServiceAccount,
			}
			if m.Kind == tenant.MemberKindExternal {
				response[i].HomeOrganization = m.HomeTenantName
			}
			if showDirectory {
				response[i].Email = m.Email
				response[i].LastLoginAt = m.LastLoginAt
				response[i].MFAStatus = m.MFAStatus
				response[i].AccessExpiresAt = m.ExpiresAt
				response[i].SuspendedReason = m.SuspendedReason
				response[i].DomainLapsed = m.DomainLapsed
				response[i].Personal = m.Kind == tenant.MemberKindExternal && m.HomeTenantName == "" && emaildomain.IsConsumer(m.HomeDomain)
			}
		}

		// Fetch RBAC roles for all members if requested
		if includeRoles && h.roleService != nil {
			h.enrichMembersWithRoles(r.Context(), tenantID.String(), response)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(pagination.NewResult(response, int64(total), paging))
		return
	}

	// Basic member list. Paginated like the include=user path: it used to
	// return every member of the organization in one response.
	result, err := h.service.SearchMembersWithUserInfo(r.Context(), tenantID.String(),
		tenant.MemberSearchFilters{Search: search, SearchNameOnly: !showDirectory, Limit: limit, Offset: offset, Status: statusFilter, Account: account, UserIDs: userIDs,
			TwoFactor: twoFactor, TwoFactorRule: rule, TwoFactorProviderProof: providerProof})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	response := make([]MemberResponse, len(result.Members))
	for i, m := range result.Members {
		var invitedBy string
		if m.InvitedBy != nil {
			invitedBy = m.InvitedBy.String()
		}
		response[i] = MemberResponse{
			ID:        m.ID.String(),
			UserID:    m.UserID.String(),
			Role:      rolekey.Key(m.Role),
			InvitedBy: invitedBy,
			JoinedAt:  m.JoinedAt,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(pagination.NewResult(response, int64(result.Total), paging))
}

// enrichMembersWithRoles fetches RBAC roles for all members in ONE
// batch query, then attaches the role list to each MemberWithUserResponse.
//
// The previous implementation looped over members and called
// GetUserRoles per user — N+1: a tenant with 100 members made 101 DB
// queries (1 to fetch members + 100 for roles). Now it makes 2:
// one to load all members, one to load all their roles.
func (h *TenantHandler) enrichMembersWithRoles(ctx context.Context, tenantID string, members []MemberWithUserResponse) {
	if h.roleService == nil || len(members) == 0 {
		return
	}

	userIDs := make([]string, 0, len(members))
	for i := range members {
		userIDs = append(userIDs, members[i].UserID)
	}

	rolesByUser, err := h.roleService.GetUsersRoles(ctx, tenantID, userIDs)
	if err != nil {
		h.logger.Warn("failed to batch-fetch roles for members",
			"tenant_id", tenantID, "count", len(userIDs), "error", err)
		return
	}

	for i := range members {
		userRoles := rolesByUser[members[i].UserID]
		rbacRoles := make([]MemberRBACRoleResponse, 0, len(userRoles))
		for _, r := range userRoles {
			rbacRoles = append(rbacRoles, MemberRBACRoleResponse{
				ID:       r.ID().String(),
				Name:     r.Name(),
				Slug:     r.ShownSlug(),
				IsSystem: r.IsSystem(),
			})
		}
		members[i].RBACRoles = rbacRoles
	}
}

// GetMemberStats handles GET /api/v1/tenants/{tenant}/members/stats
func (h *TenantHandler) GetMemberStats(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	stats, err := h.service.GetMemberStats(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	response := MemberStatsResponse{
		TotalMembers:   stats.TotalMembers,
		ActiveMembers:  stats.ActiveMembers,
		PendingInvites: stats.PendingInvites,
		RoleCounts:     rolekey.ShownCounts(stats.RoleCounts),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// UpdateMemberRole handles PATCH /api/v1/tenants/{tenant}/members/{memberId}
func (h *TenantHandler) UpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	memberID := r.PathValue("userId")
	if memberID == "" {
		apierror.BadRequest("Member ID is required").WriteJSON(w)
		return
	}

	var req UpdateMemberRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := tenantapp.UpdateMemberRoleInput{
		Role: string(req.Role),
	}

	actx := h.buildAuditContext(r)
	if actx.ActorID == "" {
		// The peer-administrator rule needs to know who is acting; an empty
		// actor means a system path in the service.
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	membership, err := h.service.UpdateMemberRole(r.Context(), memberID, input, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toMemberResponse(membership))
}

// SuspendMember handles POST /api/v1/tenants/{tenant}/members/{memberId}/suspend
func (h *TenantHandler) SuspendMember(w http.ResponseWriter, r *http.Request) {
	memberID := r.PathValue("userId")
	if memberID == "" {
		apierror.BadRequest("Member ID is required").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	if actx.ActorID == "" {
		// The peer-administrator rule needs to know who is acting; an empty
		// actor means a system path in the service.
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	if err := h.service.SuspendMember(r.Context(), memberID, actx); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Member suspended"})
}

// UpdateMemberAccess handles PATCH /api/v1/organization/members/{member_id}/access
// @Summary Set when an external member's access ends
// @Description For a member from outside the organization: sets the end date of their access (at most 365 days; required for someone no organization manages). A member suspended because their access ended is re-enabled. A change that widens access (a later end, no end, re-enabling) needs a recent re-authentication.
// @Tags Tenants
// @Accept json
// @Produce json
// @Param member_id path string true "Membership ID"
// @Param body body UpdateMemberAccessRequest true "New end of access"
// @Success 200 {object} MemberAccessResponse
// @Failure 400 {object} apierror.Error
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/members/{member_id}/access [patch]
func (h *TenantHandler) UpdateMemberAccess(w http.ResponseWriter, r *http.Request) {
	memberID := chi.URLParam(r, "member_id")
	if memberID == "" {
		apierror.BadRequest("Member ID is required").WriteJSON(w)
		return
	}
	var req UpdateMemberAccessRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if len(req.Reason) > 500 {
		apierror.BadRequest("reason must be at most 500 characters").WriteJSON(w)
		return
	}
	actx := h.tokenTenantAuditContext(r)
	if actx.ActorID == "" || actx.TenantID == "" {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	m, err := h.service.ExtendMemberAccess(r.Context(), memberID,
		tenantapp.ExtendMemberAccessInput{ExpiresAt: req.ExpiresAt, Reason: req.Reason}, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(MemberAccessResponse{
		ID: m.ID().String(), Kind: string(m.Kind()), Status: string(m.Status()),
		AccessExpiresAt: m.ExpiresAt(), AccessReason: m.ExpiryReason(),
	})
}

// ReactivateMember handles POST /api/v1/tenants/{tenant}/members/{memberId}/reactivate
func (h *TenantHandler) ReactivateMember(w http.ResponseWriter, r *http.Request) {
	memberID := r.PathValue("userId")
	if memberID == "" {
		apierror.BadRequest("Member ID is required").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	if actx.ActorID == "" {
		// The peer-administrator rule needs to know who is acting; an empty
		// actor means a system path in the service.
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	if err := h.service.ReactivateMember(r.Context(), memberID, actx); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Member reactivated"})
}

// =============================================================================
// Invitation Handlers
// =============================================================================

// ListInvitations handles GET /api/v1/tenants/{tenant}/invitations
// @Summary List pending invitations
// @Description Pending invitations of the organization. No token: tokens are stored hashed and the raw token is returned only once, by the create call.
// @Tags Tenants
// @Produce json
// @Param tenant path string true "Tenant ID or slug"
// @Success 200 {object} InvitationListResponse
// @Failure 403 {object} apierror.Error
// @Security BearerAuth
// @Router /tenants/{tenant}/invitations [get]
func (h *TenantHandler) ListInvitations(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	invitations, err := h.service.ListPendingInvitations(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	response := InvitationListResponse{Data: make([]InvitationListItem, len(invitations)), Total: len(invitations)}
	for i, inv := range invitations {
		response.Data[i] = toInvitationListItem(inv)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// CreateInvitation handles POST /api/v1/tenants/{tenant}/invitations
func (h *TenantHandler) CreateInvitation(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	inviterID := middleware.GetLocalUserID(r.Context())
	if inviterID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}

	var req CreateInvitationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Anti-escalation: an inviter may only grant roles whose permissions they
	// themselves hold. Otherwise an admin could invite a user with the system
	// owner/admin role bundle, escalating beyond their own ceiling on accept.
	if !h.canGrantRoles(w, r, req.RoleIDs, "cannot invite with a role whose permissions you do not hold") {
		return
	}

	// In simplified model, all invited users are "member"
	// Permissions come from RBAC roles (roleIDs)
	input := tenantapp.CreateInvitationInput{
		Email:           req.Email,
		Role:            "member", // Always "member" - owner is never created via invitation
		RoleIDs:         req.RoleIDs,
		AccessExpiresAt: req.AccessExpiresAt,
		AccessReason:    req.AccessReason,
		GroupIDs:        req.GroupIDs,
	}

	actx := h.buildAuditContext(r)
	invitation, err := h.service.CreateInvitation(r.Context(), tenantID.String(), input, inviterID, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	resp := toInvitationResponse(invitation, true) // Include token for creator
	// Look-alike addresses only warn (RFC-058): j.doe@gmail.com and
	// jdoe+x@gmail.com reach one mailbox but stay two accounts.
	resp.LookalikeOf = h.service.Lookalikes(r.Context(), tenantID, req.Email)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// PreviewInvitationRequest is the body of POST /organization/invitations/preview.
type PreviewInvitationRequest struct {
	Email   string   `json:"email" validate:"required,max=254"`
	RoleIDs []string `json:"role_ids" validate:"max=10"`
	// GroupIDs: the teams the invitee would join.
	GroupIDs []string `json:"group_ids,omitempty" validate:"max=20"`
}

// PreviewInvitationResponse says what inviting the address would do.
type PreviewInvitationResponse struct {
	Allowed              bool   `json:"allowed"`
	Reason               string `json:"reason,omitempty"`
	Outside              bool   `json:"outside"`
	Personal             bool   `json:"personal"`
	Privileged           bool   `json:"privileged"`
	StepUpRequired       bool   `json:"step_up_required"`
	MFARequired          bool   `json:"mfa_required"`
	AccessEndRequired    bool   `json:"access_end_required"`
	DefaultAccessEndDays int    `json:"default_access_end_days"`
	MaxAccessEndDays     int    `json:"max_access_end_days"`
	SSOExceptionNeeded   bool   `json:"sso_exception_needed"`
	AlreadyMember        bool   `json:"already_member"`
	AlreadyInvited       bool   `json:"already_invited"`
}

// PreviewInvitation handles POST /api/v1/organization/invitations/preview.
//
// @Summary      Preview an invitation
// @Description  What inviting this address with these roles would do, before anything is sent: whether the organization's invitation policy allows it (reason code when not), whether the person is outside the organization or uses a personal address, whether the roles are above member for them (the inviter then re-authenticates and the member needs two-factor), whether an end of access is required, and whether they are already a member or invited. Says nothing about other organizations. Owner or administrator with members:invite, the same requirements as creating an invitation; the organization comes from the token.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body  body  PreviewInvitationRequest  true  "Address and roles"
// @Success      200  {object}  PreviewInvitationResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/invitations/preview [post]
func (h *TenantHandler) PreviewInvitation(w http.ResponseWriter, r *http.Request) {
	actx := h.tokenTenantAuditContext(r)
	if actx.ActorID == "" || actx.TenantID == "" {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	var req PreviewInvitationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	p, err := h.service.PreviewInvitationWithTeams(r.Context(), actx.TenantID, req.Email, req.RoleIDs, req.GroupIDs, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(PreviewInvitationResponse{
		Allowed: p.Allowed, Reason: p.Reason, Outside: p.Outside, Personal: p.Personal,
		Privileged: p.Privileged, StepUpRequired: p.StepUpRequired, MFARequired: p.MFARequired,
		AccessEndRequired: p.AccessEndRequired, DefaultAccessEndDays: p.DefaultAccessEndDays,
		MaxAccessEndDays: p.MaxAccessEndDays, SSOExceptionNeeded: p.SSOExceptionNeeded,
		AlreadyMember: p.AlreadyMember, AlreadyInvited: p.AlreadyInvited,
	})
}

// canGrantRoles enforces anti-escalation for invitations and administrator-
// created accounts: a caller who is not an organization admin may only grant
// roles whose permissions they hold. Writes the error response and returns
// false when refused.
func (h *TenantHandler) canGrantRoles(w http.ResponseWriter, r *http.Request, roleIDs []string, refusal string) bool {
	if middleware.IsAdmin(r.Context()) || h.roleService == nil {
		return true
	}
	// Resolve roles in the URL-path tenant (the one being administered), not the
	// JWT-claim tenant — these handlers all act on GetTeamID.
	teamID := middleware.GetTeamID(r.Context())
	if teamID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return false
	}
	for _, rid := range roleIDs {
		role, rErr := h.roleService.GetRole(r.Context(), teamID.String(), rid)
		if rErr != nil {
			h.handleServiceError(w, rErr)
			return false
		}
		if e := assertCanGrantPermissions(r.Context(), role.Permissions()); e != nil {
			apierror.Forbidden(refusal).WriteJSON(w)
			return false
		}
		// Full data access is part of the ceiling too: only owners and
		// administrators (who skip this check) see all data.
		if role.HasFullDataAccess() {
			apierror.Forbidden(refusal).WriteJSON(w)
			return false
		}
	}
	return true
}

// CreateTenantUserRequest creates an account in the organization.
type CreateTenantUserRequest struct {
	Email   string   `json:"email" validate:"required,email,max=254"`
	Name    string   `json:"name" validate:"max=255"`
	RoleIDs []string `json:"role_ids" validate:"required,min=1,max=10"`
}

// ProvisionedUserInfo identifies the account in a ProvisionedUserResponse.
type ProvisionedUserInfo struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// ProvisionedUserResponse is the result of creating an account or reissuing
// its set-password link. SetupToken is present only when the link was not
// emailed; it is shown once to the administrator and never stored in clear.
type ProvisionedUserResponse struct {
	User           ProvisionedUserInfo `json:"user"`
	MembershipID   string              `json:"membership_id,omitempty"`
	Role           rolekey.Key         `json:"role,omitempty" swaggertype:"string"`
	EmailSent      bool                `json:"email_sent"`
	SetupToken     string              `json:"setup_token,omitempty"`
	SetupExpiresAt *time.Time          `json:"setup_expires_at,omitempty"`
	// SetupURL is the full set-password address of SetupToken on the web
	// app, for a caller on another site (the platform console). Same secret
	// as SetupToken, same rules: returned once, never stored or logged.
	SetupURL string `json:"setup_url,omitempty"`
	// EmailFailed: the organization can send email but the send failed, and
	// the link is deliberately not returned (platform administrator's
	// first-owner bootstrap). The person uses forgot-password.
	EmailFailed bool `json:"email_failed,omitempty"`
}

// toProvisionedUserResponse renders a ProvisionedUser for the API.
func toProvisionedUserResponse(p *tenantapp.ProvisionedUser) ProvisionedUserResponse {
	resp := ProvisionedUserResponse{
		User:        ProvisionedUserInfo{ID: p.User.ID().String(), Email: p.User.Email(), Name: p.User.Name()},
		EmailSent:   p.EmailSent,
		EmailFailed: p.EmailFailed,
	}
	if p.Membership != nil {
		resp.MembershipID = p.Membership.ID().String()
		resp.Role = rolekey.Key(p.Membership.Role())
	}
	// Report the role actually granted (e.g. "admin"), not the membership
	// label, which stays "member" for the admin RBAC role.
	if p.EffectiveRole != "" {
		resp.Role = rolekey.Key(p.EffectiveRole)
	}
	if p.SetupToken != "" {
		exp := p.SetupExpiresAt
		resp.SetupToken = p.SetupToken
		resp.SetupExpiresAt = &exp
	}
	return resp
}

// writeProvisionedUser writes a response that may carry a one-time secret.
func writeProvisionedUser(w http.ResponseWriter, status int, p *tenantapp.ProvisionedUser) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(toProvisionedUserResponse(p))
}

// provisioningDetailReason is the details key that names why an account
// could not be provisioned.
const provisioningDetailReason = "reason"

// handleProvisioningError maps account-provisioning errors.
func (h *TenantHandler) handleProvisioningError(w http.ResponseWriter, err error) {
	if writeStepUpError(w, err) {
		return
	}
	switch {
	case errors.Is(err, tenantapp.ErrAccountExists):
		// The reason lets the web app offer "Invite instead" here too; the
		// status, the code and the sentence are what they were.
		apierror.Conflict("An account with this email already exists. Invite them instead.").
			WithDetails(map[string]string{provisioningDetailReason: "account_exists"}).WriteJSON(w)
	case errors.Is(err, tenantapp.ErrExternalNeedsInvitation):
		// A stable code, like the one below: the person must be invited.
		apierror.New(http.StatusBadRequest, "EXTERNAL_NEEDS_INVITATION",
			"People outside your organization join by accepting an invitation. Invite them instead.").WriteJSON(w)
	case errors.Is(err, tenant.ErrBreakGlassMembership):
		apierror.Conflict("This account cannot be a member of an organization.").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrDirectAddNeedsVerifiedDomain):
		// A stable code: the web app offers "Invite instead" for exactly this refusal.
		apierror.New(http.StatusBadRequest, "DIRECT_ADD_NEEDS_VERIFIED_DOMAIN",
			"People can be added directly only on an email domain your organization has verified. Invite them instead.").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("User").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrSetupLinkForbidden):
		apierror.Forbidden("You cannot issue a set-password link for this account").WriteJSON(w)
	default:
		h.handleServiceError(w, err)
	}
}

// CreateUser handles POST /api/v1/tenants/{tenant}/users
// @Summary      Create a user in the organization
// @Description  Creates an account with the given RBAC roles and a one-time set-password link (24h, single use). The link is emailed when SMTP is configured; otherwise setup_token is returned once to the creating administrator. Owner/admin only. Refused with 409 when the email already has an account (invite instead), 400 when the email domain is outside the organization's allowed domains, and 400 with code EXTERNAL_NEEDS_INVITATION when the address is outside the organization (invite instead), and 400 with code DIRECT_ADD_NEEDS_VERIFIED_DOMAIN when the organization has not verified the email's domain (invite instead). The 409 carries details.reason account_exists.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        tenant   path      string                   true  "Tenant ID or slug"
// @Param        request  body      CreateTenantUserRequest  true  "User"
// @Success      201  {object}  ProvisionedUserResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /tenants/{tenant}/users [post]
func (h *TenantHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	if h.provisioning == nil {
		apierror.ServiceUnavailable("User creation is not available").WriteJSON(w)
		return
	}
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	creatorID := middleware.GetLocalUserID(r.Context())
	if creatorID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}

	var req CreateTenantUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	if !h.canGrantRoles(w, r, req.RoleIDs, "cannot grant a role whose permissions you do not hold") {
		return
	}

	result, err := h.provisioning.CreateUser(r.Context(), tenantapp.CreateUserInput{
		TenantID:  tenantID.String(),
		Email:     req.Email,
		Name:      req.Name,
		RoleIDs:   req.RoleIDs,
		CreatedBy: creatorID,
	}, h.buildAuditContext(r))
	if err != nil {
		h.handleProvisioningError(w, err)
		return
	}
	writeProvisionedUser(w, http.StatusCreated, result)
}

// ReissueSetupLink handles POST /api/v1/tenants/{tenant}/users/{userId}/setup-link
// @Summary      Issue a new set-password link for a pending account
// @Description  Replaces the one-time set-password link of an account an administrator created that has never been used and belongs to this organization only. Owner/admin only; an owner or administrator account, or one holding a role the caller could not grant, needs an owner (403). 400 for any other account (its owner recovers it with forgot-password).
// @Tags         Tenants
// @Produce      json
// @Param        tenant  path  string  true  "Tenant ID or slug"
// @Param        userId  path  string  true  "User ID"
// @Success      200  {object}  ProvisionedUserResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /tenants/{tenant}/users/{userId}/setup-link [post]
func (h *TenantHandler) ReissueSetupLink(w http.ResponseWriter, r *http.Request) {
	if h.provisioning == nil {
		apierror.ServiceUnavailable("User creation is not available").WriteJSON(w)
		return
	}
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	userID, err := shared.IDFromString(r.PathValue("userId"))
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}
	callerID := middleware.GetLocalUserID(r.Context())
	if callerID.IsZero() {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	result, err := h.provisioning.ReissueSetupLink(r.Context(), tenantID.String(), userID.String(), callerID.String(), h.buildAuditContext(r))
	if err != nil {
		h.handleProvisioningError(w, err)
		return
	}
	writeProvisionedUser(w, http.StatusOK, result)
}

// DeleteInvitation handles DELETE /api/v1/tenants/{tenant}/invitations/{invitationId}
func (h *TenantHandler) DeleteInvitation(w http.ResponseWriter, r *http.Request) {
	// The tenant MUST come from the URL path (GetTeamID), the same tenant
	// RequireTeamAdmin/RequireMembership authorized. Using the JWT-claim tenant
	// (MustGetTenantID) here was a confused-deputy IDOR: a user who is admin of
	// org B but only holds a token scoped to org A could delete org A's
	// invitation by POSTing to /tenants/B/... — the gate checked B, the
	// operation ran against A.
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	invitationID := r.PathValue("invitationId")
	if invitationID == "" {
		apierror.BadRequest("Invitation ID is required").WriteJSON(w)
		return
	}

	if err := h.service.DeleteInvitation(r.Context(), tenantID.String(), invitationID, h.buildAuditContext(r)); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ResendInvitation handles POST /api/v1/tenants/{tenant}/invitations/{invitationId}/resend
//
// Re-sends the invitation email for a pending (unaccepted, unexpired)
// invitation. Does NOT change the token, expiry, or any other metadata.
// Idempotent — calling it 3 times sends 3 emails, all containing the
// same token link. The existing link in the user's inbox stays valid.
//
// Returns 200 on success, 400 if the invitation was already accepted
// or has expired, 404 if the invitation doesn't exist or belongs to a
// different tenant.
func (h *TenantHandler) ResendInvitation(w http.ResponseWriter, r *http.Request) {
	// Tenant from the URL path (GetTeamID), the same tenant RequireTeamAdmin
	// authorized — not the JWT-claim tenant (confused-deputy IDOR; see
	// DeleteInvitation).
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	invitationID := r.PathValue("invitationId")
	if invitationID == "" {
		apierror.BadRequest("Invitation ID is required").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	if err := h.service.ResendInvitation(r.Context(), tenantID.String(), invitationID, actx); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Invitation email resent",
	})
}

// InvitationLinkResponse is a new invitation link, shown once.
type InvitationLinkResponse struct {
	// Invitation is the refreshed invitation (token field carries the new
	// raw token, the only time it is visible).
	Invitation InvitationResponse `json:"invitation"`
	// Token is the new raw invitation token; build the link from it.
	Token string `json:"token"`
}

// InvitationEmailResponse is what became of an invitation's e-mail.
type InvitationEmailResponse struct {
	// State: sending, handed_over (the mail server accepted it), refused (tried
	// again), given_up, not_configured (no mail server) or unknown.
	State string `json:"state"`
	// Reason of refused and given_up: unreachable, sign_in_refused,
	// certificate, message_refused or failed.
	Reason string `json:"reason,omitempty"`
}

// GetInvitationEmail handles GET /api/v1/organization/invitations/{invitation_id}/email
//
// @Summary      What became of an invitation's e-mail
// @Description  Whether the mail server accepted the e-mail that carries the invitation's current link. "handed_over" is said only after the mail server accepted it and never means delivered; without a record the state is "unknown". The reason is one of a few words and never names a server. The organization comes from the token. Owner or administrator with members:invite; another organization's invitation is a 404, like one that does not exist.
// @Tags         Tenants
// @Produce      json
// @Param        invitation_id  path  string  true  "Invitation ID"
// @Success      200  {object}  InvitationEmailResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/invitations/{invitation_id}/email [get]
func (h *TenantHandler) GetInvitationEmail(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.GetTenantIDFromContext(r.Context())
	if !ok {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	res, err := h.service.InvitationMail(r.Context(), tenantID, r.PathValue("invitation_id"))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, InvitationEmailResponse{State: string(res.State), Reason: string(res.Reason)})
}

// RegenerateInvitationLink handles POST /api/v1/tenants/{tenant}/invitations/{invitationId}/link
//
// @Summary      Copy a new invitation link
// @Description  Rotates the token of a pending invitation and returns the new one without sending any email, for servers that cannot send mail or invitees who lost the link. The previous link stops working and expiry is unchanged; the token is shown once and never logged. A privileged invitation (a role above member for someone outside the organization) needs the caller's recent re-authentication. 400 if the invitation was accepted or has expired (use renew). Owner or administrator with members:invite; another organization's invitation is a 404.
// @Tags         Tenants
// @Produce      json
// @Param        tenant        path  string  true  "Tenant ID or slug"
// @Param        invitationId  path  string  true  "Invitation ID"
// @Success      200  {object}  InvitationLinkResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /tenants/{tenant}/invitations/{invitationId}/link [post]
func (h *TenantHandler) RegenerateInvitationLink(w http.ResponseWriter, r *http.Request) {
	h.reissueInvitationLink(w, r, false)
}

// RenewInvitation handles POST /api/v1/tenants/{tenant}/invitations/{invitationId}/renew
//
// @Summary      Renew an expired invitation
// @Description  Gives an expired invitation a new seven-day lifetime and a new token, returned once, without sending email. 400 if the invitation is still pending (copy its link) or was accepted. Same permissions and step-up as copying a link.
// @Tags         Tenants
// @Produce      json
// @Param        tenant        path  string  true  "Tenant ID or slug"
// @Param        invitationId  path  string  true  "Invitation ID"
// @Success      200  {object}  InvitationLinkResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /tenants/{tenant}/invitations/{invitationId}/renew [post]
func (h *TenantHandler) RenewInvitation(w http.ResponseWriter, r *http.Request) {
	h.reissueInvitationLink(w, r, true)
}

func (h *TenantHandler) reissueInvitationLink(w http.ResponseWriter, r *http.Request, renew bool) {
	// Tenant from the URL path, the one RequireTeamAdmin authorized (see
	// DeleteInvitation).
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	invitationID := r.PathValue("invitationId")
	if invitationID == "" {
		apierror.BadRequest("Invitation ID is required").WriteJSON(w)
		return
	}
	actx := h.buildAuditContext(r)
	var (
		link *tenantapp.InvitationLink
		err  error
	)
	if renew {
		link, err = h.service.RenewInvitation(r.Context(), tenantID.String(), invitationID, actx)
	} else {
		link, err = h.service.RegenerateInvitationLink(r.Context(), tenantID.String(), invitationID, actx)
	}
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	// A bearer credential: never cached.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(InvitationLinkResponse{
		Invitation: toInvitationResponse(link.Invitation, true),
		Token:      link.Token,
	})
}

// The invitation token is a bearer credential: whoever holds it can see the
// invitation, decline it, or (signed in as the invited email) accept it. The
// body routes below carry it in the request body (RFC-041, docs/rfcs/RFC-041-api-path-design.md):
// a URL path is written to access logs, metric labels, traces, the browser
// history and Referer headers. The /api/v1/invitations/{token}/... routes are
// deprecated aliases of these and share their handlers.

// InvitationTokenRequest is the body of the invitation routes that take the
// token: lookup, accept and decline.
type InvitationTokenRequest struct {
	Token string `json:"token" example:"Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Z2FycGx5d2FsZG8"`
}

// maxInvitationTokenBody bounds the body of the invitation routes (a token
// and, for accept-with-refresh, a refresh token).
const maxInvitationTokenBody = 8 << 10

// validInvitationToken reports whether t has the shape of an invitation token
// (32 random bytes, base64url: 43 characters), with room for older formats.
// Anything else is refused before it reaches the database.
func validInvitationToken(t string) bool {
	return len(t) >= 40 && len(t) <= 100 && !strings.ContainsRune(t, 0)
}

// decodeInvitationBody decodes an invitation route's JSON body into dst. On
// failure it writes the 400 and returns false.
func decodeInvitationBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInvitationTokenBody)).Decode(dst); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	return true
}

// invitationTokenFromBody reads {"token": ...}. On failure it writes the 400
// and returns false.
func invitationTokenFromBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req InvitationTokenRequest
	if !decodeInvitationBody(w, r, &req) {
		return "", false
	}
	if !validInvitationToken(req.Token) {
		apierror.BadRequest("Invalid invitation token").WriteJSON(w)
		return "", false
	}
	return req.Token, true
}

// invitationTokenFromPath reads the token of a deprecated
// /api/v1/invitations/{token}/... route. On failure it writes the 400 and
// returns false.
func invitationTokenFromPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	token := r.PathValue("token")
	if !validInvitationToken(token) {
		apierror.BadRequest("Invalid invitation token").WriteJSON(w)
		return "", false
	}
	return token, true
}

// GetInvitation handles GET /api/v1/invitations/{token} (deprecated; the
// successor is POST /api/v1/invitations/lookup).
func (h *TenantHandler) GetInvitation(w http.ResponseWriter, r *http.Request) {
	token, ok := invitationTokenFromPath(w, r)
	if !ok {
		return
	}

	invitation, err := h.service.GetInvitationByToken(r.Context(), token)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Get the tenant info to include in response
	t, err := h.service.GetTenant(r.Context(), invitation.TenantID().String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Get inviter name for better UX
	inviterName := h.service.GetUserDisplayName(r.Context(), invitation.InvitedBy())

	invResp := toInvitationResponse(invitation, false)
	invResp.InviterName = inviterName

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"invitation": invResp,
		"tenant":     toTenantResponse(t),
	})
}

// InvitationLookupResponse is what an invitation token reveals before sign-in:
// enough to decide whether to join, and nothing else (no token, no tenant
// settings, never the inviter's email).
type InvitationLookupResponse struct {
	Invitation InvitationLookupInvitation `json:"invitation"`
	Tenant     InvitationLookupTenant     `json:"tenant"`
}

// InvitationLookupInvitation is the invitation part of InvitationLookupResponse.
type InvitationLookupInvitation struct {
	ID          string      `json:"id"`
	Email       string      `json:"email"`
	Role        rolekey.Key `json:"role" swaggertype:"string"`
	Pending     bool        `json:"pending"`
	ExpiresAt   time.Time   `json:"expires_at"`
	InviterName string      `json:"inviter_name"`
	// What accepting gives: the roles with their risk, the
	// teams, the end of access, outside-member status and whether two-factor
	// authentication will be required.
	// Present only while the invitation is pending.
	Roles           []tenantapp.InvitationGrantRole `json:"roles,omitempty"`
	Teams           []tenantapp.InvitationGrantTeam `json:"teams,omitempty"`
	MemberKind      string                          `json:"member_kind,omitempty"`
	AccessExpiresAt *time.Time                      `json:"access_expires_at,omitempty"`
	MFARequired     bool                            `json:"mfa_required"`
	MFAReason       string                          `json:"mfa_reason,omitempty"`
}

// InvitationLookupTenant is the organization part of InvitationLookupResponse.
type InvitationLookupTenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// LookupInvitation handles POST /api/v1/invitations/lookup (public).
// @Summary      Look up an invitation
// @Description  What an invitation token grants, readable before sign-in: the organization, the invited email, the roles with their risk, the teams, the end of access, whether the person is outside the organization and whether two-factor authentication will be required, and whether it is still pending. The token travels in the body, never in the URL.
// @Tags         Invitations
// @Accept       json
// @Produce      json
// @Param        request  body      InvitationTokenRequest  true  "Invitation token"
// @Success      200  {object}  InvitationLookupResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /invitations/lookup [post]
func (h *TenantHandler) LookupInvitation(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromBody(w, r); ok {
		h.writeInvitationLookup(w, r, token)
	}
}

// GetInvitationPreview handles GET /api/v1/invitations/{token}/preview
// (public, deprecated; the successor is POST /api/v1/invitations/lookup).
func (h *TenantHandler) GetInvitationPreview(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromPath(w, r); ok {
		h.writeInvitationLookup(w, r, token)
	}
}

// writeInvitationLookup answers a lookup: limited invitation info, without
// authentication, so the invited person sees what they are invited to before
// signing in.
func (h *TenantHandler) writeInvitationLookup(w http.ResponseWriter, r *http.Request, token string) {
	invitation, err := h.service.GetInvitationByToken(r.Context(), token)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	t, err := h.service.GetTenant(r.Context(), invitation.TenantID().String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	look := InvitationLookupInvitation{
		ID:          invitation.ID().String(),
		Email:       invitation.Email(),
		Role:        rolekey.Key(invitation.Role()),
		Pending:     invitation.IsPending(),
		ExpiresAt:   invitation.ExpiresAt(),
		InviterName: h.service.GetUserDisplayName(r.Context(), invitation.InvitedBy()),
	}
	// What accepting gives is shown only while it can still be accepted: an
	// expired or used token reveals nothing about roles, teams or access.
	if invitation.IsPending() {
		grants := h.service.InvitationGrants(r.Context(), invitation)
		look.Roles, look.Teams, look.MemberKind = grants.Roles, grants.Teams, grants.MemberKind
		look.AccessExpiresAt = invitation.Access().ExpiresAt
		look.MFARequired, look.MFAReason = grants.MFARequired, grants.MFAReason
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(InvitationLookupResponse{
		Invitation: look,
		Tenant:     InvitationLookupTenant{ID: t.ID().String(), Name: t.Name(), Slug: t.Slug()},
	})
}

// AcceptInvitationToken handles POST /api/v1/invitations/accept.
// @Summary      Accept an invitation
// @Description  Joins the organization of the invitation. The caller must be signed in as the invited email. The token travels in the body, never in the URL.
// @Tags         Invitations
// @Accept       json
// @Produce      json
// @Param        request  body      InvitationTokenRequest  true  "Invitation token"
// @Success      200  {object}  MemberResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /invitations/accept [post]
func (h *TenantHandler) AcceptInvitationToken(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromBody(w, r); ok {
		h.acceptInvitation(w, r, token)
	}
}

// AcceptInvitation handles POST /api/v1/invitations/{token}/accept
// (deprecated; the successor is POST /api/v1/invitations/accept).
func (h *TenantHandler) AcceptInvitation(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromPath(w, r); ok {
		h.acceptInvitation(w, r, token)
	}
}

func (h *TenantHandler) acceptInvitation(w http.ResponseWriter, r *http.Request, token string) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	membership, err := h.service.AcceptInvitation(r.Context(), token, localUser.ID(), localUser.Email(), actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toMemberResponse(membership))
}

// DeclineInvitationToken handles POST /api/v1/invitations/decline (public:
// holding the token is the authorization, like an unsubscribe link).
// @Summary      Decline an invitation
// @Description  Deletes the invitation. Holding the token is the authorization, so no sign-in is needed. The token travels in the body, never in the URL.
// @Tags         Invitations
// @Accept       json
// @Param        request  body      InvitationTokenRequest  true  "Invitation token"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /invitations/decline [post]
func (h *TenantHandler) DeclineInvitationToken(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromBody(w, r); ok {
		h.declineInvitation(w, r, token)
	}
}

// DeclineInvitation handles POST /api/v1/invitations/{token}/decline
// (public, deprecated; the successor is POST /api/v1/invitations/decline).
func (h *TenantHandler) DeclineInvitation(w http.ResponseWriter, r *http.Request) {
	if token, ok := invitationTokenFromPath(w, r); ok {
		h.declineInvitation(w, r, token)
	}
}

func (h *TenantHandler) declineInvitation(w http.ResponseWriter, r *http.Request, token string) {
	invitation, err := h.service.GetInvitationByToken(r.Context(), token)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Only a pending invitation can be declined: an accepted one is a
	// membership now, and declining it must not delete its row or audit a
	// decline that did not happen.
	if !invitation.IsPending() {
		apierror.Conflict("This invitation is no longer pending").WriteJSON(w)
		return
	}

	// Delete the invitation (public decline: the token authorizes it; pass the
	// invitation's own tenant so the scoping check is satisfied).
	if err := h.service.DeleteInvitation(r.Context(), invitation.TenantID().String(), invitation.ID().String(), auditsvc.AuditContext{
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// =============================================================================
// Settings Handlers
// =============================================================================

// SettingsResponse represents tenant settings in API responses.
type SettingsResponse struct {
	General GeneralSettingsResponse `json:"general"`
	// Security and RiskScoring are returned to owners and admins only
	// (absent for other roles): the IP allowlist, allowed domains and scoring
	// formula are reconnaissance material no member workflow needs.
	Security    *SecuritySettingsResponse   `json:"security,omitempty"`
	Branding    BrandingSettingsResponse    `json:"branding"`
	RiskScoring *tenant.RiskScoringSettings `json:"risk_scoring,omitempty"`
	Pentest     tenant.PentestSettings      `json:"pentest"`
	// ETags holds the entity tag of each settings section as stored (keys:
	// general, security, branding, risk_scoring, pentest, ...). Send the
	// section's tag as If-Match on its PATCH to get 409 SETTINGS_CONFLICT
	// instead of overwriting a change saved since you read it.
	ETags map[string]string `json:"etags,omitempty"`
	// AccessEnded is set after a security change that ended connected
	// applications or API keys: how many, or that it failed.
	AccessEnded *tenantapp.AccessEnded `json:"access_ended,omitempty"`
}

// forRole drops the admin-only sections for callers who are not an owner or
// admin of the organization.
func (resp SettingsResponse) forRole(role tenant.Role) SettingsResponse {
	if role == tenant.RoleOwner || role == tenant.RoleAdmin {
		return resp
	}
	resp.Security = nil
	resp.RiskScoring = nil
	return resp
}

// withSettingsETags returns resp with its per-section ETags set.
func withSettingsETags(resp SettingsResponse, etags map[string]string) SettingsResponse {
	resp.ETags = etags
	return resp
}

// settingsWriteCtx carries the request's If-Match header (a settings-section
// ETag) to the service, which refuses the write with 409 when it is stale.
func settingsWriteCtx(r *http.Request) context.Context {
	return tenantapp.WithSettingsIfMatch(r.Context(), r.Header.Get("If-Match"))
}

// settingsETags returns the stored ETag of every settings section, or nil
// (logged) when it cannot be read; ETags are advisory for clients.
func (h *TenantHandler) settingsETags(ctx context.Context, tenantID shared.ID) map[string]string {
	etags, err := h.service.SectionETags(ctx, tenantID.String())
	if err != nil {
		h.logger.Warn("failed to compute settings ETags", "tenant_id", tenantID.String(), "error", err)
		return nil
	}
	return etags
}

// writeSectionETag sets the ETag response header to the stored tag of one
// settings section and returns every section's tag.
func (h *TenantHandler) writeSectionETag(w http.ResponseWriter, r *http.Request, tenantID shared.ID, section string) map[string]string {
	etags := h.settingsETags(r.Context(), tenantID)
	if tag := etags[section]; tag != "" {
		w.Header().Set("ETag", tag)
	}
	return etags
}

// writeSettingsConflict writes 409 SETTINGS_CONFLICT with the current
// (redacted) section and its ETag, so the client can show what changed.
func writeSettingsConflict(w http.ResponseWriter, e *tenant.SettingsConflictError) {
	current := tenant.RedactSettings(map[string]any{e.Section: e.Current})[e.Section]
	w.Header().Set("ETag", e.ETag)
	apierror.New(http.StatusConflict, "SETTINGS_CONFLICT", e.Error()).WithDetails(map[string]any{
		"section": e.Section,
		"etag":    e.ETag,
		"current": current,
	}).WriteJSON(w)
}

// GeneralSettingsResponse represents general settings.
type GeneralSettingsResponse struct {
	Timezone string `json:"timezone"`
	Language string `json:"language"`
	Industry string `json:"industry"`
	Website  string `json:"website"`
	// WriteLanguage is the language the organization chose for stored text,
	// absent when it chose none.
	WriteLanguage string `json:"write_language,omitempty"`
}

// SecuritySettingsResponse represents security settings.
type SecuritySettingsResponse struct {
	// SSOEnforced is read-only here: set by the platform administrator.
	SSOEnforced           bool     `json:"sso_enforced"`
	MFARequired           bool     `json:"mfa_required"`
	MFARequiredForAdmins  bool     `json:"mfa_required_for_admins"`
	IPWhitelist           []string `json:"ip_whitelist"`
	AllowedDomains        []string `json:"allowed_domains"`
	EmailVerificationMode string   `json:"email_verification_mode"`
	// RequireSensorLocalPolicyForPrivateTargets: jobs with private targets
	// go only to sensors that enforce a local policy (RFC-040 §5.7).
	RequireSensorLocalPolicyForPrivateTargets bool `json:"require_sensor_local_policy_for_private_targets"`
	// AllowSensorInteractsh / AllowSensorCustomTemplates: the platform sends
	// jobs with out-of-band callbacks / custom templates to sensors only when
	// on (research/25 D3; off by default).
	AllowSensorInteractsh      bool `json:"allow_sensor_interactsh"`
	AllowSensorCustomTemplates bool `json:"allow_sensor_custom_templates"`
	// ToolHTTPUserAgent / ForbidToolInsecureTLS: the organization's layer of
	// its tools' HTTP settings, sent with every scan job (RFC-060 §4.1): a
	// User-Agent unless a sensor's local policy forces one, and a refusal of
	// tools that skip TLS verification.
	ToolHTTPUserAgent     string `json:"tool_http_user_agent"`
	ForbidToolInsecureTLS bool   `json:"forbid_tool_insecure_tls"`
	// ToolHTTPHeaders are the organization's scan identification headers
	// (free names and values, at most 6), merged over the platform's.
	ToolHTTPHeaders []scanident.Header `json:"tool_http_headers"`
	// ToolHTTPUserAgents is the organization's User-Agent rotation list
	// (instead of tool_http_user_agent; at most 200).
	ToolHTTPUserAgents []string `json:"tool_http_user_agents"`
	// ToolHTTPQuery is the organization's identification query parameter.
	ToolHTTPQuery *scanident.Query `json:"tool_http_query,omitempty"`
	// ToolHTTPIdentificationRequired: every request of the organization's
	// scans must carry a header or the query parameter.
	ToolHTTPIdentificationRequired bool `json:"tool_http_identification_required"`
	// PersonalAccounts: allowed, allowed_with_mfa or blocked.
	PersonalAccounts string `json:"personal_accounts"`
	// Invitees: who may be invited: any, verified_domains or allow_list.
	Invitees string `json:"invitees"`
	// HasVerifiedDomain: the organization has verified at least one email
	// domain. Without one, people can only be invited, never added directly
	// (GET only; owners and administrators only, like the whole section).
	HasVerifiedDomain bool `json:"has_verified_domain"`
	// ExternalAccessEndRequired: outside people no organization manages must
	// have an end of access.
	ExternalAccessEndRequired bool `json:"external_access_end_required"`
	// SSOExceptions: members who may sign in without SSO while it is enforced.
	SSOExceptions []tenant.SSOException `json:"sso_exceptions"`
	// JITRequiresApproval: SSO newcomers wait for an administrator's approval.
	JITRequiresApproval bool `json:"jit_requires_approval"`
	// SSORequireMFAEvidence: a sign-in through the organization's own identity
	// provider must carry the provider's proof of a second factor.
	SSORequireMFAEvidence bool `json:"sso_require_mfa_evidence"`
	// CheckLeakedKeys: scans may check whether keys found in source code
	// still work. Off unless an owner turned it on.
	CheckLeakedKeys bool `json:"check_leaked_keys"`
	// LeakedKeyCheckForbidden: the server forbids that check, whatever the
	// organization stored (read-only here).
	LeakedKeyCheckForbidden bool `json:"leaked_key_check_forbidden"`
	// PlatformMFAFloor is the platform's lowest two-factor requirement (none,
	// admins, everyone). mfa_required and mfa_required_for_admins already
	// include it; an organization can raise them, not lower them below it.
	PlatformMFAFloor string `json:"platform_mfa_floor,omitempty"`
	// StepUp is the re-verification policy in force (critical, sensitive,
	// routine), with the platform floor applied.
	StepUp stepup.Policy `json:"step_up"`
	// PlatformScanIdentification is the platform's layer of the scan
	// identification markers, merged under the organization's (read-only
	// here; GET only).
	PlatformScanIdentification *PlatformScanIdentificationResponse `json:"platform_scan_identification,omitempty"`
	// CurrentIP is the caller's IP as the API sees it, the value the IP
	// allowlist is checked against (empty outside a request context).
	CurrentIP string `json:"current_ip,omitempty"`
}

// BrandingSettingsResponse represents branding settings.
type BrandingSettingsResponse struct {
	PrimaryColor string `json:"primary_color"`
	LogoDarkURL  string `json:"logo_dark_url,omitempty"`
	LogoData     string `json:"logo_data,omitempty"`
}

func toSettingsResponse(s *tenant.Settings) SettingsResponse {
	rs := s.RiskScoring

	return SettingsResponse{
		General: GeneralSettingsResponse{
			WriteLanguage: s.General.WriteLanguage(),
			Timezone:      s.General.Timezone,
			Language:      s.General.Language,
			Industry:      s.General.Industry,
			Website:       s.General.Website,
		},
		Security: &SecuritySettingsResponse{
			SSOEnforced:           s.Security.SSOEnforced,
			MFARequired:           s.Security.MFARequired,
			MFARequiredForAdmins:  s.Security.MFARequiredForAdmins,
			IPWhitelist:           s.Security.IPWhitelist,
			AllowedDomains:        s.Security.AllowedDomains,
			EmailVerificationMode: readEmailVerificationMode(s.Security.EmailVerificationMode),
			RequireSensorLocalPolicyForPrivateTargets: s.Security.RequireSensorLocalPolicyForPrivateTargets,
			AllowSensorInteractsh:                     s.Security.AllowSensorInteractsh,
			AllowSensorCustomTemplates:                s.Security.AllowSensorCustomTemplates,
			ToolHTTPUserAgent:                         s.Security.ToolHTTPUserAgent,
			ForbidToolInsecureTLS:                     s.Security.ForbidToolInsecureTLS,
			ToolHTTPHeaders:                           nonNilHeaders(s.Security.ToolHTTPHeaders),
			ToolHTTPUserAgents:                        nonNilStrings(s.Security.ToolHTTPUserAgents),
			ToolHTTPQuery:                             s.Security.ToolHTTPQuery,
			ToolHTTPIdentificationRequired:            s.Security.ToolHTTPIdentificationRequired,
			PersonalAccounts:                          string(s.Security.PersonalAccounts.Effective()),
			Invitees:                                  string(s.Security.EffectiveInvitees()),
			ExternalAccessEndRequired:                 s.Security.ExternalAccessEndRequired,
			SSOExceptions:                             nonNilSSOExceptions(s.Security.SSOExceptions),
			JITRequiresApproval:                       s.Security.JITRequiresApproval,
			SSORequireMFAEvidence:                     s.Security.SSORequireMFAEvidence,
			CheckLeakedKeys:                           s.Security.CheckLeakedKeys,
			StepUp:                                    s.Security.EffectiveStepUp(),
		},
		Branding: BrandingSettingsResponse{
			PrimaryColor: s.Branding.PrimaryColor,
			LogoDarkURL:  s.Branding.LogoDarkURL,
			LogoData:     s.Branding.LogoData,
		},
		RiskScoring: &rs,
		Pentest:     pentestWithDefaults(s.Pentest),
	}
}

// pentestWithDefaults returns pentest settings with system defaults for empty fields.
func pentestWithDefaults(ps tenant.PentestSettings) tenant.PentestSettings {
	defaults := tenant.DefaultSettings().Pentest
	if len(ps.CampaignTypes) == 0 {
		ps.CampaignTypes = defaults.CampaignTypes
	}
	if len(ps.Methodologies) == 0 {
		ps.Methodologies = defaults.Methodologies
	}
	return ps
}

// GetSettings handles GET /api/v1/tenants/{tenant}/settings
func (h *TenantHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	settings, err := h.service.GetTenantSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	settings, floor := h.service.ApplyMFAFloor(r.Context(), settings)
	resp := withSettingsETags(toSettingsResponse(settings), h.settingsETags(r.Context(), tenantID)).
		forRole(middleware.GetTeamRole(r.Context()))
	if resp.Security != nil {
		resp.Security.CurrentIP = getClientIP(r)
		resp.Security.LeakedKeyCheckForbidden = h.service.KeyCheckForbidden()
		resp.Security.PlatformMFAFloor = string(floor)
		resp.Security.PlatformScanIdentification = h.platformScanIdentification(r.Context())
		held, herr := h.service.HoldsVerifiedDomain(r.Context(), tenantID)
		if herr != nil {
			h.logger.Warn("settings: verified domain lookup", "error", logger.SanitizeError(herr))
		}
		resp.Security.HasVerifiedDomain = held
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// UpdateGeneralSettingsRequest represents the request to update general settings.
// Fields are pointers so a partial PATCH only touches the fields it sends —
// omitted fields are left untouched (not reset to empty).
type UpdateGeneralSettingsRequest struct {
	Timezone *string `json:"timezone"`
	Language *string `json:"language" validate:"omitempty,oneof=en vi ja ko zh"`
	Industry *string `json:"industry" validate:"omitempty,max=100"`
	// No `url` tag: with pointer fields omitempty does not skip a non-nil
	// pointer to "", so `url` would reject an explicit empty string (used to
	// clear the field). GeneralSettings.Validate enforces URL format when
	// the value is non-empty.
	Website *string `json:"website" validate:"omitempty,max=500"`
}

// UpdateGeneralSettings handles PATCH /api/v1/tenants/{tenant}/settings/general
func (h *TenantHandler) UpdateGeneralSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req UpdateGeneralSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := tenantapp.UpdateGeneralSettingsInput{
		Timezone: req.Timezone,
		Language: req.Language,
		Industry: req.Industry,
		Website:  req.Website,
	}

	actx := h.buildAuditContext(r)
	settings, err := h.service.UpdateGeneralSettings(settingsWriteCtx(r), tenantID.String(), input, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	etags := h.writeSectionETag(w, r, tenantID, tenant.SectionGeneral)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(withSettingsETags(toSettingsResponse(settings), etags))
}

// UpdateSecuritySettingsRequest represents the request to update security settings.
// Scalar fields are pointers so a partial PATCH only touches what it sends;
// slice fields keep their nil-vs-[] meaning (omitted => unchanged, [] => clear).
type UpdateSecuritySettingsRequest struct {
	// SSOEnforced is accepted only to refuse it explicitly: SSO enforcement is
	// set by the platform administrator per organization (RFC-022), and a
	// silently ignored field would look like it saved.
	SSOEnforced          *bool `json:"sso_enforced"`
	MFARequired          *bool `json:"mfa_required"`
	MFARequiredForAdmins *bool `json:"mfa_required_for_admins"`
	// StepUp replaces the re-verification policy: every tier's mode
	// (every_time, once_per_window, off) and window (10m, 1h, 4h, 8h,
	// session). Critical is every_time or once_per_window 10m.
	StepUp                *stepup.Policy `json:"step_up,omitempty"`
	IPWhitelist           []string       `json:"ip_whitelist"`
	AllowedDomains        []string       `json:"allowed_domains"`
	EmailVerificationMode *string        `json:"email_verification_mode" validate:"omitempty,oneof=auto always"`
	// RequireSensorLocalPolicyForPrivateTargets: see SecuritySettingsResponse.
	RequireSensorLocalPolicyForPrivateTargets *bool `json:"require_sensor_local_policy_for_private_targets"`
	// AllowSensorInteractsh / AllowSensorCustomTemplates: see
	// SecuritySettingsResponse. Turning one on is audited (critical) and
	// alerted.
	AllowSensorInteractsh      *bool `json:"allow_sensor_interactsh"`
	AllowSensorCustomTemplates *bool `json:"allow_sensor_custom_templates"`
	// ToolHTTPUserAgent / ForbidToolInsecureTLS: see SecuritySettingsResponse.
	// Allowing insecure TLS again is audited at high severity.
	ToolHTTPUserAgent     *string `json:"tool_http_user_agent" validate:"omitempty,max=256"`
	ForbidToolInsecureTLS *bool   `json:"forbid_tool_insecure_tls"`
	// CheckLeakedKeys: see SecuritySettingsResponse. Audited (critical) and
	// announced on every change.
	CheckLeakedKeys *bool `json:"check_leaked_keys"`
	// ToolHTTPHeaders replaces the organization's scan identification
	// headers (omitted: unchanged; []: none). Names are HTTP tokens (at most
	// 64 characters, case-insensitive, no duplicates), values printable ASCII
	// (at most 200 characters); connection, proxy and credential headers are
	// refused.
	ToolHTTPHeaders *[]scanident.Header `json:"tool_http_headers" validate:"omitempty,max=6"`
	// ToolHTTPUserAgents replaces the User-Agent rotation list (omitted:
	// unchanged; []: none). At most 200 distinct values of 1-256 printable
	// ASCII characters; not together with tool_http_user_agent.
	ToolHTTPUserAgents *[]string `json:"tool_http_user_agents" validate:"omitempty,max=200"`
	// ToolHTTPQuery replaces the identification query parameter (omitted:
	// unchanged; a blank name and value: none). Name and value are 1-64 of
	// letters, digits and . _ ~ -.
	ToolHTTPQuery *scanident.Query `json:"tool_http_query"`
	// ToolHTTPIdentificationRequired: see SecuritySettingsResponse.
	ToolHTTPIdentificationRequired *bool `json:"tool_http_identification_required"`
	// PersonalAccounts: allowed, allowed_with_mfa or blocked.
	PersonalAccounts *string `json:"personal_accounts" validate:"omitempty,oneof=allowed allowed_with_mfa blocked"`
	// Invitees: any, verified_domains or allow_list.
	Invitees *string `json:"invitees" validate:"omitempty,oneof=any verified_domains allow_list"`
	// ExternalAccessEndRequired: see SecuritySettingsResponse.
	ExternalAccessEndRequired *bool `json:"external_access_end_required"`
	// SSOExceptions replaces the list of members who may sign in without SSO
	// (with a second factor) while it is enforced.
	SSOExceptions *[]tenant.SSOException `json:"sso_exceptions" validate:"omitempty,max=100"`
	// JITRequiresApproval holds SSO newcomers until an administrator
	// approves them.
	JITRequiresApproval *bool `json:"jit_requires_approval"`
	// SSORequireMFAEvidence: see SecuritySettingsResponse.
	SSORequireMFAEvidence *bool `json:"sso_require_mfa_evidence"`
	// RevokeAPIKeysWithoutFactor also revokes the API keys of the members the
	// two-factor rule covers who have no second factor. Omitted keeps them.
	RevokeAPIKeysWithoutFactor bool `json:"revoke_api_keys_without_factor"`
}

// TwoFactorImpactResponse is what turning on a two-factor rule ends, and whom
// it touches.
type TwoFactorImpactResponse struct {
	// Connections of members without a second factor end with the rule.
	Connections int `json:"connections"`
	// APIKeys of the same members stay unless the change asks for them too.
	APIKeys int `json:"api_keys"`
	// People the rule covers. Left out when this server has no two-factor
	// sign-in, so the numbers are not known.
	People *tenant.TwoFactorPeople `json:"people,omitempty"`
}

// GetTwoFactorImpact handles GET /api/v1/organization/settings/security/two-factor-impact.
// A flag left out keeps its stored value.
//
// @Summary      What a two-factor rule would end
// @Description  Counts the connected applications of members without a second factor that end when the rule in the query is saved, and the API keys of the same members, which stay unless the change asks for them too. people counts whom the rule covers: set_up, by_provider and to_do add up to covered, cannot is a part of to_do, and you_to_do says that the caller has to act first. Nothing is changed. Owner only.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Param        mfa_required              query  bool  false  "Two-factor for everyone"
// @Param        mfa_required_for_admins   query  bool  false  "Two-factor for owners and administrators"
// @Param        sso_require_mfa_evidence  query  bool  false  "The identity provider must prove two-factor"
// @Success      200  {object}  TwoFactorImpactResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/security/two-factor-impact [get]
func (h *TenantHandler) GetTwoFactorImpact(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	q := r.URL.Query()
	input := tenantapp.UpdateSecuritySettingsInput{
		MFARequired:           parseQueryBool(q.Get("mfa_required")),
		MFARequiredForAdmins:  parseQueryBool(q.Get("mfa_required_for_admins")),
		SSORequireMFAEvidence: parseQueryBool(q.Get("sso_require_mfa_evidence")),
		RequesterSessionID:    middleware.GetSessionID(r.Context()),
	}
	conns, keys, err := h.service.TwoFactorImpact(r.Context(), tenantID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	people, err := h.service.TwoFactorPeople(r.Context(), tenantID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, TwoFactorImpactResponse{Connections: conns, APIKeys: keys, People: people})
}

// UpdateSecuritySettings handles PATCH /api/v1/tenants/{tenant}/settings/security
func (h *TenantHandler) UpdateSecuritySettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req UpdateSecuritySettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	if req.SSOEnforced != nil {
		apierror.Forbidden("SSO enforcement is managed by the application administrator").WriteJSON(w)
		return
	}

	clientIP := getClientIP(r)
	input := tenantapp.UpdateSecuritySettingsInput{
		MFARequired:           req.MFARequired,
		MFARequiredForAdmins:  req.MFARequiredForAdmins,
		IPWhitelist:           req.IPWhitelist,
		AllowedDomains:        req.AllowedDomains,
		EmailVerificationMode: req.EmailVerificationMode,
		RequireSensorLocalPolicyForPrivateTargets: req.RequireSensorLocalPolicyForPrivateTargets,
		AllowSensorInteractsh:                     req.AllowSensorInteractsh,
		AllowSensorCustomTemplates:                req.AllowSensorCustomTemplates,
		ToolHTTPUserAgent:                         req.ToolHTTPUserAgent,
		ForbidToolInsecureTLS:                     req.ForbidToolInsecureTLS,
		CheckLeakedKeys:                           req.CheckLeakedKeys,
		ToolHTTPHeaders:                           req.ToolHTTPHeaders,
		ToolHTTPUserAgents:                        req.ToolHTTPUserAgents,
		ToolHTTPQuery:                             req.ToolHTTPQuery,
		ToolHTTPIdentificationRequired:            req.ToolHTTPIdentificationRequired,
		PersonalAccounts:                          req.PersonalAccounts,
		Invitees:                                  req.Invitees,
		ExternalAccessEndRequired:                 req.ExternalAccessEndRequired,
		SSOExceptions:                             req.SSOExceptions,
		JITRequiresApproval:                       req.JITRequiresApproval,
		SSORequireMFAEvidence:                     req.SSORequireMFAEvidence,
		RevokeAPIKeysWithoutFactor:                req.RevokeAPIKeysWithoutFactor,
		StepUp:                                    req.StepUp,
		// Lockout guard: the saved IP allowlist must include this IP.
		RequesterIP: clientIP,
		// Lockout guard: "SSO must prove two-factor" must not refuse this
		// owner's own session.
		RequesterSessionID: middleware.GetSessionID(r.Context()),
	}

	actx := h.buildAuditContext(r)
	settings, ended, err := h.service.SaveSecuritySettings(settingsWriteCtx(r), tenantID.String(), input, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	etags := h.writeSectionETag(w, r, tenantID, tenant.SectionSecurity)
	if h.invalidateSecurityPolicy != nil {
		h.invalidateSecurityPolicy(tenantID.String())
	}

	settings, floor := h.service.ApplyMFAFloor(r.Context(), settings)
	resp := withSettingsETags(toSettingsResponse(settings), etags)
	resp.Security.CurrentIP = clientIP // security PATCH is owner-only
	resp.Security.LeakedKeyCheckForbidden = h.service.KeyCheckForbidden()
	resp.Security.PlatformMFAFloor = string(floor)
	resp.AccessEnded = ended
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// UpdateBrandingSettingsRequest represents the request to update branding settings.
// Fields are pointers so a partial PATCH only touches what it sends — omitted
// fields (e.g. the logo when only the color changes) are left untouched.
type UpdateBrandingSettingsRequest struct {
	PrimaryColor *string `json:"primary_color"`
	// No `url` tag — see note on UpdateGeneralSettingsRequest.Website.
	// BrandingSettings.Validate checks the URL when non-empty.
	LogoDarkURL *string `json:"logo_dark_url"`
	LogoData    *string `json:"logo_data"` // Base64 encoded logo (max 150KB)
}

// UpdateBrandingSettings handles PATCH /api/v1/tenants/{tenant}/settings/branding
func (h *TenantHandler) UpdateBrandingSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req UpdateBrandingSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := tenantapp.UpdateBrandingSettingsInput{
		PrimaryColor: req.PrimaryColor,
		LogoDarkURL:  req.LogoDarkURL,
		LogoData:     req.LogoData,
	}

	actx := h.buildAuditContext(r)
	settings, err := h.service.UpdateBrandingSettings(settingsWriteCtx(r), tenantID.String(), input, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	etags := h.writeSectionETag(w, r, tenantID, tenant.SectionBranding)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(withSettingsETags(toSettingsResponse(settings), etags))
}

// =============================================================================
// Pentest Settings Endpoints
// =============================================================================

// UpdatePentestSettingsRequest represents the request to update pentest settings.
type UpdatePentestSettingsRequest struct {
	CampaignTypes []tenant.ConfigOption `json:"campaign_types" validate:"dive"`
	Methodologies []tenant.ConfigOption `json:"methodologies" validate:"dive"`
	// RequireAuthorizationBeforeStart: absent = unchanged.
	RequireAuthorizationBeforeStart *bool `json:"require_authorization_before_start"`
	// TicketMaxTLP is the tracker TLP limit: absent = unchanged, "" = amber.
	TicketMaxTLP *string `json:"ticket_max_tlp"`
}

// FindingCorrelationSettingsRequest changes the correlation switches;
// absent = unchanged.
type FindingCorrelationSettingsRequest struct {
	AutoDisabled        *bool `json:"auto_disabled"`
	SuggestionsDisabled *bool `json:"suggestions_disabled"`
}

// GetFindingCorrelationSettings handles GET /api/v1/organization/settings/finding-correlation
//
//	@Summary	Finding correlation switches
//	@Tags		Tenants
//	@Produce	json
//	@Security	BearerAuth
//	@Success	200	{object}	tenant.FindingCorrelationSettings
//	@Router		/organization/settings/finding-correlation [get]
func (h *TenantHandler) GetFindingCorrelationSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	fc, err := h.service.GetFindingCorrelationSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fc)
}

// UpdateFindingCorrelationSettings handles PATCH /api/v1/organization/settings/finding-correlation
//
//	@Summary		Change the finding correlation switches
//	@Description	Turns automatic cross-rule correlation (a detection becomes a reversible duplicate of the same issue's primary) or its "possibly related" suggestions off or on. Audited.
//	@Tags			Tenants
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			request	body		FindingCorrelationSettingsRequest	true	"Switches"
//	@Success		200		{object}	tenant.FindingCorrelationSettings
//	@Router			/organization/settings/finding-correlation [patch]
func (h *TenantHandler) UpdateFindingCorrelationSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	var req FindingCorrelationSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	fc, err := h.service.UpdateFindingCorrelationSettings(settingsWriteCtx(r), tenantID.String(),
		tenantapp.UpdateFindingCorrelationSettingsInput{AutoDisabled: req.AutoDisabled, SuggestionsDisabled: req.SuggestionsDisabled},
		h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fc)
}

// FindingViewSettingsRequest changes the findings work-view defaults;
// absent = unchanged.
type FindingViewSettingsRequest struct {
	IncludeInformational *bool `json:"include_informational"`
}

// GetFindingViewSettings handles GET /api/v1/organization/settings/finding-views
//
//	@Summary	Findings work-view defaults
//	@Tags		Tenants
//	@Produce	json
//	@Security	BearerAuth
//	@Success	200	{object}	tenant.FindingViewSettings
//	@Router		/organization/settings/finding-views [get]
func (h *TenantHandler) GetFindingViewSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	fv, err := h.service.GetFindingViewSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fv)
}

// UpdateFindingViewSettings handles PATCH /api/v1/organization/settings/finding-views
//
//	@Summary		Change the findings work-view defaults
//	@Description	Whether the work views (Active, My queue, SLA breached) show informational findings for members who have not chosen for themselves. Needs triage leaves them out either way. Audited.
//	@Tags			Tenants
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			request	body		FindingViewSettingsRequest	true	"Defaults"
//	@Success		200		{object}	tenant.FindingViewSettings
//	@Router			/organization/settings/finding-views [patch]
func (h *TenantHandler) UpdateFindingViewSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	var req FindingViewSettingsRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	fv, err := h.service.UpdateFindingViewSettings(settingsWriteCtx(r), tenantID.String(),
		tenantapp.UpdateFindingViewSettingsInput{IncludeInformational: req.IncludeInformational},
		h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fv)
}

// GetPentestSettings handles GET /api/v1/tenants/{tenant}/settings/pentest
func (h *TenantHandler) GetPentestSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	ps, err := h.service.GetPentestSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionPentest)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ps)
}

// UpdatePentestSettings handles PATCH /api/v1/tenants/{tenant}/settings/pentest
func (h *TenantHandler) UpdatePentestSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req UpdatePentestSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := tenantapp.UpdatePentestSettingsInput{
		CampaignTypes: req.CampaignTypes,
		Methodologies: req.Methodologies,

		RequireAuthorizationBeforeStart: req.RequireAuthorizationBeforeStart,
		TicketMaxTLP:                    req.TicketMaxTLP,
	}

	actx := h.buildAuditContext(r)
	settings, err := h.service.UpdatePentestSettings(settingsWriteCtx(r), tenantID.String(), input, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	etags := h.writeSectionETag(w, r, tenantID, tenant.SectionPentest)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(withSettingsETags(toSettingsResponse(settings), etags))
}

// =============================================================================
// Risk Scoring Settings Endpoints
// =============================================================================

// GetRiskScoringSettings handles GET /api/v1/tenants/{tenant}/settings/risk-scoring
func (h *TenantHandler) GetRiskScoringSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	rs, err := h.service.GetRiskScoringSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionRiskScoring)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rs)
}

// UpdateRiskScoringSettings handles PATCH /api/v1/tenants/{tenant}/settings/risk-scoring
func (h *TenantHandler) UpdateRiskScoringSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	// A PATCH merges: a field or block the body omits keeps its stored value
	// (the body is decoded into the stored settings inside the write, so a
	// concurrent save is not overwritten). Decoding into an empty struct would
	// turn an omitted block into zeros. The service validates the merged
	// result (ValidateForSave) before saving.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	actx := h.buildAuditContext(r)
	settings, err := h.service.PatchRiskScoringSettings(settingsWriteCtx(r), tenantID.String(),
		func(cur *tenant.RiskScoringSettings) error {
			if err := json.Unmarshal(body, cur); err != nil {
				return fmt.Errorf("%w: invalid request body", shared.ErrValidation)
			}
			return nil
		}, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionRiskScoring)

	// The new settings take effect at once on this replica; the database
	// trigger recorded the change (scoring_changes) and queued every asset
	// (and, for the ownership floor, every open finding) for the workers.
	if h.assetService != nil {
		h.assetService.InvalidateScoringConfigCache(tenantID)
	}
	resp := map[string]any{"config": settings.RiskScoring, "recompute": "queued"}
	if h.scoringVersions != nil {
		if v, verr := h.scoringVersions.CurrentVersion(r.Context(), tenantID, scoring.KindAssetRisk); verr == nil {
			resp["scoring_version"] = v
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// GetRetestSettings handles GET /api/v1/organization/settings/retest.
// @Summary      Get auto-retest settings
// @Description  The tenant's auto-retest settings. auto_enabled is false until an admin turns it on; zero interval/cap mean the defaults (24 h, 200 per day).
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.RetestSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/retest [get]
func (h *TenantHandler) GetRetestSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	rs, err := h.service.GetRetestSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionRetest)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rs)
}

// UpdateRetestSettings handles PUT /api/v1/organization/settings/retest.
// @Summary      Update auto-retest settings
// @Description  Turns auto-retest on or off and sets its interval (6–168 h) and daily cap (1–2000). Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.RetestSettings  true  "Auto-retest settings"
// @Success      200     {object}  tenant.RetestSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/retest [put]
func (h *TenantHandler) UpdateRetestSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.RetestSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := req.Validate(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	rs, err := h.service.UpdateRetestSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionRetest)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rs)
}

// GetClosureSettings handles GET /api/v1/organization/settings/closure.
// @Summary      Get the closing mode
// @Description  How the platform closes findings without a person: mode auto (per the tier rule), review (every close is proposed to a person) or off; an empty mode means review. critical_auto_close lets a plain covered scan close critical, P0 and KEV findings in auto mode. The mode applies to every automatic close: a covered scan, a full default-branch scan, a full-coverage upload and a software version change (off keeps findings open and proposes nothing). The values are the ones in force; a waiting loosening is in pending_mode, pending_critical_auto_close and pending_at.
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.ClosureSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/closure [get]
func (h *TenantHandler) GetClosureSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	cs, err := h.service.GetClosureSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionClosure)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cs)
}

// UpdateClosureSettings handles PUT /api/v1/organization/settings/closure.
// @Summary      Update the closing mode
// @Description  Loosening (off to review or auto, review to auto, critical_auto_close on) needs a recent re-authentication, takes effect 24 hours later (pending_mode, pending_critical_auto_close and pending_at show it; until then the stricter policy applies), is audited at high severity and notifies owners and administrators; turning critical_auto_close on is for the owner only. Tightening is immediate and cancels a waiting loosening. Only mode and critical_auto_close are read. The mode decides every automatic close (covered scan, full default-branch scan, full-coverage upload, software version change): off keeps findings open, review proposes them in Ready to close, auto closes per the tier rule. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.ClosureSettings  true  "Closing mode"
// @Success      200     {object}  tenant.ClosureSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/closure [put]
func (h *TenantHandler) UpdateClosureSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.ClosureSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := req.Validate(); err != nil {
		apierror.BadRequest("Closing mode must be auto, review or off").WriteJSON(w)
		return
	}
	cs, err := h.service.UpdateClosureSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionClosure)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cs)
}

// CancelPendingClosureSettings handles DELETE /api/v1/organization/settings/closure/pending.
// @Summary      Cancel a waiting loosening of the closing mode
// @Description  Drops a loosening chosen less than 24 hours ago; the policy in force stays. Owner or administrator. Audited.
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.ClosureSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/closure/pending [delete]
func (h *TenantHandler) CancelPendingClosureSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	cs, err := h.service.CancelPendingClosureSettings(settingsWriteCtx(r), tenantID.String(), h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionClosure)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cs)
}

// GetVulnMatchingSettings handles GET /api/v1/organization/settings/vuln-matching.
// @Summary      Get vulnerability matching settings
// @Description  The organization's policy for findings created by matching its software inventory against published CVEs. Zero min_confidence and empty min_severity mean the defaults (65, high).
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.VulnMatchingSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/vuln-matching [get]
func (h *TenantHandler) GetVulnMatchingSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	vm, err := h.service.GetVulnMatchingSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionVulnMatching)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(vm)
}

// UpdateVulnMatchingSettings handles PUT /api/v1/organization/settings/vuln-matching.
// @Summary      Update vulnerability matching settings
// @Description  Turns vulnerability matching on or off and sets which matches become findings: minimum confidence (0-100), minimum severity (critical, high, medium, low; KEV or EPSS >= 0.1 always pass), distribution builds, internet-facing assets only, muted products (at most 100). Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.VulnMatchingSettings  true  "Vulnerability matching settings"
// @Success      200     {object}  tenant.VulnMatchingSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/vuln-matching [put]
func (h *TenantHandler) UpdateVulnMatchingSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.VulnMatchingSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := req.Validate(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	vm, err := h.service.UpdateVulnMatchingSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionVulnMatching)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(vm)
}

// GetCycleSettings handles GET /api/v1/organization/settings/cycles.
// @Summary      Get the CTEM cycle policy
// @Description  Whether closing a cycle needs its validation coverage to meet the coverage thresholds (enforce_coverage_slo, default false: the shortfall is only logged).
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.CycleSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/cycles [get]
func (h *TenantHandler) GetCycleSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	cs, err := h.service.GetCycleSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionCycles)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cs)
}

// UpdateCycleSettings handles PUT /api/v1/organization/settings/cycles.
// @Summary      Update the CTEM cycle policy
// @Description  Sets whether closing a cycle needs its validation coverage to meet the coverage thresholds. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.CycleSettings  true  "CTEM cycle policy"
// @Success      200     {object}  tenant.CycleSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/cycles [put]
func (h *TenantHandler) UpdateCycleSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.CycleSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	cs, err := h.service.UpdateCycleSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionCycles)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cs)
}

// GetEvidenceSettings handles GET /api/v1/organization/settings/evidence.
// @Summary      Get finding-evidence settings
// @Description  How long the encrypted secret values masked out of finding evidence are kept (secret_retention_days, default 30). After that the evidence stays readable but its masked values can no longer be revealed.
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.EvidenceSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/evidence [get]
func (h *TenantHandler) GetEvidenceSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	es, err := h.service.GetEvidenceSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionEvidence)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(es)
}

// UpdateEvidenceSettings handles PUT /api/v1/organization/settings/evidence.
// @Summary      Update finding-evidence settings
// @Description  Sets how long revealable secret values of finding evidence are kept (1–365 days; 0 = the default 30). Applies to evidence stored from now on. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.EvidenceSettings  true  "Evidence settings"
// @Success      200     {object}  tenant.EvidenceSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/evidence [put]
func (h *TenantHandler) UpdateEvidenceSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.EvidenceSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := req.Validate(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	es, err := h.service.UpdateEvidenceSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionEvidence)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(es)
}

// GetAssetLifecycleSettings handles
// GET /api/v1/tenants/{tenant}/settings/asset-lifecycle.
// Returns the zero-value struct when nothing has been configured so
// the UI can render defaults without a special "not configured"
// code-path.
func (h *TenantHandler) GetAssetLifecycleSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	al, err := h.service.GetAssetLifecycleSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionAssetLifecycle)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(al)
}

// UpdateAssetLifecycleSettings handles
// PUT /api/v1/tenants/{tenant}/settings/asset-lifecycle.
//
// DisallowUnknownFields rejects body typos — otherwise an admin who
// writes "stale_threshold_day" (singular) would see the request
// succeed with their value silently ignored.
func (h *TenantHandler) UpdateAssetLifecycleSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenant.AssetLifecycleSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	// The values only: whether a dry run was done is the tenant's stored
	// stamp, which the service merges before the full check (a stamp in the
	// body is ignored).
	if err := req.ValidateValues(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	settings, err := h.service.UpdateAssetLifecycleSettings(settingsWriteCtx(r), tenantID.String(), req, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionAssetLifecycle)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(settings.AssetLifecycle)
}

// GetOwnerConfirmationSettings handles
// GET /api/v1/organization/settings/owner-confirmation.
// @Summary      Get the owner confirmation policy
// @Description  Whether owners of key assets are asked to confirm they still own them, and how often. The zero value means on, every 180 days.
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.OwnerConfirmationSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/owner-confirmation [get]
func (h *TenantHandler) GetOwnerConfirmationSettings(w http.ResponseWriter, r *http.Request) {
	// The route names no organization: it is the session's.
	tenantID, ok := middleware.GetTenantIDFromContext(r.Context())
	if !ok {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	oc, err := h.service.GetOwnerConfirmationSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionOwnerConfirmation)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(oc)
}

// UpdateOwnerConfirmationSettings handles
// PUT /api/v1/organization/settings/owner-confirmation.
// @Summary      Update the owner confirmation policy
// @Description  Turns the periodic owner confirmation on or off and sets the interval (30 to 730 days, default 180). It never blocks anything. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.OwnerConfirmationSettings  true  "Owner confirmation policy"
// @Success      200     {object}  tenant.OwnerConfirmationSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/owner-confirmation [put]
func (h *TenantHandler) UpdateOwnerConfirmationSettings(w http.ResponseWriter, r *http.Request) {
	// The route names no organization: it is the session's.
	tenantID, ok := middleware.GetTenantIDFromContext(r.Context())
	if !ok {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	decoder.DisallowUnknownFields()
	var req tenant.OwnerConfirmationSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	oc, err := h.service.UpdateOwnerConfirmationSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionOwnerConfirmation)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(oc)
}

// DryRunAssetLifecycle handles
// POST /api/v1/tenants/{tenant}/settings/asset-lifecycle/dry-run.
//
// Returns the LifecycleRunReport without writing. On success the
// service stamps DryRunCompletedAt so the next PUT with Enabled=true
// passes validation. An enable-without-dry-run attempt returns 400
// from the domain validator.
func (h *TenantHandler) DryRunAssetLifecycle(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	if h.lifecycleWorker == nil {
		apierror.ServiceUnavailable("Asset lifecycle worker is not configured").WriteJSON(w)
		return
	}

	report, err := h.lifecycleWorker.Run(r.Context(), tenantID, true)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	if err := h.service.StampAssetLifecycleDryRunCompleted(r.Context(), tenantID.String()); err != nil {
		// Non-fatal: dry-run data is still useful even if we can't
		// stamp the timestamp. Log and return the report.
		h.logger.Warn("failed to stamp dry-run completion; ignoring",
			"tenant_id", tenantID.String(),
			"error", err,
		)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

// PreviewRiskScoringChanges handles POST /api/v1/tenants/{tenant}/settings/risk-scoring/preview
func (h *TenantHandler) PreviewRiskScoringChanges(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	// A whole-organization dry run: limited per tenant (scoring_preview_limit.go).
	if ok, retryAfter := h.previewLimit.allow(tenantID.String(), time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		apierror.TooManyRequests(fmt.Sprintf("The scoring preview is limited to %d per minute. Try again in %d seconds.",
			scoringPreviewPerMinute, retryAfter)).WriteJSON(w)
		return
	}

	if h.assetService == nil {
		apierror.InternalServerError("Asset service not configured").WriteJSON(w)
		return
	}

	// The preview shows what the save would do, so it reads the body the same
	// way: omitted fields keep the stored value.
	current, err := h.service.GetRiskScoringSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	req := *current
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := req.ValidateForSave(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}

	config := assetapp.MapTenantToAssetScoringConfig(&req)
	assets, err := h.assetService.PreviewRiskImpact(r.Context(), tenantID, config)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	resp := map[string]any{"assets": assets, "affects_priority": false}

	// Of the risk scoring settings only the ownership floor feeds finding
	// priority: preview the open findings when it would change.
	if current.FloorUnownedAtP2 != req.FloorUnownedAtP2 && h.priorityPreview != nil {
		findings, perr := h.priorityPreview.PreviewOwnershipFloor(r.Context(), tenantID, req.FloorUnownedAtP2, h.previewDeadlines(r.Context(), tenantID))
		if perr != nil {
			h.handleServiceError(w, perr)
			return
		}
		resp["affects_priority"] = true
		resp["findings"] = findings
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// previewDeadlines adapts the tenant's SLA policies to the preview: the
// deadline a finding would get with a class, counted from now. Nil when no
// SLA source is wired (deadlines are then not counted).
func (h *TenantHandler) previewDeadlines(ctx context.Context, tenantID shared.ID) findingapp.DeadlineFor {
	if h.slaDeadlines == nil {
		return nil
	}
	fn, err := h.slaDeadlines.SLADeadlineFunc(ctx, tenantID.String())
	if err != nil {
		return nil
	}
	return func(f *vulnerability.Finding, class vulnerability.PriorityClass, now time.Time) time.Time {
		aid := ""
		if !f.AssetID().IsZero() {
			aid = f.AssetID().String()
		}
		practice := ""
		if f.Practice() == vulnerability.PracticeCompliance {
			practice = string(vulnerability.PracticeCompliance)
		}
		d, derr := fn(aid, practice, string(class), f.Severity(), now)
		if derr != nil {
			return time.Time{}
		}
		return d
	}
}

// RecalculateRiskScores handles POST /api/v1/tenants/{tenant}/settings/risk-scoring/recalculate
func (h *TenantHandler) RecalculateRiskScores(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	if h.assetService == nil {
		apierror.InternalServerError("Asset service not configured").WriteJSON(w)
		return
	}

	// Rate limit: max 1 recalculation per 5 minutes per tenant
	tenantKey := tenantID.String()
	now := time.Now()
	if lastRun, ok := recalculateLastRun.Load(tenantKey); ok {
		lastTime, ok := lastRun.(time.Time)
		if !ok {
			recalculateLastRun.Delete(tenantKey)
			lastTime = time.Time{}
		}
		elapsed := now.Sub(lastTime)
		if elapsed < recalculateCooldown {
			retryAfter := int(math.Ceil(recalculateCooldown.Seconds() - elapsed.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			apierror.TooManyRequests(
				fmt.Sprintf("Risk score recalculation is limited to once every %d minutes. Try again in %d seconds.",
					int(recalculateCooldown.Minutes()), retryAfter),
			).WriteJSON(w)
			return
		}
	}

	actx := h.buildAuditContext(r)

	// Queue every live asset; the asset-risk-score worker rescores them.
	queued, err := h.assetService.EnqueueRiskRescore(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Record successful recalculation time for rate limiting
	recalculateLastRun.Store(tenantKey, time.Now())

	// Audit log the recalculation
	event := auditsvc.NewSuccessEvent(audit.ActionTenantRiskScoresRecalculated, audit.ResourceTypeTenant, tenantKey).
		WithMessage(fmt.Sprintf("Risk scores queued for recalculation (%d assets)", queued)).
		WithMetadata("assets_queued", queued).
		WithSeverity(audit.SeverityMedium)
	h.service.LogAuditEvent(r.Context(), actx, event)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"assets_queued": queued,
	})
}

// ModelChangeAsset is one asset behind the change of the priority model.
type ModelChangeAsset struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Class        string `json:"priority_class"`
	OpenFindings int    `json:"open_findings"`
	Exposure     string `json:"exposure"`
}

// ModelChange is what the newest priority model did to the open findings of
// the organization. Limited: the reader does not see every asset.
type ModelChange struct {
	ID                 int64              `json:"id"`
	Limited            bool               `json:"limited"`
	At                 time.Time          `json:"at"`
	Finished           bool               `json:"finished"`
	Checked            int                `json:"findings_checked"`
	Raised             int                `json:"findings_raised"`
	RaisedToP0         int                `json:"raised_to_p0"`
	Lowered            int                `json:"findings_lowered"`
	DeadlinesTightened int                `json:"deadlines_tightened"`
	Assets             []ModelChangeAsset `json:"assets"`
	AssetsTotal        int                `json:"assets_total"`
}

// LastModelChangeResponse has a null change when no finding moved.
type LastModelChangeResponse struct {
	Change *ModelChange `json:"change"`
}

// GetLastModelChange handles GET /api/v1/organization/settings/risk-scoring/last-model-change
//
//	@Summary	What the newest priority model did to the open findings
//	@Tags		Tenants
//	@Produce	json
//	@Security	BearerAuth
//	@Success	200	{object}	LastModelChangeResponse
//	@Router		/organization/settings/risk-scoring/last-model-change [get]
func (h *TenantHandler) GetLastModelChange(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	var resp LastModelChangeResponse
	if h.priorityPreview != nil && h.scoringVersions != nil {
		c, err := h.priorityPreview.LastModelChange(r.Context(), tenantID, h.scoringVersions)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		if c != nil {
			resp.Change = &ModelChange{ID: c.ChangeID, Limited: c.Limited, At: c.At.UTC(), Finished: c.Finished, Checked: c.Checked, Raised: c.Raised,
				RaisedToP0: c.RaisedToP0, Lowered: c.Lowered, DeadlinesTightened: c.DeadlinesTightened,
				Assets: make([]ModelChangeAsset, 0, len(c.Assets)), AssetsTotal: c.AssetsTotal}
			for _, a := range c.Assets {
				resp.Change.Assets = append(resp.Change.Assets, ModelChangeAsset{ID: a.ID.String(), Name: a.Name, Class: a.Class, OpenFindings: a.OpenFindings, Exposure: a.Exposure})
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// GetRiskScoringPresets handles GET /api/v1/tenants/{tenant}/settings/risk-scoring/presets
func (h *TenantHandler) GetRiskScoringPresets(w http.ResponseWriter, r *http.Request) {
	presets := tenant.AllRiskScoringPresets

	type presetResponse struct {
		Name   string                     `json:"name"`
		Config tenant.RiskScoringSettings `json:"config"`
	}

	result := make([]presetResponse, 0, len(presets))
	for name, config := range presets {
		result = append(result, presetResponse{
			Name:   name,
			Config: config,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// =============================================================================
// Module Management
// =============================================================================

// TenantModuleResponse represents a module with tenant-specific state.
type TenantModuleResponse struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Icon         string `json:"icon,omitempty"`
	Category     string `json:"category"`
	DisplayOrder int    `json:"display_order"`
	IsCore       bool   `json:"is_core"`
	IsEnabled    bool   `json:"is_enabled"`
	// Entitled: the module is available for the organization; one that is
	// not cannot be switched on here.
	Entitled      bool                      `json:"entitled"`
	ReleaseStatus string                    `json:"release_status"`
	SubModules    []TenantSubModuleResponse `json:"sub_modules,omitempty"`
}

// TenantSubModuleResponse represents a sub-module in the response.
type TenantSubModuleResponse struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Icon          string `json:"icon,omitempty"`
	ReleaseStatus string `json:"release_status"`
	IsEnabled     bool   `json:"is_enabled"`
}

// TenantModuleListResponse wraps the module list with summary.
type TenantModuleListResponse struct {
	Modules []TenantModuleResponse      `json:"modules"`
	Summary TenantModuleSummaryResponse `json:"summary"`
}

// TenantModuleSummaryResponse provides module counts.
type TenantModuleSummaryResponse struct {
	Total    int `json:"total"`
	Enabled  int `json:"enabled"`
	Disabled int `json:"disabled"`
	Core     int `json:"core"`
}

// UpdateTenantModulesRequest is the request body for toggling modules.
type UpdateTenantModulesRequest struct {
	Modules []ModuleToggleRequest `json:"modules" validate:"required,min=1,dive"`
}

// ModuleToggleRequest represents a single module toggle.
type ModuleToggleRequest struct {
	ModuleID  string `json:"module_id" validate:"required"`
	IsEnabled bool   `json:"is_enabled"`
}

// GetTenantModules handles GET /api/v1/tenants/{tenant}/settings/modules
func (h *TenantHandler) GetTenantModules(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}

	// ETag based on module-config version. Same module state across
	// tenant admins → same ETag → 304s on repeat fetches. Mutations
	// bump the version via ModuleService.notifyModuleChange.
	moduleToken := h.moduleService.ETagToken(r.Context(), tenantID.String())
	// Include tenant prefix in etag — see bootstrap_handler comment.
	tidStr := tenantID.String()
	if len(tidStr) > 8 {
		tidStr = tidStr[:8]
	}
	etag := fmt.Sprintf(`"t%s-m%s"`, tidStr, moduleToken)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	config, err := h.moduleService.GetTenantModuleConfig(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toTenantModuleListResponse(config))
}

// ValidateTenantModuleToggle handles POST /settings/modules/validate —
// dry-run of the toggle validation. Returns structured blockers +
// warnings + required so the UI can render a confirmation modal
// BEFORE the tenant admin commits the toggle. No state change.
func (h *TenantHandler) ValidateTenantModuleToggle(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}

	var req UpdateTenantModulesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	updates := make([]moduleTypes.TenantModuleUpdate, len(req.Modules))
	for i, m := range req.Modules {
		updates[i] = moduleTypes.TenantModuleUpdate{
			ModuleID:  m.ModuleID,
			IsEnabled: m.IsEnabled,
		}
	}

	result, err := h.moduleService.ValidateToggle(r.Context(), tenantID.String(), updates)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// GetModuleDependencyGraph handles GET /api/v1/modules/graph.
// Returns the platform-wide module dependency graph (static, loaded from
// pkg/domain/module/dependency.go). The UI consumes this to render the
// Settings → Modules page with dependency badges and to surface
// "disabling X will also affect Y, Z" confirmation dialogs.
func (h *TenantHandler) GetModuleDependencyGraph(w http.ResponseWriter, r *http.Request) {
	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}
	graph := h.moduleService.GetDependencyGraph(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(graph)
}

// UpdateTenantModules handles PATCH /api/v1/tenants/{tenant}/settings/modules
func (h *TenantHandler) UpdateTenantModules(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}

	var req UpdateTenantModulesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Convert to domain types
	updates := make([]moduleTypes.TenantModuleUpdate, len(req.Modules))
	for i, m := range req.Modules {
		updates[i] = moduleTypes.TenantModuleUpdate{
			ModuleID:  m.ModuleID,
			IsEnabled: m.IsEnabled,
		}
	}

	actx := h.buildAuditContext(r)
	config, err := h.moduleService.UpdateTenantModules(r.Context(), tenantID.String(), updates, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toTenantModuleListResponse(config))
}

// ResetTenantModules handles POST /api/v1/tenants/{tenant}/settings/modules/reset
func (h *TenantHandler) ResetTenantModules(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	config, err := h.moduleService.ResetTenantModules(r.Context(), tenantID.String(), actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toTenantModuleListResponse(config))
}

// ListModulePresets handles GET /api/v1/tenants/{tenant}/settings/modules/presets.
// Returns the static preset catalog so the UI can render the picker.
// Does NOT require tenant context for reads, but gated behind
// RequireTeamAdmin so the persona copy isn't exposed to
// unauthenticated probes.
func (h *TenantHandler) ListModulePresets(w http.ResponseWriter, r *http.Request) {
	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}
	presets := h.moduleService.ListModulePresets(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"presets": presets})
}

// PreviewModulePreset handles POST /.../settings/modules/presets/{presetId}/preview.
// Dry-run — returns what would change if the preset were applied.
func (h *TenantHandler) PreviewModulePreset(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}
	presetID := r.PathValue("presetId")
	if presetID == "" {
		apierror.BadRequest("preset id is required").WriteJSON(w)
		return
	}

	diff, err := h.moduleService.PreviewPreset(r.Context(), tenantID.String(), presetID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(diff)
}

// ApplyModulePreset handles POST /.../settings/modules/presets/{presetId}/apply.
// Writes the preset into tenant_modules via UpdateTenantModules (same
// validation and audit as manual toggles).
func (h *TenantHandler) ApplyModulePreset(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	if h.moduleService == nil {
		apierror.InternalServerError("Module service not configured").WriteJSON(w)
		return
	}
	presetID := r.PathValue("presetId")
	if presetID == "" {
		apierror.BadRequest("preset id is required").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	config, err := h.moduleService.ApplyPreset(r.Context(), tenantID.String(), presetID, actx)
	if err != nil {
		// Dependency-violation errors get the same structured JSON body
		// as manual UpdateTenantModules so the UI can reuse its handler.
		var toggleErr *module.ToggleError
		if errors.As(err, &toggleErr) {
			writeToggleErrorJSON(w, toggleErr)
			return
		}
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toTenantModuleListResponse(config))
}

func toTenantModuleListResponse(config *module.TenantModuleConfigOutput) TenantModuleListResponse {
	modules := make([]TenantModuleResponse, 0, len(config.Modules))
	for _, info := range config.Modules {
		m := info.Module
		resp := TenantModuleResponse{
			ID:            m.ID(),
			Name:          m.Name(),
			Description:   m.Description(),
			Icon:          m.Icon(),
			Category:      m.Category(),
			DisplayOrder:  m.DisplayOrder(),
			IsCore:        m.IsCore(),
			IsEnabled:     info.IsEnabled,
			Entitled:      info.Entitled,
			ReleaseStatus: string(m.ReleaseStatus()),
		}

		if len(info.SubModules) > 0 {
			resp.SubModules = make([]TenantSubModuleResponse, 0, len(info.SubModules))
			for _, sub := range info.SubModules {
				resp.SubModules = append(resp.SubModules, TenantSubModuleResponse{
					ID:            sub.Module.ID(),
					Name:          sub.Module.Name(),
					Description:   sub.Module.Description(),
					Icon:          sub.Module.Icon(),
					ReleaseStatus: string(sub.Module.ReleaseStatus()),
					IsEnabled:     sub.IsEnabled,
				})
			}
		}

		modules = append(modules, resp)
	}

	return TenantModuleListResponse{
		Modules: modules,
		Summary: TenantModuleSummaryResponse{
			Total:    config.Summary.Total,
			Enabled:  config.Summary.Enabled,
			Disabled: config.Summary.Disabled,
			Core:     config.Summary.Core,
		},
	}
}

// =============================================================================
// Asset Identity Settings Endpoints (RFC-001)
// =============================================================================

// GetAssetIdentitySettings handles GET /api/v1/tenants/{tenant}/settings/asset-identity
func (h *TenantHandler) GetAssetIdentitySettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	settings, err := h.service.GetTenantSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionAssetIdentity)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(settings.AssetIdentity)
}

// UpdateAssetIdentitySettings handles PATCH /api/v1/tenants/{tenant}/settings/asset-identity
func (h *TenantHandler) UpdateAssetIdentitySettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTeamID(r.Context())
	if tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}

	var req struct {
		StaleAssetDays int `json:"stale_asset_days"`
		MaxIPsPerAsset int `json:"max_ips_per_asset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate bounds
	if req.StaleAssetDays < 0 || req.StaleAssetDays > 365 {
		apierror.BadRequest("stale_asset_days must be 0-365 (0 = system default)").WriteJSON(w)
		return
	}
	if req.MaxIPsPerAsset < 0 || req.MaxIPsPerAsset > 100 {
		apierror.BadRequest("max_ips_per_asset must be 0-100 (0 = system default)").WriteJSON(w)
		return
	}

	actx := h.buildAuditContext(r)
	updated, err := h.service.UpdateAssetIdentitySettings(settingsWriteCtx(r), tenantID.String(), tenant.AssetIdentitySettings{
		StaleAssetDays: req.StaleAssetDays,
		MaxIPsPerAsset: req.MaxIPsPerAsset,
	}, actx)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionAssetIdentity)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(updated.AssetIdentity)
}

// memberKindOrInternal maps an unset kind to internal.
func memberKindOrInternal(k tenant.MemberKind) tenant.MemberKind {
	if k.IsValid() {
		return k
	}
	return tenant.MemberKindInternal
}

func nonNilSSOExceptions(in []tenant.SSOException) []tenant.SSOException {
	if in == nil {
		return []tenant.SSOException{}
	}
	return in
}

// memberKindFilter accepts ?kind=internal|external (RFC-058); anything else
// lists every member.
func memberKindFilter(v string) string {
	switch v {
	case string(tenant.MemberKindInternal), string(tenant.MemberKindExternal):
		return v
	default:
		return ""
	}
}

// GetEmergingThreatSettings handles GET /api/v1/organization/settings/emerging-threats.
// @Summary      Get emerging-threat alert settings
// @Description  The organization's emerging-threat alert policy with its defaults filled: thresholds, digest hour (organization time), quiet hours, whether possibly affected assets may page and whether external messages name assets.
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  tenant.EmergingThreatSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/emerging-threats [get]
func (h *TenantHandler) GetEmergingThreatSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	es, err := h.service.GetEmergingThreatSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionEmergingThreats)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(es)
}

// UpdateEmergingThreatSettings handles PUT /api/v1/organization/settings/emerging-threats.
// @Summary      Update emerging-threat alert settings
// @Description  Turns emerging-threat alerts on or off and sets the immediate threshold (60-90), the digest threshold (20-60), the digest hour (0-23), quiet hours and their override score (70-100), whether possibly affected assets may page, and whether external messages name up to five assets (off by default). Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body    body      tenant.EmergingThreatSettings  true  "Emerging-threat alert settings"
// @Success      200     {object}  tenant.EmergingThreatSettings
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/emerging-threats [put]
func (h *TenantHandler) UpdateEmergingThreatSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	var req tenant.EmergingThreatSettings
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := req.Validate(); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	es, err := h.service.UpdateEmergingThreatSettings(settingsWriteCtx(r), tenantID.String(), req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionEmergingThreats)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(es)
}

// readEmailVerificationMode reports the stored mode; the retired "never" reads
// as "auto" (no organization setting skips verification any more).
func readEmailVerificationMode(m tenant.EmailVerificationMode) string {
	if m == tenant.EmailVerificationNever {
		return string(tenant.EmailVerificationAuto)
	}
	return string(m)
}
