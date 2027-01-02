package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/passwordlink"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// AdminOrganizationHandler serves the platform admin's Organizations API
// (RFC-022 Phase 2): list, view and create organizations, and set SSO
// enforcement per organization. SAML, identity-provider and verified-domain
// setup reuse the tenant SSO handlers under AdminTenantScope.
type AdminOrganizationHandler struct {
	orgs      admin.OrganizationReader
	tenants   *tenantapp.TenantService
	users     user.Repository
	validator *validator.Validator
	logger    *logger.Logger
	// provisioning creates accounts (organization users, and the owner of a
	// new organization) — the same service organization admins use.
	provisioning *tenantapp.UserProvisioningService
	// stepUp checks a fresh console authenticator code for owner recovery.
	stepUp StepUpVerifier
	// emailDelivery reports whether the installation can send email. Without
	// email the console hands the owner's set-password link over itself and
	// tells the administrator that an invited account is not told.
	emailDelivery func() bool
	// appBaseURL is the web app's address (where an invited account signs in
	// and accepts); not a secret.
	appBaseURL string
	// roster tells the other platform administrators of an owner email change.
	roster adminRosterNotifier
	// approvals is the second platform owner's approval of an owner recovery
	// soon after the platform blocked an owner. Nil refuses that recovery.
	approvals ownerRecoveryGate
}

// ownerRecoveryGate is the four-eyes gate, with who may approve what.
type ownerRecoveryGate interface {
	approvalGate
	// Approvable reports whether somebody else can approve action on target.
	Approvable(ctx context.Context, actor *admin.AdminUser, action admin.ApprovalAction, target string) (bool, error)
}

// WithApprovals wires the second platform owner's approval.
func (h *AdminOrganizationHandler) WithApprovals(g ownerRecoveryGate) *AdminOrganizationHandler {
	h.approvals = g
	return h
}

// approveOwnerRecovery asks for a second platform owner's approval when the
// platform blocked an owner of the organization recently. Without somebody else
// who was a platform owner before the block it is refused until the time has
// passed. It writes
// the refusal and returns ok=false when the recovery must not run; a nil grant
// means none was needed.
func (h *AdminOrganizationHandler) approveOwnerRecovery(w http.ResponseWriter, r *http.Request, orgID shared.ID, email, reason string) (*adminapproval.Grant, bool) {
	blockedAt, err := h.provisioning.OwnerRecoveryApprovalFor(r.Context(), orgID)
	if err != nil {
		h.writeCreateOwnerError(w, err, true)
		return nil, false
	}
	if blockedAt == nil {
		return nil, true
	}
	actor := middleware.GetAdminUser(r.Context())
	if h.approvals == nil {
		writeOwnerBlockedRecently(w, *blockedAt)
		return nil, false
	}
	target := admin.OwnerRecoveryTarget(orgID, email, *blockedAt)
	if !admin.ApprovalOwnerRecovery.ValidTarget(target) {
		apierror.BadRequest("Give a valid, shorter email address.").WriteJSON(w)
		return nil, false
	}
	approvable, err := h.approvals.Approvable(r.Context(), actor, admin.ApprovalOwnerRecovery, target)
	if err != nil {
		h.logger.Error("owner recovery approval", "error", sanitizeLogField(err.Error()))
		apierror.ServiceUnavailable("The approval check could not run, so the change was not made. Try again.").WriteJSON(w)
		return nil, false
	}
	if !approvable {
		writeOwnerBlockedRecently(w, *blockedAt)
		return nil, false
	}
	grant, ok := requireSecondApprovalWithReason(w, r, h.approvals, actor, admin.ApprovalOwnerRecovery, target, reason, h.logger)
	if !ok {
		return nil, false
	}
	if grant == nil || grant.ApprovalID == nil {
		// The other platform owner went away in between: nobody approved.
		writeOwnerBlockedRecently(w, *blockedAt)
		return nil, false
	}
	return grant, true
}

// OwnerBlockedRecentlyDetails are the details of an OWNER_BLOCKED_RECENTLY
// refusal.
type OwnerBlockedRecentlyDetails struct {
	// Until is when an owner recovery no longer needs an approval.
	Until time.Time `json:"until"`
}

func writeOwnerBlockedRecently(w http.ResponseWriter, blockedAt time.Time) {
	until := blockedAt.Add(tenant.OwnerRecoveryAfterBlock).UTC()
	apierror.New(http.StatusConflict, "OWNER_BLOCKED_RECENTLY", fmt.Sprintf(
		"An owner of this organization was blocked here, so a new owner can be created from %s UTC. To restore the organization sooner, unblock the owner.",
		until.Format("2 January 2006, 15:04"))).WithDetails(OwnerBlockedRecentlyDetails{Until: until}).WriteJSON(w)
}

// WithEmailDelivery says whether the installation can send email.
func (h *AdminOrganizationHandler) WithEmailDelivery(f func() bool) *AdminOrganizationHandler {
	h.emailDelivery = f
	return h
}

// WithAppBaseURL sets the web app's address, used for the page where an
// invited account accepts the ownership of an organization.
func (h *AdminOrganizationHandler) WithAppBaseURL(base string) *AdminOrganizationHandler {
	h.appBaseURL = strings.TrimSuffix(strings.TrimSpace(base), "/")
	return h
}

func (h *AdminOrganizationHandler) emailOn() bool {
	return h.emailDelivery != nil && h.emailDelivery()
}

// withDelivery adds what only an organization's own page and the create
// answers carry: whether email can be sent and, for an open invitation, the
// address where the invitee accepts.
func (h *AdminOrganizationHandler) withDelivery(o *AdminOrganizationResponse) {
	on := h.emailOn()
	o.EmailDelivery = &on
	h.withAcceptURL(o.OwnerInvitation)
}

func (h *AdminOrganizationHandler) withAcceptURL(inv *AdminOwnerInvitationResponse) {
	if inv == nil || h.appBaseURL == "" {
		return
	}
	if inv.Status == string(tenant.OwnerInvitationPending) || inv.Status == string(tenant.OwnerInvitationExpired) {
		inv.AcceptURL = h.appBaseURL + "/ownership-invitations"
	}
}

// WithStepUp wires the console step-up check (owner recovery needs it).
func (h *AdminOrganizationHandler) WithStepUp(v StepUpVerifier) *AdminOrganizationHandler {
	h.stepUp = v
	return h
}

// WithUserProvisioning wires administrator-created accounts.
func (h *AdminOrganizationHandler) WithUserProvisioning(svc *tenantapp.UserProvisioningService) *AdminOrganizationHandler {
	h.provisioning = svc
	return h
}

// NewAdminOrganizationHandler creates the handler.
func NewAdminOrganizationHandler(orgs admin.OrganizationReader, tenants *tenantapp.TenantService, users user.Repository, v *validator.Validator, log *logger.Logger) *AdminOrganizationHandler {
	return &AdminOrganizationHandler{orgs: orgs, tenants: tenants, users: users, validator: v, logger: log.With("handler", "admin_organization")}
}

// TenantExists reports whether an organization exists; used by AdminTenantScope.
func (h *AdminOrganizationHandler) TenantExists(ctx context.Context, id shared.ID) error {
	_, err := h.orgs.GetOrganization(ctx, id)
	return err
}

// AdminOrganizationResponse is one organization in the admin console.
type AdminOrganizationResponse struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Slug          string    `json:"slug"`
	Description   string    `json:"description,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ActiveMembers int       `json:"active_members"`
	// LastMemberSignInAt: the latest sign-in of any active member (per
	// account, so a sign-in for another organization counts); absent when
	// nobody signed in yet.
	LastMemberSignInAt *time.Time `json:"last_member_sign_in_at,omitempty"`
	// OwnerEmails is on the organization's own page only (GET one), for
	// ops_admin and above, and that view is audited; the list never carries
	// it. OwnerDomains (the list's owner column) is for ops_admin and above.
	// OwnerCount is always there.
	OwnerEmails             []string `json:"owner_emails"`
	OwnerDomains            []string `json:"owner_domains"`
	OwnerCount              int      `json:"owner_count"`
	SAMLEnabled             bool     `json:"saml_enabled"`
	ActiveIdentityProviders int      `json:"active_identity_providers"`
	VerifiedDomains         int      `json:"verified_domains"`
	SSOEnforced             bool     `json:"sso_enforced"`
	// LimitsApply: at least one limit or feature deny is set.
	LimitsApply bool `json:"limits_apply"`
	// Status is the platform status: active or suspended. The suspension
	// reason is free text written by an administrator: ops_admin and above
	// only.
	Status          string     `json:"status"`
	SuspendedAt     *time.Time `json:"suspended_at,omitempty"`
	SuspendedReason string     `json:"suspended_reason,omitempty"`
	// DeletionDueAt: an owner scheduled the deletion for this time.
	DeletionDueAt *time.Time `json:"deletion_due_at,omitempty"`
	// OwnerInvitation is the newest ownership invitation while it matters:
	// any status but accepted. The invitee's address is for ops_admin and
	// above only.
	OwnerInvitation *AdminOwnerInvitationResponse `json:"owner_invitation,omitempty"`
	// EmailDelivery: the installation can send email (the organization's own
	// page and the create answer only). False: an invited account is not told
	// by email, and a new owner's set-password link is handed over by the
	// administrator (POST /admin/platform-users/{user_id}/setup-link).
	EmailDelivery *bool `json:"email_delivery,omitempty"`
}

// AdminOwnerInvitationResponse is an ownership invitation of an organization
// waiting for its first owner (docs/architecture/organization-ownership-invitations.md).
type AdminOwnerInvitationResponse struct {
	// Status: pending, expired, declined or canceled (accepted ones are not
	// shown: the organization has its owner).
	Status       string `json:"status"`
	InviteeEmail string `json:"invitee_email,omitempty"`
	// SendCount: how many times it was sent; ResendsLeft how many more are
	// allowed; ResendAvailableAt the earliest next send.
	SendCount         int        `json:"send_count"`
	ResendsLeft       int        `json:"resends_left"`
	ResendAvailableAt *time.Time `json:"resend_available_at,omitempty"`
	ExpiresAt         time.Time  `json:"expires_at"`
	// LastSentAt is absent when the invitee was never emailed (SendCount 0:
	// the installation cannot send email).
	LastSentAt  *time.Time `json:"last_sent_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	RespondedAt *time.Time `json:"responded_at,omitempty"`
	// AcceptURL is the web app page where the invitee accepts after signing
	// in (open invitations on the organization's own page). Not a secret:
	// the invitation is bound to the account, so the page shows it to the
	// invitee only.
	AcceptURL string `json:"accept_url,omitempty"`
}

// toAdminOwnerInvitationResponse renders the summary; nil for none or an
// accepted one.
func toAdminOwnerInvitationResponse(i *admin.OwnerInvitationSummary, personalData bool) *AdminOwnerInvitationResponse {
	if i == nil || i.Status == string(tenant.OwnerInvitationAccepted) {
		return nil
	}
	out := &AdminOwnerInvitationResponse{
		Status: i.Status, SendCount: i.SendCount, ExpiresAt: i.ExpiresAt, LastSentAt: i.LastSentAt,
		CreatedAt: i.CreatedAt, RespondedAt: i.RespondedAt,
	}
	if personalData {
		out.InviteeEmail = i.InviteeEmail
	}
	if i.Status == string(tenant.OwnerInvitationPending) || i.Status == string(tenant.OwnerInvitationExpired) {
		out.ResendsLeft = max(tenant.OwnerInvitationMaxSends-i.SendCount, 0)
		if out.ResendsLeft > 0 && i.LastSentAt != nil {
			at := i.LastSentAt.Add(tenant.OwnerInvitationResendInterval)
			out.ResendAvailableAt = &at
		}
	}
	return out
}

// toAdminOwnerInvitationFromDomain renders a just-written invitation.
func toAdminOwnerInvitationFromDomain(inv *tenant.OwnerInvitation) *AdminOwnerInvitationResponse {
	if inv == nil {
		return nil
	}
	return toAdminOwnerInvitationResponse(&admin.OwnerInvitationSummary{
		Status: string(inv.Status), InviteeEmail: inv.InviteeEmail, SendCount: inv.SendCount,
		ExpiresAt: inv.ExpiresAt, LastSentAt: inv.LastSentAt, CreatedAt: inv.CreatedAt, RespondedAt: inv.RespondedAt,
	}, true)
}

// AdminOrganizationListResponse is a page of organizations.
type AdminOrganizationListResponse struct {
	Data       []AdminOrganizationResponse `json:"data"`
	Total      int                         `json:"total"`
	Page       int                         `json:"page"`
	PerPage    int                         `json:"per_page"`
	TotalPages int                         `json:"total_pages"`
}

// AdminCreateOrganizationRequest creates an organization. When owner_email has
// no account yet, one is created for the owner with a one-time
// set-password link.
type AdminCreateOrganizationRequest struct {
	Name        string `json:"name" validate:"required,min=2,max=100"`
	Slug        string `json:"slug" validate:"required,min=3,max=100,slug"`
	Description string `json:"description" validate:"max=500"`
	OwnerEmail  string `json:"owner_email" validate:"required,email"`
	OwnerName   string `json:"owner_name" validate:"max=255"`
}

// AdminOwnerSetupResponse describes the owner account created with an
// organization. SetupToken is present only when the organization cannot send
// email at all; when it can, the link is only ever emailed (EmailFailed
// reports a failed send, recovered with forgot-password).
type AdminOwnerSetupResponse struct {
	EmailSent      bool       `json:"email_sent"`
	EmailFailed    bool       `json:"email_failed,omitempty"`
	SetupToken     string     `json:"setup_token,omitempty"`
	SetupExpiresAt *time.Time `json:"setup_expires_at,omitempty"`
	// SetupURL is SetupToken as the full address on the web app: the console
	// is another site, so it cannot build the link from its own address.
	SetupURL string `json:"setup_url,omitempty"`
}

// AdminCreateOrganizationResponse is the created organization plus, when its
// owner account was created too, how the owner sets their password.
type AdminCreateOrganizationResponse struct {
	AdminOrganizationResponse
	OwnerSetup *AdminOwnerSetupResponse `json:"owner_setup,omitempty"`
	// OwnerInvited: the owner email already had an account, so the
	// organization was created with no owner and that account was invited
	// to own it (owner_invitation carries the invitation).
	OwnerInvited bool `json:"owner_invited,omitempty"`
}

// AdminOwnerInvitationResult answers a request that invited an existing
// account to own the organization.
type AdminOwnerInvitationResult struct {
	OwnerInvitation *AdminOwnerInvitationResponse `json:"owner_invitation"`
}

// AdminCreateOrgUserRequest creates the first owner of an organization that
// has none. That is the only user the platform administrator may create in an
// organization; Role may be omitted, and anything other than "owner" is
// refused.
type AdminCreateOrgUserRequest struct {
	Email string `json:"email" validate:"required,email,max=254"`
	Name  string `json:"name" validate:"max=255"`
	Role  string `json:"role" validate:"omitempty,oneof=owner"`
	// Recovery creates a new owner for an organization whose owners are all
	// suspended. Super admin only; the set-password link is emailed and
	// never returned; refused while any owner is active.
	Recovery bool `json:"recovery,omitempty"`
	// Reason (recovery only, required) is why the administrator takes this
	// step; it is kept in the admin audit row.
	Reason string `json:"reason,omitempty" validate:"max=500"`
	// TOTPCode (recovery only, required) is a fresh code from the console
	// authenticator (step-up).
	TOTPCode string `json:"totp_code,omitempty" validate:"max=16"`
}

// Owner recovery reason length bounds.
const (
	ownerRecoveryReasonMin = 10
	ownerRecoveryReasonMax = 500
)

const stepUpPurposeOwnerRecovery = "owner recovery"

// AdminOrgUserResponse is one member of an organization in the console.
type AdminOrgUserResponse struct {
	UserID       string      `json:"user_id"`
	Email        string      `json:"email"`
	Name         string      `json:"name"`
	Role         rolekey.Key `json:"role" swaggertype:"string"`
	Status       string      `json:"status"`
	PendingSetup bool        `json:"pending_setup"`
	JoinedAt     time.Time   `json:"joined_at"`
}

// AdminOrgUserListResponse lists an organization's members. A read-only
// administrator gets the counts only: Data is empty and Redacted is true.
type AdminOrgUserListResponse struct {
	Data  []AdminOrgUserResponse `json:"data"`
	Total int                    `json:"total"`
	// ByRole counts the members by role.
	ByRole map[string]int `json:"by_role"`
	// ActiveOwnerCount counts the owners who can act (active membership,
	// account active and not erased). Zero with owners present means the
	// organization needs an owner recovery. Every role sees it.
	ActiveOwnerCount int  `json:"active_owner_count"`
	Redacted         bool `json:"redacted,omitempty"`
}

// adminSeesPersonalData reports whether the console caller may see people's
// names and emails (platform.tenants.members.read); everyone else sees counts.
func adminSeesPersonalData(r *http.Request) bool {
	return middleware.GetAdminUser(r.Context()).Can(platformauthz.TenantsMembersRead)
}

// AdminSSOEnforcementRequest turns SSO enforcement on or off for an organization.
type AdminSSOEnforcementRequest struct {
	Enforced *bool `json:"enforced" validate:"required"`
	// RevokeCredentials, when turning enforcement on, revokes the user API
	// keys and connector grants that exist at that moment. Omitted means true.
	RevokeCredentials *bool `json:"revoke_credentials"`
}

// AdminSSOEnforcementResponse reports an organization's SSO enforcement.
type AdminSSOEnforcementResponse struct {
	Enforced bool `json:"enforced"`
	// Readiness is set on GET: the preconditions of turning enforcement on and
	// the credentials that revoking at enable would end.
	Readiness *tenantapp.SSOEnforcementReadiness `json:"readiness,omitempty"`
	// Ended is set on PUT when credentials were to be revoked: how many were,
	// or that it failed. Send the request again with revoke_credentials=true
	// to try again.
	Ended *tenantapp.AccessEnded `json:"ended,omitempty"`
}

// ownerDomains returns the distinct, sorted domains of the owners' addresses.
func ownerDomains(emails []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, e := range emails {
		if _, d, ok := strings.Cut(strings.ToLower(e), "@"); ok && d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// toAdminOrganizationResponse builds one organization. personalData is the
// caller's role (not read-only); withOwnerEmails is true only for the single
// organization view, never for the list: the owners' addresses of every
// organization are not one request away.
func toAdminOrganizationResponse(o *admin.Organization, personalData, withOwnerEmails bool) AdminOrganizationResponse {
	count := len(o.OwnerEmails)
	owners, domains := []string{}, []string{}
	if personalData {
		domains = ownerDomains(o.OwnerEmails)
		if withOwnerEmails {
			owners = append(owners, o.OwnerEmails...)
		}
	}
	reason := o.SuspendedReason
	if !personalData {
		reason = ""
	}
	return AdminOrganizationResponse{
		ID: o.ID.String(), Name: o.Name, Slug: o.Slug, Description: o.Description,
		CreatedAt: o.CreatedAt, ActiveMembers: o.ActiveMembers, LastMemberSignInAt: o.LastMemberSignInAt, OwnerEmails: owners, OwnerDomains: domains, OwnerCount: count,
		SAMLEnabled: o.SAMLEnabled, ActiveIdentityProviders: o.ActiveIdentityProviders,
		VerifiedDomains: o.VerifiedDomains, SSOEnforced: o.SSOEnforced, LimitsApply: o.LimitsApply,
		Status: o.Status, SuspendedAt: o.SuspendedAt, SuspendedReason: reason, DeletionDueAt: o.DeletionDueAt,
		OwnerInvitation: toAdminOwnerInvitationResponse(o.OwnerInvitation, personalData),
	}
}

// adminAuditContext attributes a tenant-audit event to the platform admin. The
// admin is not a users row, so actor_id stays empty (it references users) and
// the email is prefixed so the organization's own audit log shows who did it.
func adminAuditContext(r *http.Request, tenantID string) audit.AuditContext {
	actx := audit.AuditContext{
		TenantID: tenantID,
		// The resolved client IP (forwarding headers only from a trusted
		// proxy), not the proxy's socket address.
		ActorIP:   middleware.ClientIP(r),
		UserAgent: r.UserAgent(),
		RequestID: middleware.GetRequestID(r.Context()),
	}
	if a := middleware.GetAdminUser(r.Context()); a != nil {
		actx.ActorEmail = "platform-admin:" + a.Email()
	}
	return actx
}

func orgIDParam(r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(r.PathValue(middleware.AdminTenantParam))
	return id, err == nil
}

// List handles GET /api/v1/admin/tenants.
// @Summary List organizations (platform admin)
// @Description Cross-tenant list of organizations with size and SSO posture. Newest first.
// @Tags Admin Organizations
// @Produce json
// @Param search query string false "Match name or slug"
// @Param owner query string false "none: no active owner; present: has one" Enums(none, present)
// @Param status query string false "Platform status" Enums(active, suspended, pending_deletion, purging)
// @Param include_system query bool false "Also list the internal platform system organization (left out by default)"
// @Param ai query string false "refused: has a live automation whose owner may not ask the AI" Enums(refused)
// @Param page query int false "Page (default 1)"
// @Param per_page query int false "Page size (default 50, max 100)"
// @Success 200 {object} AdminOrganizationListResponse
// @Failure 401 {object} apierror.Error "Unauthorized"
// @Security BearerAuth
// @Router /admin/tenants [get]
func (h *AdminOrganizationHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	paging, ok := listPage(w, r, 50)
	if !ok {
		return
	}
	page, perPage := paging.Page, paging.PerPage
	f := admin.OrganizationFilter{
		Search: q.Get("search"), Limit: perPage, Offset: (page - 1) * perPage,
	}
	switch owner := q.Get("owner"); owner {
	case "", admin.OrganizationOwnerNone, admin.OrganizationOwnerPresent:
		f.Owner = owner
	default:
		apierror.BadRequest("owner must be none or present").WriteJSON(w)
		return
	}
	switch status := q.Get("status"); tenant.OrganizationStatus(status) {
	case "", tenant.OrganizationActive, tenant.OrganizationSuspended, tenant.OrganizationPendingDeletion, tenant.OrganizationPurging:
		f.Status = status
	default:
		apierror.BadRequest("status must be active, suspended, pending_deletion or purging").WriteJSON(w)
		return
	}
	switch q.Get("ai") {
	case "":
	case "refused":
		f.AIRefused = true
	default:
		apierror.BadRequest("ai must be refused").WriteJSON(w)
		return
	}
	switch q.Get("include_system") {
	case "", queryParamFalse:
	case queryParamTrue:
		f.IncludeSystem = true
	default:
		apierror.BadRequest("include_system must be true or false").WriteJSON(w)
		return
	}
	orgs, total, err := h.orgs.ListOrganizations(r.Context(), f)
	if err != nil {
		h.logger.Error("list organizations", "error", sanitizeLogField(err.Error()))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	resp := AdminOrganizationListResponse{
		Data: make([]AdminOrganizationResponse, 0, len(orgs)), Total: total, Page: page, PerPage: perPage,
		TotalPages: (total + perPage - 1) / perPage,
	}
	for _, o := range orgs {
		resp.Data = append(resp.Data, toAdminOrganizationResponse(o, adminSeesPersonalData(r), false))
	}
	writeJSON(w, http.StatusOK, resp)
}

// Get handles GET /api/v1/admin/tenants/{tenantId}.
// @Summary Get an organization (platform admin)
// @Tags Admin Organizations
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Success 200 {object} AdminOrganizationResponse
// @Failure 404 {object} apierror.Error "Not Found"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId} [get]
func (h *AdminOrganizationHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	o, err := h.orgs.GetOrganization(r.Context(), id)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("organization").WriteJSON(w)
			return
		}
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	resp := toAdminOrganizationResponse(o, adminSeesPersonalData(r), true)
	h.withDelivery(&resp)
	writeJSON(w, http.StatusOK, resp)
}

// Create handles POST /api/v1/admin/tenants. For a new email a password-less
// account is created and its owner sets a password through an emailed link.
// For an email that already has an account, the organization is created with
// no owner and that account is invited to own it: it becomes the owner only
// by accepting (nobody becomes an owner without consent). The organization is
// created under every SIGNUP_MODE.
// @Summary Create an organization (platform admin)
// @Description Creates an organization and a new owner account (the owner sets a password through an emailed link). When the email already has an account, the organization is created with no owner and that account gets an ownership invitation (owner_invited, owner_invitation): it becomes the owner only by accepting in the app, with a recent re-authentication. Works under every SIGNUP_MODE and sign-up policy.
// @Tags Admin Organizations
// @Accept json
// @Produce json
// @Param request body AdminCreateOrganizationRequest true "Organization"
// @Success 201 {object} AdminOrganizationResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 409 {object} apierror.Error "The owner account cannot own an organization"
// @Security BearerAuth
// @Router /admin/tenants [post]
func (h *AdminOrganizationHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req AdminCreateOrganizationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	req.OwnerEmail = strings.ToLower(strings.TrimSpace(req.OwnerEmail))
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	created, err := tenantapp.NewOrganizationCreator(h.tenants, h.provisioning, h.users, h.logger).
		Create(r.Context(), tenantapp.CreateOrganizationInput{
			Name: req.Name, Slug: req.Slug, Description: req.Description,
			OwnerEmail: req.OwnerEmail, OwnerName: req.OwnerName,
			InviteExistingOwner: true, InvitedBy: adminActorID(r),
		}, adminAuditContext(r, ""))
	if err != nil {
		switch {
		case errors.Is(err, tenant.ErrBreakGlassMembership):
			apierror.Conflict("A break-glass administrator cannot own an organization. Use another owner email.").WriteJSON(w)
		case errors.Is(err, tenant.ErrOwnerInviteeNotEligible):
			apierror.Conflict("This account cannot own an organization (it is not active, or it is a service account). Use another owner email.").WriteJSON(w)
		case errors.Is(err, tenantapp.ErrOwnerInvitationsUnavailable):
			apierror.ServiceUnavailable("Ownership invitations are not available").WriteJSON(w)
		case errors.Is(err, tenantapp.ErrAccountExists), errors.Is(err, tenantapp.ErrOwnerAccountExists):
			apierror.Conflict("An account with this email was just created. Try again.").WriteJSON(w)
		case shared.IsValidation(err):
			apierror.BadRequest(err.Error()).WriteJSON(w)
		default:
			h.logger.Error("create organization", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	t := created.Tenant
	middleware.SetAuditResource(r.Context(), t.ID(), t.Name())
	resp := AdminCreateOrganizationResponse{}
	if setup := created.OwnerSetup; setup != nil {
		resp.OwnerSetup = &AdminOwnerSetupResponse{EmailSent: setup.EmailSent, EmailFailed: setup.EmailFailed, SetupToken: setup.SetupToken}
		if setup.SetupToken != "" {
			exp := setup.SetupExpiresAt
			resp.OwnerSetup.SetupExpiresAt = &exp
			resp.OwnerSetup.SetupURL = h.setupURL(setup.SetupToken, setup.User.Email())
		}
	}
	o, err := h.orgs.GetOrganization(r.Context(), t.ID())
	if err != nil {
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	resp.AdminOrganizationResponse = toAdminOrganizationResponse(o, true, true)
	if created.OwnerInvitation != nil {
		resp.OwnerInvited = true
		resp.OwnerInvitation = toAdminOwnerInvitationFromDomain(created.OwnerInvitation)
	}
	h.withDelivery(&resp.AdminOrganizationResponse)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

// ListUsers handles GET /api/v1/admin/tenants/{tenantId}/users.
// @Summary List an organization's users (platform admin)
// @Tags Admin Organizations
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Success 200 {object} AdminOrgUserListResponse
// @Failure 404 {object} apierror.Error "Not Found"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/users [get]
func (h *AdminOrganizationHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	members, err := h.tenants.ListMembersWithUserInfo(r.Context(), id.String())
	if err != nil {
		h.logger.Error("list organization users", "error", sanitizeLogField(err.Error()))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	usable, err := h.orgs.CountUsableOwners(r.Context(), id)
	if err != nil {
		h.logger.Error("count usable owners", "error", sanitizeLogField(err.Error()))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	personal := adminSeesPersonalData(r)
	resp := AdminOrgUserListResponse{ActiveOwnerCount: usable, Data: make([]AdminOrgUserResponse, 0, len(members)), ByRole: map[string]int{},
		Total: len(members), Redacted: !personal}
	for _, m := range members {
		resp.ByRole[rolekey.Shown(m.Role.String())]++
		if !personal {
			continue
		}
		resp.Data = append(resp.Data, AdminOrgUserResponse{
			UserID: m.UserID.String(), Email: m.Email, Name: m.Name, Role: rolekey.Key(m.Role),
			Status: m.Status, PendingSetup: m.PendingSetup, JoinedAt: m.JoinedAt,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// CreateUser handles POST /api/v1/admin/tenants/{tenantId}/users.
// @Summary Create the first owner of an organization (platform admin)
// @Description Bootstrap only: creates the owner of an organization that has no owner, and nothing else (409 when it has one, active or suspended: its owner and administrators add users themselves). The one-time set-password link is emailed when the organization can send email and is then never returned; only when email cannot be sent is setup_token returned, once. Written to the organization's audit log. With "recovery": true (super admin only, 403 otherwise) it creates a new owner of an organization whose owners are all suspended (409 while any owner is active; for 7 days after the platform blocked an owner who had used the account, somebody else who was a platform owner before the block must approve first: 428 SECOND_APPROVAL_REQUIRED, action organization.recover_owner, or 409 OWNER_BLOCKED_RECENTLY with details.until when there is nobody); the link is then emailed only and never returned (400 when the organization cannot send email), and the action is audited as organization.owner_recovery in the admin audit log and at critical severity in the organization's audit log. For an organization waiting for its first owner (created with an ownership invitation, nobody in it yet), an email that already has an account replaces the pending invitation with one to that account (202 with owner_invitation); for any other organization an existing account is refused (409).
// @Tags Admin Organizations
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param request body AdminCreateOrgUserRequest true "First owner"
// @Success 201 {object} ProvisionedUserResponse
// @Success 202 {object} AdminOwnerInvitationResult "The existing account was invited to own the organization"
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 403 {object} apierror.Error "Owner recovery by an administrator who is not a super admin"
// @Failure 409 {object} apierror.Error "Organization already has an owner, or the account exists"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/users [post]
func (h *AdminOrganizationHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	if h.provisioning == nil {
		apierror.ServiceUnavailable("User creation is not available").WriteJSON(w)
		return
	}
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	var req AdminCreateOrgUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	create := h.provisioning.CreateFirstOwner
	if req.Recovery {
		// Owner recovery overrides a suspended owner's hold on the
		// organization: super admin only, and audited under its own action.
		middleware.SetAuditAction(r.Context(), "organization.owner_recovery", true)
		if !middleware.GetAdminUser(r.Context()).Can(platformauthz.TenantsOwnerRecovery) {
			apierror.Forbidden("Owner recovery requires the platform owner role.").WriteJSON(w)
			return
		}
		if n := len([]rune(strings.TrimSpace(req.Reason))); n < ownerRecoveryReasonMin || n > ownerRecoveryReasonMax {
			apierror.BadRequest("Give a reason for the owner recovery (10 to 500 characters); it is kept in the audit log.").WriteJSON(w)
			return
		}
		// Owner recovery asks for its own code: a confirmation given with an
		// unlock does not pay for it.
		if admin.PaidByUnlock(r.Context()) {
			apierror.New(http.StatusUnauthorized, codeStepUpRequired, "Enter a code from your authenticator to confirm").WriteJSON(w)
			return
		}
		if !confirmAdminStepUp(w, r, h.stepUp, req.TOTPCode, stepUpPurposeOwnerRecovery, h.logger) {
			return
		}
		grant, ok := h.approveOwnerRecovery(w, r, id, req.Email, req.Reason)
		if !ok {
			return
		}
		create = h.provisioning.RecoverOwner
		if grant != nil {
			create = func(ctx context.Context, tenantID, email, name string, actx audit.AuditContext) (*tenantapp.ProvisionedUser, error) {
				res, err := h.provisioning.RecoverOwnerApproved(ctx, tenantID, email, name, *grant.ApprovalID, actx)
				if err != nil {
					releaseSecondApproval(r, h.approvals, middleware.GetAdminUser(ctx), grant)
				}
				return res, err
			}
		}
	}
	result, err := create(r.Context(), id.String(), req.Email, req.Name, adminAuditContext(r, id.String()))
	if err != nil && !req.Recovery && errors.Is(err, tenantapp.ErrAccountExists) {
		// An existing account is never made the owner directly: when the
		// organization is waiting for its first owner (created with an
		// ownership invitation, nobody in it), it gets the invitation instead.
		if h.inviteExistingOwner(w, r, id, req.Email) {
			return
		}
	}
	if err != nil {
		h.writeCreateOwnerError(w, err, req.Recovery)
		return
	}
	h.writeOwnerProvisioned(w, http.StatusCreated, result)
}

// writeCreateOwnerError writes the refusal of a first owner or an owner recovery.
func (h *AdminOrganizationHandler) writeCreateOwnerError(w http.ResponseWriter, err error, recovery bool) {
	switch {
	case errors.Is(err, tenant.ErrOwnerBlockedRecently):
		// The block or the approval changed since it was asked for.
		apierror.New(http.StatusConflict, "OWNER_BLOCKED_RECENTLY", "An owner of this organization was blocked here in the last 7 days, and this new owner has not been approved. Try again to ask for the approval.").WriteJSON(w)
	case errors.Is(err, tenant.ErrOrganizationHasOwner) && recovery:
		apierror.Conflict("This organization has an active owner. Owner recovery is only for an organization whose owners are all suspended.").WriteJSON(w)
	case errors.Is(err, tenant.ErrOrganizationHasOwner):
		apierror.Conflict("This organization already has an owner (active or suspended). Its owner and administrators invite or create users themselves; if every owner is suspended, a super admin can use owner recovery.").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrAccountExists):
		apierror.Conflict("An account with this email already exists. The first owner of this organization must be a new account; only an organization created waiting for its owner can invite an existing account.").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "organization")
	}
}

// AdminOwnerSetupLinkRequest asks for a new hand-over link for the owner
// account of OrganizationID.
type AdminOwnerSetupLinkRequest struct {
	// OrganizationID is the organization whose new owner the account is.
	OrganizationID string `json:"organization_id"`
	// Reason (10 to 500 characters) is kept in the admin audit row.
	Reason string `json:"reason"`
}

// IssueOwnerSetupLink handles POST /api/v1/admin/platform-users/{user_id}/setup-link.
// @Summary Hand over a new set-password link for an organization's new owner (platform admin)
// @Description For an installation that cannot send email: replaces the one-time set-password link of an organization's owner account that the console created and that has never been used, and returns it once (setup_token, 24 hours, single use; the earlier link stops working). Hand it to the person over a channel you trust. 409 EMAIL_AVAILABLE when email works (the link is then only ever emailed); 409 when the account is in use or belongs to another organization too; 409 ORGANIZATION_IN_USE when anybody else has used the organization; 404 when the account is not an owner in organization_id. ops_admin+ (platform.tenants.owner_bootstrap), fresh step-up, reason required (10 to 500 characters), support rate limit. The admin audit log records who issued it, for which account and organization, never the link; the organization's audit log records it too. Never cached.
// @Tags Admin Organizations
// @Accept json
// @Produce json
// @Param user_id path string true "Owner account ID"
// @Param request body AdminOwnerSetupLinkRequest true "Organization and reason"
// @Success 200 {object} ProvisionedUserResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 404 {object} apierror.Error "Not Found"
// @Failure 409 {object} apierror.Error "Email works, or the account is not a pending owner"
// @Security BearerAuth
// @Router /admin/platform-users/{user_id}/setup-link [post]
func (h *AdminOrganizationHandler) IssueOwnerSetupLink(w http.ResponseWriter, r *http.Request) {
	if h.provisioning == nil {
		apierror.ServiceUnavailable("User creation is not available").WriteJSON(w)
		return
	}
	userID, err := shared.IDFromString(r.PathValue("user_id"))
	if err != nil {
		apierror.BadRequest("invalid user id").WriteJSON(w)
		return
	}
	var req AdminOwnerSetupLinkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	orgID, err := shared.IDFromString(req.OrganizationID)
	if err != nil {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	if n := len([]rune(strings.TrimSpace(req.Reason))); n < platformUserReasonMin || n > platformUserReasonMax {
		apierror.BadRequest("Give a reason (10 to 500 characters); it is kept in the audit log.").WriteJSON(w)
		return
	}
	if h.emailOn() {
		writeSetupLinkEmailAvailable(w)
		return
	}
	result, err := h.provisioning.IssueFirstOwnerHandOverLink(r.Context(), orgID, userID, adminAuditContext(r, orgID.String()))
	if err != nil {
		switch {
		case errors.Is(err, tenantapp.ErrSetupLinkEmailAvailable):
			writeSetupLinkEmailAvailable(w)
		case errors.Is(err, tenantapp.ErrOrganizationInUse):
			writeOrganizationInUse(w)
		case errors.Is(err, tenantapp.ErrNotPendingSetup):
			apierror.Conflict("This account is not a new owner waiting to set a password: it is in use, or it belongs to another organization too. The person uses forgot-password.").WriteJSON(w)
		case errors.Is(err, shared.ErrNotFound):
			apierror.NotFound("owner").WriteJSON(w)
		default:
			// Never log request or response bodies here: the response is a
			// bearer secret.
			h.logger.Error("owner setup link", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	h.writeOwnerProvisioned(w, http.StatusOK, result)
}

func writeOrganizationInUse(w http.ResponseWriter) {
	apierror.New(http.StatusConflict, "ORGANIZATION_IN_USE", "Other people have already used this organization, so this owner cannot get a new email or link here. Block this account and use owner recovery instead.").WriteJSON(w)
}

// AdminOwnerEmailChangeRequest replaces the e-mail address of the pending
// owner account of OrganizationID.
type AdminOwnerEmailChangeRequest struct {
	// OrganizationID is the organization whose owner the account is.
	OrganizationID string `json:"organization_id"`
	// NewEmail is the address the owner is to use instead.
	NewEmail string `json:"new_email" validate:"required,email,max=254"`
	// Reason (10 to 500 characters) is kept in the admin audit row.
	Reason string `json:"reason"`
}

// ChangePendingOwnerEmail handles POST /api/v1/admin/platform-users/{user_id}/owner-email.
// @Summary Change the e-mail of an organization's owner who has not set a password yet (platform admin)
// @Description For an organization created with a wrong owner address: replaces the e-mail of the owner account that the console created and that has never been used (no password, never signed in), then issues a new one-time set-password link for the new address, emailed when the organization can send email and else returned once (setup_token, 24 hours, single use). Every earlier set-password link and verification link of the account stops working, and so does every unaccepted invitation to the old address in this organization. No other member is touched. 404 when the account is not an owner in organization_id; 409 when the account is in use (has a password or signed in) or belongs to another organization too, or when the new address already has an account; 409 ORGANIZATION_IN_USE when anybody else has used the organization; 400 when the new address is invalid, unchanged or not allowed by the organization. ops_admin+ (platform.tenants.owner_bootstrap), fresh step-up, reason required (10 to 500 characters), support rate limit. The admin audit log records who changed it, for which account and organization; both addresses are masked and the link is never recorded. The organization's audit log records it too, and the other platform administrators are told by email. Never cached.
// @Tags Admin Organizations
// @Accept json
// @Produce json
// @Param user_id path string true "Owner account ID"
// @Param request body AdminOwnerEmailChangeRequest true "Organization, new address and reason"
// @Success 200 {object} ProvisionedUserResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 404 {object} apierror.Error "Not Found"
// @Failure 409 {object} apierror.Error "The account is not a pending owner, or the new address has an account"
// @Security BearerAuth
// @Router /admin/platform-users/{user_id}/owner-email [post]
func (h *AdminOrganizationHandler) ChangePendingOwnerEmail(w http.ResponseWriter, r *http.Request) {
	if h.provisioning == nil {
		apierror.ServiceUnavailable("User creation is not available").WriteJSON(w)
		return
	}
	userID, err := shared.IDFromString(r.PathValue("user_id"))
	if err != nil {
		apierror.BadRequest("invalid user id").WriteJSON(w)
		return
	}
	var req AdminOwnerEmailChangeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	orgID, err := shared.IDFromString(req.OrganizationID)
	if err != nil {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	if n := len([]rune(strings.TrimSpace(req.Reason))); n < platformUserReasonMin || n > platformUserReasonMax {
		apierror.BadRequest("Give a reason (10 to 500 characters); it is kept in the audit log.").WriteJSON(w)
		return
	}
	if h.validator != nil {
		if err := h.validator.Validate(req); err != nil {
			apierror.BadRequest("Enter a valid email address.").WriteJSON(w)
			return
		}
	}
	result, oldEmail, err := h.provisioning.ChangePendingOwnerEmail(r.Context(), orgID, userID, req.NewEmail, adminAuditContext(r, orgID.String()))
	if err != nil {
		switch {
		case errors.Is(err, tenantapp.ErrOrganizationInUse):
			writeOrganizationInUse(w)
		case errors.Is(err, tenantapp.ErrNotPendingSetup):
			apierror.Conflict("This owner has already set a password or signed in, or belongs to another organization too. Only an owner who has not set a password yet can get a new email here.").WriteJSON(w)
		case errors.Is(err, tenantapp.ErrAccountExists):
			apierror.Conflict("An account with this email already exists. Use another email.").WriteJSON(w)
		//errmap:ok an unknown owner answers a fixed 404 sentence for the admin console
		case errors.Is(err, shared.ErrNotFound):
			apierror.NotFound("owner").WriteJSON(w)
		case errors.Is(err, tenantapp.ErrEmailDomainNotAllowed):
			apierror.BadRequest("This organization does not allow that email domain.").WriteJSON(w)
		//errmap:ok a validation failure of the new email is shown to the platform admin as a plain sentence
		case shared.IsValidation(err):
			//errmap:ok the field prefix is removed so the platform admin reads a plain sentence
			msg := err.Error()
			if idx := strings.Index(msg, ": "); idx != -1 {
				msg = msg[idx+2:]
			}
			apierror.BadRequest(msg).WriteJSON(w)
		default:
			// Never log request or response bodies here: the response is a
			// bearer secret.
			h.logger.Error("change pending owner email", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	if h.roster != nil {
		h.roster.NotifyRosterChange(r.Context(), middleware.GetAdminUser(r.Context()), adminconsole.RosterOwnerEmailChanged,
			fmt.Sprintf("changed the email of the pending owner of organization %s from %s to %s",
				orgID.String(), safetext.MaskEmails(oldEmail), safetext.MaskEmails(result.User.Email())), clientInfo(r))
	}
	h.writeOwnerProvisioned(w, http.StatusOK, result)
}

// WithRosterNotifier sets who tells the other platform administrators when an
// owner's email is changed.
func (h *AdminOrganizationHandler) WithRosterNotifier(n adminRosterNotifier) *AdminOrganizationHandler {
	h.roster = n
	return h
}

// setupURL is the web app's set-password address for the token of the account
// with this email ("" without a configured app address). The token is a bearer secret: never logged.
func (h *AdminOrganizationHandler) setupURL(token, email string) string {
	if token == "" || h.appBaseURL == "" {
		return ""
	}
	return passwordlink.Setup(h.appBaseURL, token, email)
}

// writeOwnerProvisioned is writeProvisionedUser plus the full set-password
// address for the console (another site than the web app). no-store.
func (h *AdminOrganizationHandler) writeOwnerProvisioned(w http.ResponseWriter, status int, p *tenantapp.ProvisionedUser) {
	resp := toProvisionedUserResponse(p)
	resp.SetupURL = h.setupURL(resp.SetupToken, resp.User.Email)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, resp)
}

func writeSetupLinkEmailAvailable(w http.ResponseWriter) {
	apierror.New(http.StatusConflict, "EMAIL_AVAILABLE", "This installation can send email: the set-password link is emailed and never shown.").WriteJSON(w)
}

// GetSSOEnforcement handles GET /api/v1/admin/tenants/{tenantId}/sso/enforcement.
// @Summary Get an organization's SSO enforcement
// @Description Includes the preconditions of turning it on and the number of user API keys and connector grants that turning it on would revoke.
// @Tags Admin Organizations
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Success 200 {object} AdminSSOEnforcementResponse
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/enforcement [get]
func (h *AdminOrganizationHandler) GetSSOEnforcement(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	o, err := h.orgs.GetOrganization(r.Context(), id)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("organization").WriteJSON(w)
			return
		}
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	resp := AdminSSOEnforcementResponse{Enforced: o.SSOEnforced}
	rd, rerr := h.tenants.SSOEnforcementReadiness(r.Context(), id)
	if rerr != nil {
		h.logger.Error("sso enforcement readiness", "error", sanitizeLogField(rerr.Error()))
		apierror.InternalError(rerr).WriteJSON(w)
		return
	}
	resp.Readiness = rd
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// SetSSOEnforcement handles PUT /api/v1/admin/tenants/{tenantId}/sso/enforcement.
// Turning it on requires a usable SSO path (active identity provider or the
// env fallback), the same guard the tenant settings used to apply; the owner
// break-glass at login still applies.
// @Summary Set an organization's SSO enforcement
// @Description Requires members to sign in via SSO. An owner can still enter with a password and their second factor (break-glass, audited). Turning it on is refused with 400 when the organization has no usable SSO path, no verified domain, no owner or admin has signed in through the identity provider yet, or no owner has two-factor authentication. By default it revokes the user API keys and connector grants that exist at that moment (revoke_credentials=false keeps them); revoke_credentials=true with enforcement already on revokes the ones that exist now.
// @Tags Admin Organizations
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param request body AdminSSOEnforcementRequest true "Enforcement"
// @Success 200 {object} AdminSSOEnforcementResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/enforcement [put]
func (h *AdminOrganizationHandler) SetSSOEnforcement(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	var req AdminSSOEnforcementRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.Enforced == nil {
		apierror.BadRequest("enforced is required").WriteJSON(w)
		return
	}
	settings, ended, err := h.tenants.SaveSecuritySettings(r.Context(), id.String(),
		tenantapp.UpdateSecuritySettingsInput{SSOEnforced: req.Enforced, RevokeCredentialsOnSSOEnforce: req.RevokeCredentials}, adminAuditContext(r, id.String()))
	if err != nil {
		if WriteFeatureDenied(w, err) {
			return
		}
		switch {
		case errors.Is(err, shared.ErrNotFound):
			apierror.NotFound("organization").WriteJSON(w)
		case errors.Is(err, ssolock.ErrLocked):
			apierror.FromCode(apierror.CodeSSOLocked).WriteJSON(w)
		case shared.IsValidation(err):
			apierror.BadRequest(err.Error()).WriteJSON(w)
		default:
			h.logger.Error("set sso enforcement", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	writeJSON(w, http.StatusOK, AdminSSOEnforcementResponse{Enforced: settings.Security.SSOEnforced, Ended: ended})
}

// adminActorID is the acting platform administrator's id (zero when none).
func adminActorID(r *http.Request) shared.ID {
	if a := middleware.GetAdminUser(r.Context()); a != nil {
		return a.ID()
	}
	return shared.ID{}
}

// inviteExistingOwner sends an ownership invitation to the account with
// email for an organization waiting for its first owner, and answers 202. It
// reports false (writing nothing) when the organization is not waiting for
// its owner or the account vanished, so the caller answers as before.
func (h *AdminOrganizationHandler) inviteExistingOwner(w http.ResponseWriter, r *http.Request, tenantID shared.ID, email string) bool {
	u, err := h.users.GetByEmail(r.Context(), strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		return false
	}
	inv, err := h.tenants.InviteOwner(r.Context(), tenantID, u, adminActorID(r), adminAuditContext(r, tenantID.String()))
	switch {
	case err == nil:
	case errors.Is(err, tenant.ErrOwnerInvitationNotAllowed), errors.Is(err, tenantapp.ErrOwnerInvitationsUnavailable):
		return false
	default:
		writeOwnerInvitationError(w, err, h.logger)
		return true
	}
	out := toAdminOwnerInvitationFromDomain(inv)
	h.withAcceptURL(out)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusAccepted, AdminOwnerInvitationResult{OwnerInvitation: out})
	return true
}

// writeOwnerInvitationError maps the ownership-invitation errors of the
// console paths.
func writeOwnerInvitationError(w http.ResponseWriter, err error, log *logger.Logger) {
	switch {
	case errors.Is(err, tenant.ErrOwnerInvitationResendTooSoon):
		apierror.New(http.StatusTooManyRequests, apierror.CodeRateLimitExceeded,
			"The invitation was sent a moment ago. Try again in a few minutes.").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrOwnerInvitationEmailUnavailable):
		apierror.New(http.StatusConflict, "EMAIL_UNAVAILABLE",
			"This installation cannot send email, so the invitation cannot be sent again. The person accepts in the app after signing in; to renew an expired invitation, invite them again.").WriteJSON(w)
	case errors.Is(err, tenant.ErrOwnerInvitationResendLimit):
		apierror.Conflict("This invitation was sent the maximum number of times. Cancel it or invite again.").WriteJSON(w)
	case errors.Is(err, tenant.ErrOwnerInvitationNotFound):
		apierror.NotFound("pending ownership invitation").WriteJSON(w)
	case errors.Is(err, tenant.ErrOwnerInvitationNotAllowed):
		apierror.Conflict("Only an organization waiting for its first owner, with nobody in it, can invite an owner.").WriteJSON(w)
	case errors.Is(err, tenant.ErrOwnerInviteeNotEligible):
		apierror.Conflict("This account cannot own an organization (it is not active, or it is a service account). Use another owner email.").WriteJSON(w)
	case errors.Is(err, tenant.ErrBreakGlassMembership):
		apierror.Conflict("A break-glass administrator cannot own an organization. Use another owner email.").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrEmailDomainNotAllowed):
		apierror.BadRequest("This organization does not allow that email domain.").WriteJSON(w)
	case errors.Is(err, tenantapp.ErrOwnerInvitationsUnavailable):
		apierror.ServiceUnavailable("Ownership invitations are not available").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("organization").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, log, err, "")
	}
}

// ResendOwnerInvitation handles POST /api/v1/admin/tenants/{tenantId}/owner-invitation/resend.
// @Summary Send an ownership invitation again (platform admin)
// @Description Sends the pending (or expired) ownership invitation again and renews its seven-day expiry. At most five sends per invitation, ten minutes apart (429 when too soon). 409 EMAIL_UNAVAILABLE when the installation cannot send email (nothing would be sent; invite the account again to renew an expired invitation). Written to the organization's audit log.
// @Tags Admin Organizations
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Success 200 {object} AdminOwnerInvitationResult
// @Failure 404 {object} apierror.Error "No pending invitation"
// @Failure 409 {object} apierror.Error "Send limit reached"
// @Failure 429 {object} apierror.Error "Sent too recently"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/owner-invitation/resend [post]
func (h *AdminOrganizationHandler) ResendOwnerInvitation(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	inv, err := h.tenants.ResendOwnerInvitation(r.Context(), id, adminAuditContext(r, id.String()))
	if err != nil {
		writeOwnerInvitationError(w, err, h.logger)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, AdminOwnerInvitationResult{OwnerInvitation: toAdminOwnerInvitationFromDomain(inv)})
}

// CancelOwnerInvitation handles DELETE /api/v1/admin/tenants/{tenantId}/owner-invitation.
// @Summary Cancel an ownership invitation (platform admin)
// @Description Withdraws the pending ownership invitation; the invitee is told by email when the installation can send email. The organization stays with no owner: invite someone else or create its first owner. Written to the organization's audit log.
// @Tags Admin Organizations
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Success 200 {object} AdminOwnerInvitationResult
// @Failure 404 {object} apierror.Error "No pending invitation"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/owner-invitation [delete]
func (h *AdminOrganizationHandler) CancelOwnerInvitation(w http.ResponseWriter, r *http.Request) {
	id, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	inv, err := h.tenants.CancelOwnerInvitation(r.Context(), id, adminAuditContext(r, id.String()))
	if err != nil {
		writeOwnerInvitationError(w, err, h.logger)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, AdminOwnerInvitationResult{OwnerInvitation: toAdminOwnerInvitationFromDomain(inv)})
}
