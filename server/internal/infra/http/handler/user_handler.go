package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/accountdeletion"

	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// UserHandler handles user-related HTTP requests.
type UserHandler struct {
	service       *tenant.UserService
	tenantService *tenant.TenantService
	validator     *validator.Validator
	logger        *logger.Logger
	// accountDeletion serves DELETE /users/me (account_deletion_handler.go).
	accountDeletion *accountdeletion.Service
	// admission reports what each organization says about this session.
	admission MembershipAdmitter
	// promotionExpiry returns when the request to become a platform
	// administrator that waits for this account's answer ends (nil: none).
	promotionExpiry func(ctx context.Context, userID shared.ID) (*time.Time, error)
}

// SetAdminPromotionExpiry lets the profile say that a promotion waits for
// the account's answer (docs/architecture/admin-promotion.md), so the app's
// notice needs no request of its own.
func (h *UserHandler) SetAdminPromotionExpiry(fn func(ctx context.Context, userID shared.ID) (*time.Time, error)) {
	h.promotionExpiry = fn
}

// NewUserHandler creates a new user handler.
func NewUserHandler(svc *tenant.UserService, tenantSvc *tenant.TenantService, v *validator.Validator, log *logger.Logger) *UserHandler {
	return &UserHandler{
		service:       svc,
		tenantService: tenantSvc,
		validator:     v,
		logger:        log,
	}
}

// UserResponse represents a user in API responses.
type UserResponse struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url,omitempty"`
	Phone     string `json:"phone,omitempty"`
	Status    string `json:"status"`
	// AuthProvider is how the account signs in ("local" = password; others
	// are identity providers). The account page uses it to decide whether to
	// offer password change and 2FA.
	AuthProvider  string         `json:"auth_provider"`
	EmailVerified bool           `json:"email_verified"`
	Preferences   PreferencesDTO `json:"preferences"`
	LastLoginAt   *time.Time     `json:"last_login_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	// AdminPromotionExpiresAt is set while a request to become a platform
	// administrator waits for this account's own answer: when it ends. It
	// says nothing about any role the account holds.
	AdminPromotionExpiresAt *time.Time `json:"admin_promotion_expires_at,omitempty"`
}

// PreferencesDTO represents user preferences in API responses.
type PreferencesDTO struct {
	Theme         string `json:"theme,omitempty"`
	Language      string `json:"language,omitempty"`
	Notifications bool   `json:"notifications"`
	// FindingsInformational is whether the findings work views show
	// informational findings: default (the organization's default),
	// include or exclude.
	FindingsInformational string `json:"findings_informational" enums:"default,include,exclude"`
}

// UpdateProfileRequest represents the request to update a user profile.
type UpdateProfileRequest struct {
	Name      *string `json:"name" validate:"omitempty,max=255"`
	Phone     *string `json:"phone" validate:"omitempty,max=50"`
	AvatarURL *string `json:"avatar_url" validate:"omitempty,url,max=500"`
}

// UpdatePreferencesRequest represents the request to update user preferences.
type UpdatePreferencesRequest struct {
	Theme         *string `json:"theme" validate:"omitempty,oneof=light dark system"`
	Language      *string `json:"language" validate:"omitempty,oneof=en vi"`
	Notifications *bool   `json:"notifications"`
	// FindingsInformational: default, include or exclude; absent = unchanged.
	FindingsInformational *string `json:"findings_informational" validate:"omitempty,oneof=default include exclude"`
}

// toUserResponse converts a domain user to API response.
func toUserResponse(u *user.User) UserResponse {
	return UserResponse{
		ID:            u.ID().String(),
		Email:         u.Email(),
		Name:          u.Name(),
		AvatarURL:     u.AvatarURL(),
		Phone:         u.Phone(),
		Status:        u.Status().String(),
		AuthProvider:  string(u.AuthProvider()),
		EmailVerified: u.EmailVerified(),
		Preferences: PreferencesDTO{
			Theme:         u.Preferences().Theme,
			Language:      u.Preferences().Language,
			Notifications: u.Preferences().Notifications,
		},
		LastLoginAt: u.LastLoginAt(),
		CreatedAt:   u.CreatedAt(),
		UpdatedAt:   u.UpdatedAt(),
	}
}

// GetMe returns the current authenticated user's profile.
// @Summary      Get current user profile
// @Description  Returns the profile of the authenticated user
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  UserResponse
// @Failure      401  {object}  map[string]string
// @Router       /users/me [get]
func (h *UserHandler) GetMe(w http.ResponseWriter, r *http.Request) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return
	}

	response := h.MeResponse(r.Context(), localUser)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

// MeResponse is the caller's own profile as GET /users/me returns it; the
// session bootstrap embeds the same value. It never says whether the account
// holds a platform role: that attribute exists only on the console plane
// (RFC-134). It does say whether a promotion waits for the account's own
// answer, which the account is told by e-mail anyway.
func (h *UserHandler) MeResponse(ctx context.Context, u *user.User) UserResponse {
	resp := toUserResponse(u)
	if h.promotionExpiry != nil {
		at, err := h.promotionExpiry(ctx, u.ID())
		if err != nil {
			// Only a notice depends on it, and the e-mail carries the link.
			h.logger.Warn("read waiting admin promotion", "error", logger.SanitizeError(err))
		}
		resp.AdminPromotionExpiresAt = at
	}
	return resp
}

// UpdateMe updates the current authenticated user's profile.
// @Summary      Update current user profile
// @Description  Updates the profile of the authenticated user
// @Tags         Users
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      UpdateProfileRequest  true  "Profile data"
// @Success      200  {object}  UserResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /users/me [put]
func (h *UserHandler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return
	}

	var req UpdateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate request
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Update profile
	input := tenant.UpdateProfileInput{
		Name:      req.Name,
		Phone:     req.Phone,
		AvatarURL: req.AvatarURL,
	}

	updatedUser, err := h.service.UpdateProfile(r.Context(), localUser.ID().String(), input)
	if err != nil {
		h.handleError(w, err)
		return
	}

	response := h.MeResponse(r.Context(), updatedUser)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

// GetPreferences returns the current authenticated user's preferences.
// @Summary      Get user preferences
// @Description  Returns the preferences of the authenticated user
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  PreferencesDTO
// @Failure      401  {object}  map[string]string
// @Router       /users/me/preferences [get]
func (h *UserHandler) GetPreferences(w http.ResponseWriter, r *http.Request) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return
	}

	prefs := toPreferencesDTO(localUser.Preferences())

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(prefs)
}

// UpdatePreferences updates the current authenticated user's preferences.
// @Summary      Update user preferences
// @Description  Updates the preferences of the authenticated user
// @Tags         Users
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      UpdatePreferencesRequest  true  "Preferences data"
// @Success      200  {object}  PreferencesDTO
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /users/me/preferences [put]
func (h *UserHandler) UpdatePreferences(w http.ResponseWriter, r *http.Request) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return
	}

	var req UpdatePreferencesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate request
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Build preferences from current + updates
	currentPrefs := localUser.Preferences()
	newPrefs := user.Preferences{
		Theme:                        currentPrefs.Theme,
		Language:                     currentPrefs.Language,
		Notifications:                currentPrefs.Notifications,
		FindingsIncludeInformational: currentPrefs.FindingsIncludeInformational,
	}

	if req.Theme != nil {
		newPrefs.Theme = *req.Theme
	}
	if req.Language != nil {
		newPrefs.Language = *req.Language
	}
	if req.Notifications != nil {
		newPrefs.Notifications = *req.Notifications
	}
	if req.FindingsInformational != nil {
		newPrefs = newPrefs.WithFindingsInformational(*req.FindingsInformational)
	}

	updatedUser, err := h.service.UpdatePreferences(r.Context(), localUser.ID().String(), newPrefs)
	if err != nil {
		h.handleError(w, err)
		return
	}

	// Return the preferences object, the same shape as GET: the web caches
	// this response under the preferences key, and a user object there
	// reset the form to defaults on the next render (and the next Save
	// persisted those defaults).
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toPreferencesDTO(updatedUser.Preferences()))
}

// toPreferencesDTO is the one wire shape of a user's preferences, for both
// GET and PUT /users/me/preferences.
func toPreferencesDTO(p user.Preferences) PreferencesDTO {
	return PreferencesDTO{
		Theme:                 p.Theme,
		Language:              p.Language,
		Notifications:         p.Notifications,
		FindingsInformational: p.FindingsInformational(),
	}
}

// handleValidationError converts validation errors to API errors and writes response.
func (h *UserHandler) handleValidationError(w http.ResponseWriter, err error) {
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
	apierror.BadRequest("Validation failed").WriteJSON(w)
}

// handleError handles domain errors and converts them to API errors.
func (h *UserHandler) handleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, user.ErrUserNotFound):
		apierror.NotFound("User not found").WriteJSON(w)
	case errors.Is(err, user.ErrUserAlreadyExists):
		apierror.Conflict("User already exists").WriteJSON(w)
	case errors.Is(err, user.ErrUserSuspended):
		apierror.Forbidden("User account is suspended").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}

// =============================================================================
// Tenant Membership Endpoints
// =============================================================================

// TenantMembershipResponse represents a tenant with the user's role.
type TenantMembershipResponse struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Slug        string      `json:"slug"`
	Description string      `json:"description,omitempty"`
	LogoURL     string      `json:"logo_url,omitempty"`
	Role        rolekey.Key `json:"role" swaggertype:"string"`
	JoinedAt    time.Time   `json:"joined_at"`
	CreatedAt   time.Time   `json:"created_at"`
	// The user's own membership, for the organization switcher.
	// Kind is "internal" or "external"; AccessExpiresAt is when an external
	// membership ends; BlockedReason, when set, says why the organization
	// cannot be opened (suspended, expired, home_access_ended,
	// home_domain_lapsed, trust_revoked, personal_accounts_blocked).
	Kind            string     `json:"kind"`
	AccessExpiresAt *time.Time `json:"access_expires_at,omitempty"`
	BlockedReason   string     `json:"blocked_reason,omitempty"`
	// OrganizationSuspended: the organization itself cannot be opened (a
	// platform administrator suspended it), whatever the membership. The
	// switcher lists it last, marked, and does not offer it; the API refuses
	// its token request either way.
	OrganizationSuspended bool `json:"organization_suspended,omitempty"`
	// DeletionDueAt: the organization is closed and deleted at this time.
	// Only an owner gets it, who can still cancel
	// (POST /auth/organization-deletion/cancel).
	DeletionDueAt *time.Time `json:"deletion_due_at,omitempty"`
	// Admission is what this organization answers the caller's current
	// session: "open" when its token request would succeed, otherwise the
	// code that request would be refused with (MFA_ENROLLMENT_REQUIRED,
	// SSO_REQUIRED, OWN_SIGN_IN_REQUIRED, MFA_IDP_EVIDENCE_REQUIRED,
	// EMAIL_NOT_VERIFIED, ORGANIZATION_SUSPENDED, ...), so the account space
	// shows the one next step. Empty when it could not be worked out.
	Admission string `json:"admission,omitempty"`
	// Requires lists what the organization asks of every sign-in of this
	// member, from its own settings and the member's role, whatever the
	// session: "two_factor" (2FA required) and "identity_provider" (its own
	// SSO is enforced; the owner keeps a password break-glass). Shown before
	// the person opens it.
	Requires []string `json:"requires"`
}

// membershipRequirements reads what an organization asks of a member's
// sign-in from its settings (an unreadable policy is reported as both).
func membershipRequirements(t *tenantdom.Tenant, role string) []string {
	out := []string{}
	sec, err := t.SecuritySettingsStrict()
	if err != nil {
		return []string{requireTwoFactor, requireIdentityProvider}
	}
	if sec.MFARequiredFor(role) {
		out = append(out, requireTwoFactor)
	}
	if sec.SSOEnforced && role != string(tenantdom.RoleOwner) {
		out = append(out, requireIdentityProvider)
	}
	return out
}

const (
	requireTwoFactor        = "two_factor"
	requireIdentityProvider = "identity_provider"
)

// MembershipAdmitter answers, per organization of the caller, what the
// organization's rules say about the current session (auth.AuthService).
type MembershipAdmitter interface {
	MembershipAdmission(ctx context.Context, userID, sessionID string) (map[string]error, error)
}

// SetMembershipAdmission wires the per-membership admission of
// GET /users/me/tenants.
func (h *UserHandler) SetMembershipAdmission(a MembershipAdmitter) { h.admission = a }

// admissionOpen: the organization's token request would admit the session.
const admissionOpen = "open"

// admissionCode is the token request's own answer as a code: "open", the
// refusal's API code, or "" for an error the table does not know.
func admissionCode(err error) string {
	if err == nil {
		return admissionOpen
	}
	if entry, ok := lookupAuthError(err); ok {
		return string(entry.Code)
	}
	return ""
}

// GetMyTenants returns all tenants the current user belongs to.
// @Summary      Get user's tenants
// @Description  Returns all tenants the current user belongs to
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {array}   TenantMembershipResponse
// @Failure      401  {object}  map[string]string
// @Failure      500  {object}  map[string]string
// @Router       /users/me/tenants [get]
func (h *UserHandler) GetMyTenants(w http.ResponseWriter, r *http.Request) {
	localUser := middleware.GetLocalUser(r.Context())
	if localUser == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return
	}

	response, err := h.MyTenantsResponse(r.Context(), localUser.ID())
	if err != nil {
		h.logger.Error("failed to list user tenants", "error", err, "user_id", localUser.ID().String())
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	h.addAdmission(r.Context(), localUser.ID().String(), response)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

// addAdmission fills each row's Admission from the caller's own session: the
// session id and the user both come from the verified access token. It runs
// only for an account token (no organization claim): the landing and the
// welcome page, which choose an organization, are its only readers. A token
// bound to an organization already passed that organization's rules, and the
// listing is a hot endpoint, so the per-organization policy chain is not run
// for it.
func (h *UserHandler) addAdmission(ctx context.Context, userID string, response []TenantMembershipResponse) {
	if h.admission == nil || middleware.GetTenantID(ctx) != "" {
		return
	}
	sid := middleware.GetSessionID(ctx)
	if sid == "" {
		return
	}
	byTenant, err := h.admission.MembershipAdmission(ctx, userID, sid)
	if err != nil {
		return
	}
	for i := range response {
		if verdict, ok := byTenant[response[i].ID]; ok {
			response[i].Admission = admissionCode(verdict)
		}
	}
}

// MyTenantsResponse lists the caller's own memberships as GET
// /users/me/tenants returns them; the session bootstrap embeds the same list.
func (h *UserHandler) MyTenantsResponse(ctx context.Context, userID shared.ID) ([]TenantMembershipResponse, error) {
	tenants, err := h.tenantService.ListUserTenants(ctx, userID)
	if err != nil {
		return nil, err
	}

	response := make([]TenantMembershipResponse, len(tenants))
	for i, t := range tenants {
		response[i] = TenantMembershipResponse{
			ID:              t.Tenant.ID().String(),
			Name:            t.Tenant.Name(),
			Slug:            t.Tenant.Slug(),
			Description:     t.Tenant.Description(),
			LogoURL:         t.Tenant.LogoURL(),
			Role:            rolekey.Key(t.Role),
			JoinedAt:        t.JoinedAt,
			CreatedAt:       t.Tenant.CreatedAt(),
			Kind:            string(memberKindOrInternal(t.Kind)),
			AccessExpiresAt: t.ExpiresAt,
			BlockedReason:   t.BlockedReason(),
			Requires:        membershipRequirements(t.Tenant, t.Role.String()),

			OrganizationSuspended: t.OrganizationSuspended,
		}
		if t.Role == tenantdom.RoleOwner && t.BlockedReason() == "" {
			response[i].DeletionDueAt = t.DeletionDueAt
		}
	}
	return response, nil
}
