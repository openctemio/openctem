package middleware

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Tenant-related context keys for database-based multi-tenancy.
// These are separate from auth.go's JWT-based tenant keys.
const (
	TeamIDKey     logger.ContextKey = "team_id"    // shared.ID from URL/database
	TeamSlugKey   logger.ContextKey = "team_slug"  // slug string
	TeamRoleKey   logger.ContextKey = "team_role"  // tenant.Role from membership
	MembershipKey logger.ContextKey = "membership" // *tenant.Membership
)

// TenantContext extracts tenant ID from URL path parameter and adds to context.
// It expects the path parameter to be named "tenant" (e.g., /tenants/{tenant}/assets).
// The {tenant} can be either a tenant ID (UUID) or tenant slug.
func TenantContext(tenantRepo tenant.Repository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantParam := r.PathValue("tenant")
			if tenantParam == "" {
				apierror.BadRequest("Tenant ID or slug is required").WriteJSON(w)
				return
			}

			var t *tenant.Tenant
			var err error

			// Try to parse as UUID first
			if tenantID, parseErr := shared.IDFromString(tenantParam); parseErr == nil {
				t, err = tenantRepo.GetByID(r.Context(), tenantID)
			} else {
				// Otherwise, treat as slug
				t, err = tenantRepo.GetBySlug(r.Context(), tenantParam)
			}

			if err != nil {
				if errors.Is(err, shared.ErrNotFound) {
					tenantNotFound().WriteJSON(w)
					return
				}
				apierror.InternalError(fmt.Errorf("failed to get tenant")).WriteJSON(w)
				return
			}

			// Add tenant info to context
			ctx := r.Context()
			ctx = context.WithValue(ctx, TeamIDKey, t.ID())
			ctx = context.WithValue(ctx, TeamSlugKey, t.Slug())

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// MembershipReader is the minimal lookup contract the membership-aware
// middleware needs. Both the raw tenant.Repository and the cached
// accesscontrol.MembershipCacheService implement it via structural typing, so the
// middleware can transparently switch between direct DB access and a
// Redis-backed cache without knowing the difference.
type MembershipReader interface {
	GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenant.Membership, error)
}

// RequireMembership verifies the authenticated user is a member of the tenant
// AND that the membership is currently active (not suspended). This is the
// canonical enforcement point for member suspension — it runs on every
// tenant-scoped request, so suspension takes effect immediately even if the
// user is holding a still-valid JWT.
//
// The reader is typically a Redis-backed cache wrapping the tenant repo,
// so the per-request cost is a Redis GET on cache hit (the common case)
// instead of a DB round trip.
//
// Must be used after KeycloakAuth, UserSync, and TenantContext middleware.
func RequireMembership(reader MembershipReader) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID := GetLocalUserID(r.Context())
			if userID.IsZero() {
				apierror.Unauthorized("Authentication required").WriteJSON(w)
				return
			}

			teamID := GetTeamID(r.Context())
			if teamID.IsZero() {
				apierror.BadRequest("Tenant context required").WriteJSON(w)
				return
			}

			// The organization is named in the URL, so a caller who is not
			// in it gets the answer an unknown slug or id gets: a 403 here
			// would tell any signed-in account which organizations exist.
			membership, err := reader.GetMembership(r.Context(), userID, teamID)
			if err != nil {
				if errors.Is(err, shared.ErrNotFound) {
					tenantNotFound().WriteJSON(w)
					return
				}
				apierror.InternalError(fmt.Errorf("failed to check membership")).WriteJSON(w)
				return
			}
			if membership == nil || membership.IsOffboarded() {
				tenantNotFound().WriteJSON(w)
				return
			}

			// Admit an ACTIVE membership only (fail closed). A suspended
			// (disabled) row stays for the audit trail; an offboarded row is
			// a tombstone and answers like no membership at all.
			if denial := inactiveMembershipDenial(membership); denial != nil {
				denial.WriteJSON(w)
				return
			}

			// Add membership info to context
			ctx := r.Context()
			ctx = context.WithValue(ctx, TeamRoleKey, membership.Role())
			ctx = context.WithValue(ctx, MembershipKey, membership)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireActiveMembershipFromJWT is the JWT-claim variant of
// RequireMembership. It is used by token-based tenant routes (e.g.
// /api/v1/me/*, /api/v1/notifications, /api/v1/api-keys) where the
// tenant ID comes from the access-token claim instead of the URL
// path.
//
// Without this, suspended members with a still-valid JWT could keep
// hitting JWT-claim-scoped endpoints until their token expires, even
// though tenant-scoped URL routes are blocked.
//
// Like RequireMembership it accepts the MembershipReader interface so
// the same Redis-backed cache can serve both URL- and JWT-tenant routes.
//
// Must be used after KeycloakAuth, UserSync, and RequireTenant middleware.
func RequireActiveMembershipFromJWT(reader MembershipReader) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID := GetLocalUserID(r.Context())
			if userID.IsZero() {
				apierror.Unauthorized("Authentication required").WriteJSON(w)
				return
			}

			// Tenant ID lives in JWT claims (not URL path) for these routes.
			tenantIDStr := GetTenantID(r.Context())
			if tenantIDStr == "" {
				apierror.Unauthorized("Tenant ID not found in token").WriteJSON(w)
				return
			}
			tenantID, err := shared.IDFromString(tenantIDStr)
			if err != nil {
				apierror.Unauthorized("Invalid tenant ID in token").WriteJSON(w)
				return
			}

			if denial := activeMembershipDenial(r.Context(), reader, userID, tenantID); denial != nil {
				denial.WriteJSON(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// activeMembershipDenial returns the error to send when userID is not an
// ACTIVE member of tenantID (not a member, removed, or suspended), or nil
// when the membership is active.
func activeMembershipDenial(ctx context.Context, reader MembershipReader, userID, tenantID shared.ID) *apierror.Error {
	membership, err := reader.GetMembership(ctx, userID, tenantID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return noActiveMembership("You are not a member of this tenant")
		}
		return apierror.InternalError(fmt.Errorf("failed to check membership"))
	}
	return inactiveMembershipDenial(membership)
}

// tenantNotFound is the one answer of the URL-tenant chain for an
// organization that does not exist and for one the caller is not in.
func tenantNotFound() *apierror.Error { return apierror.NotFound("Tenant not found") }

// noActiveMembership is the 403 of the session chain for a person without an
// active membership. Its own code tells the console to offer the person's
// other organizations; a plain FORBIDDEN reads as a missing permission.
func noActiveMembership(message string) *apierror.Error {
	return apierror.New(http.StatusForbidden, tenant.CodeOrganizationAccessDenied, message)
}

// inactiveMembershipDenial is the error for a membership that is not active,
// or nil for an active one. Positive check: any status other than active
// (suspended, offboarded, or one added later) is refused.
func inactiveMembershipDenial(membership *tenant.Membership) *apierror.Error {
	switch {
	case membership == nil || membership.IsOffboarded():
		return noActiveMembership("You are not a member of this tenant")
	case !membership.IsActive():
		return noActiveMembership("Your access to this tenant has been suspended")
	}
	return nil
}

// RequireTeamRole checks if the user has one of the required roles in the team.
// Must be used after RequireMembership middleware.
func RequireTeamRole(roles ...tenant.Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := GetTeamRole(r.Context())
			if role == "" {
				apierror.Forbidden("Membership required").WriteJSON(w)
				return
			}

			// Convert to string slice for comparison
			roleStrings := make([]string, len(roles))
			for i, r := range roles {
				roleStrings[i] = r.String()
			}

			if !slices.Contains(roleStrings, string(role)) {
				roleRequired("Insufficient permissions in this tenant", lowestRole(roles)).WriteJSON(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireTeamAdmin checks if the user has admin permissions in the team.
func RequireTeamAdmin() func(http.Handler) http.Handler {
	return RequireTeamRole(tenant.RoleOwner, tenant.RoleAdmin)
}

// RequireTeamOwner checks if the user is the owner of the team.
func RequireTeamOwner() func(http.Handler) http.Handler {
	return RequireTeamRole(tenant.RoleOwner)
}

// RequireTeamWrite checks if the user has write permissions in the team.
func RequireTeamWrite() func(http.Handler) http.Handler {
	return RequireTeamRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)
}

// RequireMinTeamRole checks if the user has at least the minimum role level.
// Uses role hierarchy: owner > admin > member > viewer.
func RequireMinTeamRole(minRole tenant.Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := GetTeamRole(r.Context())
			if role == "" {
				apierror.Forbidden("Membership required").WriteJSON(w)
				return
			}

			if role.Priority() < minRole.Priority() {
				roleRequired("Insufficient permissions in this tenant", minRole.String()).WriteJSON(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// SetTeamDBContext sets the team context for database RLS.
func SetTeamDBContext(db *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			teamID := GetTeamID(r.Context())
			if teamID.IsZero() {
				next.ServeHTTP(w, r)
				return
			}

			_, err := db.ExecContext(r.Context(), "SET LOCAL app.current_tenant = $1", teamID.String())
			if err != nil {
				apierror.InternalError(fmt.Errorf("failed to set tenant context")).WriteJSON(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// =============================================================================
// Context Getters
// =============================================================================

// GetTeamID extracts the team ID (shared.ID) from context.
func GetTeamID(ctx context.Context) shared.ID {
	if id, ok := ctx.Value(TeamIDKey).(shared.ID); ok {
		return id
	}
	return shared.ID{}
}

// GetTeamSlug extracts the team slug from context.
func GetTeamSlug(ctx context.Context) string {
	if slug, ok := ctx.Value(TeamSlugKey).(string); ok {
		return slug
	}
	return ""
}

// GetTeamRole extracts the user's role in the team from context.
func GetTeamRole(ctx context.Context) tenant.Role {
	if role, ok := ctx.Value(TeamRoleKey).(tenant.Role); ok {
		return role
	}
	return ""
}

// GetTeamMembership extracts the membership from context.
func GetTeamMembership(ctx context.Context) *tenant.Membership {
	if m, ok := ctx.Value(MembershipKey).(*tenant.Membership); ok {
		return m
	}
	return nil
}

// lowestRole is the least privileged of the roles a gate admits, which is
// what a refused caller needs at minimum.
func lowestRole(roles []tenant.Role) string {
	if len(roles) == 0 {
		return ""
	}
	low := roles[0]
	for _, r := range roles[1:] {
		if r.Priority() < low.Priority() {
			low = r
		}
	}
	return low.String()
}
