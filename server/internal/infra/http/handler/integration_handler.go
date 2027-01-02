package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	outboxapp "github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	bp "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	outboxdom "github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// SetTenableSCConnector wires the Tenable.sc sensor connector: a sync of a
// connector integration queues a connector_sync command for its sensor
// (docs/rfcs/RFC-047-tenable-sc-sensor-connector.md).
func (h *IntegrationHandler) SetTenableSCConnector(svc *tenablesc.Service) { h.connector = svc }

// IntegrationHandler handles integration-related HTTP requests.
type IntegrationHandler struct {
	service              *integrationapp.IntegrationService
	connector            *tenablesc.Service
	bundled              *bundledconnector.Service
	validator            *validator.Validator
	logger               *logger.Logger
	testNotifRateLimiter *testNotificationRateLimiter
	audit                *auditapp.AuditService
	redeliverer          DeliveryRedeliverer
	stored               StoredRepositoryLookup
	undelivered          UndeliveredReader

	// Private program names in event titles and bodies (programScrubber).
	programScrubber
}

// StoredRepositoryLookup says which repositories of a code host's list are
// stored already (AssetService).
type StoredRepositoryLookup interface {
	StoredRepositories(ctx context.Context, tenantID shared.ID, repos []assetapp.HostRepository) ([]bool, error)
}

// SetStoredRepositories wires the imported mark of a code host's list.
func (h *IntegrationHandler) SetStoredRepositories(s StoredRepositoryLookup) { h.stored = s }

// SetAuditService wires the audit log for integration changes.
func (h *IntegrationHandler) SetAuditService(a *auditapp.AuditService) { h.audit = a }

// auditIntegration records an integration change. before/after are the
// redacted API views, so credentials never reach the log; a credentials
// change is flagged in metadata instead.
func (h *IntegrationHandler) auditIntegration(r *http.Request, action auditdom.Action, id, name string,
	before, after any, severity auditdom.Severity, message string, meta map[string]any) {
	event := auditapp.NewChangeEvent(action, auditdom.ResourceTypeIntegration, id, integrationAuditView(before), integrationAuditView(after)).
		WithResourceName(name).
		WithSeverity(severity).
		WithMessage(message)
	for k, v := range meta {
		event = event.WithMetadata(k, v)
	}
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), event)
}

// testNotificationRateLimiter limits test notification requests per user+integration.
type testNotificationRateLimiter struct {
	mu       sync.Mutex
	requests map[string][]time.Time // key: "userID:integrationID"
	limit    int                    // max requests per window
	window   time.Duration          // time window
}

// newTestNotificationRateLimiter creates a new rate limiter.
// Default: 5 requests per minute per user+integration.
func newTestNotificationRateLimiter() *testNotificationRateLimiter {
	rl := &testNotificationRateLimiter{
		requests: make(map[string][]time.Time),
		limit:    5,
		window:   time.Minute,
	}
	// Start cleanup goroutine
	go rl.cleanup()
	return rl
}

// allow checks if a request is allowed and records it if so.
// Returns (allowed, remaining, retryAfter).
func (rl *testNotificationRateLimiter) allow(userID, integrationID string) (bool, int, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	key := userID + ":" + integrationID
	now := time.Now()
	cutoff := now.Add(-rl.window)

	// Filter to keep only requests within the window
	var recent []time.Time
	for _, t := range rl.requests[key] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}

	remaining := rl.limit - len(recent)
	if remaining <= 0 {
		// Calculate retry after - time until oldest request expires
		if len(recent) > 0 {
			retryAfter := recent[0].Add(rl.window).Sub(now)
			if retryAfter < time.Second {
				retryAfter = time.Second
			}
			return false, 0, retryAfter
		}
		return false, 0, time.Second
	}

	// Allow and record
	recent = append(recent, now)
	rl.requests[key] = recent

	return true, remaining - 1, 0
}

// cleanup removes old entries periodically.
func (rl *testNotificationRateLimiter) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		cutoff := now.Add(-rl.window)
		for key, times := range rl.requests {
			var recent []time.Time
			for _, t := range times {
				if t.After(cutoff) {
					recent = append(recent, t)
				}
			}
			if len(recent) == 0 {
				delete(rl.requests, key)
			} else {
				rl.requests[key] = recent
			}
		}
		rl.mu.Unlock()
	}
}

// NewIntegrationHandler creates a new integration handler.
func NewIntegrationHandler(svc *integrationapp.IntegrationService, v *validator.Validator, log *logger.Logger) *IntegrationHandler {
	return &IntegrationHandler{
		service:              svc,
		validator:            v,
		logger:               log,
		testNotifRateLimiter: newTestNotificationRateLimiter(),
	}
}

// IntegrationResponse represents an integration in API responses.
// @Description Integration details including provider info and status
type IntegrationResponse struct {
	ID            string `json:"id" example:"550e8400-e29b-41d4-a716-446655440000"`
	TenantID      string `json:"tenant_id,omitempty" example:"550e8400-e29b-41d4-a716-446655440001"`
	Name          string `json:"name" example:"GitHub Production"`
	Description   string `json:"description,omitempty" example:"Main GitHub integration"`
	Category      string `json:"category" example:"scm" enums:"scm,security,cloud,ticketing,notification"`
	Provider      string `json:"provider" example:"github"`
	Status        string `json:"status" example:"connected" enums:"pending,connected,disconnected,error"`
	StatusMessage string `json:"status_message,omitempty" example:""`
	// StatusCode says why the last connection failed (an INTEGRATION_*
	// code); the console words the failure from it and offers the fix.
	StatusCode          string                    `json:"status_code,omitempty" example:"INTEGRATION_NO_CREDENTIALS"`
	AuthType            string                    `json:"auth_type" example:"token" enums:"token,oauth,api_key,basic,app"`
	BaseURL             string                    `json:"base_url,omitempty" example:"https://github.com"`
	LastSyncAt          *time.Time                `json:"last_sync_at,omitempty" example:"2024-01-15T10:30:00Z"`
	NextSyncAt          *time.Time                `json:"next_sync_at,omitempty" example:"2024-01-15T11:30:00Z"`
	SyncIntervalMinutes int                       `json:"sync_interval_minutes" example:"60"`
	SyncError           string                    `json:"sync_error,omitempty" example:""`
	Config              map[string]any            `json:"config,omitempty"`
	Metadata            map[string]any            `json:"metadata,omitempty"`
	Stats               *IntegrationStatsResponse `json:"stats,omitempty"`
	SCMExtension        *SCMExtensionResponse     `json:"scm_extension,omitempty"`
	CreatedAt           time.Time                 `json:"created_at" example:"2024-01-01T00:00:00Z"`
	UpdatedAt           time.Time                 `json:"updated_at" example:"2024-01-15T10:30:00Z"`
	CreatedBy           string                    `json:"created_by,omitempty" example:"user-123"`
	// Supported is false for a provider that is declared but has no client in
	// this version (e.g. a Linear row created before creation was refused).
	// Such an integration never runs; clients should show it as not supported
	// rather than as pending or connected.
	Supported bool `json:"supported" example:"true"`
	// ScopeHeldAt: since when what this connector syncs is not added to scope,
	// because a member without access to all assets created it or changed its
	// address, credentials or filters. Absent: it may be added.
	ScopeHeldAt *time.Time `json:"scope_held_at,omitempty"`
	// ScopeCanConfirm: the caller has access to all assets, so may end that.
	ScopeCanConfirm bool `json:"scope_can_confirm,omitempty"`
	// ScopeConfirmers names up to five people who can, for callers with
	// integrations:manage.
	ScopeConfirmers []string `json:"scope_confirmers,omitempty"`
	// Undelivered is what a notification channel did not get since its last successful
	// delivery (the last 7 days). Absent when it got everything; only for
	// callers who may read the delivery queue.
	Undelivered *UndeliveredResponse `json:"undelivered,omitempty"`
	// DeliveryUnknown: the caller may read the queue but it could not be read,
	// so nothing is said about undelivered messages.
	DeliveryUnknown bool `json:"delivery_unknown,omitempty"`
}

// IntegrationStatsResponse represents integration statistics.
type IntegrationStatsResponse struct {
	TotalAssets       int `json:"total_assets,omitempty"`
	TotalFindings     int `json:"total_findings,omitempty"`
	TotalRepositories int `json:"total_repositories,omitempty"`
}

// SCMExtensionResponse represents SCM-specific extension data.
type SCMExtensionResponse struct {
	SCMOrganization      string     `json:"scm_organization,omitempty" example:"my-organization"`
	RepositoryCount      int        `json:"repository_count" example:"25"`
	WebhookID            string     `json:"webhook_id,omitempty"`
	WebhookURL           string     `json:"webhook_url,omitempty"`
	DefaultBranchPattern string     `json:"default_branch_pattern,omitempty" example:"main,master"`
	AutoImportRepos      bool       `json:"auto_import_repos" example:"false"`
	ImportPrivateRepos   bool       `json:"import_private_repos" example:"true"`
	ImportArchivedRepos  bool       `json:"import_archived_repos" example:"false"`
	IncludePatterns      []string   `json:"include_patterns,omitempty"`
	ExcludePatterns      []string   `json:"exclude_patterns,omitempty"`
	LastRepoSyncAt       *time.Time `json:"last_repo_sync_at,omitempty"`
}

// sensitiveConfigKeys contains keys that should be redacted from integration config/metadata responses.
// These are case-insensitive patterns that may contain credentials or secrets.
var sensitiveConfigKeys = map[string]bool{
	"token":          true,
	"access_token":   true,
	"refresh_token":  true,
	"api_key":        true,
	"apikey":         true,
	"secret":         true,
	"secret_key":     true,
	"secretkey":      true,
	"password":       true,
	"private_key":    true,
	"privatekey":     true,
	"client_secret":  true,
	"clientsecret":   true,
	"credentials":    true,
	"auth":           true,
	"authorization":  true,
	"bearer":         true,
	"webhook_secret": true,
	"signing_secret": true,
	"app_secret":     true,
	"installation":   true, // GitHub App installation tokens
	"key":            true,
}

// nonSensitiveConfigKeys are config keys that match a sensitive substring
// pattern but are NOT secrets. They must round-trip in plaintext so the UI can
// read them back and not overwrite them with "[REDACTED]" on a wholesale
// re-save. Exact (lowercased) match only.
var nonSensitiveConfigKeys = map[string]bool{
	"project_key": true, // Jira project key (e.g. "PROJ") — an identifier, not a secret
}

// sanitizeConfigMap removes sensitive values from a config/metadata map.
// Returns a new map with sensitive values replaced by "[REDACTED]".
// Descends into nested maps AND slices: integration configs occasionally
// store secrets inside arrays (e.g. a list of webhook targets each
// carrying a signing_secret), and skipping slices would leak them.
func sanitizeConfigMap(config map[string]any) map[string]any {
	if config == nil {
		return nil
	}

	sanitized := make(map[string]any, len(config))
	for k, v := range config {
		keyLower := strings.ToLower(k)

		// Known non-secret keys that would otherwise match a sensitive substring
		// (e.g. project_key contains "key") are returned in plaintext so the UI
		// can read them back and not corrupt them when the config is re-saved
		// wholesale. Exact match only — real *_key secrets (access_key, signing_key)
		// are NOT listed and stay redacted.
		if nonSensitiveConfigKeys[keyLower] {
			sanitized[k] = sanitizeConfigValue(v)
			continue
		}

		isSensitive := false
		for sensitiveKey := range sensitiveConfigKeys {
			if strings.Contains(keyLower, sensitiveKey) {
				isSensitive = true
				break
			}
		}

		if isSensitive {
			sanitized[k] = "[REDACTED]"
			continue
		}
		sanitized[k] = sanitizeConfigValue(v)
	}
	return sanitized
}

// sanitizeConfigValue recursively sanitizes a single value — maps are
// redacted key-by-key; slices are walked element-by-element; scalars
// pass through untouched.
func sanitizeConfigValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return sanitizeConfigMap(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeConfigValue(item)
		}
		return out
	default:
		return v
	}
}

// toIntegrationResponse converts a domain integration to API response.
// Sensitive fields in Config and Metadata are automatically redacted.
func toIntegrationResponse(i *integration.Integration) IntegrationResponse {
	var createdBy string
	if i.CreatedBy() != nil {
		createdBy = i.CreatedBy().String()
	}

	resp := IntegrationResponse{
		ID:                  i.ID().String(),
		TenantID:            i.TenantID().String(),
		Name:                i.Name(),
		Description:         i.Description(),
		Category:            string(i.Category()),
		Provider:            string(i.Provider()),
		Supported:           i.Provider().HasClient(),
		Status:              string(i.Status()),
		StatusMessage:       publicStatusText(i.StatusMessage()),
		StatusCode:          i.StatusCode(),
		AuthType:            string(i.AuthType()),
		BaseURL:             i.BaseURL(),
		LastSyncAt:          i.LastSyncAt(),
		NextSyncAt:          i.NextSyncAt(),
		SyncIntervalMinutes: i.SyncIntervalMinutes(),
		SyncError:           publicStatusText(i.SyncError()),
		Config:              sanitizeConfigMap(i.Config()),   // Sanitize sensitive data
		Metadata:            sanitizeConfigMap(i.Metadata()), // Sanitize sensitive data
		CreatedAt:           i.CreatedAt(),
		UpdatedAt:           i.UpdatedAt(),
		CreatedBy:           createdBy,
		ScopeHeldAt:         i.ScopeHeldAt(),
	}

	// Map stats
	stats := i.Stats()
	resp.Stats = &IntegrationStatsResponse{
		TotalAssets:       stats.TotalAssets,
		TotalFindings:     stats.TotalFindings,
		TotalRepositories: stats.TotalRepositories,
	}

	return resp
}

// toIntegrationWithSCMResponse converts a domain IntegrationWithSCM to API response.
func toIntegrationWithSCMResponse(iws *integration.IntegrationWithSCM) IntegrationResponse {
	resp := toIntegrationResponse(iws.Integration)

	if ext := iws.SCM; ext != nil {
		resp.SCMExtension = &SCMExtensionResponse{
			SCMOrganization:      ext.SCMOrganization(),
			RepositoryCount:      ext.RepositoryCount(),
			WebhookID:            ext.WebhookID(),
			WebhookURL:           ext.WebhookURL(),
			DefaultBranchPattern: ext.DefaultBranchPattern(),
			AutoImportRepos:      ext.AutoImportRepos(),
			ImportPrivateRepos:   ext.ImportPrivateRepos(),
			ImportArchivedRepos:  ext.ImportArchivedRepos(),
			IncludePatterns:      ext.IncludePatterns(),
			ExcludePatterns:      ext.ExcludePatterns(),
			LastRepoSyncAt:       ext.LastRepoSyncAt(),
		}
	}

	return resp
}

// CreateIntegrationRequest represents the request to create an integration.
// @Description Request body for creating a new integration
type CreateIntegrationRequest struct {
	Name            string `json:"name" validate:"required,min=1,max=255" example:"GitHub Production"`
	Description     string `json:"description" validate:"omitempty,max=1000" example:"Main GitHub integration"`
	Category        string `json:"category" validate:"required,oneof=scm security cloud ticketing notification" example:"scm"`
	Provider        string `json:"provider" validate:"required" example:"github"`
	AuthType        string `json:"auth_type" validate:"required,oneof=token oauth api_key basic app" example:"token"`
	BaseURL         string `json:"base_url" validate:"omitempty,url" example:"https://github.com"`
	Credentials     string `json:"credentials" validate:"omitempty,max=5000" example:"YOUR_TOKEN_HERE"`
	SCMOrganization string `json:"scm_organization" validate:"omitempty,max=255" example:"my-organization"`
	// Config holds non-sensitive provider settings (e.g. Tenable execution_mode/engine).
	Config map[string]any `json:"config,omitempty"`
}

// UpdateIntegrationRequest represents the request to update an integration.
// @Description Request body for updating an existing integration
type UpdateIntegrationRequest struct {
	Name            *string        `json:"name" validate:"omitempty,min=1,max=255" example:"GitHub Production Updated"`
	Description     *string        `json:"description" validate:"omitempty,max=1000"`
	Credentials     *string        `json:"credentials" validate:"omitempty,max=5000"`
	BaseURL         *string        `json:"base_url" validate:"omitempty,url"`
	SCMOrganization *string        `json:"scm_organization" validate:"omitempty,max=255"`
	Config          map[string]any `json:"config,omitempty"`
}

// TestIntegrationCredentialsRequest represents the request to test credentials without creating.
// @Description Request body for testing integration credentials
type TestIntegrationCredentialsRequest struct {
	Category        string `json:"category" validate:"required,oneof=scm security cloud ticketing notification" example:"scm"`
	Provider        string `json:"provider" validate:"required" example:"github"`
	BaseURL         string `json:"base_url" validate:"omitempty,url" example:"https://github.com"`
	AuthType        string `json:"auth_type" validate:"required,oneof=token oauth api_key basic app" example:"token"`
	Credentials     string `json:"credentials" validate:"required,max=5000" example:"YOUR_TOKEN_HERE"`
	SCMOrganization string `json:"scm_organization" validate:"omitempty,max=255" example:"my-organization"`
}

// TestIntegrationCredentialsResponse represents the response from testing credentials.
// @Description Response from testing integration credentials
type TestIntegrationCredentialsResponse struct {
	Success bool   `json:"success" example:"true"`
	Message string `json:"message" example:"Connection successful"`
	// Code says why a failed test failed (INTEGRATION_* or
	// VALIDATION_FAILED); the console words the failure from it.
	Code            string `json:"code,omitempty" example:"INTEGRATION_AUTH_FAILED"`
	RepositoryCount int    `json:"repository_count,omitempty" example:"25"`
	Organization    string `json:"organization,omitempty" example:"my-org"`
	Username        string `json:"username,omitempty" example:"octocat"`
}

// SCMRepositoryResponse represents a repository from an SCM provider.
// @Description Repository from SCM provider
type SCMRepositoryResponse struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	FullName      string         `json:"full_name"`
	Description   string         `json:"description,omitempty"`
	HTMLURL       string         `json:"html_url"`
	CloneURL      string         `json:"clone_url"`
	SSHURL        string         `json:"ssh_url"`
	DefaultBranch string         `json:"default_branch"`
	IsPrivate     bool           `json:"is_private"`
	IsFork        bool           `json:"is_fork"`
	IsArchived    bool           `json:"is_archived"`
	Language      string         `json:"language,omitempty"`
	Languages     map[string]int `json:"languages,omitempty"`
	Topics        []string       `json:"topics,omitempty"`
	Stars         int            `json:"stars"`
	Forks         int            `json:"forks"`
	Size          int            `json:"size"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	PushedAt      time.Time      `json:"pushed_at"`
	// The repository is in the inventory already, found by its id or its full path at this code host.
	Imported bool `json:"imported"`
}

// ListSCMRepositoriesResponse represents the response for listing SCM repositories.
// @Description Response for listing SCM repositories
type ListSCMRepositoriesResponse struct {
	Repositories []SCMRepositoryResponse `json:"repositories"`
	Total        int                     `json:"total"`
	HasMore      bool                    `json:"has_more"`
	NextPage     int                     `json:"next_page"`
}

// handleValidationError converts validation errors to API errors.
func (h *IntegrationHandler) handleValidationError(w http.ResponseWriter, err error) {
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

// handleServiceError converts service errors to API errors.
//
// Upstream SCM / integration providers produce three error shapes:
//  1. Typed scm.Err* sentinels (ErrAuthFailed, ErrRateLimited, ErrNotFound)
//     — when the client recognises the HTTP status and wraps accordingly.
//  2. Network-level errors as plain strings (DNS, refused, timeout).
//  3. Generic "unexpected status: N" strings when the client didn't map
//     the status. We substring-match 401/403/404/429 as a safety net so
//     operators still see an actionable 4xx instead of a 500.
func (h *IntegrationHandler) handleServiceError(w http.ResponseWriter, err error) {
	var linked *integration.TicketLinksError
	switch {
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Integration").WriteJSON(w)
	case errors.As(err, &linked):
		// Deleting would delete the issue links with it: refuse, and name
		// the action that keeps them.
		apierror.New(http.StatusConflict, apierror.Code("INTEGRATION_HAS_TICKET_LINKS"),
			fmt.Sprintf("This connection still links %d tracker issues. Deleting it would lose those links and their history. Use \"Disconnect and keep history\" instead.", linked.Links)).
			WithDetails(map[string]any{"ticket_links": linked.Links}).
			WriteJSON(w)
	case errors.Is(err, integrationapp.ErrConnectorNeedsFullAccess):
		apierror.New(http.StatusForbidden, apierror.Code("CONNECTOR_NEEDS_FULL_ACCESS"),
			"Confirming the connector needs access to all assets.").WriteJSON(w)
	case errors.Is(err, integrationapp.ErrConnectorChanged):
		apierror.New(http.StatusConflict, apierror.Code("CONNECTOR_CHANGED"),
			"The connector changed since you opened it. Check it again, then try once more.").WriteJSON(w)
	case errors.Is(err, shared.ErrAlreadyExists), errors.Is(err, shared.ErrConflict):
		apierror.Conflict("Integration already exists").WriteJSON(w)
	case errors.Is(err, integrationapp.ErrSCMOrganizationRequired):
		apierror.BadRequest("Add the Azure DevOps organization name in the connection's settings, then try again.").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, integrationapp.ErrOrgMailNeedsAdmin):
		apierror.Forbidden("Only an owner or administrator can send organization mail through this relay.").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden("").WriteJSON(w)
	case isProxyFailure(err):
		h.logger.Warn("integration request stopped by the outbound proxy", "error", logger.SanitizeError(err))
		code := integrationapp.ClassifyConnFailure(err).Code
		apierror.New(http.StatusBadGateway, code, apierror.DefaultMessage(code, 0)).WriteJSON(w)
	case errors.Is(err, scm.ErrAuthFailed):
		h.logger.Warn("integration auth failed", "error", err)
		apierror.New(http.StatusFailedDependency, apierror.Code("INTEGRATION_AUTH_FAILED"),
			"The integration's stored credentials are invalid or expired. Re-authenticate the integration in Settings → Integrations and try again.").
			WriteJSON(w)
	case errors.Is(err, scm.ErrRateLimited):
		h.logger.Warn("integration rate limited", "error", err)
		apierror.New(http.StatusTooManyRequests, apierror.CodeRateLimitExceeded,
			"The integration provider is rate-limiting us. Wait a minute and retry — or reduce sync frequency.").
			WriteJSON(w)
	case errors.Is(err, scm.ErrNotFound):
		h.logger.Warn("integration resource not found", "error", err)
		apierror.New(http.StatusNotFound, apierror.CodeNotFound,
			"The integration is pointing at an organisation, repository, or project that no longer exists or is inaccessible with the current credentials.").
			WriteJSON(w)
	default:
		errStr := err.Error()
		// Safety net — un-typed upstream errors still produce meaningful
		// HTTP codes. Kept in priority order: auth first, then rate-limit,
		// then not-found, then network.
		switch {
		case strings.Contains(errStr, "unexpected status: 401"),
			strings.Contains(errStr, "Bad credentials"),
			strings.Contains(errStr, "invalid_token"):
			h.logger.Warn("integration upstream 401", "error", err)
			apierror.New(http.StatusFailedDependency, apierror.Code("INTEGRATION_AUTH_FAILED"),
				"The integration's stored credentials are invalid or expired. Re-authenticate the integration in Settings → Integrations and try again.").
				WriteJSON(w)
			return
		case strings.Contains(errStr, "unexpected status: 403"):
			h.logger.Warn("integration upstream 403", "error", err)
			apierror.New(http.StatusFailedDependency, apierror.Code("INTEGRATION_FORBIDDEN"),
				"The integration token does not have the required scopes. Re-authenticate with the needed permissions.").
				WriteJSON(w)
			return
		case strings.Contains(errStr, "unexpected status: 404"):
			h.logger.Warn("integration upstream 404", "error", err)
			apierror.New(http.StatusNotFound, apierror.CodeNotFound,
				"The integration is pointing at a resource (organisation, repository, project) that no longer exists or is inaccessible.").
				WriteJSON(w)
			return
		case strings.Contains(errStr, "unexpected status: 429"),
			strings.Contains(errStr, "rate limit"):
			h.logger.Warn("integration upstream 429", "error", err)
			apierror.New(http.StatusTooManyRequests, apierror.CodeRateLimitExceeded,
				"The integration provider is rate-limiting us. Wait a minute and retry.").
				WriteJSON(w)
			return
		case strings.HasPrefix(errStr, "unexpected status: 5"):
			h.logger.Warn("integration upstream 5xx", "error", err)
			apierror.New(http.StatusBadGateway, apierror.Code("INTEGRATION_UPSTREAM_ERROR"),
				"The integration provider returned a server error. This is upstream, not us — retry shortly.").
				WriteJSON(w)
			return
		}
		isUpstream := strings.Contains(errStr, "no such host") ||
			strings.Contains(errStr, "connection refused") ||
			strings.Contains(errStr, "i/o timeout") ||
			strings.Contains(errStr, "network is unreachable") ||
			strings.Contains(errStr, "TLS handshake") ||
			strings.Contains(errStr, "context deadline exceeded") ||
			strings.Contains(errStr, "EOF")
		if isUpstream {
			// Log the full error server-side for debugging but return a
			// generic message — never leak internal hostnames or DNS resolver
			// addresses to the client.
			h.logger.Warn("integration upstream error", "error", err)
			apierror.New(http.StatusBadGateway, apierror.Code("INTEGRATION_UNREACHABLE"),
				"Could not reach the integration provider. Check the host, network, and credentials, then retry.").
				WriteJSON(w)
			return
		}
		h.logger.Error("service error", "error", err)
		apierror.InternalError(err).WriteJSON(w)
	}
}

// List handles GET /api/v1/integrations
// @Summary      List integrations
// @Description  Returns a paginated list of integrations for the current tenant
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        category   query     string  false  "Filter by category"  Enums(scm, security, cloud, ticketing, notification)
// @Param        provider   query     string  false  "Filter by provider"
// @Param        status     query     string  false  "Filter by status"    Enums(pending, connected, disconnected, error)
// @Param        search     query     string  false  "Search by name"
// @Param        page       query     int     false  "Page number"         default(1)  minimum(1)
// @Param        per_page   query     int     false  "Items per page"      default(20) minimum(1) maximum(100)
// @Param        sort       query     string  false  "Sort field"          Enums(name, category, provider, status, created_at, updated_at)
// @Param        order      query     string  false  "Sort order"          Enums(asc, desc)
// @Success      200  {object}  ListResponse[IntegrationResponse]  "List of integrations"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden - insufficient permissions"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations [get]
func (h *IntegrationHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	query := r.URL.Query()
	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := integrationapp.ListIntegrationsInput{
		TenantID:  tenantID,
		Category:  query.Get("category"),
		Provider:  query.Get("provider"),
		Status:    query.Get("status"),
		Search:    query.Get("search"),
		Page:      paging.Page,
		PerPage:   paging.PerPage,
		SortBy:    query.Get("sort"),
		SortOrder: query.Get("order"),
	}

	result, err := h.service.ListIntegrations(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]IntegrationResponse, len(result.Data))
	views := make([]*IntegrationResponse, len(result.Data))
	for i, intg := range result.Data {
		data[i] = toIntegrationResponse(intg)
		views[i] = &data[i]
	}
	h.withConfirmAccess(r, views...)
	h.addUndelivered(r.Context(), tenantID, views...)

	response := ListResponse[IntegrationResponse]{
		Data:       data,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
		Links:      NewPaginationLinks(r, result.Page, result.PerPage, result.TotalPages),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// ListSCM handles GET /api/v1/integrations/scm
// @Summary      List SCM integrations
// @Description  Returns a list of SCM integrations with their extensions
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Success      200  {object}  map[string][]IntegrationResponse  "List of SCM integrations"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/scm [get]
func (h *IntegrationHandler) ListSCM(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	result, err := h.service.ListSCMIntegrations(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]IntegrationResponse, len(result))
	for i, iws := range result {
		data[i] = toIntegrationWithSCMResponse(iws)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": data,
	})
}

// refusedAddress is what a person reads when the server address of an
// integration is refused, followed by the reason.
const refusedAddress = "This address cannot be used: "

// destinationClass is the destination class of the clients an integration of
// this category uses, so its address is judged as they would judge it.
func destinationClass(category string) httpsec.Class {
	switch integration.Category(category) {
	case integration.CategorySCM:
		return httpsec.ClassSourceControl
	case integration.CategoryTicketing:
		return httpsec.ClassTicketing
	case integration.CategoryNotification:
		return httpsec.ClassNotifications
	case integration.CategorySecurity:
		return httpsec.ClassImports
	default:
		return httpsec.ClassOther
	}
}

// storedDestinationClass is the class of a saved integration.
func (h *IntegrationHandler) storedDestinationClass(ctx context.Context, id, tenantID string) httpsec.Class {
	intg, err := h.service.GetIntegration(ctx, tenantID, id)
	if err != nil {
		return httpsec.ClassOther // the update answers with its own error
	}
	return destinationClass(string(intg.Category()))
}

// Create handles POST /api/v1/integrations
// @Summary      Create integration
// @Description  Creates a new integration for connecting with external providers
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        request  body      CreateIntegrationRequest  true  "Integration details"
// @Success      201      {object}  IntegrationResponse       "Created integration"
// @Failure      400      {object}  map[string]string         "Bad request - validation error"
// @Failure      401      {object}  map[string]string         "Unauthorized"
// @Failure      403      {object}  map[string]string         "Forbidden - insufficient permissions"
// @Failure      409      {object}  map[string]string         "Conflict - integration with same name exists"
// @Failure      500      {object}  map[string]string         "Internal server error"
// @Security     BearerAuth
// @Router       /integrations [post]
func (h *IntegrationHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Security: Validate BaseURL against SSRF (CWE-918)
	if req.BaseURL != "" {
		if err := validator.ValidateWebhookURL(req.BaseURL, destinationClass(req.Category)); err != nil {
			apierror.BadRequest(refusedAddress + err.Error()).WriteJSON(w)
			return
		}
	}

	// Suppress unused variable warning for userID (may be used for audit logging)
	_ = userID

	// An SCM connection additionally needs integrations:scm:write.
	if integration.Category(req.Category) == integration.CategorySCM &&
		!middleware.HasPermission(r.Context(), permission.SCMConnectionsWrite.String()) {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}

	input := integrationapp.CreateIntegrationInput{
		TenantID:        tenantID,
		Name:            req.Name,
		Description:     req.Description,
		Category:        req.Category,
		Provider:        req.Provider,
		AuthType:        req.AuthType,
		BaseURL:         req.BaseURL,
		Credentials:     req.Credentials,
		Config:          req.Config,
		SCMOrganization: req.SCMOrganization,
		ActorID:         userID,
	}

	intg, err := h.service.CreateIntegration(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	created := toIntegrationWithSCMResponse(intg)
	h.auditIntegration(r, auditdom.ActionIntegrationCreated, created.ID, created.Name, nil, created,
		auditdom.SeverityMedium, fmt.Sprintf("Integration %q created", created.Name),
		map[string]any{"provider": created.Provider, "category": created.Category})
	h.auditConnectorScope(r, created, nil)
	h.withConfirmAccess(r, &created)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

// Get handles GET /api/v1/integrations/{id}
// @Summary      Get integration
// @Description  Retrieves details of a specific integration by ID
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse  "Integration details"
// @Failure      400  {object}  map[string]string    "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string    "Unauthorized"
// @Failure      403  {object}  map[string]string    "Forbidden - insufficient permissions"
// @Failure      404  {object}  map[string]string    "Not found"
// @Failure      500  {object}  map[string]string    "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id} [get]
func (h *IntegrationHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	// The service reads the integration inside the caller's organization:
	// another organization's id is not found.
	intg, err := h.service.GetIntegration(r.Context(), tenantID, id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// If it's an SCM integration, get the full details with extension
	if intg.IsSCM() {
		iws, err := h.service.GetIntegrationWithSCM(r.Context(), tenantID, id)
		if err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(toIntegrationWithSCMResponse(iws))
			return
		}
	}

	resp := toIntegrationResponse(intg)
	h.withConfirmAccess(r, &resp)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// Update handles PUT /api/v1/integrations/{id}
// @Summary      Update integration
// @Description  Updates an existing integration. Only provided fields will be updated.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id       path      string                    true  "Integration ID"  format(uuid)
// @Param        request  body      UpdateIntegrationRequest  true  "Fields to update"
// @Success      200      {object}  IntegrationResponse       "Updated integration"
// @Failure      400      {object}  map[string]string         "Bad request - validation error"
// @Failure      401      {object}  map[string]string         "Unauthorized"
// @Failure      403      {object}  map[string]string         "Forbidden - insufficient permissions"
// @Failure      404      {object}  map[string]string          "Not found"
// @Failure      409      {object}  map[string]string         "Conflict - name already exists"
// @Failure      500      {object}  map[string]string         "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id} [put]
func (h *IntegrationHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	var req UpdateIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Security: Validate BaseURL against SSRF (CWE-918)
	if req.BaseURL != nil && *req.BaseURL != "" {
		if err := validator.ValidateWebhookURL(*req.BaseURL, h.storedDestinationClass(r.Context(), id, tenantID)); err != nil {
			apierror.BadRequest(refusedAddress + err.Error()).WriteJSON(w)
			return
		}
	}

	if !h.allowSCMChange(w, r, id, tenantID, permission.SCMConnectionsWrite) {
		return
	}

	input := integrationapp.UpdateIntegrationInput{
		Name:            req.Name,
		Description:     req.Description,
		Credentials:     req.Credentials,
		BaseURL:         req.BaseURL,
		Config:          req.Config,
		SCMOrganization: req.SCMOrganization,
		ActorID:         middleware.GetUserID(r.Context()),
	}

	var before any
	var heldBefore *time.Time
	if prev, gerr := h.service.GetIntegration(r.Context(), tenantID, id); gerr == nil {
		before, heldBefore = toIntegrationResponse(prev), prev.ScopeHeldAt()
	}

	intg, err := h.service.UpdateIntegration(r.Context(), id, tenantID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	updated := toIntegrationWithSCMResponse(intg)
	h.auditIntegrationUpdate(r, updated.ID, updated.Name, before, toIntegrationResponse(intg.Integration), req.Credentials)
	h.auditConnectorScope(r, updated, heldBefore)
	h.withConfirmAccess(r, &updated)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(updated)
}

// Delete handles DELETE /api/v1/integrations/{id}
// @Summary      Delete integration
// @Description  Permanently deletes an integration. This action cannot be undone.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      204  "No content - successfully deleted"
// @Failure      400  {object}  map[string]string  "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden - insufficient permissions"
// @Failure      404  {object}  map[string]string  "Not found"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id} [delete]
func (h *IntegrationHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	if !h.allowSCMChange(w, r, id, tenantID, permission.SCMConnectionsDelete) {
		return
	}

	var before IntegrationResponse
	if prev, gerr := h.service.GetIntegration(r.Context(), tenantID, id); gerr == nil {
		before = toIntegrationResponse(prev)
	}

	if err := h.service.DeleteIntegration(r.Context(), id, tenantID); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationDeleted, id, before.Name, before, nil,
		auditdom.SeverityHigh, fmt.Sprintf("Integration %q deleted", before.Name), nil)

	w.WriteHeader(http.StatusNoContent)
}

// Test handles POST /api/v1/integrations/{id}/test
// @Summary      Test integration
// @Description  Tests the integration by verifying credentials and connectivity
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse  "Connection test result with updated status"
// @Failure      400  {object}  map[string]string    "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string    "Unauthorized"
// @Failure      403  {object}  map[string]string    "Forbidden - insufficient permissions"
// @Failure      404  {object}  map[string]string    "Not found"
// @Failure      500  {object}  map[string]string    "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/test [post]
func (h *IntegrationHandler) Test(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	intg, err := h.service.TestIntegration(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationWithSCMResponse(intg))
}

// TestCredentials handles POST /api/v1/integrations/test-credentials
// @Summary      Test integration credentials without creating
// @Description  Tests integration credentials by verifying connectivity without persisting
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        request  body      TestIntegrationCredentialsRequest   true  "Credentials to test"
// @Success      200      {object}  TestIntegrationCredentialsResponse  "Credentials test result"
// @Failure      400      {object}  map[string]string                   "Bad request - validation error"
// @Failure      401      {object}  map[string]string                   "Unauthorized"
// @Failure      403      {object}  map[string]string                   "Forbidden - insufficient permissions"
// @Failure      500      {object}  map[string]string                   "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/test-credentials [post]
func (h *IntegrationHandler) TestCredentials(w http.ResponseWriter, r *http.Request) {
	var req TestIntegrationCredentialsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(&req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Security: Validate BaseURL against SSRF (CWE-918)
	if req.BaseURL != "" {
		if err := validator.ValidateWebhookURL(req.BaseURL, destinationClass(req.Category)); err != nil {
			apierror.BadRequest(refusedAddress + err.Error()).WriteJSON(w)
			return
		}
	}

	result, err := h.service.TestIntegrationCredentials(r.Context(), integrationapp.TestIntegrationCredentialsInput{
		Category:        req.Category,
		Provider:        req.Provider,
		BaseURL:         req.BaseURL,
		AuthType:        req.AuthType,
		Credentials:     req.Credentials,
		SCMOrganization: req.SCMOrganization,
	})
	if err != nil {
		// Return test failure as success response with success=false
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		msg, _ := apierror.SafeMessage(apierror.CodeValidationFailed, http.StatusBadRequest, err.Error())
		_ = json.NewEncoder(w).Encode(TestIntegrationCredentialsResponse{
			Success: false,
			Code:    string(apierror.CodeValidationFailed),
			Message: msg,
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(TestIntegrationCredentialsResponse{
		Success:         result.Success,
		Message:         result.Message,
		Code:            result.Code,
		RepositoryCount: result.RepoCount,
		Organization:    result.Organization,
		Username:        result.Username,
	})
}

// Sync handles POST /api/v1/integrations/{id}/sync
// @Summary      Sync integration
// @Description  Triggers a sync for the integration
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse  "Integration with updated sync status"
// @Failure      400  {object}  map[string]string    "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string    "Unauthorized"
// @Failure      403  {object}  map[string]string    "Forbidden - insufficient permissions"
// @Failure      404  {object}  map[string]string    "Not found"
// @Failure      500  {object}  map[string]string    "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/sync [post]
func (h *IntegrationHandler) Sync(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	if h.connector != nil {
		if done := h.syncConnector(w, r, tenantID, id); done {
			return
		}
	}

	intg, err := h.service.SyncIntegration(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationWithSCMResponse(intg))
}

// syncConnector queues a connector_sync for a Tenable.sc connector
// integration and writes the response. It returns false, writing nothing,
// when the integration is not a connector (the regular sync then runs). The
// integration is read tenant-scoped: another tenant's id is not found.
func (h *IntegrationHandler) syncConnector(w http.ResponseWriter, r *http.Request, tenantID, id string) bool {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.Unauthorized("Invalid tenant").WriteJSON(w)
		return true
	}
	iid, err := shared.IDFromString(id)
	if err != nil {
		apierror.BadRequest("Invalid integration ID").WriteJSON(w)
		return true
	}
	actx := auditapp.AuditContext{
		TenantID:   tenantID,
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	res, err := h.connector.RequestSync(r.Context(), tid, iid, tenablesc.TriggerManual, &actx)
	switch {
	case errors.Is(err, tenablesc.ErrNotConnector):
		return false
	case errors.Is(err, tenablesc.ErrSensorUnavailable), errors.Is(err, tenablesc.ErrDisabled), tenablesc.IsGrantRefusal(err):
		var de *shared.DomainError
		_ = errors.As(err, &de)
		apierror.New(http.StatusConflict, apierror.Code(de.Code), de.Message).WriteJSON(w)
		return true
	case err != nil:
		h.handleServiceError(w, err)
		return true
	}
	resp := toIntegrationResponse(res.Integration)
	h.withConfirmAccess(r, &resp)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
	return true
}

// Enable handles POST /api/v1/integrations/{id}/enable
// @Summary      Enable integration
// @Description  Enables a disabled integration
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse  "Enabled integration"
// @Failure      400  {object}  map[string]string    "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string    "Unauthorized"
// @Failure      403  {object}  map[string]string    "Forbidden"
// @Failure      404  {object}  map[string]string    "Not found"
// @Failure      500  {object}  map[string]string    "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/enable [post]
func (h *IntegrationHandler) Enable(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	intg, err := h.service.EnableIntegration(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationEnabled, id, intg.Name(), nil, nil,
		auditdom.SeverityMedium, fmt.Sprintf("Integration %q enabled", intg.Name()), nil)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationWithSCMResponse(intg))
}

// Disable handles POST /api/v1/integrations/{id}/disable
// @Summary      Disable integration
// @Description  Disables an active integration
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse  "Disabled integration"
// @Failure      400  {object}  map[string]string    "Bad request - invalid ID"
// @Failure      401  {object}  map[string]string    "Unauthorized"
// @Failure      403  {object}  map[string]string    "Forbidden"
// @Failure      404  {object}  map[string]string    "Not found"
// @Failure      500  {object}  map[string]string    "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/disable [post]
func (h *IntegrationHandler) Disable(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	intg, err := h.service.DisableIntegration(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationDisabled, id, intg.Name(), nil, nil,
		auditdom.SeverityMedium, fmt.Sprintf("Integration %q disabled", intg.Name()), nil)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationResponse(intg))
}

// DisconnectKeepHistory handles POST /api/v1/integrations/{id}/disconnect
// @Summary      Disconnect a ticketing integration and keep its history
// @Description  Turns a ticketing integration off for good, removes its credentials and inbound webhook secret, and keeps its issue links as read-only history. Use it instead of delete when the integration has issue links.
// @Tags         Integrations
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse
// @Failure      400  {object}  map[string]string  "Not a ticketing integration"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden - insufficient permissions"
// @Failure      404  {object}  map[string]string  "Not found"
// @Security     BearerAuth
// @Router       /integrations/{id}/disconnect [post]
func (h *IntegrationHandler) DisconnectKeepHistory(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	intg, err := h.service.DisconnectKeepHistory(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationDisconnected, id, intg.Name(), nil, nil,
		auditdom.SeverityHigh, fmt.Sprintf("Integration %q disconnected; its issue links are kept as history", intg.Name()), nil)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationResponse(intg))
}

// ListRepositories handles GET /api/v1/integrations/{id}/repositories
// @Summary      List repositories from SCM integration
// @Description  Lists repositories accessible through an SCM integration
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id        path      string  true   "Integration ID"  format(uuid)
// @Param        search    query     string  false  "Search by repository name"
// @Param        page      query     int     false  "Page number"         default(1)  minimum(1)
// @Param        per_page  query     int     false  "Items per page"      default(30) minimum(1) maximum(100)
// @Success      200       {object}  ListSCMRepositoriesResponse  "List of repositories"
// @Failure      400       {object}  map[string]string            "Bad request - invalid ID or not an SCM integration"
// @Failure      401       {object}  map[string]string            "Unauthorized"
// @Failure      403       {object}  map[string]string            "Forbidden - insufficient permissions"
// @Failure      404       {object}  map[string]string            "Not found"
// @Failure      500       {object}  map[string]string            "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/repositories [get]
func (h *IntegrationHandler) ListRepositories(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	query := r.URL.Query()
	paging, ok := listPage(w, r, 30)
	if !ok {
		return
	}
	input := integrationapp.IntegrationListReposInput{
		IntegrationID: id,
		TenantID:      tenantID,
		Search:        query.Get("search"),
		Page:          paging.Page,
		PerPage:       paging.PerPage,
	}

	result, err := h.service.ListSCMRepositories(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Convert to response format
	repos := make([]SCMRepositoryResponse, len(result.Repositories))
	for i, repo := range result.Repositories {
		repos[i] = SCMRepositoryResponse{
			ID:            repo.ID,
			Name:          repo.Name,
			FullName:      repo.FullName,
			Description:   repo.Description,
			HTMLURL:       repo.HTMLURL,
			CloneURL:      repo.CloneURL,
			SSHURL:        repo.SSHURL,
			DefaultBranch: repo.DefaultBranch,
			IsPrivate:     repo.IsPrivate,
			IsFork:        repo.IsFork,
			IsArchived:    repo.IsArchived,
			Language:      repo.Language,
			Languages:     repo.Languages,
			Topics:        repo.Topics,
			Stars:         repo.Stars,
			Forks:         repo.Forks,
			Size:          repo.Size,
			CreatedAt:     repo.CreatedAt,
			UpdatedAt:     repo.UpdatedAt,
			PushedAt:      repo.PushedAt,
		}
	}

	if h.stored != nil {
		listed := make([]assetapp.HostRepository, len(repos))
		for i, repo := range repos {
			listed[i] = assetapp.HostRepository{Provider: string(result.Provider), ID: repo.ID, FullName: repo.FullName, WebURL: repo.HTMLURL, CloneURL: repo.CloneURL}
		}
		tid, err := shared.IDFromString(tenantID)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		imported, err := h.stored.StoredRepositories(r.Context(), tid, listed)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		for i := range repos {
			repos[i].Imported = imported[i]
		}
	}

	response := ListSCMRepositoriesResponse{
		Repositories: repos,
		Total:        result.Total,
		HasMore:      result.HasMore,
		NextPage:     result.NextPage,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// ============================================
// NOTIFICATION INTEGRATION HANDLERS
// ============================================

// NotificationExtensionResponse represents notification-specific extension data.
// Note: channel_id and channel_name are DEPRECATED. They are now stored in integrations.metadata.
// For Telegram: read metadata.chat_id
// For Slack/Teams: read metadata.channel_name
// For Email: read metadata.smtp_host, metadata.smtp_port, metadata.from_email, etc.
type NotificationExtensionResponse struct {
	ChannelID          string   `json:"channel_id,omitempty" example:"C123456"`            // Deprecated: use metadata.chat_id
	ChannelName        string   `json:"channel_name,omitempty" example:"#security-alerts"` // Deprecated: use metadata.channel_name
	EnabledSeverities  []string `json:"enabled_severities" example:"[\"critical\",\"high\"]"`
	EnabledEventTypes  []string `json:"enabled_event_types" example:"[\"new_finding\",\"new_exposure\"]"`
	MessageTemplate    string   `json:"message_template,omitempty"`
	DetailLevel        string   `json:"detail_level" example:"standard" enums:"minimal,standard,full"`
	MinIntervalMinutes int      `json:"min_interval_minutes" example:"5"`
	// GroupSimilar: similar alerts about findings within the window reach
	// the channel as one message.
	GroupSimilar       bool `json:"group_similar" example:"true"`
	GroupWindowMinutes int  `json:"group_window_minutes" example:"2" minimum:"1" maximum:"60"`
	// UrgentAtOnce: a critical or known-exploited alert is sent on its own
	// at once (a few per window); the rest are grouped.
	UrgentAtOnce bool `json:"urgent_at_once" example:"true"`
	// MessageTemplateIssue says what is wrong with the stored template,
	// worked out from its text on every read; absent when it is fine.
	MessageTemplateIssue *MessageTemplateIssueResponse `json:"message_template_issue,omitempty"`
}

// MessageTemplateIssueResponse is what is wrong with a channel's stored
// message template (notifymsg.CheckStoredTemplate). Code old_variables: the
// template uses variables of earlier templates; messages still use it, but
// it must be updated before it can be saved. unknown_variables and invalid:
// messages use the default layout until the template is fixed.
type MessageTemplateIssueResponse struct {
	Code string `json:"code" example:"unknown_variables" enums:"old_variables,unknown_variables,invalid"`
	// Variables are the variable names concerned (never other template text).
	Variables []string `json:"variables,omitempty" example:"[\"url\"]"`
	// DefaultLayout: messages use the default layout, not the template.
	DefaultLayout bool `json:"default_layout" example:"true"`
}

func toMessageTemplateIssue(template string) *MessageTemplateIssueResponse {
	issue := notifymsg.CheckStoredTemplate(template)
	if issue == nil {
		return nil
	}
	return &MessageTemplateIssueResponse{Code: issue.Code, Variables: issue.Variables, DefaultLayout: issue.DefaultLayout}
}

// IntegrationWithNotificationResponse represents an integration with notification extension.
type IntegrationWithNotificationResponse struct {
	IntegrationResponse
	NotificationExtension *NotificationExtensionResponse `json:"notification_extension,omitempty"`
}

// UndeliveredResponse is what a channel did not get.
type UndeliveredResponse struct {
	Count int `json:"count" example:"7"`
	// Error is the last failure, worded as in the delivery queue.
	Error  string    `json:"error,omitempty"`
	LastAt time.Time `json:"last_at,omitzero"`
}

// UndeliveredReader counts what each of a tenant's channels did not get
// (*postgres.OutboxRepository).
type UndeliveredReader interface {
	UndeliveredByChannel(ctx context.Context, tenantID shared.ID, since time.Time) (map[string]outboxdom.Undelivered, error)
}

// SetUndelivered wires the reader.
func (h *IntegrationHandler) SetUndelivered(r UndeliveredReader) { h.undelivered = r }

// addUndelivered fills Undelivered for a caller who may read the delivery
// queue (the gate of GET /notification-outbox).
func (h *IntegrationHandler) addUndelivered(ctx context.Context, tenantID string, views ...*IntegrationResponse) {
	channels := make([]*IntegrationResponse, 0, len(views))
	for _, v := range views {
		if v.Category == string(integration.CategoryNotification) {
			channels = append(channels, v)
		}
	}
	if h.undelivered == nil || len(channels) == 0 ||
		!middleware.HasPermission(ctx, permission.IntegrationsManage.String()) || !middleware.HasPermission(ctx, permission.NotificationsRead.String()) {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	var byChannel map[string]outboxdom.Undelivered
	if err == nil {
		byChannel, err = h.undelivered.UndeliveredByChannel(ctx, tid, time.Now().Add(-outboxdom.UndeliveredWindow))
	}
	if err != nil {
		h.logger.Warn("undelivered notifications not read", "error", err)
	}
	for _, c := range channels {
		c.DeliveryUnknown = err != nil
		if u, ok := byChannel[c.ID]; ok {
			c.Undelivered = &UndeliveredResponse{Count: u.Count, Error: integrationapp.PublicDeliveryError(u.LastError), LastAt: u.LastAt}
		}
	}
}

// toIntegrationWithNotificationResponse converts a domain integration with notification to API response.
func toIntegrationWithNotificationResponse(iwn *integration.IntegrationWithNotification) IntegrationWithNotificationResponse {
	resp := IntegrationWithNotificationResponse{
		IntegrationResponse: toIntegrationResponse(iwn.Integration),
	}

	if iwn.Notification != nil {
		// Convert severities to strings
		severities := iwn.Notification.EnabledSeverities()
		enabledSeverities := make([]string, 0, len(severities))
		for _, s := range severities {
			enabledSeverities = append(enabledSeverities, string(s))
		}

		// Convert event types to strings
		eventTypes := iwn.Notification.EnabledEventTypes()
		enabledEventTypes := make([]string, 0, len(eventTypes))
		for _, et := range eventTypes {
			enabledEventTypes = append(enabledEventTypes, string(et))
		}

		resp.NotificationExtension = &NotificationExtensionResponse{
			ChannelID:            iwn.Notification.ChannelID(),
			ChannelName:          iwn.Notification.ChannelName(),
			EnabledSeverities:    enabledSeverities,
			EnabledEventTypes:    enabledEventTypes,
			MessageTemplate:      iwn.Notification.MessageTemplate(),
			DetailLevel:          string(iwn.Notification.DetailLevel()),
			MinIntervalMinutes:   iwn.Notification.MinIntervalMinutes(),
			GroupSimilar:         iwn.Notification.Grouping().Enabled,
			GroupWindowMinutes:   iwn.Notification.Grouping().WindowMinutes,
			UrgentAtOnce:         iwn.Notification.Grouping().UrgentAtOnce,
			MessageTemplateIssue: toMessageTemplateIssue(iwn.Notification.MessageTemplate()),
		}
	}

	return resp
}

// ListNotifications handles GET /api/v1/integrations/notifications
// @Summary      List notification integrations
// @Description  Returns a list of notification integrations with their extensions
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Success      200  {object}  map[string][]IntegrationWithNotificationResponse  "List of notification integrations"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/notifications [get]
func (h *IntegrationHandler) ListNotifications(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	result, err := h.service.ListNotificationIntegrations(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]IntegrationWithNotificationResponse, len(result))
	for i, iwn := range result {
		data[i] = toIntegrationWithNotificationResponse(iwn)
	}
	views := make([]*IntegrationResponse, len(data))
	for i := range data {
		views[i] = &data[i].IntegrationResponse
	}
	h.addUndelivered(r.Context(), tenantID, views...)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": data,
	})
}

// CreateNotificationIntegrationRequest represents the request to create a notification integration.
type CreateNotificationIntegrationRequest struct {
	Name        string `json:"name" validate:"required,min=1,max=255"`
	Description string `json:"description" validate:"max=1000"`
	Provider    string `json:"provider" validate:"required,oneof=slack teams telegram webhook email splunk"`
	AuthType    string `json:"auth_type" validate:"required,oneof=token api_key"`
	Credentials string `json:"credentials" validate:"required"` // Webhook URL or Bot Token

	// Notification-specific fields
	ChannelID         string   `json:"channel_id"`
	ChannelName       string   `json:"channel_name"`
	EnabledSeverities []string `json:"enabled_severities"`  // Severity levels to notify on (critical, high, medium, low, info, none)
	EnabledEventTypes []string `json:"enabled_event_types"` // Event types to receive notifications for
	MessageTemplate   string   `json:"message_template" validate:"max=8000"`
	// DetailLevel: minimal, standard (default) or full.
	DetailLevel        string `json:"detail_level" validate:"omitempty,oneof=minimal standard full"`
	MinIntervalMinutes *int   `json:"min_interval_minutes"`
	// Grouping of similar alerts (default: on, 2 minutes, urgent at once).
	GroupSimilar       *bool `json:"group_similar"`
	GroupWindowMinutes *int  `json:"group_window_minutes" validate:"omitempty,min=1,max=60"`
	UrgentAtOnce       *bool `json:"urgent_at_once"`

	// Metadata holds non-sensitive provider-specific config (e.g. Splunk HEC
	// hec_url / index / sourcetype). The credential (token/URL) still goes in
	// Credentials; only non-secret routing config belongs here.
	Metadata map[string]any `json:"metadata"`
}

// canEnableOrgMail reports whether the caller is an owner or administrator of
// the organization: only they may send organization mail through a relay.
func canEnableOrgMail(r *http.Request) bool {
	role, _ := tenantdom.ParseRole(middleware.GetTenantRole(r.Context()))
	return role == tenantdom.RoleOwner || role == tenantdom.RoleAdmin
}

// CreateNotification handles POST /api/v1/integrations/notifications
// @Summary      Create notification integration
// @Description  Creates a new notification integration (Slack, Teams, Telegram, Webhook)
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        request  body      CreateNotificationIntegrationRequest  true  "Notification integration details"
// @Success      201      {object}  IntegrationWithNotificationResponse   "Created notification integration"
// @Failure      400      {object}  map[string]string  "Bad request - validation error"
// @Failure      401      {object}  map[string]string  "Unauthorized"
// @Failure      403      {object}  map[string]string  "Forbidden"
// @Failure      409      {object}  map[string]string  "Conflict - integration with same name exists"
// @Failure      500      {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/notifications [post]
func (h *IntegrationHandler) CreateNotification(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	var req CreateNotificationIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	// Set defaults
	minInterval := 5
	if req.MinIntervalMinutes != nil && *req.MinIntervalMinutes > 0 {
		minInterval = *req.MinIntervalMinutes
	}

	input := integrationapp.CreateNotificationIntegrationInput{
		TenantID:           tenantID,
		Name:               req.Name,
		Description:        req.Description,
		Provider:           req.Provider,
		AuthType:           req.AuthType,
		Credentials:        req.Credentials,
		ChannelID:          req.ChannelID,
		ChannelName:        req.ChannelName,
		EnabledSeverities:  req.EnabledSeverities,
		EnabledEventTypes:  req.EnabledEventTypes,
		MessageTemplate:    req.MessageTemplate,
		DetailLevel:        req.DetailLevel,
		MinIntervalMinutes: minInterval,
		GroupSimilar:       req.GroupSimilar,
		GroupWindowMinutes: req.GroupWindowMinutes,
		UrgentAtOnce:       req.UrgentAtOnce,
		Metadata:           req.Metadata,
		CanEnableOrgMail:   canEnableOrgMail(r),
		ActorID:            middleware.GetUserID(r.Context()),
	}

	intg, err := h.service.CreateNotificationIntegration(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	createdNotif := toIntegrationWithNotificationResponse(intg)
	h.auditIntegration(r, auditdom.ActionIntegrationCreated, createdNotif.ID, createdNotif.Name, nil, createdNotif,
		auditdom.SeverityMedium, fmt.Sprintf("Notification channel %q created", createdNotif.Name),
		map[string]any{"provider": createdNotif.Provider, "category": createdNotif.Category})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(toIntegrationWithNotificationResponse(intg))
}

// UpdateNotificationIntegrationRequest represents the request to update a notification integration.
type UpdateNotificationIntegrationRequest struct {
	Name        *string `json:"name" validate:"omitempty,min=1,max=255"`
	Description *string `json:"description" validate:"omitempty,max=1000"`
	Credentials *string `json:"credentials"` // Webhook URL or Bot Token (optional, leave empty to keep current)

	// Notification-specific fields
	ChannelID          *string  `json:"channel_id"`
	ChannelName        *string  `json:"channel_name"`
	EnabledSeverities  []string `json:"enabled_severities"`  // Severity levels to notify on
	EnabledEventTypes  []string `json:"enabled_event_types"` // Event types to receive notifications for
	MessageTemplate    *string  `json:"message_template"`
	DetailLevel        *string  `json:"detail_level" validate:"omitempty,oneof=minimal standard full"`
	MinIntervalMinutes *int     `json:"min_interval_minutes"`
	GroupSimilar       *bool    `json:"group_similar"`
	GroupWindowMinutes *int     `json:"group_window_minutes" validate:"omitempty,min=1,max=60"`
	UrgentAtOnce       *bool    `json:"urgent_at_once"`

	// Metadata, when non-nil, replaces the integration's non-sensitive
	// provider config (e.g. Splunk HEC hec_url / index / sourcetype).
	Metadata map[string]any `json:"metadata"`
}

// UpdateNotification handles PUT /api/v1/integrations/{id}/notification
// @Summary      Update notification integration
// @Description  Updates an existing notification integration (Slack, Teams, Telegram, Webhook)
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id       path      string                              true  "Integration ID"  format(uuid)
// @Param        request  body      UpdateNotificationIntegrationRequest  true  "Updated notification integration details"
// @Success      200      {object}  IntegrationWithNotificationResponse   "Updated notification integration"
// @Failure      400      {object}  map[string]string  "Bad request - validation error"
// @Failure      401      {object}  map[string]string  "Unauthorized"
// @Failure      403      {object}  map[string]string  "Forbidden"
// @Failure      404      {object}  map[string]string  "Not found"
// @Failure      500      {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/notification [put]
func (h *IntegrationHandler) UpdateNotification(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	var req UpdateNotificationIntegrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := integrationapp.UpdateNotificationIntegrationInput{
		Name:               req.Name,
		Description:        req.Description,
		Credentials:        req.Credentials,
		ChannelID:          req.ChannelID,
		ChannelName:        req.ChannelName,
		EnabledSeverities:  req.EnabledSeverities,
		EnabledEventTypes:  req.EnabledEventTypes,
		MessageTemplate:    req.MessageTemplate,
		DetailLevel:        req.DetailLevel,
		MinIntervalMinutes: req.MinIntervalMinutes,
		GroupSimilar:       req.GroupSimilar,
		GroupWindowMinutes: req.GroupWindowMinutes,
		UrgentAtOnce:       req.UrgentAtOnce,
		Metadata:           req.Metadata,
		CanEnableOrgMail:   canEnableOrgMail(r),
		ActorID:            middleware.GetUserID(r.Context()),
	}

	var beforeNotif any
	if prev, gerr := h.service.GetNotificationIntegration(r.Context(), id, tenantID); gerr == nil {
		beforeNotif = toIntegrationWithNotificationResponse(prev)
	}

	intg, err := h.service.UpdateNotificationIntegration(r.Context(), id, tenantID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	afterNotif := toIntegrationWithNotificationResponse(intg)
	h.auditIntegrationUpdate(r, afterNotif.ID, afterNotif.Name, beforeNotif, afterNotif, req.Credentials)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationWithNotificationResponse(intg))
}

// TestNotification handles POST /api/v1/integrations/{id}/test-notification
// @Summary      Test notification integration
// @Description  Sends a test notification through the integration
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  map[string]any  "Test result"
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden"
// @Failure      404  {object}  map[string]string  "Not found"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/test-notification [post]
func (h *IntegrationHandler) TestNotification(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	// Check rate limit (5 requests per minute per user+integration)
	allowed, remaining, retryAfter := h.testNotifRateLimiter.allow(userID, id)

	// Set rate limit headers
	w.Header().Set("X-RateLimit-Limit", "5")
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))

	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		h.logger.Warn("test notification rate limit exceeded",
			"user_id", userID,
			"integration_id", id,
			"retry_after", retryAfter,
		)
		apierror.New(http.StatusTooManyRequests, apierror.CodeRateLimitExceeded,
			"Rate limit exceeded. Please wait before sending another test notification.").WriteJSON(w)
		return
	}

	intg, err := h.service.TestNotificationIntegration(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Build response that frontend expects
	response := map[string]any{
		"success": intg.Integration.Status() == integration.StatusConnected,
	}

	// Include error if test failed
	if intg.Integration.Status() != integration.StatusConnected {
		response["error"] = publicStatusText(intg.Integration.StatusMessage())
		if code := intg.Integration.StatusCode(); code != "" {
			response["code"] = code
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// SendNotificationRequest represents the request to send a notification.
type SendNotificationRequest struct {
	Title    string            `json:"title" validate:"required,min=1,max=255"`
	Body     string            `json:"body" validate:"required,max=4000"`
	Severity string            `json:"severity" validate:"required,oneof=critical high medium low info"`
	URL      string            `json:"url" validate:"omitempty,url"`
	Fields   map[string]string `json:"fields"`
}

// SendNotification would handle POST /api/v1/integrations/{id}/send.
//
// UNROUTED. This method is complete — it resolves the tenant, validates the
// body and calls integration.Service.SendNotification — but it is registered
// nowhere in internal/infra/http/routes, so the endpoint 404s. The @Router
// annotation was removed rather than kept, because the spec is now a generated
// contract the UI reads: advertising a path that does not exist is how the UI
// came to call GET /me/event-types against a server that never had it.
//
// Wiring it up is a behavior change (a new authenticated write path that can
// emit outbound traffic) and belongs in its own reviewed change, not in a spec
// regeneration. Until then this stays dead and undocumented rather than dead
// and documented.
func (h *IntegrationHandler) SendNotification(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	var req SendNotificationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	result, err := h.service.SendNotification(r.Context(), integrationapp.SendNotificationInput{
		IntegrationID: id,
		TenantID:      tenantID,
		Title:         req.Title,
		Body:          req.Body,
		Severity:      req.Severity,
		URL:           req.URL,
		Fields:        req.Fields,
	})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":    result.Success,
		"message_id": result.MessageID,
		"error":      result.Error,
	})
}

// GetNotificationEvents handles GET /api/v1/integrations/{id}/notification-events
// @Summary      Get notification events
// @Description  Retrieves notification events for a specific integration from the audit trail
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id      path      string  true   "Integration ID"  format(uuid)
// @Param        page      query     int     false  "Page (1-based)"  default(1) minimum(1)
// @Param        per_page  query     int     false  "Page size"  default(50) minimum(1) maximum(100)
// @Success      200     {object}  object{data=[]integrationapp.NotificationEventEntry,total=int,page=int,per_page=int,total_pages=int}  "Notification events, one page"
// @Failure      400     {object}  map[string]string  "Bad request"
// @Failure      401     {object}  map[string]string  "Unauthorized"
// @Failure      403     {object}  map[string]string  "Forbidden"
// @Failure      404     {object}  map[string]string  "Not found"
// @Failure      500     {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/{id}/notification-events [get]
func (h *IntegrationHandler) GetNotificationEvents(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("Integration ID is required").WriteJSON(w)
		return
	}

	paging, ok := listPage(w, r, 50)
	if !ok {
		return
	}

	result, err := h.service.GetNotificationEvents(r.Context(), integrationapp.GetNotificationEventsInput{
		IntegrationID: id,
		TenantID:      tenantID,
		Limit:         paging.Limit(),
		Offset:        paging.Offset(),
	})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Same rule as the outbox list: private program names the caller may not
	// read never reach this integration admin (RFC-065 §15.4).
	tid, _ := shared.IDFromString(tenantID)
	for i := range result.Data {
		e := &result.Data[i]
		var subj bp.DeliverySubject
		if aid, err := uuid.Parse(e.AggregateID); err == nil {
			subj = outboxapp.DeliverySubject(e.AggregateType, &aid, nil)
		}
		d, allowed, ok, err := h.unreadable(r.Context(), tid, subj)
		if err != nil {
			h.logger.Error("failed to scrub notification events", "error", err, "tenant_id", tenantID)
			apierror.InternalError(err).WriteJSON(w)
			return
		}
		if !ok {
			continue
		}
		e.Title = d.ScrubFor(allowed, e.Title)
		e.Body = d.ScrubFor(allowed, e.Body)
		e.LastError = d.ScrubFor(allowed, e.LastError)
		for j := range e.SendResults {
			e.SendResults[j].Error = d.ScrubFor(allowed, e.SendResults[j].Error)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(pagination.NewResult(result.Data, result.Total, paging))
}

// JiraWebhookConfigResponse tells an administrator how to configure the
// inbound webhook of one Jira integration. WebhookSecret is set only in the
// response of a rotation: a secret is shown once and never returned again.
type JiraWebhookConfigResponse struct {
	WebhookURL      string `json:"webhook_url"`
	SignatureHeader string `json:"signature_header"`
	HasSecret       bool   `json:"has_secret"`
	WebhookSecret   string `json:"webhook_secret,omitempty"`
	// FindingFollowsTicket is set when saving the secret turned on that
	// ticket moves reach findings (also when somebody had turned it off).
	FindingFollowsTicket bool `json:"finding_follows_ticket,omitempty"`
}

// JiraWebhookPath is the per-integration inbound webhook path.
func JiraWebhookPath(integrationID string) string {
	return "/hooks/jira-integrations/" + integrationID
}

func jiraWebhookConfig(integrationID string, hasSecret bool, secret string) JiraWebhookConfigResponse {
	return JiraWebhookConfigResponse{
		WebhookURL:      JiraWebhookPath(integrationID),
		SignatureHeader: "X-Hub-Signature",
		HasSecret:       hasSecret,
		WebhookSecret:   secret,
	}
}

// jiraWebhookSaved is the answer after a secret was saved: ticket moves now
// reach findings.
func jiraWebhookSaved(integrationID, secret string) JiraWebhookConfigResponse {
	out := jiraWebhookConfig(integrationID, true, secret)
	out.FindingFollowsTicket = true
	return out
}

// webhookIntegrationID parses the {id} of an inbound webhook route (Jira or
// GitHub) with the caller's tenant.
func (h *IntegrationHandler) webhookIntegrationID(w http.ResponseWriter, r *http.Request) (tid, id shared.ID, ok bool) {
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("invalid tenant id").WriteJSON(w)
		return tid, id, false
	}
	id, err = shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.NotFound("Integration").WriteJSON(w)
		return tid, id, false
	}
	return tid, id, true
}

// GetJiraWebhook handles GET /api/v1/integrations/{id}/jira-webhook: the
// webhook URL and whether a secret is set (never the secret).
// @Summary      Inbound Jira webhook of an integration
// @Description  The webhook URL to configure in Jira and whether a secret is set (the secret is never returned).
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  JiraWebhookConfigResponse
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden (permission or step-up)"
// @Failure      404  {object}  map[string]string  "Not found (no such Jira integration in this organization)"
// @Security     BearerAuth
// @Router       /integrations/{id}/jira-webhook [get]
func (h *IntegrationHandler) GetJiraWebhook(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.webhookIntegrationID(w, r)
	if !ok {
		return
	}
	has, err := h.service.JiraWebhookHasSecret(r.Context(), tid, id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jiraWebhookConfig(id.String(), has, ""))
}

// RotateJiraWebhookSecret handles POST /api/v1/integrations/{id}/jira-webhook/secret/rotate:
// a new random secret, returned in this response only. The previous secret
// stops verifying immediately.
// @Summary      Generate a new inbound Jira webhook secret
// @Description  Generates a new secret and returns it in this response only; the old one stops working at once. Ticket moves reach findings from now on (finding_follows_ticket). Requires step-up.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  JiraWebhookConfigResponse
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden (permission or step-up)"
// @Failure      404  {object}  map[string]string  "Not found (no such Jira integration in this organization)"
// @Security     BearerAuth
// @Router       /integrations/{id}/jira-webhook/secret/rotate [post]
func (h *IntegrationHandler) RotateJiraWebhookSecret(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.webhookIntegrationID(w, r)
	if !ok {
		return
	}
	secret, err := h.service.RotateJiraWebhookSecret(r.Context(), tid, id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationWebhookSecretRotated, id.String(), "Jira inbound webhook", nil, nil,
		auditdom.SeverityCritical, "Jira inbound webhook secret rotated", map[string]any{"provider": "jira", auditFindingFollowsTicket: true})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jiraWebhookSaved(id.String(), secret))
}

// enteredSecretAudit is what the audit log keeps of a secret somebody typed.
func enteredSecretAudit() map[string]any {
	meta := map[string]any{"provider": "jira", auditFindingFollowsTicket: true}
	meta["source"] = "entered"
	return meta
}

// SetJiraWebhookSecretRequest carries a secret the administrator chose.
type SetJiraWebhookSecretRequest struct {
	Secret string `json:"secret"`
}

// SetJiraWebhookSecret handles PUT /api/v1/integrations/{id}/jira-webhook/secret:
// stores the secret entered in Jira's webhook form (encrypted; never returned).
// @Summary      Set the inbound Jira webhook secret
// @Description  Stores the secret entered in Jira's webhook form (16 to 256 printable characters, no spaces), encrypted; it is never returned. Ticket moves reach findings from now on (finding_follows_ticket). Requires step-up.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Param        request  body  SetJiraWebhookSecretRequest  true  "The secret"
// @Success      200  {object}  JiraWebhookConfigResponse
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden (permission or step-up)"
// @Failure      404  {object}  map[string]string  "Not found (no such Jira integration in this organization)"
// @Security     BearerAuth
// @Router       /integrations/{id}/jira-webhook/secret [put]
func (h *IntegrationHandler) SetJiraWebhookSecret(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.webhookIntegrationID(w, r)
	if !ok {
		return
	}
	var req SetJiraWebhookSecretRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if err := h.service.ReplaceJiraWebhookSecret(r.Context(), tid, id, req.Secret); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationWebhookSecretRotated, id.String(), "Jira inbound webhook", nil, nil,
		auditdom.SeverityCritical, "Jira inbound webhook secret set", enteredSecretAudit())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jiraWebhookSaved(id.String(), ""))
}

// GitHubWebhookConfigResponse tells an administrator how to configure the
// inbound webhook of one GitHub integration. WebhookSecret is set only in
// the response of a rotation: a secret is shown once and never returned
// again.
type GitHubWebhookConfigResponse struct {
	WebhookURL        string `json:"webhook_url"`
	SignatureHeader   string `json:"signature_header"`
	ContentType       string `json:"content_type"`
	RecommendedEvents string `json:"recommended_events"`
	HasSecret         bool   `json:"has_secret"`
	WebhookSecret     string `json:"webhook_secret,omitempty"`
}

// GitHubWebhookPath is the per-integration inbound webhook path.
func GitHubWebhookPath(integrationID string) string {
	return "/hooks/github-integrations/" + integrationID
}

func githubWebhookConfig(integrationID string, hasSecret bool, secret string) GitHubWebhookConfigResponse {
	return GitHubWebhookConfigResponse{
		WebhookURL:        GitHubWebhookPath(integrationID),
		SignatureHeader:   "X-Hub-Signature-256",
		ContentType:       "application/json",
		RecommendedEvents: "push, issues",
		HasSecret:         hasSecret,
		WebhookSecret:     secret,
	}
}

// GetGitHubWebhook handles GET /api/v1/integrations/{id}/github-webhook: the
// webhook URL and whether a secret is set (never the secret).
// @Summary      Inbound GitHub webhook of an integration
// @Description  The webhook URL to configure in GitHub and whether a secret is set (the secret is never returned).
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  GitHubWebhookConfigResponse
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden"
// @Failure      404  {object}  map[string]string  "Not found (no such GitHub integration in this organization)"
// @Security     BearerAuth
// @Router       /integrations/{id}/github-webhook [get]
func (h *IntegrationHandler) GetGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.webhookIntegrationID(w, r)
	if !ok {
		return
	}
	has, err := h.service.GitHubWebhookHasSecret(r.Context(), tid, id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(githubWebhookConfig(id.String(), has, ""))
}

// RotateGitHubWebhookSecret handles POST /api/v1/integrations/{id}/github-webhook/secret/rotate:
// a new random secret, returned in this response only. The previous secret
// stops verifying immediately.
// @Summary      Generate a new inbound GitHub webhook secret
// @Description  Generates a new secret and returns it in this response only; the old one stops working at once. Requires step-up.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  GitHubWebhookConfigResponse
// @Failure      400  {object}  map[string]string  "Bad request"
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden (permission or step-up)"
// @Failure      404  {object}  map[string]string  "Not found (no such GitHub integration in this organization)"
// @Security     BearerAuth
// @Router       /integrations/{id}/github-webhook/secret/rotate [post]
func (h *IntegrationHandler) RotateGitHubWebhookSecret(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.webhookIntegrationID(w, r)
	if !ok {
		return
	}
	// A GitHub integration is an SCM connection: changing it also needs
	// integrations:scm:write.
	if !h.allowSCMChange(w, r, id.String(), tid.String(), permission.SCMConnectionsWrite) {
		return
	}
	secret, err := h.service.RotateGitHubWebhookSecret(r.Context(), tid, id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.auditIntegration(r, auditdom.ActionIntegrationWebhookSecretRotated, id.String(), "GitHub inbound webhook", nil, nil,
		auditdom.SeverityCritical, "GitHub inbound webhook secret rotated", map[string]any{"provider": "github"})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(githubWebhookConfig(id.String(), true, secret))
}

// allowSCMChange refuses a change to an SCM connection when the caller lacks
// perm (integrations:scm:write or :delete) on top of the route's
// integrations:manage. A missing or other-tenant integration passes through:
// the service answers it as not found, in the tenant scope.
func (h *IntegrationHandler) allowSCMChange(w http.ResponseWriter, r *http.Request, id, tenantID string, perm permission.Permission) bool {
	intg, err := h.service.GetIntegration(r.Context(), tenantID, id)
	if err != nil || !intg.IsSCM() {
		return true
	}
	if middleware.HasPermission(r.Context(), perm.String()) {
		return true
	}
	apierror.Forbidden("Insufficient permissions").WriteJSON(w)
	return false
}

// auditIntegrationUpdate records an integration update. A credentials change
// or a new destination (base URL) is High: either can redirect where data or
// tokens go.
func (h *IntegrationHandler) auditIntegrationUpdate(r *http.Request, id, name string, before, after any, credentials *string) {
	changes := auditapp.DiffChanges(integrationAuditView(before), integrationAuditView(after))
	credsChanged := credentials != nil && *credentials != ""
	severity := auditdom.SeverityMedium
	for _, f := range auditapp.ChangedFields(changes) {
		if f == "base_url" || strings.HasSuffix(f, ".base_url") || strings.HasSuffix(f, "url") ||
			strings.HasSuffix(f, "smtp_host") || strings.HasSuffix(f, "smtp_port") {
			severity = auditdom.SeverityHigh
		}
	}
	action := auditdom.ActionIntegrationUpdated
	if credsChanged {
		severity = auditdom.SeverityHigh
		action = auditdom.ActionIntegrationCredentialsChanged
	}
	h.auditIntegration(r, action, id, name, before, after, severity,
		fmt.Sprintf("Integration %q updated", name), map[string]any{"credentials_changed": credsChanged})
}

// integrationVolatileFields change on their own (sync runs, counters) and
// would only add noise to an audit diff.
var integrationVolatileFields = []string{
	"status", "status_message", "last_sync_at", "next_sync_at", "sync_error", "stats",
	"scope_held_at", "scope_can_confirm", "scope_confirmers",
	"updated_at", "created_at", "total_assets", "total_findings", "total_repositories", "repository_count",
}

// integrationAuditView is the redacted API view without volatile fields.
func integrationAuditView(v any) any {
	if v == nil {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	for _, k := range integrationVolatileFields {
		delete(m, k)
	}
	return m
}

// ResumeCoverageRotation handles POST /api/v1/integrations/{id}/coverage/reactivate
// @Summary      Resume a stalled license rotation
// @Description  A Tenable.sc connector whose purge or recycle rotation paused (a batch was not fully saved, or failed after it launched) resumes: a recycle rotation recycles the rotation repository with the next batch, a purge rotation goes on without purging the paused batch. Needs step-up. Audited.
// @Tags         Integrations
// @Produce      json
// @Param        id   path      string  true  "Integration ID"  format(uuid)
// @Success      200  {object}  IntegrationResponse
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/{id}/coverage/reactivate [post]
func (h *IntegrationHandler) ResumeCoverageRotation(w http.ResponseWriter, r *http.Request) {
	if h.connector == nil {
		apierror.NotFound("Integration").WriteJSON(w)
		return
	}
	tenantID := middleware.MustGetTenantID(r.Context())
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.Unauthorized("Invalid tenant").WriteJSON(w)
		return
	}
	iid, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid integration ID").WriteJSON(w)
		return
	}
	actx := auditapp.AuditContext{
		TenantID:   tenantID,
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	intg, err := h.connector.ResumeRotation(r.Context(), tid, iid, &actx)
	switch {
	case errors.Is(err, tenablesc.ErrNotConnector), errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Integration").WriteJSON(w)
		return
	case errors.Is(err, tenablesc.ErrRotationNotStalled):
		apierror.New(http.StatusConflict, apierror.Code("ROTATION_NOT_STALLED"), "The connector's license rotation is not stalled").WriteJSON(w)
		return
	case err != nil:
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toIntegrationResponse(intg))
}

// publicStatusText is a stored status sentence as a read returns it. Rows
// written before failures were stored as codes can hold an upstream error's
// text with ids or internal addresses: it goes through the same cleaning as
// an error response.
func publicStatusText(s string) string {
	if s == "" {
		return ""
	}
	out, _ := apierror.SafeMessage(apierror.CodeIntegrationTestFailed, http.StatusFailedDependency, s)
	return out
}

// isProxyFailure reports a request the outbound proxy refused or could not
// carry.
func isProxyFailure(err error) bool {
	var refused *httpsec.ProxyRefusedError
	var unreachable *httpsec.ProxyUnreachableError
	return errors.As(err, &refused) || errors.As(err, &unreachable) || errors.Is(err, httpsec.ErrRouteHeld)
}
