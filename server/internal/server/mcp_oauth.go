package server

import (
	"context"
	"strings"
	"time"

	aiagentworkapp "github.com/openctemio/openctem/server/internal/app/aiagentwork"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// newMCPDiscovery builds the OAuth discovery of the MCP endpoint from the
// public URL (RFC-062 §4). Without a usable APP_URL the MCP endpoint keeps
// working with `oct_` keys only, and MCP clients get no discovery; the
// reason is logged once at startup.
func newMCPDiscovery(cfg *config.Config, log *logger.Logger) *routes.MCPDiscovery {
	if cfg.App.URL == "" {
		log.Info("MCP OAuth discovery off: APP_URL is not set")
		return nil
	}
	e, err := mcpoauth.NewEndpoints(cfg.App.URL)
	if err != nil {
		log.Warn("MCP OAuth discovery off: APP_URL is not a usable public origin", "error", err.Error())
		return nil
	}
	return &routes.MCPDiscovery{
		Endpoints:      e,
		Metadata:       handler.NewMCPResourceMetadataHandler(e),
		AllowedOrigins: cfg.CORS.AllowedOrigins,
	}
}

// describeInstallation tells the connect page the address applications must use
// and the certificate authorities their computers have to trust. The file of
// the authorities is read again when it changes; one that cannot be read shows
// none, and the reason is logged where the certificate is served.
func describeInstallation(h *handler.MCPSettingsHandler, cfg *config.Config, ca *sensorapp.PlatformCASource) {
	h.SetInstallation(mcpoauth.DescribeInstallation(cfg.App.URL), func() []string {
		bundle, err := ca.Get()
		if err != nil {
			return nil
		}
		pins := bundle.Pins(time.Now())
		if pins == "" {
			return nil
		}
		return strings.Split(pins, ",")
	})
}

// newMCPOAuthService builds the authorization server of the MCP endpoint
// (RFC-062). It needs the public endpoints (discovery), the database and the
// permission services; without any of them it is nil and the MCP endpoint
// accepts `oct_` keys only.
func newMCPOAuthService(d *routes.MCPDiscovery, deps *HandlerDeps, log *logger.Logger) *mcpoauthapp.Service {
	svc, repos, cfg := deps.Services, deps.Repos, deps.Config
	if d == nil || deps.DB == nil || svc == nil || repos == nil || svc.PermCache == nil || repos.Tenant == nil || repos.User == nil {
		return nil
	}
	var policies mcpoauthapp.PolicyReader
	if svc.Tenant != nil {
		policies = mcpPolicyReader{tenants: svc.Tenant}
	}
	var replay mcpoauthapp.ReplayCache
	if deps.RedisClient != nil {
		replay = redisReplayCache{client: deps.RedisClient}
	}
	// Access requests: approving writes the policy through the tenant
	// service (audited there); administrators and requesters are told
	// in-app.
	var policyWriter mcpoauthapp.PolicyWriter
	if svc.Tenant != nil {
		policyWriter = svc.Tenant
	}
	var notifier mcpoauthapp.InAppNotifier
	if svc.Notification != nil {
		notifier = svc.Notification
	}
	var audit mcpoauthapp.AuditLogger
	if svc.Audit != nil {
		audit = svc.Audit
	}
	// A person with a full-data role may allow a connection to read all
	// organization data (RFC-062 MA25); without the data-scope store every
	// connection stays scoped.
	var fullData mcpoauthapp.FullDataChecker
	var reach mcpoauthapp.ReachCounter
	if repos.DataScope != nil {
		fullData, reach = repos.DataScope, repos.DataScope
	}
	repo := repos.MCPOAuth
	if repo == nil {
		repo = postgres.NewMCPOAuthRepository(deps.DB)
	}
	s, err := mcpoauthapp.NewService(mcpoauthapp.Config{
		Repository:  repo,
		Connections: repo,
		Clients:     repo,
		// Write tools wait for the person's confirmation (RFC-062 §10).
		Confirmations:  repo,
		AccessRequests: repo,
		PolicyWriter:   policyWriter,
		Notifier:       notifier,
		// Deprecated by MCP; off unless the operator turns it on.
		DynamicRegistration: cfg.MCP.DynamicRegistration,
		// DPoP proof ids are remembered in Redis (one use per proof).
		Replay:    replay,
		Endpoints: d.Endpoints,
		// Codes and tokens are stored as HMAC-SHA256 with the application
		// key; tokens hashed under a previous key keep working during a
		// rotation.
		Pepper:      cfg.Encryption.Key,
		OldPeppers:  cfg.Encryption.PreviousKeys,
		Fetcher:     mcpoauthapp.NewHTTPMetadataFetcher(),
		Members:     apikey.NewMembershipChecker(repos.Tenant, repos.User, svc.OrganizationGate),
		Permissions: apikey.NewHolderPermissions(repos.Tenant, svc.PermCache),
		// A press makes a change: it reads the role tables, not the cache.
		PermissionsDB: apikey.NewHolderPermissions(repos.Tenant, rolePermissionSource{repos.Role}),
		AIAccess:      svc.AIAccess,
		FullData:      fullData,
		Reach:         reach,
		Roles: mcpoauthapp.TeamRoles{
			Admin: datascope.MembershipAdminLookup(repos.Tenant),
			Owner: datascope.MembershipOwnerLookup(repos.Tenant),
		},
		Audit:        audit,
		Logger:       log,
		Policies:     policies,
		SecondFactor: svc.Auth,
		// Platform-wide verified client hosts (operator list).
		TrustedClientHosts: cfg.MCP.TrustedClientHosts,
	})
	if err != nil {
		log.Warn("MCP OAuth off", "error", err.Error())
		return nil
	}
	// A password reset or change and a sign-out everywhere also end the
	// person's connected applications in every organization: a connector
	// approved with a stolen session must not outlive the credential. The
	// hook gets one user id and touches only that user.
	if svc.Auth != nil {
		svc.Auth.SessionsRevoked().AddReporting(func(ctx context.Context, userID shared.ID) error {
			_, err := s.RevokeUserGrants(ctx, userID)
			return err
		})
	}
	return s
}

// mcpPolicyReader reads an organization's MCP policy from its settings.
type mcpPolicyReader struct {
	tenants interface {
		GetMCPSettings(ctx context.Context, tenantID string) (*tenantdom.MCPSettings, error)
		GetTenant(ctx context.Context, tenantID string) (*tenantdom.Tenant, error)
	}
}

func (r mcpPolicyReader) MCPPolicy(ctx context.Context, tenantID shared.ID) (tenantdom.MCPSettings, error) {
	if r.tenants == nil {
		return tenantdom.MCPSettings{}, nil
	}
	p, err := r.tenants.GetMCPSettings(ctx, tenantID.String())
	if err != nil {
		return tenantdom.MCPSettings{}, err
	}
	return *p, nil
}

// MCPPolicyAndName is MCPPolicy with the organization's name and the language
// it writes in, from one read.
func (r mcpPolicyReader) MCPPolicyAndName(ctx context.Context, tenantID shared.ID) (tenantdom.MCPSettings, string, string, error) {
	if r.tenants == nil {
		return tenantdom.MCPSettings{}, "", "", nil
	}
	t, err := r.tenants.GetTenant(ctx, tenantID.String())
	if err != nil {
		return tenantdom.MCPSettings{}, "", "", err
	}
	settings := t.TypedSettings()
	return settings.MCP, t.Name(), settings.General.WriteLanguage(), nil
}

// redisReplayCache remembers DPoP proof ids (RFC 9449 §11.1) with SETNX, so a
// proof is accepted once across every replica.
type redisReplayCache struct {
	client *redis.Client
}

func (c redisReplayCache) FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return c.client.SetNX(ctx, key, "1", ttl)
}

// newAIAgentWorkService builds the work people give to the AI agents they
// connected (docs/specs/agent-work.md); nil without a data scope or the
// organization's settings, and then no connection takes work.
func newAIAgentWorkService(oauth *mcpoauthapp.Service, deps *HandlerDeps, log *logger.Logger) *aiagentworkapp.Service {
	svc := deps.Services
	if svc.DataScope == nil || svc.Tenant == nil || deps.DB == nil {
		return nil
	}
	var notifier mcpoauthapp.InAppNotifier
	if svc.Notification != nil {
		notifier = svc.Notification
	}
	var audit mcpoauthapp.AuditLogger
	if svc.Audit != nil {
		audit = svc.Audit
	}
	s, err := aiagentworkapp.NewService(postgres.NewAIAgentWorkRepository(deps.DB), oauth, svc.DataScope, notifier, audit, log)
	if err != nil {
		log.Warn("agent work off", "error", err.Error())
		return nil
	}
	return s
}

// setMCPActLimits counts what applications change in redis, so that every
// replica of the API counts together. Without redis each counts on its own.
func setMCPActLimits(h *handler.MCPHandler, backend middleware.AuthRateLimitBackend, log *logger.Logger) {
	if backend == nil {
		return
	}
	hour, err := backend.Counter("mcp-acts-hour", handler.MCPActsPerHour, time.Hour)
	if err != nil {
		log.Warn("MCP: changes are counted per process", "error", err.Error())
		return
	}
	day, err := backend.Counter("mcp-acts-day", handler.MCPActsPerDay, 24*time.Hour)
	if err != nil {
		log.Warn("MCP: changes are counted per process", "error", err.Error())
		return
	}
	h.SetActLimits(hour, day)
	if refused, err := backend.Counter("mcp-key-refused", 1, handler.MCPKeyRefusedWindow); err != nil {
		log.Warn("MCP: refused keys are counted per process", "error", err.Error())
	} else {
		h.SetKeyRefusedLimit(refused)
	}
	records, err := backend.Counter("mcp-acts-records", handler.MCPActRecordsPerDay, 24*time.Hour)
	if c, ok := records.(handler.RecordCounter); err == nil && ok {
		h.SetActRecordLimit(c)
	} else {
		log.Warn("MCP: changed records are counted per process")
	}
	challenges, err := backend.Counter("mcp-challenge", 1, handler.MCPChallengeWait)
	if err != nil {
		log.Warn("MCP: requests for more access are counted per process", "error", err.Error())
		return
	}
	h.SetChallengeLimit(challenges)
}
