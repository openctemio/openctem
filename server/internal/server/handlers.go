package server

import (
	"io/fs"
	"os"

	compliancecheckapp "github.com/openctemio/openctem/server/internal/app/compliancecheck"

	reviewapp "github.com/openctemio/openctem/server/internal/app/accessreview"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
	navpinapp "github.com/openctemio/openctem/server/internal/app/navpin"
	queryapp "github.com/openctemio/openctem/server/internal/app/query"
	runlogapp "github.com/openctemio/openctem/server/internal/app/runlog"

	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	campaignjobapp "github.com/openctemio/openctem/server/internal/app/campaignjob"
	dashfactsapp "github.com/openctemio/openctem/server/internal/app/dashboard/facts"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	scmappsvc "github.com/openctemio/openctem/server/internal/app/scmapp"
	"github.com/openctemio/openctem/server/internal/infra/scm/githubapp"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"

	apispecapp "github.com/openctemio/openctem/server/internal/app/apispec"
	certificateapp "github.com/openctemio/openctem/server/internal/app/certificate"
	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/platformlegal"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/app/securityoverview"
	technologyapp "github.com/openctemio/openctem/server/internal/app/technology"
	webendpointapp "github.com/openctemio/openctem/server/internal/app/webendpoint"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/configoverview"
	"github.com/openctemio/openctem/server/internal/app/confirmedrepo"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/platformrole"
	"github.com/openctemio/openctem/server/internal/app/sensor"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	codescanapp "github.com/openctemio/openctem/server/internal/app/codescan"
	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	explorationapp "github.com/openctemio/openctem/server/internal/app/exploration"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/app/findingimport"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/jira"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/internal/infra/sensortransport"
	"github.com/openctemio/openctem/server/internal/infra/websocket"
	"github.com/openctemio/openctem/server/internal/versions"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	relationshipdom "github.com/openctemio/openctem/server/pkg/domain/relationship"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notices"
	"github.com/openctemio/openctem/server/pkg/oidc"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// newCompensatingControlHandlerWithWiring constructs the handler and
// attaches the B2 reclassify publisher when the services graph has
// one wired. Kept as a helper so handlers.go stays declarative.
func newCompensatingControlHandlerWithWiring(db *sql.DB, log *logger.Logger, svc *Services, findings handler.FindingLookup) *handler.CompensatingControlHandler {
	h := handler.NewCompensatingControlHandler(db, log)
	h.SetFindings(findings)
	if svc != nil {
		h.WithDataScope(svc.DataScope)
	}
	if svc != nil && svc.ControlChangePub != nil {
		h.SetChangePublisher(svc.ControlChangePub)
	}
	return h
}

// newPriorityRuleHandlerWithWiring constructs the priority-rule handler. A
// rule change is recorded and its findings queued by a database trigger.
func newPriorityRuleHandlerWithWiring(db *sql.DB, log *logger.Logger, svc *Services) *handler.PriorityRuleHandler {
	h := handler.NewPriorityRuleHandler(db, log)
	// Wire the classifier so POST /priority-rules/dry-run can evaluate a draft
	// rule against live findings with the real engine (nil → endpoint 503s).
	if svc != nil && svc.PriorityClassification != nil {
		h.SetDryRunner(svc.PriorityClassification)
	}
	return h
}

// newVerificationChecklistHandler wires the checklist service with the data
// scope enforcer and the audit log.
func newVerificationChecklistHandler(db *sql.DB, log *logger.Logger, svc *Services) *handler.VerificationChecklistHandler {
	h := handler.NewVerificationChecklistHandler(finding.NewVerificationChecklistService(db, svc.DataScope), log)
	h.SetAuditService(svc.Audit)
	return h
}

// newThreatModelHandler wires the continuous-threat-modeling handler, or nil
// when the generation service was not initialized (e.g. no database).
func newThreatModelHandler(svc *Services, log *logger.Logger) *handler.ThreatModelHandler {
	if svc == nil || svc.ThreatModel == nil {
		return nil
	}
	return handler.NewThreatModelHandler(svc.ThreatModel, log)
}

// newQueryHandler wires custom queries (docs/architecture/query-language.md):
// nil without a database.
func newQueryHandler(db *postgres.DB, svc *Services, log *logger.Logger) *handler.QueryHandler {
	if db == nil {
		return nil
	}
	if svc != nil && svc.Query != nil {
		return handler.NewQueryHandler(svc.Query, log)
	}
	exec := postgres.NewQueryExecutor(db, postgres.InteractiveQueryTimeout)
	return handler.NewQueryHandler(queryapp.NewService(exec, svc.DataScope, log), log)
}

// HandlerDeps contains dependencies needed to create handlers.
type HandlerDeps struct {
	Config       *config.Config
	Log          *logger.Logger
	Validator    *validator.Validator
	DB           *postgres.DB
	RedisClient  *redis.Client
	WebSocketHub *websocket.Hub // For real-time WebSocket communication
	Repos        *Repositories
	Services     *Services
}

// lastTenantHandler retains a pointer to the TenantHandler built by
// the most recent NewHandlers call so main.go can back-wire the
// asset lifecycle worker after workers are constructed. Not exposed
// via the Handlers struct because the routes layer already has a
// reference — we just need one extra slot for the back-wiring step.
var lastTenantHandler *handler.TenantHandler

// WireAssetLifecycleWorker connects the worker instance that the
// cron controller drives to the dry-run HTTP endpoint. Must be
// called after both NewHandlers and NewWorkers have run; until
// then the dry-run endpoint returns 503.
func WireAssetLifecycleWorker(w *assetapp.AssetLifecycleWorker) {
	if lastTenantHandler != nil {
		lastTenantHandler.SetAssetLifecycleWorker(w)
	}
}

// withRunLabels names the AI agent or API key behind a run.
func withRunLabels(h *handler.ScanWorkflowHandler, labels vialabel.Reader) *handler.ScanWorkflowHandler {
	h.SetViaLabels(labels)
	return h
}

// withRunLog serves the run page's run log and the "was this us?" lookup.
func withRunLog(h *handler.ScanWorkflowHandler, rl *runlogapp.Service) *handler.ScanWorkflowHandler {
	h.SetRunLog(rl)
	return h
}

// newScanWorkflowHandler builds the scan workflow handler with the run page's task
// logs (RFC-029 §4.4.1).
func newScanWorkflowHandler(svc *scanrun.Service, logs *commandlog.Service, placement *commandapp.Service, events command.EventReader, scope *datascope.Enforcer, users user.Repository, v *validator.Validator, log *logger.Logger) *handler.ScanWorkflowHandler {
	h := handler.NewScanWorkflowHandler(svc, v, log)
	h.SetTaskLogs(logs)
	if placement != nil {
		// Why a queued task waits (placement.md).
		h.SetPlacement(placement)
	}
	h.SetUserNames(users)
	h.SetRunEvents(events)
	if scope != nil {
		// Runs about a finding (retests) follow the finding's data scope.
		h.SetFindingScope(scope)
	}
	return h
}

// readerNames limits the target names of scans and runs to the reader's data
// scope.
func readerNames(scope *datascope.Enforcer, repos *Repositories) *handler.ReaderNames {
	if scope == nil {
		return nil
	}
	return handler.NewReaderNames(scope, repos.DataScope)
}

func newScanZoneHandler(svc *Services, repos *Repositories, log *logger.Logger) *handler.ScanZoneHandler {
	h := handler.NewScanZoneHandler(svc.ScanZone, svc.Scan, log)
	h.SetReaderNames(readerNames(svc.DataScope, repos))
	return h
}

func withReaderNames(h *handler.ScanWorkflowHandler, n *handler.ReaderNames) *handler.ScanWorkflowHandler {
	h.SetReaderNames(n)
	return h
}

// withScopeSnapshots gives the workflow handler the run scope snapshot route.
func withScopeSnapshots(h *handler.ScanWorkflowHandler, snaps *postgres.ScopeSnapshotRepository) *handler.ScanWorkflowHandler {
	if snaps != nil {
		h.SetScopeSnapshots(snaps)
	}
	return h
}

// withReadiness gives the workflow handler ?include=readiness.
func withReadiness(h *handler.ScanWorkflowHandler, scans *scanapp.Service) *handler.ScanWorkflowHandler {
	if scans != nil {
		h.SetReadiness(scans.WorkflowReadiness)
	}
	return h
}

// findingDetails builds the reader of a finding's details for an application.
func findingDetails(repos *Repositories, log *logger.Logger) *findingdetails.Service {
	s := findingdetails.NewService(repos.FindingEvidence, repos.FindingComment, repos.FindingActivity)
	s.SetFlows(repos.DataFlow, log)
	s.SetSecretPlaces(repos.Finding)
	return s
}

// NewHandlers creates all HTTP handlers.
func NewHandlers(deps *HandlerDeps) routes.Handlers {
	cfg := deps.Config
	log := deps.Log
	v := deps.Validator
	repos := deps.Repos
	svc := deps.Services

	// Platform admin console (RFC-022): the administrator signs in on the normal
	// /login with their users-table account, then the console adds a TOTP step
	// and its own session, accepted by the admin auth middleware alongside API keys.
	// The console CSRF token is bound to its session under a key every
	// replica derives from the session-signing secret.
	middleware.SetAdminCSRFSecret(cfg.Auth.JWTSecret)
	adminConsoleSvc := adminconsole.NewService(repos.Admin, repos.AdminConsole, repos.AdminAuditLog, svc.Encryptor,
		adminAccountDirectory{auth: svc.Auth}, log)
	// New console authenticator entries carry the console host.
	adminConsoleSvc.SetEnrolmentIssuer(adminconsole.EnrolmentIssuer(cfg.Brand.DisplayName()+" Admin", cfg.AdminPublicURL))
	// Administrators' platform identity provider (RFC-022 revision 4): every
	// discovery, JWKS and token request goes through the SSRF-safe client.
	adminConsoleSvc.SetPlatformIdP(repos.PlatformIdP, newPlatformIdPClient())
	adminConsoleSvc.SetBreakGlassNotifier(breakGlassMailer{email: svc.Email, appName: cfg.Brand.DisplayName(), log: log})
	adminConsoleSvc.SetFactorChangeNotifier(adminFactorMailer{email: svc.Email, appName: cfg.Brand.DisplayName(), log: log})
	// A password reset or change, or a two-step reset, of the linked account
	// also ends the administrator's console sessions.
	svc.Auth.AddSessionsRevokedHook(adminConsoleSvc.EndSessionsForAccount)
	// Sign-out everywhere runs the same hooks, and API keys go too when the
	// request asks for it.
	svc.Session.SetSessionsRevokedHooks(svc.Auth.SessionsRevoked())
	if svc.APIKey != nil {
		svc.Auth.SetAPIKeyRevoker(svc.APIKey)
	}
	adminConsoleSvc.SetInvitationMailer(adminInvitationMailer{email: svc.Email})
	adminConsoleSvc.SetRosterChangeNotifier(rosterChangeMailer{email: svc.Email, appName: cfg.Brand.DisplayName(), log: log})
	// Promoting an existing account (docs/architecture/admin-promotion.md):
	// the console pool writes the promotions; on a tenant-only plane the app
	// pool may change only their status (the account's answer).
	adminConsoleSvc.SetPromotions(postgres.NewAdminPromotionRepository(adminDBOf(repos, deps.DB)),
		adminAccountDirectory{auth: svc.Auth}, adminPromotionMailer{email: svc.Email})
	// Recovery codes and the console MFA policy need only the factor store;
	// security keys (RFC-078) also need the console origin as relying party.
	if repos.AdminFactor != nil && repos.PlatformSetting != nil {
		adminConsoleSvc.SetFactorStore(repos.AdminFactor, repos.PlatformSetting)
	}
	if cfg.AdminPublicURL != "" && repos.AdminFactor != nil && repos.PlatformSetting != nil {
		rp, err := adminconsole.NewConsoleWebAuthn(adminconsole.WebAuthnConfig{
			PublicURL: cfg.AdminPublicURL, DisplayName: cfg.Brand.DisplayName() + " Admin",
		})
		if err != nil {
			log.Error("console security keys are off: ADMIN_PUBLIC_URL is not a usable origin", "error", err)
		} else {
			adminConsoleSvc.EnableWebAuthn(rp, repos.AdminFactor, repos.PlatformSetting)
		}
	}
	// Four-eyes approvals of the console's catastrophic actions: every
	// request and decision e-mails the administrators like a roster change.
	// On the console pool: the app role may not read the approvals.
	adminApprovalRepo := postgres.NewAdminApprovalRepository(adminDBOf(repos, deps.DB))
	adminApprovals := adminapproval.NewService(adminApprovalRepo, repos.Admin, repos.AdminAuditLog, log)
	// The administrator routes and the roles routes share one roles service.
	platformRoles := platformrole.NewService(postgres.NewPlatformRoleRepository(adminDBOf(repos, deps.DB)), repos.Admin, platformRoleRoster{adminConsoleSvc}, log)
	adminApprovals.SetNotifier(adminConsoleSvc)
	adminApprovals.SetOwnerSince(adminApprovalRepo.PlatformOwnerSinceBefore)
	if svc.UserProvisioning != nil {
		svc.UserProvisioning.SetOwnerRecoveryApprovals(adminApprovalRepo.HoldOwnerRecovery)
	}
	if svc.PrivateDestinations != nil {
		adminApprovals.SetNetworksDescriber(svc.PrivateDestinations.DescribeOpening)
	}
	adminApprovals.SetTenantNamer(adminapproval.TenantNamerFunc(func(ctx context.Context, id shared.ID) (string, error) {
		o, err := repos.AdminOrg.GetOrganization(ctx, id)
		if err != nil {
			return "", err
		}
		return o.Name, nil
	}))
	adminApprovals.SetUserNamer(adminapproval.UserNamerFunc(func(ctx context.Context, id shared.ID) (string, error) {
		u, err := repos.User.GetByID(ctx, id)
		if err != nil {
			return "", err
		}
		return u.Email(), nil
	}))
	if svc.Signup != nil {
		svc.Signup.SetNotifier(signupPolicyMailer{email: svc.Email, appName: cfg.Brand.DisplayName(), log: log})
	}

	// CI runs (RFC-051): OIDC exchange, uploads, the gate, administration.
	ciAdmin, ciRunner := newCIHandlers(cfg, repos, svc, log)

	// Asset handler with integration service wired
	assetHandler := handler.NewAssetHandler(svc.Asset, v, log)
	assetHandler.SetSavedViews(svc.SavedView) // GET /assets?view=<id>
	assetHandler.SetIntegrationService(svc.Integration)
	assetHandler.SetAccessControlRepo(repos.AccessControl)
	assetHandler.SetTechnologyReader(repos.AssetTechnology)
	assetHandler.SetAuditService(svc.Audit)
	assetHandler.SetTagGovernor(svc.TagGovernor)
	assetHandler.SetRiskGovernance(svc.AssetRiskGovernance)
	assetHandler.SetSelections(selectionapp.NewService(repos.Asset, svc.DataScope)) // POST /assets/selection/preview

	// Command handler with scan run service wired
	commandHandler := handler.NewCommandHandler(svc.Command, v, log)
	platformCA := newPlatformCASource(cfg, log)
	sensorHandler := newSensorHandlerWithTemplates(svc.Sensor, cfg, v, log)
	sensorHandler.SetPlatformCA(platformCA)
	if svc.SensorPairing != nil && platformCA.Configured() {
		// The signed pairing grant names the platform's TLS roots, so a
		// sensor refuses a pairing connection that verified another one.
		svc.SensorPairing.SetTLSAnchors(func() []string {
			ca, err := platformCA.Get()
			if err != nil {
				return nil
			}
			return ca.TLSAnchors(time.Now())
		})
	}
	sensorHandler.SetContentPolicySource(svc.SensorContent)
	sensorHandler.SetPolicyPrefill(&handler.SensorPolicyPrefill{
		Zones: repos.ScanZone, Targets: repos.ScopeTarget, Exclusions: repos.ScopeExcl, Log: log,
	})
	sensorHandler.SetGrantService(svc.SensorGrant)
	// The sensor fleet widget counts states as the sensors page does.
	svc.DashboardWidgets.SetSensorFleet(sensorHandler)
	sensorHandler.SetReadiness(sensor.NewReadinessService(svc.Sensor, repos.SensorGrant, repos.ScanZone,
		sensor.ScopeByStatus{Repo: repos.ScopeTarget}))
	if svc.JobSigner != nil {
		sensorHandler.SetJobSigningRoot(svc.JobSigner.RootKeyID)
	}
	if svc.SensorPairing != nil {
		// The join value of the install commands: the session's organization
		// and this platform's pairing key.
		sensorHandler.SetJoinSource(handler.JoinSource{
			PlatformKey: sensorsig.Thumbprint(svc.SensorPairing.PlatformPublicKey()),
			Slug: func(ctx context.Context, tenantID string) (string, error) {
				id, err := shared.IDFromString(tenantID)
				if err != nil {
					return "", err
				}
				t, err := repos.Tenant.GetByID(ctx, id)
				if err != nil {
					return "", err
				}
				return t.Slug(), nil
			},
		})
	}
	commandHandler.SetScanRunService(svc.ScanRun)
	commandHandler.SetAuditService(svc.Audit)
	commandHandler.SetScanCommandGate(svc.Scan)
	commandHandler.SetResolutionRecorder(repos.AssetResolution)
	// A job the claim-time scope re-check fails settles what waits on it
	// (scan step, validation run, retest) as a sensor's failure would.
	svc.Command.SetFailureObserver(commandHandler)
	// Map completed validation jobs into finding evidence.
	commandHandler.SetValidationIngest(svc.ValidationEvidence)
	commandHandler.SetSimulationFinalizer(svc.Simulation)
	if svc.AIWorker != nil {
		// A completed analysis job's result is applied for its run.
		commandHandler.SetAnalysisResults(svc.AIWorker)
	}
	// Continuous retest (RFC-039): a retest check's evidence is recorded
	// advisory-only and its retest settled when the sensor completes or fails it.
	commandHandler.SetRetestHooks(svc.ValidationEvidence, svc.Retest)
	if svc.ScanRun != nil {
		commandHandler.SetValidationRuns(svc.ScanRun)
	}
	// A finished proxy test (the Test button of a proxy pool) is audited.
	if svc.ProxyPool != nil {
		commandHandler.SetProxyTests(svc.ProxyPool)
	}
	// Per-task logs from sensors (RFC-029 §4.4.1), shown on the run page.
	commandLogs := commandlog.NewService(repos.CommandLog)
	commandHandler.SetCommandLogs(commandLogs)
	// Per-task run logs (what each task sent to each host), stored when a
	// task completes and read on the run page and the "was this us?" lookup.
	runLogs := runlogapp.NewService(repos.RunLog, commandLogs)
	commandHandler.SetRunLog(runLogs)
	commandHandler.SetFindingScope(svc.DataScope)
	commandHandler.SetReaderNames(readerNames(svc.DataScope, repos))
	sensorHandler.SetReaderNames(readerNames(svc.DataScope, repos))
	sensorHandler.SetCampaignLimits(svc.DataScope)
	commandHandler.SetCoverageEvaluator(svc.Ingest)

	// Sensor authentication and the services the protocol v2 control handler
	// shares.
	ingestHandler := handler.NewIngestHandler(svc.Ingest, svc.Sensor, log)
	// Heartbeat doorbell (RFC-023 §9.2a): the heartbeat tells a sensor that
	// work is waiting and when to ring again. One cheap query per heartbeat.
	doorbell := sensor.NewDoorbell(repos.Command, heartbeatDoorbellConfig(cfg), log)
	// Gated actions (rotate_key) ring only when the sensor's grant lists
	// them (RFC-052 §5.3).
	doorbell.SetGrants(repos.SensorGrant)
	// Commands whose hosts are only partly busy start their free targets
	// when a sensor claims (host split): the doorbell rings for them too.
	doorbell.SetHostSplits(svc.Command)
	// A new job-signing key set changes config_version, so sensors re-read
	// hello and pick it up (RFC-040 §5.6).
	if svc.JobSigner != nil {
		doorbell.SetKeySetVersion(svc.JobSigner.KeySetVersion)
	}
	// The platform decides the interval: ±10 % jitter on every advice, and
	// an idle interval that stretches with the live fleet (the liveness
	// store's count) so heartbeats stay inside the platform's budget.
	doorbell.SetJitter(0.10)
	if store := svc.Sensor.LivenessStore(); store != nil {
		doorbell.SetFleetSize(store.Watched, nil)
	}
	ingestHandler.SetDoorbell(doorbell)
	// Heartbeat latency feeds the health controller's platform-health guard
	// (RFC-035 D3): no offline conviction while heartbeats are slow.
	ingestHandler.SetHeartbeatObserver(svc.SensorPlatformHealth)
	// A CI sensor's key is refused when its organization requires OIDC for
	// CI (RFC-051).
	ciKeyPolicy := newCIRunnerKeyPolicy(repos, svc, log)
	if ciKeyPolicy != nil {
		ingestHandler.SetCIRunnerKeyPolicy(ciKeyPolicy)
	}

	// Tenant handler with role service and asset service wired.
	// Exposed as a package-level var so main.go can back-wire the
	// asset lifecycle worker after both handlers and workers are
	// constructed. The handler returns 503 from the dry-run
	// endpoint until back-wiring happens.
	tenantHandler := handler.NewTenantHandler(svc.Tenant, v, log)
	tenantHandler.SetDeletionScheduler(svc.OrgDeletion)
	tenantHandler.SetSelfServiceTenantCreation(cfg.Auth.SignupOpen())
	tenantHandler.SetLicensePolicyEvaluator(svc.LicensePolicy)
	if svc.Signup != nil {
		tenantHandler.SetSignupPolicy(svc.Signup)
	}
	if svc.ScanIdentity != nil {
		tenantHandler.SetScanIdentity(svc.ScanIdentity)
	}
	if svc.LeakedSecretPolicy != nil {
		tenantHandler.SetLeakedSecretDefault(svc.LeakedSecretPolicy)
	}
	if svc.Entitlement != nil {
		tenantHandler.SetSelfServiceLimits(svc.Entitlement)
	}
	if svc.DomainVerify != nil {
		tenantHandler.SetSignupDomainPolicy(svc.DomainVerify)
		tenantHandler.SetDomainSignupPolicy(svc.DomainVerify, svc.Audit)
		if svc.Onboarding != nil {
			tenantHandler.SetJoinRequests(svc.Onboarding)
		}
		if svc.Email != nil {
			domains, email, users := svc.DomainVerify, svc.Email, repos.User
			tenantHandler.SetDomainCapture(func(ctx context.Context, vd *verifieddomain.VerifiedDomain) {
				// Told once, in the background: the owner's save never waits
				// on mail delivery.
				go func() {
					bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
					defer cancel()
					send := func(ctx context.Context, to, domain string) error {
						return email.SendDomainManagedEmail(ctx, vd.TenantID().String(), to, domain)
					}
					if _, err := domains.NotifyCapture(bg, vd, users, send); err != nil {
						log.Warn("domain capture notice", "error", err)
					}
				}()
			})
		}
	}
	if svc.UserProvisioning != nil {
		tenantHandler.SetUserProvisioning(svc.UserProvisioning)
	}
	tenantHandler.SetRoleService(svc.Role)
	tenantHandler.SetAssetService(svc.Asset)
	if svc.PriorityClassification != nil && svc.SLA != nil && svc.Scoring != nil {
		tenantHandler.SetScoringPreview(svc.PriorityClassification, svc.SLA, svc.Scoring)
	}
	tenantHandler.SetModuleService(svc.Module)
	lastTenantHandler = tenantHandler

	// Vulnerability handler with user and asset services for enrichment
	vulnHandler := handler.NewVulnerabilityHandler(svc.Vulnerability, v, log)
	vulnHandler.SetSecretPlaces(repos.Finding)
	vulnHandler.SetUserService(svc.User)
	vulnHandler.SetViaLabels(repos.ViaLabel)
	vulnHandler.SetAssetService(svc.Asset)
	vulnHandler.SetAuditService(svc.Audit)
	if svc.Tenant != nil {
		vulnHandler.SetFindingApprovalSettings(svc.Tenant)
		vulnHandler.SetBranchStaleAfterReader(svc.Tenant)
	}
	tenantHandler.SetApprovalChangeAnnouncer(vulnHandler.AnnounceApprovalChange)
	vulnHandler.SetComponentService(svc.Component)
	vulnHandler.SetSavedViews(svc.SavedView)
	// Compliance check reads (posture, controls, a control's assets, a
	// finding's control history), in the caller's data scope.
	vulnHandler.SetComplianceChecks(compliancecheckapp.NewService(repos.ComplianceChecks, svc.DataScope))
	if svc.SLA != nil && repos.FindingSLARestart != nil {
		vulnHandler.SetSLABasis(svc.SLA, repos.FindingSLARestart)
	}
	if svc.Retest != nil {
		// Retest of the open findings of selected vulnerabilities.
		vulnHandler.SetBulkRetester(svc.Retest)
	}
	if svc.PriorityClassification != nil {
		vulnHandler.SetPriorityExplainer(svc.PriorityClassification)
	}
	vulnHandler.SetFindingCorrelations(repos.FindingCorrelation)
	vulnHandler.SetProvenanceLister(repos.Finding, svc.DataScope)
	if svc.Suppression != nil {
		vulnHandler.SetExceptionReader(svc.Suppression) // the exception short of approval behind an open finding
	}
	vulnHandler.SetPackageFixLister(repos.Finding)
	vulnHandler.SetIntelFeeds(repos.ThreatIntel.EPSS(), repos.ThreatIntel.KEV())
	// The approvals inbox names each requester from this tenant's members.
	vulnHandler.SetApprovalMemberNamer(postgres.NewScopeActorRepository(deps.DB))

	// Jira/GitHub ticket sync handler. GitHub Issues is wired as an optional
	// secondary provider on the same create-ticket endpoint.
	jiraWebhookHandler := handler.NewJiraWebhookHandler(svc.JiraSync, v, log)
	jiraWebhookHandler.SetOrganizationGate(svc.OrganizationGate)
	jiraWebhookHandler.SetGitHubTicketService(svc.GitHubTicket)
	jiraWebhookHandler.SetAuditService(svc.Audit)
	jiraWebhookHandler.SetCreatePolicy(svc.TicketPolicy)
	if svc.TicketOptions != nil {
		jiraWebhookHandler.SetTicketOptions(svc.TicketOptions)
	}
	if svc.TicketRoutes != nil {
		jiraWebhookHandler.SetTicketRoutes(svc.TicketRoutes)
	}
	var ticketMappingHandler *handler.TicketMappingHandler
	if svc.TicketMapping != nil {
		ticketMappingHandler = handler.NewTicketMappingHandler(svc.TicketMapping, svc.Audit, log)
		ticketMappingHandler.SetCreatePolicy(svc.TicketPolicy)
		if repos.ConnectionStatus != nil {
			ticketMappingHandler.SetConnectionStatus(jira.NewStatusService(repos.ConnectionStatus, svc.JiraSync))
		}
		if repos.TicketingSyncSettings != nil && repos.JiraChanges != nil {
			ticketMappingHandler.SetTicketSync(repos.TicketingSyncSettings, repos.JiraChanges)
		}
		if svc.TicketRoutes != nil {
			ticketMappingHandler.SetTicketRoutes(svc.TicketRoutes)
		}
	}
	// Inbound Jira deliveries: the integration in the URL and its own secret
	// authenticate them; replays are ignored for 24 hours (all replicas).
	jiraWebhookHandler.SetDeliveryVerifier(svc.Integration)
	if deps.RedisClient != nil {
		jiraWebhookHandler.SetDeliveryGuard(redis.NewWebhookDeliveryStore(deps.RedisClient))
	}

	githubWebhookHandler := handler.NewGitHubWebhookHandler(svc.Integration, log)
	githubWebhookHandler.SetOrganizationGate(svc.OrganizationGate)
	// Inbound GitHub issue closed/reopened → linked findings, through the
	// finding service rules (reverse of create-ticket).
	githubWebhookHandler.SetIssueSink(svc.GitHubTicket)
	// Replays of a verified delivery (same body or same delivery id) are
	// ignored for 24 hours (all replicas). Without Redis every delivery is
	// refused (503).
	if deps.RedisClient != nil {
		githubWebhookHandler.SetDeliveryGuard(redis.NewWebhookDeliveryStore(deps.RedisClient))
	}

	// Finding actions handler with the CTEM Stage-4 validation runner wired.
	findingActionsHandler := handler.NewFindingActionsHandler(svc.FindingActions, log)
	findingActionsHandler.SetValidationRunner(svc.ProofOfFix)
	findingActionsHandler.SetSavedViews(svc.SavedView)

	// Validation handler + coverage KPI reader.
	validationHandler := handler.NewValidationHandler(svc.ValidationEvidence, log)
	validationHandler.SetCoverageReader(repos.ValidationEvidence)
	validationHandler.SetDataScope(svc.DataScope)
	// Direct evidence submissions change a finding only when they cite the
	// validate command assigned to the submitting sensor; otherwise advisory.
	validationHandler.SetCommandLookup(repos.Command)
	// Evidence without a command is refused unless the tenant's sensor result
	// policy allows advisory evidence (RFC-040 §5.3).
	validationHandler.SetEvidencePolicy(svc.Ingest)

	// Per-tenant module route gating (module-coupling plan Phase 1). Fail-open:
	// only an explicitly-disabled non-core module is blocked. Wired back into the
	// module service so a toggle invalidates the gate cache immediately.
	moduleGate := svc.ModuleGate
	// Dashboard widgets of a module read "module_off" while it is off, and
	// the widget catalog leaves them out.
	svc.DashboardWidgets.SetModules(moduleGate)
	if deps.RedisClient != nil {
		// Every replica caches module state: a toggle drops the cache here and,
		// through Redis, on the other replicas at once.
		svc.ModuleChangeBus = redis.NewModuleChangeBus(deps.RedisClient, moduleGate, log)
		svc.Module.SetModuleCacheInvalidator(svc.ModuleChangeBus)
	} else {
		svc.Module.SetModuleCacheInvalidator(moduleGate)
	}

	// Organization IP allowlist gate: every replica caches each policy for
	// 30s; a change drops the cache here and, through Redis, on the other
	// replicas at once (the TTL bounds a lost message or no Redis).
	ipAllowlistGate := routes.NewIPAllowlistGate(repos.Tenant, log)
	ipAllowlistInvalidate := ipAllowlistGate.Invalidate
	if deps.RedisClient != nil {
		svc.IPAllowlistBus = redis.NewIPAllowlistChangeBus(deps.RedisClient, ipAllowlistGate, log)
		ipAllowlistInvalidate = svc.IPAllowlistBus.Invalidate
	}

	// Read-only MCP server: exposes this tenant's CTEM data to an AI client over
	// JSON-RPC, authenticated by a tenant-scoped `oct_` API key (not the browser
	// JWT). Built only when the read services and the API-key service exist.
	var mcpHandler *handler.MCPHandler
	var mcpAuth routes.Middleware
	// One `oct_` authenticator for MCP and the REST API, so a key has a single
	// rate-limit budget across both.
	var apiKeyAuth *middleware.APIKeyAuthMiddleware
	if svc.APIKey != nil {
		apiKeyAuth = middleware.NewAPIKeyAuth(svc.APIKey, log)
	}
	if apiKeyAuth != nil && svc.Vulnerability != nil && svc.PriorityClassification != nil &&
		svc.AttackSurface != nil && svc.RemediationGroup != nil && svc.Compliance != nil &&
		svc.Asset != nil && svc.Pentest != nil {
		mcpHandler = handler.NewMCPHandler(
			svc.Vulnerability, svc.PriorityClassification, svc.AttackSurface,
			svc.RemediationGroup, svc.Compliance, svc.Asset, svc.Pentest, log,
		)
		// Audit every MCP tools/call (which key, tenant, tool, sanitized args, outcome).
		mcpHandler.SetAuditService(svc.Audit)
		mcpHandler.SetModuleGate(moduleGate)
		// The scope notice names the organization's asset total only to a
		// person whose role reads all of it in the web console.
		mcpHandler.SetFullDataRoles(svc.DataScope)
		mcpHandler.SetFindingDetails(findingDetails(repos, log), cfg.MCP.DetailsPerHour)
		// Shared, so that an evidence read on one replica counts on another.
		if deps.RedisClient != nil {
			mcpHandler.SetReadMarks(mcpReadMarks{client: deps.RedisClient})
		}
		mcpAuth = apiKeyAuth.Handler
	}
	aiTriageHandler := handler.NewAITriageHandler(svc.AITriage, log)
	aiTriageHandler.SetModuleGate(moduleGate)
	aiTriageHandler.SetAccess(svc.AIAccess)
	// The organization MCP policy applies to oct_ keys on the MCP endpoint
	// (access tokens are checked by the authorization server).
	var mcpPolicies middleware.MCPPolicyReader
	var mcpSettings *handler.MCPSettingsHandler
	var aiSettings *handler.AISettingsHandler
	if svc.TenantAI != nil {
		aiSettings = handler.NewAISettingsHandler(svc.TenantAI, v, log)
		if svc.MoveFollowers != nil {
			aiSettings.SetConfirmFollowers(svc.MoveFollowers.ConfirmIsFollowed)
		}
	}
	var assistantH *handler.AssistantHandler
	if svc.AssistantConversations != nil {
		assistantH = handler.NewAssistantHandler(svc.AssistantConversations, log)
		if svc.Assistant != nil {
			assistantH.SetAnswers(svc.Assistant, mcpHandler)
		}
	}
	var aiMasking *handler.AIMaskingHandler
	if svc.AIMasking != nil {
		aiMasking = handler.NewAIMaskingHandler(svc.AIMasking, v, log)
	}
	if mcpHandler != nil && svc.Tenant != nil && svc.User != nil {
		mcpHandler.SetIdentity(svc.Tenant, svc.User)
	}
	if svc.Tenant != nil {
		mcpPolicies = mcpPolicyReader{tenants: svc.Tenant}
		mcpSettings = handler.NewMCPSettingsHandler(svc.Tenant, cfg.MCP.TrustedClientHosts, log)
		describeInstallation(mcpSettings, cfg, platformCA)
		if mcpHandler != nil {
			// Pentest campaigns above the organization's TLP limit for AI
			// applications never reach an AI client.
			mcpHandler.SetAIPolicy(mcpPolicies)
			mcpSettings.SetActGroups(mcpHandler.ActGroups)
		}
	}
	if mcpHandler != nil && svc.Scope != nil && svc.Scan != nil {
		// check_scope answers from the same scope authority and gate a scan asks.
		mcpHandler.SetScopeCheck(svc.Scope, postgres.NewVerifiedDomainNameRepository(deps.DB), svc.BountyProgram, svc.Scan)
	}
	if mcpHandler != nil && svc.Scope != nil && repos.IntegrationSCMExt != nil && repos.SCMApp != nil && repos.CIRun != nil && svc.DataScope != nil {
		mcpHandler.SetConfirmedRepositories(confirmedRepositories(cfg, deps.DB, repos, svc))
	}
	mcpDiscovery := newMCPDiscovery(cfg, log)
	if mcpHandler != nil {
		// get_asset reads the asset page's services as the connection's
		// caller; console links point to the web origin. Without discovery
		// (APP_URL unset) the tool answers without console links.
		webBase := ""
		if mcpDiscovery != nil {
			webBase = mcpDiscovery.Endpoints.Issuer
		}
		mcpHandler.SetAssetContext(svc.Asset, webBase)
		mcpHandler.SetAssetFacts(handler.MCPAssetFacts{Technologies: repos.AssetTechnology, Owners: repos.AccessControl})
		work := newMCPWorkReaders(svc)
		work.Changes = repos.FindingActivity
		work.SLAClock = repos.FindingSLARestart
		mcpHandler.SetWorkReaders(work, webBase)
		if svc.SavedView != nil {
			mcpHandler.SetSavedViews(svc.SavedView)
		}
		mcpHandler.SetReads(newMCPReads(svc, repos))
	}
	// OAuth for MCP clients (RFC-062): with an authorization server the MCP
	// endpoint also accepts its access tokens, and a refused call that
	// another scope would allow gets a step-up challenge.
	var mcpOAuthHandler *handler.MCPOAuthHandler
	var mcpConnections *handler.MCPConnectionsHandler
	var mcpClients *handler.MCPClientsHandler
	var aiAgentWork *handler.AIAgentWorkHandler
	if mcpOAuth := newMCPOAuthService(mcpDiscovery, deps, log); mcpOAuth != nil && mcpHandler != nil {
		mcpOAuthHandler = handler.NewMCPOAuthHandler(mcpOAuth, log)
		mcpConnections = handler.NewMCPConnectionsHandler(mcpOAuth, log)
		if mcpSettings != nil {
			mcpSettings.SetReconnect(mcpOAuth)
		}
		mcpClients = handler.NewMCPClientsHandler(mcpOAuth, log)
		if work := newAIAgentWorkService(mcpOAuth, deps, log); work != nil {
			svc.AIAgentWork = work // the sweep runs with the workers
			mcpOAuth.SetWork(work)
			aiAgentWork = handler.NewAIAgentWorkHandler(work, svc.DataScope, log)
			mcpSettings.SetWork(work)
			mcpHandler.SetAIAgentWork(work)
		}
		mcpAuth = middleware.MCPCredentialAuth(apiKeyAuth.Handler, mcpOAuth,
			middleware.NewRedisAuthRateLimitBackend(deps.RedisClient, log), log)
		mcpHandler.SetResourceMetadataURL(mcpDiscovery.Endpoints.ResourceMetadata)
		// Write tools run only after the person confirms the action in the
		// web UI (RFC-062 §10).
		mcpHandler.SetWriteTools(mcpOAuth, svc.Vulnerability)
		// Proposal tools file requests another person decides; they need
		// the person behind an OAuth connection.
		mcpHandler.SetProposalTools(svc.Vulnerability, mcpDiscovery.Endpoints.Issuer)
		if svc.FindingActions != nil && svc.Notification != nil && repos.ViaLabel != nil {
			mcpHandler.SetActTools(handler.MCPActServices{Fixes: svc.FindingActions, Requests: svc.Vulnerability, Notifier: svc.Notification})
		}
		if svc.MoveFollowers != nil {
			mcpHandler.SetFindingStatusTool(svc.Vulnerability, svc.MoveFollowers)
			mcpHandler.SetUndoTool(svc.Vulnerability)
			mcpHandler.SetSeverityTool(svc.Vulnerability)
			if svc.FindingActions != nil {
				mcpHandler.SetFindingAssigners(svc.Vulnerability, svc.FindingActions)
			}
		}
		if svc.RemediationTask != nil {
			mcpHandler.SetTaskWriter(handler.MCPTaskServices{Tasks: svc.RemediationTask, Groups: svc.RemediationGroup,
				Keys: postgres.NewIdempotencyKeyRepository(deps.DB)})
		}
		if svc.Retest != nil {
			mcpHandler.SetRetestTool(svc.Retest)
		}
		mcpHandler.SetDuplicateTool(svc.Vulnerability)
		mcpConnections.SetPresser(mcpHandler)
		setMCPChangeQuota(mcpHandler, deps.RedisClient, log)
		setMCPCallCounters(mcpHandler, middleware.NewRedisAuthRateLimitBackend(deps.RedisClient, log), log)
		if svc.Pentest != nil {
			mcpHandler.SetPentestDraftTool(svc.Pentest, mcpDiscovery.Endpoints.Issuer)
		}
	}
	if mcpAuth != nil && mcpPolicies != nil {
		auth, gate := mcpAuth, middleware.MCPKeyPolicyGate(mcpPolicies, log)
		mcpAuth = func(next http.Handler) http.Handler { return auth(gate(next)) }
	}

	handlers := routes.Handlers{
		ModuleGate:            moduleGate,
		IPAllowlistGate:       ipAllowlistGate,
		IPAllowlistInvalidate: ipAllowlistInvalidate,
		Brand:                 handler.NewBrandHandler(cfg.Brand),
		DataScope:             byIDGuardAsserter(svc),
		MCP:                   mcpHandler,
		MCPAuth:               mcpAuth,
		MCPDiscovery:          mcpDiscovery,
		MCPOAuth:              mcpOAuthHandler,
		MCPSettings:           mcpSettings,
		AISettings:            aiSettings,
		AIMasking:             aiMasking,
		Assistant:             assistantH,
		MCPConnections:        mcpConnections,
		MCPSkills:             handler.NewMCPSkillsHandler(log),
		MCPClients:            mcpClients,
		AIAgentWork:           aiAgentWork,
		AIUndo:                handler.NewAIUndoHandler(svc.Vulnerability, log),
		APIKeyAuth:            apiKeyAuth,
		// Health
		Health: handler.NewHealthHandler(
			handler.WithDatabase(deps.DB),
			handler.WithRedis(deps.RedisClient),
		),
		ClientErrors: handler.NewClientErrorHandler(log),

		// Auth
		Auth: handler.NewAuthHandler(&cfg.Keycloak, log),

		// Core
		Asset:  assetHandler,
		Tenant: tenantHandler,
		User:   newUserHandler(svc, repos, adminConsoleSvc, v, log),
		Audit:  handler.NewAuditHandler(svc.Audit, v, log).SetDataScope(svc.DataScope),

		// Assets & Components
		Component:        handler.NewComponentHandler(svc.Component, svc.SBOMImport, v, log),
		VEXStatement:     handler.NewVEXStatementHandler(svc.VEX, log),
		AssetGroup:       handler.NewAssetGroupHandler(svc.AssetGroup, v, log).SetAuditService(svc.Audit).SetLastScans(postgres.NewAssetLastScanRepository(deps.DB)),
		AssetType:        handler.NewAssetTypeHandler(svc.AssetType, v, log),
		Scope:            handler.NewScopeHandler(svc.Scope, v, log),
		BountyProgram:    handler.NewBountyProgramHandler(svc.BountyProgram, svc.Audit, log),
		ScopeLetter:      handler.NewScopeLetterHandler(svc.ScopeLetters, svc.Audit, log),
		AttackSurface:    handler.NewAttackSurfaceHandler(svc.AttackSurface, log),
		EASM:             newEASMHandler(repos, svc, log),
		EASMSettings:     newEASMSettingsHandler(cfg, svc, deps, log),
		EASMDiscovery:    newEASMDiscoveryHandler(cfg, repos, svc, deps, log),
		EASMLookalike:    newEASMLookalikeHandler(svc, log),
		PageMonitor:      newPageMonitorHandler(svc, log),
		EASMNetworkSeed:  newEASMNetworkSeedHandler(svc, log),
		AssetWebEvidence: newAssetWebEvidenceHandler(svc, log),

		// Configuration (read-only system config)
		FindingSource: handler.NewFindingSourceHandler(svc.FindingSource, svc.FindingSourceCache, v, log),

		// CTEM Discovery - Network Services, State History & Relationships
		AssetService:           handler.NewAssetServiceHandler(repos.AssetService, repos.Asset, v, log).SetDataScope(svc.DataScope),
		Certificate:            handler.NewCertificateHandler(certificateapp.NewService(postgres.NewCertificateReadRepository(deps.DB), svc.DataScope), log),
		Technology:             handler.NewTechnologyHandler(technologyapp.NewService(postgres.NewTechnologyReadRepository(deps.DB), svc.DataScope), log),
		EASMPosture:            handler.NewEASMPostureHandler(svc.Posture, svc.Audit, log),
		WebEndpoint:            handler.NewWebEndpointHandler(webendpointapp.NewService(repos.WebEndpoint, svc.DataScope), svc.Audit, log),
		Query:                  newQueryHandler(deps.DB, svc, log),
		APISpec:                handler.NewAPISpecHandler(apispecapp.NewService(repos.APISpec, repos.Asset, svc.DataScope), svc.Audit, log),
		AssetStateHistory:      handler.NewAssetStateHistoryHandler(repos.AssetStateHistory, repos.Asset, v, log).SetDataScope(svc.DataScope).SetViaLabels(repos.ViaLabel),
		AssetSoftware:          handler.NewAssetSoftwareHandler(svc.VulnMatch, repos.Asset, log).SetDataScope(svc.DataScope),
		AssetTechnology:        handler.NewAssetTechnologyHandler(repos.AssetTechnology, repos.Asset, log).SetDataScope(svc.DataScope),
		AssetIdentifier:        handler.NewAssetIdentifierHandler(repos.AssetIdentifier, repos.Asset, log),
		AssetAttribution:       newAssetAttributionHandler(repos, svc, log),
		AssetRelationship:      handler.NewAssetRelationshipHandler(svc.AssetRelationship, v, log),
		RelationshipSuggestion: handler.NewRelationshipSuggestionHandler(svc.RelationshipSuggestion, log),
		AssetImport:            newAssetImportHandler(svc, log),
		FindingImport:          newFindingImportHandler(cfg, repos, svc, log),
		IngestReceipt:          newIngestReceiptHandler(cfg, repos, svc, log),
		SourceRetirement:       handler.NewSourceRetirementHandler(svc.SourceRetire, log),
		Story:                  newStoryHandler(deps.DB, repos, svc, log),
		ReportSchedule:         newReportScheduleHandler(repos, svc, log),
		UserDashboard:          handler.NewUserDashboardHandler(svc.UserDashboard, log).SetWidgetData(svc.DashboardWidgets),
		SavedView:              handler.NewSavedViewHandler(svc.SavedView, log),
		NavPin: handler.NewNavPinHandler(
			navpinapp.NewService(repos.NavPin, svc.SavedView, svc.Vulnerability, log),
			svc.Vulnerability, log),
		Inbox: newInboxHandler(svc, log),

		// Vulnerabilities & Exposures
		Vulnerability:    vulnHandler,
		RemediationGroup: handler.NewRemediationGroupHandler(svc.RemediationGroup),
		FindingActivity: func() *handler.FindingActivityHandler {
			h := handler.NewFindingActivityHandler(svc.FindingActivity, svc.Vulnerability, log)
			h.SetViaLabels(repos.ViaLabel)
			return h
		}(),
		FindingActions: findingActionsHandler,
		FindingRetest: func() *handler.FindingRetestHandler {
			h := handler.NewFindingRetestHandler(svc.Retest, log)
			h.SetPeople(repos.User)
			if svc.Pentest != nil {
				h.SetManualRetestSource(svc.Pentest) // pentest testers' retests join the history
			}
			h.SetViaLabels(repos.ViaLabel)
			return h
		}(),
		FindingRetestCheck: handler.NewFindingRetestCheckHandler(svc.RetestCheck, log),
		FindingEvidenceItems: func() *handler.FindingEvidenceItemsHandler {
			h := handler.NewFindingEvidenceItemsHandler(svc.Evidence, log)
			h.SetCodeSources(repos.Finding, repos.Finding)
			if svc.Pentest != nil {
				h.SetPentestGate(svc.Pentest) // a pentest finding's evidence follows its campaign's rules
			}
			return h
		}(),
		JiraWebhook:      jiraWebhookHandler,
		TicketMapping:    ticketMappingHandler,
		ImportMapping:    newImportMappingHandler(svc, log),
		GitHubWebhook:    githubWebhookHandler,
		Exposure:         handler.NewExposureHandler(svc.Exposure, svc.User, v, log),
		ThreatIntel:      newThreatIntelHandler(deps, v, log),
		EmergingThreat:   emergingThreatHandler(svc, log),
		CredentialImport: handler.NewCredentialImportHandler(svc.CredentialImport, v, log),

		// Dashboard & Branch
		Dashboard: handler.NewDashboardHandler(svc.Dashboard, log),
		DashboardFacts: handler.NewDashboardFactsHandler(
			dashfactsapp.NewService(repos.DashboardFacts, svc.Audit, log), log),
		Branch: func() *handler.BranchHandler {
			h := handler.NewBranchHandler(svc.Branch, v, log)
			// S-2: wire AssetService so branch handler can verify repo ownership.
			h.SetAssetService(svc.Asset)
			if repos.CIRun != nil {
				h.SetBranchScans(repos.CIRun)
			}
			return h
		}(),

		// Integration
		Integration: func() *handler.IntegrationHandler {
			h := handler.NewIntegrationHandler(svc.Integration, v, log)
			// A sync of a Tenable.sc connector queues connector_sync (RFC-047).
			h.SetTenableSCConnector(svc.TenableSC)
			h.SetStoredRepositories(svc.Asset)
			// "This platform": the installation's own connector.
			h.SetBundledConnector(svc.BundledConnector)
			h.SetUndelivered(postgres.NewOutboxRepository(deps.DB))
			return h
		}(),
		DefectDojo: handler.NewDefectDojoHandler(svc.DefectDojoSync, log),

		// Sensors & Commands
		Command:          commandHandler,
		Sensor:           sensorHandler,
		PlatformCA:       handler.NewPlatformCAHandler(platformCA, log),
		SensorContent:    handler.NewSensorContentHandler(svc.SensorContent, sensorHandler, log),
		SensorResults:    handler.NewSensorResultHandler(svc.Ingest, sensorHandler, log),
		ScanZone:         newScanZoneHandler(svc, repos, log),
		ProxyPool:        handler.NewProxyPoolHandler(svc.ProxyPool, log),
		ToolSource:       handler.NewToolSourceHandler(svc.ToolSource, log),
		TaskSecrets:      svc.TaskSecrets,
		ScanWindow:       newScanWindowHandler(svc, log),
		FindingLifecycle: handler.NewFindingLifecycleHandler(svc.FindingLifecycle, log),
		Ingest:           ingestHandler,
		SensorResultsV2:  newSensorResultsV2Handler(cfg, repos, svc, ciKeyPolicy, log),
		SensorPairing:    newSensorPairingHandler(svc, log),
		IOC:              newIOCHandlerWithFindingCheck(deps, log),
		Validation:       validationHandler,
		SCIM: func() *handler.SCIMHandler {
			h := handler.NewSCIMHandler(svc.SCIMProvisioning, log)
			h.SetGroupService(svc.SCIMGroups)
			return h
		}(),
		SCIMToken: func() *handler.SCIMTokenHandler {
			h := handler.NewSCIMTokenHandler(svc.SCIMToken, log)
			h.SetGroupService(svc.SCIMGroups)
			h.SetAuditService(svc.Audit)
			return h
		}(),
		// SCIM requests also need SCIM to be available for the organization (a loss
		// keeps it during the read-only grace), and stop while its sign-in is locked.
		SCIMAuth: middleware.SCIMAuthWithFeature(svc.SCIMToken, scimLocks(deps.DB), svc.Entitlement),

		// Scanning & ScanRuns
		ScanProfile:         handler.NewScanProfileHandler(svc.ScanProfile, v, log),
		ScannerTemplate:     handler.NewScannerTemplateHandler(svc.ScannerTemplate, v, log),
		ContentSource:       handler.NewContentSourceHandler(svc.ContentSource, log),
		ContentPack:         handler.NewContentPackHandler(svc.ContentPacks, log),
		PlatformContentPack: handler.NewPlatformContentPackHandler(svc.PlatformContentPacks, adminConsoleSvc, repos.AdminAuditLog, log),
		Wordlist:            handler.NewWordlistHandler(svc.Wordlists, svc.ContentPlanner, log),
		ContentRule:         handler.NewContentRuleHandler(svc.ContentRules, svc.DetectionRules, log),
		ContentCatalog:      handler.NewContentCatalogHandler(svc.ContentCatalog, log),
		AdminContentCatalog: handler.NewAdminContentCatalogHandler(svc.ContentCatalog, adminConsoleSvc, repos.AdminAuditLog, log),
		SensorContentV2:     handler.NewSensorContentV2Handler(svc.ContentDelivery, log),
		FeedRelay:           newFeedRelayHandler(svc, log),
		EdgeLink:            newEdgeLinkHandler(svc, log),
		EdgeSyncUpload:      newEdgeSyncUploadHandler(svc, log),
		LookupJobs:          newLookupJobHandler(svc, log),
		AdminVersionCheck:   handler.NewAdminVersionCheckHandler(svc.VersionCheck, repos.AdminAuditLog, log),
		AdminConfiguration: handler.NewAdminConfigurationHandler(
			configoverview.NewBuilder(cfg, platformSettings(repos), repos.Admin, os.LookupEnv), log),
		AdminPlatformSettings: newAdminPlatformSettingsHandler(repos, svc, adminApprovals, log),

		SecretStore:  handler.NewSecretStoreHandler(svc.SecretStore, v, log),
		Tool:         handler.NewToolHandler(svc.Tool, v, log),
		ToolCategory: handler.NewToolCategoryHandler(svc.ToolCategory, v, log),
		Capability:   handler.NewCapabilityHandler(svc.Capability, v, log),
		Scan:         handler.NewScanHandler(svc.Scan, repos.User, repos.ScanCoverage, v, log).SetDataScope(svc.DataScope).SetReaderNames(readerNames(svc.DataScope, repos)).SetViaLabels(repos.ViaLabel).SetIdempotencyStore(repos.IdempotencyKey),
		CIAdmin:      ciAdmin,
		CIRunner:     ciRunner,
		SCMApps:      withSCMAppDeliveryGuard(newSCMAppHandler(cfg, repos, svc, deps.RedisClient, log), deps.RedisClient),
		ScanWorkflow: withReaderNames(withRunLabels(withRunLog(withScopeSnapshots(withReadiness(newScanWorkflowHandler(svc.ScanRun, commandLogs, svc.Command, repos.CommandEvent, svc.DataScope, repos.User, v, log), svc.Scan), svc.ScopeSnapshots), runLogs), repos.ViaLabel), readerNames(svc.DataScope, repos)),

		// Workflows
		Workflow: handler.NewWorkflowHandler(svc.Workflow, v, log),

		// SLA Policies
		SLA:             handler.NewSLAHandler(svc.SLA, v, log),
		ControlLowering: newControlLoweringHandler(svc, log),

		// Pentest Campaign Management
		Pentest: func() *handler.PentestHandler {
			h := handler.NewPentestHandler(svc.Pentest, repos.User, v, log)
			h.SetAuditService(svc.Audit)
			h.SetChecklistService(svc.PentestChecklists)
			return h
		}(),
		PentestCampaignRoleQry: repos.PentestCampaignMember,
		PentestReportTemplate:  handler.NewPentestReportTemplateHandler(svc.Pentest, svc.Audit, log),
		PentestChecklist:       handler.NewPentestChecklistHandler(svc.PentestChecklists, svc.Audit, log),

		// File Attachments (shared across pentest/retest/campaign)
		Attachment: newAttachmentHandlerWithAccessCheck(svc.Attachment, svc.Pentest, svc.Vulnerability, deps.DB.DB, svc.Encryptor, svc.Audit, log),

		// Compliance Framework Management
		Compliance: handler.NewComplianceHandler(svc.Compliance, log),

		// Attack Simulation & Control Testing
		Simulation: func() *handler.SimulationHandler {
			h := handler.NewSimulationHandler(svc.Simulation, log)
			h.SetAuditService(svc.Audit)
			return h
		}(),

		// Threat Actor Intelligence
		ThreatActor: handler.NewThreatActorHandler(svc.ThreatActor, v, log),

		// Remediation Campaigns
		RemediationCampaign: newRemediationCampaignHandler(svc.RemediationCampaign, deps.DB, log),
		CampaignJobs:        newCampaignJobService(repos, svc),
		CampaignJobKeys:     repos.IdempotencyKey,
		RemediationTask: func() *handler.RemediationTaskHandler {
			h := handler.NewRemediationTaskHandler(svc.RemediationTask, log)
			h.SetViaLabels(repos.ViaLabel)
			h.SetOwnerNamer(postgres.NewScopeActorRepository(deps.DB))
			return h
		}(),
		Participation:      handler.NewParticipationHandler(svc.Participation, log),
		RemediationSuggest: handler.NewRemediationSuggestionHandler(svc.RemediationSuggest, log),

		// Business Units
		BusinessUnit: handler.NewBusinessUnitHandler(svc.BusinessUnit, log),

		// Business Services (Phase 3)
		BusinessService: handler.NewBusinessServiceHandler(postgres.NewBusinessServiceRepository(deps.DB), log).WithDataScope(svc.DataScope),

		// API Keys & Webhooks
		APIKey: handler.NewAPIKeyHandler(svc.APIKey, v, log),

		// AI Triage (always initialized - handler returns 503 if service is nil)
		AIAccess: handler.NewAIAccessHandler(svc.AIAccess, log),
		AccessReview: handler.NewAccessReviewHandler(reviewapp.NewService(
			postgres.NewAccessReviewRepository(&postgres.DB{DB: deps.DB.DB}), svc.Audit), log),
		AITriage:    aiTriageHandler,
		AICheck:     aiCheckHandler(svc, vulnHandler, log),
		AIAnalysis:  aiAnalysisHandler(svc.AIAnalysis, svc.AIExecutor, svc.AIKnowledge, log),
		AIKnowledge: handler.NewAIKnowledgeHandler(svc.AIKnowledge, log),

		// Suppressions
		Suppression: newSuppressionHandler(svc, log),

		// Access Control
		Group:          handler.NewGroupHandler(svc.Group, v, log),
		Role:           handler.NewRoleHandler(svc.Role, v, log),
		ServiceAccount: handler.NewServiceAccountHandler(svc.ServiceAccount, svc.APIKey, v, log),
		Permission:     handler.NewPermissionHandler(svc.PermCache, svc.PermVersion, log),
		AssignmentRule: handler.NewAssignmentRuleHandler(svc.AssignmentRule, v, log),
		ScopeRule:      handler.NewScopeRuleHandler(svc.ScopeRule, v, log),
		AssetOwner:     handler.NewAssetOwnerHandler(repos.AccessControl, repos.Asset, log),

		// Notification
		Outbox:            handler.NewOutboxHandler(repos.Outbox, log),
		Notification:      handler.NewNotificationHandler(svc.Notification, log),
		WorkEmailSettings: newWorkEmailSettingsHandler(svc, log),

		// Bootstrap (initial load endpoint)
		Bootstrap: handler.NewBootstrapHandler(
			svc.PermCache,
			svc.PermVersion,
			svc.Module,
			svc.Tenant,
			log,
		).WithModulesETagKey(handler.DeriveModulesETagKey(cfg.Auth.JWTSecret)),

		// Docs
		Docs: handler.NewDocsHandler("api/openapi/swagger.yaml"),

		// Admin Auth (API Key authentication for Admin UI)
		AdminAuth: handler.NewAdminAuthHandler(log).WithApprovals(adminApprovalRepo.Waiting),
		AdminOrganization: handler.NewAdminOrganizationHandler(repos.AdminOrg, svc.Tenant, repos.User, v, log).WithUserProvisioning(svc.UserProvisioning).WithStepUp(adminConsoleSvc).
			WithRosterNotifier(adminConsoleSvc).WithApprovals(adminApprovals).
			WithEmailDelivery(func() bool { return svc.Email != nil && svc.Email.IsConfigured() }).
			WithAppBaseURL(cfg.SMTP.BaseURL),
		AdminOverview: handler.NewAdminOverviewHandler(
			func(ctx context.Context, now time.Time) (postgres.AdminOverviewCounts, error) {
				return postgres.ReadAdminOverview(ctx, deps.DB.DB, now)
			},
			func(ctx context.Context) (postgres.OpsSnapshot, error) {
				return postgres.ReadOpsSnapshot(ctx, deps.DB.DB)
			},
			repos.Admin, shippedSchemaVersion(log), log).
			WithApprovals(adminApprovalRepo.Waiting).
			WithAIAutomationsRefused(func(ctx context.Context) (int, error) {
				return postgres.CountAIAutomationsRefused(ctx, deps.DB.DB)
			}),
		AdminPlatformUser: handler.NewAdminPlatformUserHandler(
			postgres.NewPlatformUserDirectory(deps.DB).WithMaxLoginAttempts(cfg.Auth.MaxLoginAttempts),
			newPlatformUserService(repos, svc, cfg, deps.DB, log),
			log).WithAudit(repos.AdminAuditLog).WithApprovals(adminApprovals).
			WithRefusedSignIns(svc.RefusedSignIns).
			WithEmailDelivery(func() bool { return svc.Email != nil && svc.Email.IsConfigured() }).
			WithLinkBase(cfg.SMTP.BaseURL),
		AdminOperations:         newAdminOperationsHandler(deps, cfg, log),
		Announcement:            handler.NewAnnouncementHandler(postgres.NewPlatformAnnouncementRepository(deps.DB), log),
		Licenses:                handler.NewLicensesHandler(notices.DefaultPath, log),
		AdminSession:            handler.NewAdminSessionHandler(postgres.NewAdminSessionDirectory(adminDBOf(repos, deps.DB)), adminConsoleSvc, log),
		AdminSupportRateLimiter: middleware.NewAdminMappingRateLimiter(middleware.AdminMappingRateLimitConfig{WriteRequestsPerMin: 20}, log),
		// A test e-mail goes out through the real SMTP server: a handful a minute is plenty.
		AdminEmailTestLimiter:       middleware.NewAdminMappingRateLimiter(middleware.AdminMappingRateLimitConfig{WriteRequestsPerMin: 5}, log),
		AdminDestinationTestLimiter: middleware.NewAdminMappingRateLimiter(middleware.AdminMappingRateLimitConfig{WriteRequestsPerMin: 10}, log),
		// Searching and opening accounts: generous for a person, a wall for a script.
		AdminDirectoryReadLimiter: middleware.NewAdminMappingRateLimiter(middleware.AdminMappingRateLimitConfig{WriteRequestsPerMin: 120}, log),
		AdminConsole: handler.NewAdminConsoleHandler(adminConsoleSvc, cfg.Auth.CookieSecure, log).
			WithApprovals(adminApprovals).WithPlatformRoles(platformRoles, svc.SecondApproval),
		AccountPromotion:  handler.NewAccountPromotionHandler(adminConsoleSvc, log),
		AdminApproval:     handler.NewAdminApprovalHandler(adminApprovals, log),
		AdminPlatformRole: handler.NewAdminPlatformRoleHandler(platformRoles, log).WithApprovals(adminApprovals).WithSecondApprovalSetting(svc.SecondApproval),
		AdminAuditChain:   handler.NewAdminAuditChainHandler(svc.Audit, adminConsoleSvc, repos.AdminAuditLog, repos.AdminOrg, log).WithApprovals(adminApprovals),
		AdminAuthMiddleware: middleware.NewAdminAuthMiddleware(adminConsoleSvc, log).WithElevation(cfg.AdminElevationRequired).
			WithPlatformRoles(postgres.NewPlatformRoleRepository(adminDBOf(repos, deps.DB))),
		AdminStepUp: middleware.AdminStepUpFunc(func(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, c middleware.AdminStepUpClient) error {
			err := adminConsoleSvc.ConfirmProtected(ctx, a, sess, code, purpose, adminconsole.ClientInfo{IP: c.IP, UserAgent: c.UserAgent})
			if err != nil && !errors.Is(err, admin.ErrStepUpRequired) && !errors.Is(err, admin.ErrStepUpUnavailable) && !errors.Is(err, admin.ErrInvalidMFACode) {
				log.Error("console step-up", "purpose", purpose, "error", err)
			}
			return err
		}),

		// Admin Audit middleware (audit logging for admin operations)
		AdminAuditMiddleware: middleware.NewAuditMiddleware(repos.AdminAuditLog, log),

		// Admin Mapping rate limiter (10 req/min for write operations per RFC)
		AdminMappingRateLimiter: middleware.NewAdminMappingRateLimiter(middleware.DefaultAdminMappingRateLimitConfig(), log),

		// Admin Management (CRUD for admin users, audit logs, and target mappings)
		AdminUser:          handler.NewAdminUserHandler(repos.Admin, log).WithRosterNotifier(adminConsoleSvc).WithApprovals(adminApprovals).WithPromotions(adminConsoleSvc),
		AdminAudit:         handler.NewAdminAuditHandler(repos.AdminAuditLog, log),
		AdminTargetMapping: handler.NewAdminTargetMappingHandler(repos.TargetMapping, log),

		// Asset Dedup Review (RFC-001)
		AdminDedup: handler.NewAdminDedupHandler(repos.AssetDedup, log).SetDataScope(svc.DataScope),

		// CTEM RFC-005: Compensating Controls, Attacker Profiles, CTEM Cycles
		CompensatingControl:   newCompensatingControlHandlerWithWiring(deps.DB.DB, log, svc, repos.RemediationTask),
		AttackerProfile:       handler.NewAttackerProfileHandler(postgres.NewAttackerProfileRepository(deps.DB), log),
		CTEMCycle:             handler.NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(deps.DB), postgres.NewCTEMCycleMetricsRepository(deps.DB), log).WithDataScope(svc.DataScope).WithCyclePolicy(svc.Tenant).WithAudit(svc.Audit),
		VerificationChecklist: newVerificationChecklistHandler(deps.DB.DB, log, svc),
		PriorityRule:          newPriorityRuleHandlerWithWiring(deps.DB.DB, log, svc),
		ThreatModel:           newThreatModelHandler(svc, log),
		Scoping:               handler.NewScopingHandler(postgres.NewScopingSummaryRepository(deps.DB), log).WithDataScope(svc.DataScope),

		// Platform scanning: the shared platform sensors as a service the
		// tenant may use, never the sensors themselves.
		PlatformScanning: handler.NewPlatformScanningHandler(
			sensor.NewPlatformScanningService(repos.Sensor, svc.SharedSensorsAllowed).
				WithEgress(svc.SharedSensorsEgress), log),

		// WebSocket for real-time communication
		WebSocket: websocket.NewHandler(deps.WebSocketHub, log, cfg.CORS.AllowedOrigins, cfg.App.Env),

		// Login, MFA, password, SSO and invitation limits count in Redis so
		// every replica spends one budget (in-memory fallback on a Redis error).
		AuthRateLimitBackend: middleware.NewRedisAuthRateLimitBackend(deps.RedisClient, log),
	}

	handlers.AITriage.SetWorks(handlers.AICheck)

	// SSO handler (always initialized - uses DB-stored provider configs)
	// Scan profile changes go to the tenant's audit log.
	handlers.ScanProfile.SetAuditService(svc.Audit)
	// Changes to what sensors scan and run (scope targets and exclusions,
	// tools and their tenant config, scanner templates) too (RFC-040 §5.11).
	handlers.Scope.SetAuditService(svc.Audit)
	handlers.Scope.SetSettingsStore(svc.Tenant)
	handlers.Scope.SetEffectReader(svc.ScopeEffects)
	if svc.ScopeReach != nil {
		handlers.Scope.SetReach(svc.ScopeReach)
	}
	// People on scope responses are named from this tenant's members only.
	scopeActors := postgres.NewScopeActorRepository(deps.DB)
	handlers.Scope.SetActorNamer(scopeActors)
	// Pending entries name their approvers; an owner without another
	// approver approves with a fresh authenticator code (RFC-054 §7).
	wireScopeApprovers(svc, repos, scopeActors, cfg.SMTP.BaseURL, log)
	// Exploration leads need the scan policy service wired just above: built
	// earlier it was nil and the routes were never registered.
	handlers.ExplorationLeads = newExplorationLeadHandler(deps.DB, svc, log)
	wireSharedSensorDefaults(svc, cfg, deps.RedisClient, log)
	wireFindingApprovers(svc, repos, scopeActors, cfg.SMTP.BaseURL, log)
	wireSelfApprovalTOTP(svc)
	// A scan window override needs a fresh authenticator code (RFC-067 §8).
	wireScanWindowTOTP(svc)
	if svc.EASMSweep != nil {
		handlers.Scope.SetSweeper(svc.EASMSweep)
	}
	if svc.Scan != nil {
		handlers.Scope.SetScopeWaitStarter(svc.Scan)
	}
	if svc.ScanPolicy != nil {
		handlers.Scope.SetProofPolicy(svc.ScanPolicy)
	}
	// Private programs (RFC-065 §15.3): owners see every private program;
	// the scope views leave out the entries of private programs the caller
	// may not see.
	svc.BountyProgram.SetOwnerCheck(middleware.IsOwner)
	// Program asset flags on asset responses (RFC-065 §16.5).
	handlers.Asset.SetProgramFlags(postgres.NewProgramAssetFlagRepository(deps.DB))
	handlers.Asset.SetLiveness(postgres.NewAssetLivenessRepository(deps.DB))
	handlers.Asset.SetLastScans(postgres.NewAssetLastScanRepository(deps.DB))
	if svc.ActiveGate != nil {
		// Triage fields on list rows: the dispatcher's own gate (research/124).
		handlers.Asset.SetTriage(svc.ActiveGate, repos.Attribution, svc.Scope, svc.ActiveGate)
		handlers.Asset.SetMonitoring(svc.ActiveGate, repos.Asset)
		handlers.Exposure.SetItemsView(svc.ActiveGate)
	}
	handlers.Scope.SetHiddenPrograms(svc.BountyProgram)
	handlers.ScanWorkflow.SetRunPrograms(svc.BountyProgram)
	if svc.Scan != nil && svc.ActiveGate != nil {
		handlers.Scope.SetDryRun(svc.Scan, svc.ActiveGate)
		handlers.Scope.SetNotDecidedReader(svc.ActiveGate)
	}
	handlers.Tool.SetAuditService(svc.Audit)
	// Configuration changes audited with a before/after diff.
	handlers.Integration.SetAuditService(svc.Audit)
	// Redelivery of an archived notification event to one channel (RFC-124).
	handlers.Integration.SetDeliveryRedeliverer(svc.Outbox)
	handlers.SLA.SetAuditService(svc.Audit)
	handlers.AssignmentRule.SetAuditService(svc.Audit)
	handlers.ScopeRule.SetAuditService(svc.Audit)
	handlers.Outbox.SetAuditService(svc.Audit)
	// Integration admins read private program events scrubbed unless they
	// own the tenant or are a member of the program (RFC-065 §15.4).
	handlers.Outbox.SetProgramScrub(svc.ProgramDelivery, svc.BountyProgram)
	handlers.Integration.SetProgramScrub(svc.ProgramDelivery, svc.BountyProgram)
	handlers.PriorityRule.SetAuditService(svc.Audit)
	handlers.CompensatingControl.SetAuditService(svc.Audit)
	// Asset access grants change who sees an asset: audited.
	handlers.AssetOwner.SetAuditService(svc.Audit)
	handlers.AssetOwner.SetAttributeLocker(svc.Asset)
	handlers.ScannerTemplate.SetAuditService(svc.Audit)
	// Destructive deletes leave one audit entry per deleted object.
	handlers.AssetGroup.SetAuditService(svc.Audit)
	handlers.BusinessUnit.SetAuditService(svc.Audit)
	handlers.BusinessService.SetAuditService(svc.Audit)
	handlers.AttackerProfile.SetAuditService(svc.Audit)
	handlers.AssetRelationship.SetAuditService(svc.Audit)
	handlers.RelationshipSuggestion.SetAuditService(svc.Audit)
	handlers.AdminDedup.SetAuditService(svc.Audit)
	// Needs attention's counts: the two reasons that are not asset filters.
	var attentionSuggestions handler.AttentionSuggestionCounter
	if svc.RelationshipSuggestion != nil {
		attentionSuggestions = svc.RelationshipSuggestion
	}
	handlers.Asset.SetAttentionSources(attentionSuggestions, handlers.AdminDedup, svc.ModuleGate)
	handlers.Asset.SetAttentionScope(handlers.Scope)
	// Owner confirmation answers: stored by the confirmation store, checked
	// against the caller's data scope, audited, and a "not mine" tells the
	// owners and administrators.
	ownerConfirmation := assetapp.NewOwnerConfirmationService(postgres.NewOwnerConfirmationRepository(deps.DB), svc.DataScope, log)
	ownerConfirmation.SetAudit(svc.Audit)
	if repos.MemberLifecycle != nil && svc.Notification != nil {
		ownerConfirmation.SetNotifications(repos.MemberLifecycle, svc.Notification)
	}
	handlers.Asset.SetOwnerConfirmation(ownerConfirmation)

	if svc.SSO != nil {
		handlers.SSO = handler.NewSSOHandler(svc.SSO, log)
		// Identity-provider changes go to the organization's audit log.
		handlers.SSO.SetAuditService(svc.Audit)
		// Admin-console identity-provider creates/updates wait for an owner.
		handlers.SSO.SetChangeApproval(svc.SSOChange)
		handlers.SSO.SetAppURL(cfg.SMTP.BaseURL)
	}
	if svc.SSOChange != nil {
		handlers.SSOChange = handler.NewSSOChangeHandler(svc.SSOChange, svc.Audit, log)
		if repos.AdminAuditLog != nil {
			handlers.SSOChange.SetPlatformLog(repos.AdminAuditLog)
		}
	}

	// Support access (RFC-063): owners grant, the named administrator reads
	// through a live support session; both audit logs, owner emails.
	if supportSvc := newSupportAccessService(repos, svc, log); supportSvc != nil {
		handlers.SupportAccess = handler.NewSupportAccessHandler(supportSvc, log)
		handlers.AdminSupport = handler.NewAdminSupportHandler(supportSvc, log)
		// Signing out of the console ends the support sessions it opened.
		adminConsoleSvc.SetSupportSessionEnder(supportSvc)
	}

	// Social OAuth handler (Google / GitHub / Microsoft). svc.OAuth is non-nil
	// only when a provider is configured, so /auth/oauth/* exists exactly when
	// /auth/providers advertises a social button for it.
	if svc.OAuth != nil {
		handlers.OAuth = handler.NewOAuthHandler(svc.OAuth, cfg.OAuth, cfg.Auth, log)
	}

	// Verified-domain handler (SSO P1 domain-ownership verification)
	if svc.DomainVerify != nil {
		handlers.VerifiedDomain = handler.NewVerifiedDomainHandler(svc.DomainVerify, log)
		if svc.OrgTrust != nil {
			handlers.OrgTrust = handler.NewOrgTrustHandler(svc.OrgTrust, log)
		}
		handlers.VerifiedDomain.SetAuditService(svc.Audit)
		handlers.VerifiedDomain.SetChangeApproval(svc.SSOChange)
		// Tenant self-service verification for EASM (research/22 P0-10, E6).
		var audit handler.AttributionAuditor
		if svc.Audit != nil {
			audit = svc.Audit
		}
		handlers.EASMVerifiedDomain = handler.NewEASMVerifiedDomainHandler(svc.DomainVerify, audit, log)
	}

	// SAML SP handler (RFC-009 9d+9e): metadata, config CRUD, and the
	// SP-initiated browser login (login redirect + ACS session cookies).
	if svc.SAML != nil {
		handlers.SAML = handler.NewSAMLHandler(
			svc.SAML,
			handler.NewCookieConfig(cfg.Auth),
			frontendOrigin(cfg.OAuth.FrontendCallbackURL),
			log,
		)
		// SP entity ID / ACS URL come from configuration, never from a
		// request (saml_public_url.go).
		handlers.SAML.SetPublicURL(samlPublicURL(cfg, log))
		handlers.SAML.SetRefreshDuration(cfg.Auth.RefreshTokenDuration)
		handlers.SAML.SetAuditService(svc.Audit)
		// Admin-console SAML changes wait for an owner of the organization.
		handlers.SAML.SetChangeApproval(svc.SSOChange)
	}

	// AUTHZ-07: record an audit event whenever plaintext leaked-secret values
	// are read (list / by-id / related / by-identity).
	if handlers.CredentialImport != nil {
		handlers.CredentialImport.SetAuditService(svc.Audit)
		handlers.CredentialImport.SetRevealLimit(svc.CredentialReveals, svc.CredentialRevealNotices, svc.Tenant)
	}

	if svc.AccessRequest != nil {
		handlers.AccessRequest = handler.NewAccessRequestHandler(svc.AccessRequest, log).WithAppBaseURL(cfg.SMTP.BaseURL)
	}
	if svc.SignupEvents != nil {
		handlers.AdminSignupEvents = handler.NewAdminSignupEventHandler(svc.SignupEvents, adminConsoleSvc, log)
	}
	if svc.Entitlement != nil {
		handlers.Limits = handler.NewLimitsHandler(svc.Entitlement, adminConsoleSvc, log)
		handlers.Limits.SetAccountPortalURL(cfg.AccountPortalURL)
	}
	if svc.AIBudget != nil {
		handlers.AdminAIBudget = handler.NewAdminAIBudgetHandler(svc.AIBudget, repos.AdminAuditLog, svc.PlatformChanges, log)
	}
	// Security overview: posture checks for owners and administrators. A nil
	// source omits the checks that need it.
	{
		var tenants securityoverview.TenantReader
		if svc.Tenant != nil {
			tenants = svc.Tenant
		}
		var counter securityoverview.Counter
		if repos.SecurityOverview != nil {
			counter = repos.SecurityOverview
		}
		overview := securityoverview.NewService(tenants, counter)
		if repos.SecurityOverview != nil {
			overview.SetSwitchSources(repos.SecurityOverview, repos.SecurityOverview)
		}
		var scans securityoverview.ScanModeReader
		if svc.ScanPolicy != nil {
			scans = svc.ScanPolicy
		}
		var floor securityoverview.MFAFloorApplier
		if svc.Tenant != nil {
			floor = svc.Tenant
		}
		overview.SetPlatformPolicies(scans, floor)
		overview.SetKeyCheckForbidden(cfg.LeakedKeyCheckDisabled)
		handlers.SecurityOverview = handler.NewSecurityOverviewHandler(overview, log)
	}
	if svc.IdleWorkspaces != nil {
		handlers.IdleWorkspace = handler.NewIdleWorkspaceHandler(svc.IdleWorkspaces, log)
		handlers.IdleReadOnly = svc.IdleWorkspaces
		svc.IdleWorkspaces.SetNotifier(idleWorkspaceMailer{email: svc.Email, appName: cfg.Brand.DisplayName(), baseURL: cfg.SMTP.BaseURL, log: log})
	}
	// The entry requirements of the organization in the URL, on every
	// /api/v1/tenants/{tenant}/... request.
	if svc.Auth != nil {
		handlers.EntryChecker = svc.Auth
	}
	// Suspended organizations: one gate for every credential path, and the
	// console's suspend / block actions.
	if svc.OrganizationGate != nil {
		handlers.OrganizationGate = svc.OrganizationGate
	}
	wireSignInLock(&handlers, repos, svc, deps.DB, log)
	wireOrganizationSSO(&handlers, svc, deps.DB, cfg.SMTP.BaseURL, cfg.Auth.CookieSecure, log)
	handlers.AdminSuspension = handler.NewAdminSuspensionHandler(svc.Suspension,
		newPlatformUserService(repos, svc, cfg, deps.DB, log), log)
	handlers.AdminSuspension.SetOrganizationDeletion(svc.OrgDeletion)
	handlers.AdminSuspension.WithApprovals(adminApprovals)
	// The platform policy for scan approval (RFC-073).
	if svc.ScanPolicy != nil {
		handlers.AdminScanPolicy = handler.NewAdminScanPolicyHandler(svc.ScanPolicy, adminConsoleSvc, log)
	}
	// Instance scan zones (RFC-100 §6.1): console routes, the trigger's
	// zone lookup and the zone in a shared job's signed statement.
	handlers.AdminInstanceScanZone = wireInstanceScanZones(svc, repos, deps.DB, adminConsoleSvc, log)
	// Console > Scanning > Platform scanning (RFC-100 §12): the fleet, queue
	// aggregates, job metadata, the audited job view and remote actions.
	handlers.AdminSharedFleet = handler.NewAdminSharedFleetHandler(sensor.NewSharedFleetService(
		postgres.NewSharedFleetRepository(deps.DB), repos.CommandLog, repos.AdminAuditLog, log), log)
	// Shared sensor enrollment tokens (RFC-100): super admin, console step-up.
	if svc.SensorPairing != nil {
		handlers.AdminSharedSensor = handler.NewAdminSharedSensorHandler(svc.SensorPairing, adminConsoleSvc, log)
	}
	// Suggested rules for the add-rule forms (read-only).
	if svc.Tenant != nil {
		var ds handler.DataScopeEnforcer
		if svc.DataScope != nil {
			ds = svc.DataScope
		}
		suggestStore := postgres.NewRuleSuggestionRepository(deps.DB)
		suggest := rulesuggest.NewService(suggestStore, svc.Tenant, repos.AccessControl)
		suggest.SetMoreKinds(suggestStore, repos.ScanWindowPolicy, repos.SLA, repos.AccessControl)
		suggest.SetDecisionKinds(suggestStore, repos.Suppression, repos.ScopeExcl)
		// The CI gate's built-in policy (warn, except for the frozen enforce set) is read the way the gate reads it.
		ciPolicies := cirunapp.NewService(cirunapp.Deps{Repo: repos.CIRun}, cirunapp.Config{}, log)
		ciPolicies.SetBuiltinVerdicts(repos.CIRun)
		suggest.SetPipelineKinds(suggestStore, ciPolicies, repos.Integration)
		suggest.SetContentKinds(suggestStore, postgres.NewTenantContentRuleRepository(deps.DB))
		suggest.SetTicketingKinds(suggestStore)
		handlers.RuleSuggestion = handler.NewRuleSuggestionHandler(suggest, ds, log)
	}
	// Scan approval governance (RFC-073): settings, requests, the inbox and
	// the scan list badge.
	if svc.ScanGovernance != nil {
		handlers.ScanGovernance = handler.NewScanGovernanceHandler(svc.ScanGovernance, log)
		if handlers.Scan != nil {
			approvals := handler.NewScanApprovalHandler(svc.ScanGovernance, log)
			approvals.SetActorNamer(postgres.NewScopeActorRepository(deps.DB))
			approvals.SetReaderNames(readerNames(svc.DataScope, repos))
			approvals.SetViaLabels(repos.ViaLabel)
			approvals.SetGroups(svc.Scan)
			handlers.Scan.SetApprovals(approvals)
		}
	}
	// The sign-up policy exists with local auth (InitAuthServices).
	if svc.Signup != nil {
		handlers.AdminSignup = handler.NewAdminSignupHandler(svc.Signup, adminConsoleSvc, log).WithApprovals(adminApprovals)
		if repos.PlatformSetting != nil {
			handlers.AdminLegal = handler.NewAdminLegalHandler(platformlegal.NewService(repos.PlatformSetting, repos.AdminAuditLog, log), adminConsoleSvc, log)
		}
		if svc.PlatformEmail != nil {
			handlers.AdminEmail = handler.NewAdminEmailHandler(svc.PlatformEmail, adminConsoleSvc, cfg.Brand.DisplayName(), log).WithApprovals(adminApprovals)
		}
		handlers.SignupPolicy = svc.Signup
	}
	if handlers.AdminSystem == nil {
		var ping func(ctx context.Context) error
		if deps.RedisClient != nil {
			ping = deps.RedisClient.Ping
		}
		sys := newSystemCollector(cfg, deps.DB.DB, ping, svc.VersionCheck, svc.OutboundProxy, svc.PlatformContentPacks)
		handlers.AdminSystem = handler.NewAdminSystemHandler(sys.Collect)
	}
	if handlers.AdminKeys == nil {
		keys := newKeyInventory(cfg, svc, repos, deps.DB, platformCA)
		handlers.AdminKeys = handler.NewAdminKeysHandler(keys.Build)
	}
	handlers.SensorV3 = newSensorV3Server(cfg, repos, svc, deps.RedisClient, handlers.SensorResultsV2, log)
	if handlers.AdminOperations != nil {
		handlers.AdminOperations.SetSensorTransport(sensorTransportStatus(handlers.SensorV3))
	}
	handlers.Bootstrap.WithSession(bootstrapSession(cfg, svc, handlers))
	return handlers
}

// newSensorV3Server builds the sensor protocol v3 server (RFC-059) unless
// SENSOR_TRANSPORT_V3=off, when protocol v2 is served (v3 runs every call
// through the v2 routes). The HTTPS binding is always served; the gRPC
// binding listens once the sensor CA loads and a public host is known, and
// hello advertises it only while its self-probe passes. Command writes wake
// its control streams.
func newSensorV3Server(cfg *config.Config, repos *Repositories, svc *Services, redisClient *redis.Client,
	v2 *handler.SensorResultsV2Handler, log *logger.Logger,
) *sensortransport.Server {
	tc := cfg.SensorConfig.TransportV3
	if tc.Mode == config.TransportV3Off {
		log.Warn("sensor protocol v3 is off (SENSOR_TRANSPORT_V3=off): every sensor uses protocol v2")
		return nil
	}
	if v2 == nil {
		log.Warn("protocol v2 results are off; sensor protocol v3 is not served")
		return nil
	}
	srv := sensortransport.NewServer(sensortransport.Config{MaxContentBytes: v2.Limits().MaxContentBytes}, nil, log)
	// Command and sensor changes wake the control streams: this replica's
	// directly, the other replicas' through Redis (T12).
	if redisClient != nil {
		bus := redis.NewSensorWakeBus(redisClient, srv.Hub(), log)
		srv.SetWakeBus(bus)
		repos.Command.SetChangeNotifier(bus)
		svc.Sensor.SetStatusNotifier(bus.Wake)
	} else {
		repos.Command.SetChangeNotifier(srv.Hub())
		svc.Sensor.SetStatusNotifier(srv.Hub().Wake)
	}

	// An open control stream is proof of life for the liveness store.
	srv.SetPresence(svc.Sensor)

	adv := setupSensorGRPC(cfg, srv, svc, log)
	srv.SetAdvertiser(adv)
	v2.SetTransportV3Func(func() *protov2.TransportV3 {
		return &protov2.TransportV3{HTTPSPath: sensortransport.PathPrefix,
			GRPCEndpoint: adv.Endpoint(), GRPCALPNEndpoint: adv.ALPNEndpoint()}
	})
	st := adv.Status()
	log.Info("sensor protocol v3 enabled", "https_path", sensortransport.PathPrefix,
		"grpc_state", st.State, "grpc_endpoint", st.Endpoint, "grpc_reason", st.Reason)
	return srv
}

// sensorTransportStatus reports srv's bindings (nil: v3 off).
func sensorTransportStatus(srv *sensortransport.Server) func() handler.SensorTransportStatus {
	return func() handler.SensorTransportStatus {
		if srv == nil {
			return handler.SensorTransportStatus{Mode: config.TransportV3Off,
				GRPC: handler.SensorTransportGRPC{State: sensortransport.GRPCUnavailable, Reason: sensortransport.ReasonTransportOff}}
		}
		st := srv.GRPCStatus()
		out := handler.SensorTransportStatus{Mode: config.TransportV3Auto, HTTPSPath: sensortransport.PathPrefix,
			GRPC: handler.SensorTransportGRPC{State: st.State, Endpoint: st.Endpoint, RequiresALPN: st.RequiresALPN, Reason: st.Reason}}
		if !st.CheckedAt.IsZero() {
			at := st.CheckedAt
			out.GRPC.CheckedAt = &at
		}
		return out
	}
}

// setupSensorGRPC prepares the gRPC binding (sensor CA, certificate issuer,
// mTLS listener, self-probe) and returns what hello says about it. Without
// the CA or a public host only the HTTPS binding is served, and the reason
// is the advertiser's.
func setupSensorGRPC(cfg *config.Config, srv *sensortransport.Server, svc *Services, log *logger.Logger) *sensortransport.Advertiser {
	tc := cfg.SensorConfig.TransportV3
	host := cfg.SensorPublicHost()
	// The sensor CA: certificates for the gRPC binding. Without it the
	// HTTPS binding still serves (IssueCertificate answers Unimplemented).
	ca, err := sensortransport.LoadCA(tc.CACertFile, tc.CAKeyFile, tc.CADir)
	if err != nil {
		log.Error("sensor CA not loaded: protocol v3 serves the HTTPS binding only", "error", err)
		return sensortransport.NewAdvertiser(sensortransport.GRPCStatus{State: sensortransport.GRPCUnavailable, Reason: sensortransport.ReasonNoCA})
	}
	log.Info("sensor CA loaded", "fingerprint", ca.Fingerprint())
	srv.SetCertificateIssuer(sensortransport.NewIssuer(ca, svc.Sensor, svc.Sensor, tc.CertTTL, host, log))
	if host == "" {
		log.Info("sensor protocol v3 gRPC binding not served: no SENSOR_PUBLIC_HOST and no https platform URL (APP_URL or SENSOR_PUBLIC_API_URL) to derive it from")
		return sensortransport.NewAdvertiser(sensortransport.GRPCStatus{State: sensortransport.GRPCUnavailable, Reason: sensortransport.ReasonNoPublicHost})
	}
	mcfg := sensortransport.MTLSConfig{Addr: tc.MTLSListenAddr, Host: host, TrustedProxies: tc.MTLSTrustedProxies}
	if err := srv.EnableMTLS(mcfg, ca, svc.Sensor); err != nil {
		log.Error("sensor protocol v3 gRPC binding not served", "error", err)
		return sensortransport.NewAdvertiser(sensortransport.GRPCStatus{State: sensortransport.GRPCUnavailable, Reason: sensortransport.ReasonListenerFailed})
	}
	adv := sensortransport.NewAdvertiser(sensortransport.GRPCStatus{State: sensortransport.GRPCPending, Endpoint: host, Reason: sensortransport.ReasonProbeNotFinished})
	srv.SetProber(sensortransport.NewProber(adv, host, sensortransport.TLSProbe(ca.Pool()), sensortransport.ProberConfig{
		OnChange: func(st sensortransport.GRPCStatus) {
			if st.State == sensortransport.GRPCAdvertised {
				log.Info("sensor protocol v3 gRPC binding reachable: advertised to sensors", "endpoint", st.Endpoint,
					"requires_alpn", st.RequiresALPN)
				return
			}
			if tc.PublicHost == "" {
				// Derived from the platform URL: a gateway without ALPN
				// routing (the stock image) is an expected setup, not a fault.
				log.Info("sensor protocol v3 gRPC binding not reachable on the platform's port (the gateway does not route the sensor ALPN id): sensors use the HTTPS binding",
					"endpoint", host, "reason", st.Reason)
				return
			}
			log.Warn("sensor protocol v3 gRPC binding not reachable through SENSOR_PUBLIC_HOST: sensors use the HTTPS binding",
				"endpoint", host, "reason", st.Reason)
		},
	}))
	return adv
}

// frontendOrigin extracts scheme://host from the configured frontend callback
// URL so the SAML browser flow can redirect to the SPA root after login. Falls
// back to the raw value (or localhost) if it cannot be parsed.
func frontendOrigin(callbackURL string) string {
	if callbackURL == "" {
		return "http://localhost:3000"
	}
	u, err := url.Parse(callbackURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return callbackURL
	}
	return u.Scheme + "://" + u.Host
}

// InitLocalAuthHandler initializes the local auth handler.
// Should be called only if local auth is supported.
func InitLocalAuthHandler(
	handlers *routes.Handlers,
	svc *Services,
	repos *Repositories,
	cfg *config.Config,
	log *logger.Logger,
) {
	if svc.Auth != nil && svc.Session != nil {
		handlers.LocalAuth = handler.NewLocalAuthHandler(
			svc.Auth,
			svc.Session,
			svc.Email,
			cfg.Auth,
			log,
		)
		log.Info("local auth handler initialized")
		// An owner cancels a scheduled organization deletion from sign-in.
		handlers.LocalAuth.SetOrganizationDeletion(svc.OrgDeletion)
		if svc.Signup != nil {
			handlers.LocalAuth.SetSignupPolicy(svc.Signup)
			if svc.Onboarding != nil {
				handlers.LocalAuth.SetOnboarding(svc.Onboarding)
			}
		}
		// The same CAPTCHA as the request-access form, on registration
		// (asked only while keys are configured).
		if svc.PlatformCaptcha != nil {
			handlers.LocalAuth.SetCaptcha(svc.PlatformCaptcha)
		}
		// Widening a sensor's grant needs a recent sign-in or step-up.
		if svc.SensorGrant != nil {
			svc.SensorGrant.SetWideningApprover(handler.StepUpWideningApprover{
				Checker: handlers.LocalAuth.RecentAuthChecker(), Policies: routes.NewStepUpPolicyProvider(repos.Tenant),
			})
		}
	}
}

// wireStepUpGate gives the services that need step-up re-authentication for
// some of their actions (making someone an administrator or an owner,
// renaming the organization's slug) the same check the sensitive routes use
// (docs/architecture/step-up-reauth.md). Without local auth there is no
// session store: platform sessions then cannot step up (fail closed) and
// external provider tokens are judged by their auth_time.
func wireStepUpGate(handlers *routes.Handlers, svc *Services, policies middleware.StepUpPolicyProvider) {
	var checker middleware.RecentAuthChecker
	if handlers.LocalAuth != nil {
		checker = handlers.LocalAuth.RecentAuthChecker()
	}
	gate := middleware.RecentAuthGate{Checker: checker, Policies: policies}
	if svc.Role != nil {
		svc.Role.SetStepUpGate(gate)
	}
	if svc.Tenant != nil {
		svc.Tenant.SetStepUpGate(gate)
	}
	if svc.Scope != nil {
		svc.Scope.SetStepUpGate(gate)
	}
	if handlers.MCP != nil {
		// Changes of an AI application that need a new sign-in to confirm.
		handlers.MCP.SetSignInCheck(checker, policies)
	}
	if svc.Vulnerability != nil {
		// Approvals whose policy tier needs a recent re-authentication.
		svc.Vulnerability.SetStepUpGate(gate)
	}
	if svc.Suppression != nil {
		svc.Suppression.SetStepUpGate(gate)
	}
	if svc.Workflow != nil {
		// Publishing elevated and high-risk automations (RFC-125 D6).
		svc.Workflow.SetStepUpGate(gate)
		// A high-risk version waits for a second person only when the
		// organization asks for one (research note 549 OD-7).
		svc.Workflow.SetSecondApproverPolicy(svc.Tenant)
	}
	if svc.Group != nil {
		// Edits of the approval policy's security pool group.
		svc.Group.SetStepUpGate(gate)
	}
	if svc.Sensor != nil {
		svc.Sensor.SetStepUpGate(gate)
	}
	if svc.SensorGrant != nil {
		svc.SensorGrant.SetStepUpGate(gate)
	}
	if svc.Ingest != nil {
		// Applying sensor results without a job instead of holding them.
		svc.Ingest.SetStepUpGate(gate)
	}
	if svc.TenantAI != nil {
		// Widening automatic AI triage.
		svc.TenantAI.SetStepUpGate(gate)
	}
	if svc.ScanWindow != nil {
		// A scan window override without an authenticator code: any
		// re-verification factor (research note 549 OD-11).
		svc.ScanWindow.SetStepUpGate(gate)
	}
	// An owner's own approval without an authenticator code: the same.
	wireSelfApprovalReverify(svc, gate)
	if handlers.CIAdmin != nil {
		handlers.CIAdmin.SetStepUpGate(gate)
	}
	if handlers.MCPOAuth != nil {
		// Allowing an AI application to read all organization data.
		handlers.MCPOAuth.SetStepUpGate(gate)
	}
}

// newPlatformCASource loads the platform's private CA (PLATFORM_CA_CERT_FILE)
// once at startup so a misconfigured file is reported at once: a file with a
// private key is refused (logged as an error; the install commands and GET
// /api/v1/sensors/platform-ca then act as if none were set). A file that is
// missing at startup is not an error: the gateway may export it later, and
// the source re-reads the file when it changes.
func newPlatformCASource(cfg *config.Config, log *logger.Logger) *sensor.PlatformCASource {
	src := sensor.NewPlatformCASource(cfg.SensorConfig.CACertFile)
	if !src.Configured() {
		return src
	}
	src.SetNotice(func(warn bool, msg string) {
		if warn {
			log.Warn("platform CA", "detail", logger.SanitizeValue(msg))
			return
		}
		log.Info("platform CA", "detail", logger.SanitizeValue(msg))
	})
	ca, err := src.Get()
	switch {
	case errors.Is(err, sensor.ErrCAFileHasPrivateKey):
		log.Error("PLATFORM_CA_CERT_FILE holds a private key: refused; sensors are not offered the platform CA until it holds certificates only",
			"path", logger.SanitizeValue(src.Path()))
	case errors.Is(err, fs.ErrNotExist):
		log.Info("PLATFORM_CA_CERT_FILE does not exist (yet); the platform CA is offered once it does",
			"path", logger.SanitizeValue(src.Path()))
	case err != nil:
		log.Warn("PLATFORM_CA_CERT_FILE is not usable yet; it is read again when it changes",
			"path", logger.SanitizeValue(src.Path()), "error", logger.SanitizeError(err))
	case ca == nil:
		log.Info("PLATFORM_CA_CERT_FILE names no certificate to offer; sensors verify the platform with their system trust store",
			"path", logger.SanitizeValue(src.Path()))
	default:
		for _, c := range ca.Certs {
			log.Info("platform CA certificate", "common_name", logger.SanitizeValue(c.CommonName),
				"sha256", c.SHA256, "root", c.Root, "not_after", c.NotAfter)
		}
	}
	return src
}

// newSensorHandlerWithTemplates creates a SensorHandler wired with the
// optional config-template service. Templates live in
// $SENSOR_CONFIG_TEMPLATES_DIR (default: configs/sensor-products) and can be
// edited without rebuilding the frontend.
func newSensorHandlerWithTemplates(
	sensorSvc *sensor.SensorService,
	cfg *config.Config,
	v *validator.Validator,
	log *logger.Logger,
) *handler.SensorHandler {
	h := handler.NewSensorHandler(sensorSvc, v, log)

	templatesDir := cfg.SensorConfig.TemplatesDir
	if templatesDir == "" {
		templatesDir = config.DefaultSensorConfigTemplatesDir
	}
	tmplSvc := sensor.NewSensorConfigTemplateService(templatesDir, log)
	h.SetTemplateService(tmplSvc)

	publicAPIURL := cfg.SensorConfig.PublicAPIURL
	if publicAPIURL == "" {
		publicAPIURL = cfg.App.URL
	}
	h.SetPublicAPIURL(publicAPIURL)
	h.SetHealthPolicy(sensorHealthPolicy(cfg))
	h.SetProductSource(sensorInstallProducts(cfg, log))
	h.SetSDKLatestSource(versions.SDKLatest)
	h.SetCollectorImage(collectorInstallImage(cfg, log))

	return h
}

// imageRepositoryRegexp is an image repository safe to put in a shell snippet.
var imageRepositoryRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,254}$`)

// sensorInstallProducts returns the source of the sensor product catalog:
// the catalog built into the API (versions.yaml) with the releases learned
// from the release feed, resolved on every call, each product's install
// snippets pinned to its latest release (never "latest"; with the image
// digest when the feed gave one). SENSOR_IMAGE replaces the scanning sensor's
// image repository (a mirror), pinned by tag only: a mirrored image may have
// another digest. An unusable value falls back to the published image.
func sensorInstallProducts(cfg *config.Config, log *logger.Logger) func() []handler.SensorInstallProduct {
	repo := strings.TrimSpace(cfg.SensorConfig.Image)
	if repo == "" || repo == versions.SensorImage() {
		return handler.CatalogInstallProducts
	}
	if !imageRepositoryRegexp.MatchString(repo) || strings.Contains(repo, "@") {
		log.Warn("ignoring SENSOR_IMAGE that is not an image repository", "value", repo)
		return handler.CatalogInstallProducts
	}
	// A tag in SENSOR_IMAGE is dropped: the tag is the product's release.
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return func() []handler.SensorInstallProduct {
		products := handler.CatalogInstallProducts()
		for i, p := range products {
			if p.ID == versions.DefaultProductID {
				products[i].Image = repo + ":" + p.Latest
			}
		}
		return products
	}
}

// collectorInstallImage is the image a collector's install snippets run:
// SENSOR_COLLECTOR_IMAGE when it is a plain image reference, else the
// default.
func collectorInstallImage(cfg *config.Config, log *logger.Logger) string {
	img := strings.TrimSpace(cfg.SensorConfig.CollectorImage)
	if !imageRepositoryRegexp.MatchString(img) || strings.Contains(img, "@") {
		if img != "" {
			log.Warn("ignoring SENSOR_COLLECTOR_IMAGE that is not an image reference", "value", img)
		}
		return config.DefaultCollectorImage
	}
	return img
}

// sensorHealthPolicy maps the heartbeat settings and the SDK advisories of
// the version manifest onto the fleet-health thresholds. Each sensor is
// judged against its own heartbeat deadline (pkg/domain/sensor/liveness.go)
// and its own product's release line, which the handler resolves per request
// from the catalog (with the releases learned from the release feed), like
// the latest SDK release; the policy adds the online window of the idle
// interval (informational) and the WORKER_HEARTBEAT_TIMEOUT backstop.
func sensorHealthPolicy(cfg *config.Config) sensordom.HealthPolicy {
	sc := cfg.SensorConfig
	offline := cfg.Worker.HeartbeatTimeout
	return sensordom.HealthPolicy{
		OnlineWindow:  sensordom.OnlineWindowFor(sc.HeartbeatInterval, offline),
		OfflineAfter:  offline,
		SDKMinVersion: versions.SDKMin(),
		SDKAdvisories: versions.SDKAdvisories(),
	}.Normalized()
}

// ciRunnerVersionPolicy is the release line CI runners (openctemio/ci) are
// judged against at the token exchange and in pipeline health. It is their
// own line, never the sensor's: the two are versioned apart, and the sensor
// minimum would refuse every CI runner release.
//
// The returned function resolves the line per use: the latest release is the
// built-in ci.latest raised by the verified release feed
// (versions.CIRunnerLatest), so a CI runner release reaches the snippets,
// the "update available" verdicts and the alerts without a restart. An
// operator's CI_RUNNER_LATEST_VERSION keeps winning when set ("none" turns
// the comparison off). The settings are validated (and a bad one logged)
// once, here.
func ciRunnerVersionPolicy(cfg *config.Config, log *logger.Logger) func() cirun.StatusPolicy {
	sc := cfg.SensorConfig
	var fixed cirun.StatusPolicy
	for _, s := range []struct {
		name, value string
		dst         *string
	}{
		{"CI_RUNNER_LATEST_VERSION", sc.CIRunnerLatestVersion, &fixed.LatestVersion},
		{"CI_RUNNER_MIN_VERSION", sc.CIRunnerMinVersion, &fixed.MinVersion},
	} {
		if s.value == "" {
			continue
		}
		v := sensordom.NormalizeVersion(s.value)
		if !sensordom.IsReleaseVersion(v) {
			log.Warn("ignoring CI runner release setting that is not a version (want e.g. v0.3.0, or none)",
				"setting", s.name, "value", s.value)
			continue
		}
		*s.dst = v
	}
	if sc.CIRunnerLatestPinned {
		return func() cirun.StatusPolicy { return fixed }
	}
	return func() cirun.StatusPolicy {
		pol := fixed
		pol.LatestVersion = versions.CIRunnerLatest()
		return pol
	}
}

// newAttachmentHandlerWithAccessCheck creates an AttachmentHandler with campaign
// membership verification for finding-scoped attachments.
func newAttachmentHandlerWithAccessCheck(attachSvc *integration.AttachmentService, pentestSvc *compliance.PentestService, findings handler.FindingFilesAccess, db *sql.DB, enc crypto.Encryptor, auditSvc *auditsvc.AuditService, log *logger.Logger) *handler.AttachmentHandler {
	h := handler.NewAttachmentHandler(attachSvc, log)
	h.SetAccessChecker(pentestSvc)
	h.SetFindingFiles(findings)
	h.SetStorageResolver(authapp.NewSettingsStorageResolver(db, enc, log))
	h.SetAuditService(auditSvc)
	return h
}

// newIOCHandlerWithFindingCheck wires the tenant-scoped finding repo
// into the IOC handler so POST /iocs can verify source_finding_id
// belongs to the caller. Without this check a client in tenant A
// could submit an IOC pointing at a finding in tenant B and trick the
// B6 correlator into reopening tenant B's finding.
func newIOCHandlerWithFindingCheck(deps *HandlerDeps, log *logger.Logger) *handler.IOCHandler {
	h := handler.NewIOCHandler(deps.Repos.IOC, log)
	h.SetFindingChecker(deps.Repos.Finding)
	h.SetMatchLister(deps.Repos.IOC)
	h.SetDataScope(deps.Services.DataScope)
	return h
}

// heartbeatDoorbellConfig maps the SENSOR_HEARTBEAT_* settings onto the
// doorbell. The maximum advised interval is derived, not configured:
// min(offlineMark/2, lease/3) (sensor.MaxIntervalBound), where the offline
// mark is the health controller's sensorStaleTimeout (90 s), or
// WORKER_HEARTBEAT_TIMEOUT when shorter, and the lease is
// SENSOR_COMMAND_LEASE after the same clamp the command repository applies.
// SENSOR_HEARTBEAT_MAX_INTERVAL can only lower it. Raising the lease or the
// offline mark therefore never lets an interval outlast a command lease
// (RFC-074).
func heartbeatDoorbellConfig(cfg *config.Config) sensor.DoorbellConfig {
	sc := cfg.SensorConfig
	c := sensor.DefaultDoorbellConfig()
	c.IdleInterval = sc.HeartbeatInterval
	c.BusyInterval = sc.HeartbeatBusyInterval
	c.MinInterval = sc.HeartbeatMinInterval
	c.MaxInterval = sc.HeartbeatMaxInterval
	c.SlowQuery = sc.HeartbeatSlowQuery
	switch {
	case sc.KeyRenewBefore > 0:
		c.KeyRenewBefore = sc.KeyRenewBefore
	case sc.KeyTTL > 0:
		// Renew at half-life.
		c.KeyRenewBefore = sc.KeyTTL / 2
	}
	return c.Normalized(offlineMark(cfg.Worker.HeartbeatTimeout), command.ClampLeaseDuration(sc.CommandLease))
}

// offlineMark is how long after its last heartbeat a sensor is marked
// offline: the health controller's sensorStaleTimeout, or the configured
// heartbeat timeout when that is shorter.
func offlineMark(heartbeatTimeout time.Duration) time.Duration {
	if heartbeatTimeout > 0 && heartbeatTimeout < sensorStaleTimeout {
		return heartbeatTimeout
	}
	return sensorStaleTimeout
}

// newSensorResultsV2Handler builds the protocol v2 results handler (RFC-026),
// or returns nil — /api/v2/sensor is then not mounted — while
// SENSOR_PROTOCOL_V2_RESULTS is off.
func newSensorResultsV2Handler(cfg *config.Config, repos *Repositories, svc *Services, ciKeys *cirunapp.RunnerKeyPolicy,
	log *logger.Logger) *handler.SensorResultsV2Handler {
	if !cfg.Ingest.V2Results || repos.IngestJob == nil || repos.IngestReport == nil || svc.Sensor == nil {
		return nil
	}
	receiver := ingest.NewV2Receiver(repos.IngestReport, repos.IngestJob, repos.IngestJob, repos.Command,
		protov2.DefaultLimits(), cfg.Ingest.MaxPendingPerTenant, log)
	receiver.SetMaxQueuedBytes(cfg.Ingest.MaxQueuedBytesPerTenant)
	// Queued segments are sealed like CI uploads; without the sealer every
	// segment is refused (never stored in plaintext).
	receiver.SetPayloadSealer(svc.IngestQueue.Sealer())
	log.Info("sensor protocol v2 results enabled", "path", protov2.PathPrefix)
	h := handler.NewSensorResultsV2Handler(receiver, svc.Sensor, log)
	if svc.JobSigner != nil {
		h.SetSignedJobs(svc.JobSigner.Hello)
	}
	if ciKeys != nil {
		h.SetCIRunnerKeyPolicy(ciKeys)
	}
	return h
}

// newCIRunnerKeyPolicy builds the "OIDC required for CI" policy over the
// tenants' setting (nil without the CI repository).
func newCIRunnerKeyPolicy(repos *Repositories, svc *Services, log *logger.Logger) *cirunapp.RunnerKeyPolicy {
	if repos.CIRun == nil {
		return nil
	}
	var audit cirunapp.Auditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	return cirunapp.NewRunnerKeyPolicy(repos.CIRun, audit, log)
}

// newEASMHandler builds the EASM overview and review queue handler; every
// review decision is audited (RFC-036).
func newEASMHandler(repos *Repositories, svc *Services, log *logger.Logger) *handler.EASMHandler {
	h := handler.NewEASMHandler(easmapp.NewService(repos.EASMSummary, svc.DataScope), log)
	h.SetChanges(easmapp.NewChangeService(repos.EASMChange, svc.DataScope))
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	review := easmapp.NewReviewService(repos.Attribution, svc.DataScope)
	review.SetDecisionEffects(easmDecisionEffects(repos, svc, log))
	if seeded := seededNetworks(repos); seeded != nil {
		review.SetSeededNetworks(seeded) // range fixes in seeded networks (RFC-082)
	}
	if svc.ActiveGate != nil {
		review.SetCoverage(svc.ActiveGate) // covered_by on queue items (RFC-054 §6.6)
	}
	// Address rows explain why they stay in review and offer the fix.
	review.SetAddressExplainer(repos.Attribution, func(ctx context.Context, tenantID shared.ID) (string, error) {
		t, err := repos.Tenant.GetByID(ctx, tenantID)
		if err != nil {
			return "", err
		}
		return t.Name(), nil
	})
	review.SetConfirmScope(newConfirmScope(repos, svc))
	review.SetEntryNames(newEntryNames(svc))
	review.SetAssets(repos.Asset) // decisions may name assets (the skipped targets of a scan)
	h.SetReview(review, audit)
	// Suggestion cards (research/117): addresses behind in-scope names and
	// confirmed assets no entry covers; read only.
	if suggestions := newEASMSuggestions(repos, svc); suggestions != nil {
		h.SetSuggestions(suggestions)
		// Bulk decisions on the addresses card (research/425): checked
		// against the caller's own card, applied through the scope, review
		// and network seed services.
		if svc.Scope != nil && svc.EASMNetworkSeeds != nil && repos.EASMDeclinedNetwork != nil {
			decisions := easmapp.NewAddressDecisions(suggestions, svc.Scope, review,
				svc.EASMNetworkSeeds, repos.EASMDeclinedNetwork, newAddressAutoAdd(repos, svc, log))
			// "Retry" makes an address's network lookup due again; a
			// sensor runs it (the platform looks nothing up).
			decisions.SetLookupQueue(repos.Attribution)
			decisions.SetEntryNames(newEntryNames(svc))
			decisions.SetFullAccess(svc.Scope)
			h.SetAddressDecisions(decisions)
		}
	}
	// Review by rule (RFC-054 §6.7): rules are scope entries and exclusions.
	if svc.ScopeJoin != nil && svc.ActiveGate != nil && svc.Scope != nil {
		h.SetRules(easmapp.NewRuleService(review, svc.ScopeJoin, svc.Scope, repos.Asset, svc.ActiveGate, svc.ScopeGuardrails))
	}
	return h
}

// seededNetworks reads the organization's network seeds (RFC-082); nil
// when they are not wired.
// newEASMSuggestions builds the suggestion cards (nil without the active
// gate): the Review tab reads them, and the address auto add works from the
// same address card.
func newEASMSuggestions(repos *Repositories, svc *Services) *easmapp.SuggestionService {
	if svc.ActiveGate == nil {
		return nil
	}
	suggestions := easmapp.NewSuggestionService(repos.Attribution, svc.ActiveGate, svc.DataScope,
		func(ctx context.Context, tenantID shared.ID) (string, error) {
			t, err := repos.Tenant.GetByID(ctx, tenantID)
			if err != nil {
				return "", err
			}
			return t.Name(), nil
		}, seededNetworks(repos))
	// The organization's own prefixes are offered only when the platform
	// guardrails accept them as entries.
	suggestions.SetGuardrails(svc.ScopeGuardrails)
	// Addresses the unclassified-scans mode already checks need no
	// decision: the same mode the active gate reads.
	suggestions.SetUnclassified(svc.ActiveGate.UnclassifiedMode)
	// Networks the organization answered "not ours" are not offered again.
	if repos.EASMDeclinedNetwork != nil {
		suggestions.SetDeclined(repos.EASMDeclinedNetwork)
	}
	// The summary counts the addresses that joined scope automatically.
	if repos.EASMAddressAutoAdd != nil {
		suggestions.SetAutoAdded(repos.EASMAddressAutoAdd)
	}
	// The organization's address setting in force (never hides the card;
	// Strict scan approval turns automatic adds into ask).
	if svc.Tenant != nil && svc.Scope != nil {
		suggestions.SetAddressMode(func(ctx context.Context, tenantID shared.ID) (string, error) {
			ss, err := svc.Tenant.GetScopeSettings(ctx, tenantID.String())
			if err != nil || ss == nil {
				return "", err
			}
			mode, _ := svc.Scope.ApprovalPolicy(ctx, tenantID.String())
			return ss.AddressModeIn(mode.Normalized() == scangov.ModeStrict), nil
		})
	}
	return suggestions
}

// newAddressAutoAdd builds the address auto add (nil when a dependency is
// missing): strong addresses behind in-scope names become scope entries
// through the scope service (research/425).
func newAddressAutoAdd(repos *Repositories, svc *Services, log *logger.Logger) *easmapp.AddressAutoAdd {
	cards := newEASMSuggestions(repos, svc)
	if cards == nil || svc.Scope == nil || svc.Tenant == nil || repos.EASMNetworkSeed == nil || repos.EASMAddressAutoAdd == nil {
		return nil
	}
	var audit easmapp.ScopeJoinAudit
	if svc.Audit != nil {
		audit = svc.Audit
	}
	return easmapp.NewAddressAutoAdd(cards, svc.Scope, svc.Tenant, repos.EASMNetworkSeed,
		repos.EASMAddressAutoAdd, svc.Scope, audit, log)
}

func seededNetworks(repos *Repositories) easmapp.SeededNetworks {
	if repos.EASMNetworkSeed == nil {
		return nil
	}
	return repos.EASMNetworkSeed.Networks
}

// easmDecisionEffects reclassifies the decided assets' findings now and, on a
// rejection, resolves the name's EASM exposures (research/22 P0-9).
func easmDecisionEffects(repos *Repositories, svc *Services, log *logger.Logger) *easmapp.DecisionEffects {
	var reclassify easmapp.AssetReclassifier
	if pub := svc.ControlChangePub; pub != nil {
		reclassify = func(ctx context.Context, tenantID shared.ID, ids []shared.ID) {
			pub.PublishAssetReclassify(ctx, tenantID, ids, controller.ReasonAssetChange, "attribution decided")
		}
	}
	effects := easmapp.NewDecisionEffects(repos.Exposure, reclassify, log)
	// "Not ours" closes the asset's findings as out of scope; undoing it
	// reopens them (research/320).
	if svc.ScopeEffects != nil {
		effects.SetScopeEffects(svc.ScopeEffects.Kick)
	}
	return effects
}

// ctAvailability reports whether the CT monitor can run now and why not:
// "disabled" when the operator turned it off, the monitor's own reason
// (needs_platform_sensor: no platform sensor serves CT lookups) otherwise.
func ctAvailability(cfg *config.Config, svc *Services) func(ctx context.Context) (bool, string) {
	return func(ctx context.Context) (bool, string) {
		if !cfg.Worker.CertMonitorEnabled {
			return false, "disabled"
		}
		if r := svc.CertMonitor.UnavailableReason(ctx); r != "" {
			return false, r
		}
		return true, ""
	}
}

// newEASMSettingsHandler builds the EASM settings and run-now handler
// (research/22 P0-11).
func newEASMSettingsHandler(cfg *config.Config, svc *Services, deps *HandlerDeps, log *logger.Logger) *handler.EASMSettingsHandler {
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	var sweeper handler.EASMSweeper
	if svc.EASMSweep != nil {
		sweeper = svc.EASMSweep
	}
	platform := handler.EASMPlatform{
		CTAvailability:      ctAvailability(cfg, svc),
		DNSAvailable:        svc.EASMDNS != nil,
		EnrichmentAvailable: cfg.Worker.AssetEnrichmentEnabled,
		CTDefaultHrs:        int(cfg.Worker.CertMonitorInterval.Hours()),
		DNSDefaultHrs:       int(cfg.Worker.EASMDNSInterval.Hours()),
	}
	return handler.NewEASMSettingsHandler(svc.Tenant, postgres.NewEASMSweepRepository(deps.DB), sweeper, platform, audit, log).
		SetDigests(postgres.NewEASMChangeRepository(deps.DB))
}

// newEASMDiscoveryHandler builds discovery management over the coverage
// ledger: Run makes pairs due for the coverage loop, Abort all cancels the
// tenant's coverage runs through the run cancel.
func newEASMDiscoveryHandler(cfg *config.Config, repos *Repositories, svc *Services, deps *HandlerDeps, log *logger.Logger) *handler.EASMDiscoveryHandler {
	if repos.AssetCoverage == nil || svc.DataScope == nil {
		return nil
	}
	var sw coverageapp.TenantSwitch
	if svc.ScanPolicy != nil {
		sw = coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant}
	}
	var cancel coverageapp.RunCanceller
	if svc.ScanRun != nil {
		cancel = svc.ScanRun
	}
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	disc := coverageapp.NewDiscovery(repos.AssetCoverage, repos.AssetCoverage, sw, cancel,
		postgres.NewDiscoveryRunLimiter(deps.DB),
		coverageapp.DiscoveryConfig{LoopEnabled: cfg.Worker.AssetCoverageEnabled, Interval: cfg.Worker.AssetCoverageInterval,
			DailyBudget: cfg.Worker.AssetCoverageDailyBudget}, log)
	return handler.NewEASMDiscoveryHandler(disc, svc.DataScope, audit, log)
}

// newAssetAttributionHandler builds the attribution handler with its audit
// trail (RFC-036: every human attribution decision is audited).
func newAssetAttributionHandler(repos *Repositories, svc *Services, log *logger.Logger) *handler.AssetAttributionHandler {
	h := handler.NewAssetAttributionHandler(repos.Attribution, svc.Asset, log)
	if svc.ActiveGate != nil {
		h.SetActiveGate(svc.ActiveGate)
		h.SetScopeReader(svc.ActiveGate)       // scope_status, covered_by (RFC-054 §6.6)
		h.SetCertificateReader(svc.ActiveGate) // certificate standing (RFC-054 §19)
	}
	if svc.Scope != nil {
		// excluded: the match a scan applies (values, resolved addresses).
		h.SetExclusionReader(easmapp.NewAssetExclusions(svc.Scope, repos.Attribution))
	}
	if svc.Audit != nil {
		h.SetAuditService(svc.Audit)
	}
	h.SetDecisionEffects(easmDecisionEffects(repos, svc, log))
	h.SetConfirmScope(newConfirmScope(repos, svc))
	h.SetEntryNames(newEntryNames(svc))
	return h
}

// newEntryNames leaves the entries of a private program out of the answers to
// people who may not see that program.
func newEntryNames(svc *Services) easmapp.EntryNames {
	if svc.BountyProgram == nil {
		return easmapp.EntryNames{}
	}
	return easmapp.NewEntryNames(svc.BountyProgram)
}

// newConfirmScope makes a person's confirmation add the asset's exact scope
// entry through the scope service (research/117); nil while scope or the
// ownership gate is not wired (a confirmation then records ownership only).
func newConfirmScope(repos *Repositories, svc *Services) *easmapp.ConfirmScope {
	if svc.Scope == nil || svc.ActiveGate == nil || svc.Tenant == nil {
		return nil
	}
	c := easmapp.NewConfirmScope(svc.Scope, svc.Tenant, repos.Asset, svc.ActiveGate)
	c.SetEntryNames(newEntryNames(svc))
	return c
}

// newAssetImportHandler builds the asset import handler with its audit trail.
func newAssetImportHandler(svc *Services, log *logger.Logger) *handler.AssetImportHandler {
	h := handler.NewAssetImportHandler(svc.AssetImport, log)
	h.SetAuditService(svc.Audit)
	h.SetTagGovernor(svc.TagGovernor)
	return h
}

// newImportMappingHandler builds the import mapping handler (nil without
// its service).
func newImportMappingHandler(svc *Services, log *logger.Logger) *handler.ImportMappingHandler {
	if svc.ImportMapping == nil {
		return nil
	}
	return handler.NewImportMappingHandler(svc.ImportMapping, svc.Audit, log)
}

// newFindingImportHandler builds the handler of POST /findings/imports: the
// ctis importers, ingest with the uploader's rights, VEX documents applied
// under INGEST_VEX, the upload's receipt and the durable Idempotency-Key
// store.
func newFindingImportHandler(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) *handler.FindingImportHandler {
	imp := newFindingImportService(cfg, repos, svc, log)
	h := handler.NewFindingImportHandler(imp, svc.DataScope, svc.Audit, log)
	h.SetReceiptStores(repos.IngestReceipt, repos.IdempotencyKey)
	if svc.ImportMapping != nil {
		h.SetMappingResolver(svc.ImportMapping)
	}
	if repos.AssetGroup != nil {
		h.SetImportGroups(repos.AssetGroup)
	}
	return h
}

// newStoryHandler builds "how we found this" for findings and assets
// (docs/architecture/exploration.md).
func newStoryHandler(db *postgres.DB, repos *Repositories, svc *Services, log *logger.Logger) *handler.StoryHandler {
	if svc.Vulnerability == nil || svc.Asset == nil {
		return nil
	}
	var scope explorationapp.ScopeMatchers
	if svc.Scope != nil {
		scope = func(ctx context.Context, tenantID string) (explorationapp.ScopeMatcher, error) {
			return svc.Scope.NewExplainer(ctx, tenantID)
		}
	}
	var sightings ingestreceipt.SightingReader
	if repos.IngestReceipt != nil {
		sightings = repos.IngestReceipt
	}
	return handler.NewStoryHandler(explorationapp.NewStoryService(svc.Vulnerability, svc.Asset, sightings,
		postgres.NewStoryRepository(db), scope), log)
}

// newExplorationLeadHandler serves exploration leads to people
// (docs/architecture/exploration.md). Without the data scope enforcer or
// the asset service it is not mounted (fail closed).
func newExplorationLeadHandler(db *postgres.DB, svc *Services, log *logger.Logger) *handler.ExplorationLeadHandler {
	if svc.DataScope == nil || svc.Asset == nil || svc.ScanPolicy == nil {
		return nil
	}
	sw := coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant}
	return handler.NewExplorationLeadHandler(explorationapp.NewLeadService(postgres.NewExplorationRepository(db),
		svc.DataScope, svc.Asset, sw, svc.Audit, log), log)
}

// newIngestReceiptHandler builds the receipt reads, with the per-file
// results of committed uploads.
func newIngestReceiptHandler(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) *handler.IngestReceiptHandler {
	h := handler.NewIngestReceiptHandler(repos.IngestReceipt, svc.DataScope, log)
	h.SetImportResults(newFindingImportService(cfg, repos, svc, log))
	return h
}

// newFindingImportService builds the import service shared by the upload
// handler (accept, preview) and the ingest worker (import of a committed
// upload, RFC-122): the uploader's scope is resolved through the data scope
// enforcer when the upload is imported.
func newFindingImportService(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) *findingimport.Service {
	imp := findingimport.NewService(svc.Ingest, repos.Finding, repos.IngestReceipt, ingest.ParseVEXMode(cfg.Ingest.VEX), log)
	imp.SetVEXRequestGuard(svc.Vulnerability)
	imp.SetClosureSettings(svc.Tenant) // A full-coverage upload closes under the organization's closing mode
	var audit findingimport.Auditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	if svc.IngestQueue != nil && svc.DataScope != nil {
		// An import-only API key imports with its own scope (none, or its
		// asset group); every other upload with the uploader's data scope.
		var groups findingimport.GroupAssetFilter
		if repos.AssetGroup != nil {
			groups = repos.AssetGroup
		}
		imp.SetQueue(svc.IngestQueue, findingimport.WithImportKeys(findingimport.DataScopeResolver(svc.DataScope), groups), audit)
		// The worker re-reads the uploader's membership before importing.
		imp.SetMembers(repos.Tenant)
		// ... and the upload's API key and the findings:approve right.
		if repos.APIKey != nil && svc.Role != nil {
			imp.SetRights(repos.APIKey, svc.Role)
		}
	}
	if svc.ActiveGate != nil {
		// Recon directories: the organization's scope decides which hosts
		// are its own; the rest join the inventory as discovered, or wait
		// for review when the organization keeps that gate.
		imp.SetScopeCover(svc.ActiveGate)
	}
	if svc.Tenant != nil {
		imp.SetScopeSettings(svc.Tenant)
	}
	if svc.ImportMapping != nil {
		imp.SetMappingResolver(svc.ImportMapping)
	}
	return imp
}

// newReportScheduleHandler builds the report schedule handler with its audit
// trail.
func newReportScheduleHandler(repos *Repositories, svc *Services, log *logger.Logger) *handler.ReportScheduleHandler {
	h := handler.NewReportScheduleHandler(svc.ReportSchedule, log)
	h.SetAuditService(svc.Audit)
	h.SetCreatorNames(tenantapp.NewUserDisplayNames(repos.User))
	return h
}

// newSuppressionHandler wires the suppression handler with the tenant audit log
// (approvals, and self-approvals at Critical severity, are recorded there).
func newSuppressionHandler(svc *Services, log *logger.Logger) *handler.SuppressionHandler {
	h := handler.NewSuppressionHandler(svc.Suppression, log)
	h.SetAuditService(svc.Audit)
	return h
}

// newCIHandlers builds the CI run service and its two handlers (RFC-051).
func newCIHandlers(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) (*handler.CIAdminHandler, *handler.CIRunnerHandler) {
	ciSvc := newCIRunService(cfg, repos, svc, log)
	if ciSvc == nil {
		return nil, nil
	}
	var ds handler.DataScopeEnforcer
	if svc.DataScope != nil {
		ds = svc.DataScope
	}
	admin := handler.NewCIAdminHandler(ciSvc, ds, log)
	admin.SetPipelineService(ciSvc)
	admin.SetCoverageService(ciSvc)
	admin.SetSettingsService(ciSvc)
	admin.SetGateBaselineService(ciSvc)
	admin.SetRepositorySettingsService(ciSvc)
	if repos.CodeScan != nil {
		var csAudit codescanapp.Auditor
		if svc.Audit != nil {
			csAudit = svc.Audit
		}
		admin.SetCodeScanService(codescanapp.NewService(repos.CodeScan, csAudit, log))
	}
	admin.SetRefusalService(ciSvc)
	admin.SetRefusalActions(ciSvc)
	admin.SetNewRepositoryService(ciSvc)
	runner := handler.NewCIRunnerHandler(ciSvc, log)
	if svc.ImportMapping != nil {
		runner.SetMappingResolver(svc.ImportMapping)
	}
	if fp := vulnerability.NewSecretFingerprinter([]byte(cfg.FingerprintSecret())); fp != nil {
		runner.SetSecretKeys(fp)
	}
	// Idempotency-Key on uploads: the durable store (fails closed).
	if repos.IdempotencyKey != nil {
		runner.SetIdempotencyStore(repos.IdempotencyKey)
	}
	return admin, runner
}

// newCIRunService builds the CI run service (RFC-051), shared by the HTTP
// handlers and the ingest worker that applies queued uploads. The CI
// providers' discovery and JWKS documents are fetched through the SSRF-safe
// client: a self-managed GitLab issuer is configured by a tenant.
func newCIRunService(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) *cirunapp.Service {
	if repos.CIRun == nil || svc.Ingest == nil {
		return nil
	}
	verifier := oidc.NewClient(httpsec.SafeHTTPClient(10*time.Second, httpsec.ForClass(httpsec.ClassIdentity)), func(raw string) error {
		_, err := httpsec.CheckDestinationOnSave(raw, httpsec.ForClass(httpsec.ClassIdentity))
		return err
	})
	var audit cirunapp.Auditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	// Break-glass reaches every administrator (in-app) and the tenant's
	// channels subscribed to ci.break_glass.
	var admins cirunapp.AdminLister
	if repos.MemberLifecycle != nil {
		admins = repos.MemberLifecycle
	}
	var inApp cirunapp.InAppNotifier
	if svc.Notification != nil {
		inApp = svc.Notification
	}
	var ob cirunapp.Notifier
	if svc.Outbox != nil {
		ob = svc.Outbox
	}
	ciAlerts := cirunapp.NewAdminAlerts(admins, inApp, ob, log)
	if repos.MemberLifecycle != nil && svc.Email != nil {
		ciAlerts.SetEmail(repos.MemberLifecycle, svc.Email)
	}
	// The one notice of a scan's new secrets goes to the repository's owner,
	// or to the administrators when no owner can receive it.
	ciAlerts.SetOwners(repos.CIRun)
	if repos.Notification != nil {
		ciAlerts.SetReaders(repos.Notification)
	}
	ciSvc := cirunapp.NewService(cirunapp.Deps{
		Repo:     repos.CIRun,
		Verifier: verifier,
		Assets:   repos.Asset,
		Branches: repos.Branch,
		Baseline: repos.Finding,
		Ingester: svc.Ingest,
		Units:    repos.CIRun,
		Audit:    audit,
		Alerts:   ciAlerts,
	}, cirunapp.Config{WebBaseURL: cfg.SMTP.BaseURL, VersionSource: ciRunnerVersionPolicy(cfg, log)}, log)
	// No CI run token is issued or accepted for a suspended organization.
	ciSvc.SetOrganizationGate(svc.OrganizationGate)
	// Refusals before verification: a bounded per-issuer record the
	// organization's administrators see (never the tenant audit log).
	ciSvc.SetUnverifiedRefusalStore(repos.CIRun)
	// All-projects trust configurations record new repositories here.
	ciSvc.SetNewRepositoryStore(repos.CIRun)
	// The one-click "allow" of a refusal needs the refusal's project to be
	// approved, or accepted automatically, on an all-projects configuration
	// that holds new projects, and never to be blocked (review R2 of #4126).
	ciSvc.SetAllowRepositoryGate(cirunapp.NewApprovedRepositoryGate(repos.CIRun))
	// The built-in gate policy is warn, except for the frozen set of
	// organizations that had it enforcing before warn became the default.
	ciSvc.SetBuiltinVerdicts(repos.CIRun)
	if svc.Suppression != nil {
		ciSvc.SetSuppressionRules(svc.Suppression)
	}
	// Re-judging after a decision (docs/architecture/ci-gate-rejudge.md):
	// an approved suppression rule is read back tenant-scoped, and a re-run
	// of the gate check or an owner's resume queues a re-judge. The head
	// check is wired where the re-judge runs (the durable jobs worker).
	if repos.Suppression != nil {
		ciSvc.SetSuppressionRuleReader(repos.Suppression)
	}
	if svc.CIRejudge != nil {
		ciSvc.SetRejudgeQueue(svc.CIRejudge)
	}
	// A verdict the App check decides says so (the managed runner then
	// exits 0 after its upload), only on a deployment with a GitHub App.
	if repos.SCMApp != nil && newGitHubApp(cfg, log) != nil {
		ciSvc.SetCheckInstallations(repos.SCMApp)
	}
	if repos.RepoIdentity != nil {
		ciSvc.SetRepositoryIdentity(repos.RepoIdentity)
	}
	// A secret a run finds on a non-fork branch is an organization finding,
	// and the new ones of a scan are told in one notice.
	ciSvc.SetSecretNotices(ciAlerts)
	if repos.RemediationTask != nil {
		ciSvc.SetSecretExposure(cirunapp.NewSecretExposure(repos.CIRun, repos.RemediationTask, log))
		if repos.SCMApp != nil && svc.Encryptor != nil {
			// A request's secret only when its changes are the repository's own.
			ciSvc.SetOriginChecker(newCIDecorationJob(cfg, repos, svc, log))
		}
	}
	// A GitLab merge request run's baseline is its target branch as GitLab
	// reports it through the organization's connection.
	if repos.SCMApp != nil && svc.Encryptor != nil {
		gl := scmappsvc.NewService(repos.SCMApp, nil, cfg.Auth.JWTSecret, nil, log)
		gl.SetGitLab(repos.SCMApp, svc.Encryptor, scmappsvc.DefaultGitLabFactory)
		ciSvc.SetGitLab(gl)
	}
	if repos.RelationshipSuggestion != nil {
		ciSvc.SetImageLinker(ciImageLinker{repos.CIRun, repos.RelationshipSuggestion})
	}
	if svc.Scope != nil {
		// A trust's repositories are repository scope entries linked to it.
		ciSvc.SetScopeLinker(svc.Scope)
	}
	// Uploads are stored and applied by the ingest worker; VEX documents a
	// run uploads are stored on the run repository's findings, never
	// closing any (the run token is not a person with findings:approve).
	// A CI upload with a KEV finding takes the urgent lane.
	ciSvc.SetKEVChecker(repos.KEV)
	if svc.ImportMapping != nil {
		ciSvc.SetMappingResolver(svc.ImportMapping)
	}
	imp := findingimport.NewService(svc.Ingest, repos.Finding, repos.IngestReceipt, ingest.ParseVEXMode(cfg.Ingest.VEX), log)
	imp.SetVEXRequestGuard(svc.Vulnerability)
	ciSvc.SetUploadQueue(svc.IngestQueue, imp)
	return ciSvc
}

// newSensorPairingHandler builds the pairing handler (RFC-052); nil when
// pairing is disabled.
func newSensorPairingHandler(svc *Services, log *logger.Logger) *handler.SensorPairingHandler {
	if svc.SensorPairing == nil || svc.Sensor == nil {
		return nil
	}
	return handler.NewSensorPairingHandler(svc.SensorPairing, svc.Sensor, log)
}

// emailDeliveryAvailable is whether this server sends account and invitation
// e-mail: local auth is on (the condition the local auth handler is built
// under) and the e-mail service has a configured sender. GET /auth/providers
// answers the same through the local auth handler built from these services.
func emailDeliveryAvailable(svc *Services) bool {
	return svc != nil && svc.Auth != nil && svc.Session != nil && svc.Email != nil && svc.Email.IsConfigured()
}

// bootstrapSession wires the session parts of GET /me/bootstrap to the same
// code that serves /users/me, /users/me/tenants, /notifications/unread-count,
// /easm/candidates, the pending count of /approvals, /me/pins and the organization
// policy of /auth/providers.
func bootstrapSession(cfg *config.Config, svc *Services, h routes.Handlers) handler.BootstrapSession {
	boot := handler.BootstrapSession{}
	if h.User != nil {
		boot.Me = h.User.MeResponse
		boot.MyTenants = h.User.MyTenantsResponse
		boot.OwnershipInvitations = h.User.MyOwnerInvitationsResponse
	}
	if svc.Notification != nil {
		boot.UnreadCount = svc.Notification.GetUnreadCount
	}
	if h.EASM != nil && h.EASM.HasReview() {
		boot.EASMReviewCount = h.EASM.ReviewCount
	}
	if h.Announcement != nil {
		boot.Announcements = h.Announcement.ActiveResponses
	}
	if svc.Entitlement != nil {
		boot.LimitsApply = svc.Entitlement.Applies
	}
	if svc.WorkMail != nil {
		boot.WorkEmailNotice = svc.WorkMail.NoticeDue
	}
	if h.NavPin != nil {
		boot.Pins = h.NavPin.Response
	}
	if h.SupportAccess != nil {
		boot.SupportAccess = h.SupportAccess.ActiveResponse
	}
	if svc.AITriage != nil {
		triage := h.AITriage
		boot.AIConfig = func(ctx context.Context, tenantID shared.ID) (any, error) {
			return triage.ConfigOf(ctx, tenantID)
		}
	}
	if h.Assistant.Answering() {
		boot.Assistant = h.Assistant.StatusOf
	}
	if h.SLA != nil && svc.SLA != nil {
		boot.SLA = h.SLA.BootstrapPart
	}
	if svc.Vulnerability != nil {
		vulns := svc.Vulnerability
		boot.PendingApprovalCount = func(ctx context.Context, tenantID shared.ID) (int, error) {
			// Only asked for a person with findings:approve.
			return vulns.CountApprovalsToDecide(ctx, tenantID.String(), middleware.GetUserID(ctx), true)
		}
		boot.ReadyToCloseCount = func(ctx context.Context, tenantID shared.ID) (int, error) {
			return vulns.CountClosureProposals(ctx, tenantID.String())
		}
	}
	mode := string(signupdom.Default().Mode)
	if cfg.Auth.SignupOpen() {
		mode = string(signupdom.ModeSelfService)
	}
	signup := svc.Signup
	boot.TenantCreationMode = func(ctx context.Context) string {
		if signup != nil {
			return string(signup.Current(ctx).Mode)
		}
		return mode
	}
	// The same answer as GET /auth/providers (routes/auth.go): a server
	// without local auth reports no email delivery. Read from the services,
	// not from h.LocalAuth: this runs before the local auth handler is built
	// (h is a copy), so the captured handler was always nil and the app said
	// "this server cannot send email" on a server that sends it.
	boot.EmailDelivery = func() bool { return emailDeliveryAvailable(svc) }
	return boot
}

// newPageMonitorHandler serves web page monitoring; watch changes are audited.
func newPageMonitorHandler(svc *Services, log *logger.Logger) *handler.PageMonitorHandler {
	if svc.PageMonitor == nil {
		return nil
	}
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	return handler.NewPageMonitorHandler(svc.PageMonitor, audit, log)
}

// newEASMLookalikeHandler serves lookalike monitoring; changes are audited.
func newEASMLookalikeHandler(svc *Services, log *logger.Logger) *handler.EASMLookalikeHandler {
	if svc.EASMLookalikes == nil {
		return nil
	}
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	return handler.NewEASMLookalikeHandler(svc.EASMLookalikes, audit, log)
}

// newEASMNetworkSeedHandler serves network seeds when the service is wired;
// every change is audited.
func newEASMNetworkSeedHandler(svc *Services, log *logger.Logger) *handler.EASMNetworkSeedHandler {
	if svc.EASMNetworkSeeds == nil {
		return nil
	}
	var audit handler.AttributionAuditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	return handler.NewEASMNetworkSeedHandler(svc.EASMNetworkSeeds, audit, log)
}

// newAssetWebEvidenceHandler serves web evidence when the service is wired.
func newAssetWebEvidenceHandler(svc *Services, log *logger.Logger) *handler.AssetWebEvidenceHandler {
	if svc.WebEvidence == nil || svc.Asset == nil {
		return nil
	}
	return handler.NewAssetWebEvidenceHandler(svc.Asset, svc.WebEvidence, log)
}

// withSCMAppDeliveryGuard ignores replays of a verified GitHub App webhook
// delivery for 24 hours (all replicas).
func withSCMAppDeliveryGuard(h *handler.SCMAppHandler, rc *redis.Client) *handler.SCMAppHandler {
	if h != nil && rc != nil {
		h.SetDeliveryGuard(redis.NewWebhookDeliveryStore(rc))
	}
	return h
}

// newSCMAppHandler builds the code-host app installation routes (RFC-077).
// Without a GitHub App configured the routes still list installations and
// answer that the deployment has no app.
func newSCMAppHandler(cfg *config.Config, repos *Repositories, svc *Services, rc *redis.Client, log *logger.Logger) *handler.SCMAppHandler {
	if repos.SCMApp == nil {
		return nil
	}
	var gh scmappsvc.GitHubApp
	if app := newGitHubApp(cfg, log); app != nil {
		gh = app
	}
	var audit scmappsvc.Auditor
	if svc.Audit != nil {
		audit = svc.Audit
	}
	s := scmappsvc.NewService(repos.SCMApp, gh, cfg.Auth.JWTSecret, audit, log)
	// An install state is usable once (all replicas).
	if rc != nil {
		s.SetOnceStore(redis.NewWebhookDeliveryStore(rc))
	}
	if repos.RepoIdentity != nil {
		s.SetRepositoryLifecycle(repos.RepoIdentity)
	}
	if svc.Encryptor != nil {
		s.SetGitLab(repos.SCMApp, svc.Encryptor, scmappsvc.DefaultGitLabFactory)
	}
	// A re-run of the OpenCTEM gate check re-judges the pull request.
	if ciSvc := newCIRunService(cfg, repos, svc, log); ciSvc != nil {
		s.SetCheckRerequester(ciSvc)
	}
	return handler.NewSCMAppHandler(s, log)
}

// newGitHubApp builds the deployment's GitHub App client, or nil when it is
// not configured (a partial configuration is logged and left off).
func newGitHubApp(cfg *config.Config, log *logger.Logger) *githubapp.App {
	c := cfg.GitHubApp
	key := []byte(c.PrivateKey)
	if c.PrivateKeyFile != "" {
		b, err := os.ReadFile(c.PrivateKeyFile)
		if err != nil {
			log.Error("github app private key not readable; the GitHub App is off", "error", err)
			return nil
		}
		key = b
	}
	gc := githubapp.Config{AppID: c.AppID, Slug: c.Slug, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
		PrivateKeyPEM: key, WebhookSecret: c.WebhookSecret, APIURL: c.APIURL, WebURL: c.WebURL}
	if !gc.Configured() {
		if c.AppID != 0 || c.Slug != "" || len(key) > 0 {
			log.Warn("the GitHub App is partly configured and stays off: set GITHUB_APP_ID, GITHUB_APP_SLUG, GITHUB_APP_CLIENT_ID, GITHUB_APP_CLIENT_SECRET, GITHUB_APP_PRIVATE_KEY_FILE and GITHUB_APP_WEBHOOK_SECRET")
		}
		return nil
	}
	app, err := githubapp.New(gc, nil)
	if err != nil {
		log.Error("github app not started", "error", logger.SanitizeError(err))
		return nil
	}
	return app
}

// ciImageLinker finds digest-carrying assets (CI runs) and stores relationship
// suggestions (RFC-077, code to cloud).
type ciImageLinker struct {
	runs        *postgres.CIRunRepository
	suggestions *postgres.RelationshipSuggestionRepository
}

func (l ciImageLinker) AssetsWithImageDigest(ctx context.Context, tenantID shared.ID, digest string, exclude shared.ID, limit int) ([]cirunapp.DigestAsset, error) {
	return l.runs.AssetsWithImageDigest(ctx, tenantID, digest, exclude, limit)
}

func (l ciImageLinker) CreateBatch(ctx context.Context, s []*relationshipdom.Suggestion) (int, error) {
	return l.suggestions.CreateBatch(ctx, s)
}

// findingAccessGuard is the by-id route guard's asserter: assets through the
// data scope, findings through the finding service, which authorizes a
// pentest finding by campaign membership (it usually has no inventory
// asset) and any other finding by the data scope. The campaign question the
// guard asks first is the enforcer's own (embedded).
type findingAccessGuard struct {
	middleware.DataScopeAsserter
	findings *finding.VulnerabilityService
}

var (
	_ middleware.DataScopeAsserter    = findingAccessGuard{}
	_ middleware.TaskWorkAsserter     = findingAccessGuard{}
	_ middleware.RequestMemoInstaller = findingAccessGuard{}
)

func (g findingAccessGuard) AssertFinding(ctx context.Context, tenantID, findingID shared.ID) error {
	return g.findings.AssertFindingAccess(ctx, tenantID, findingID)
}

// AssertFindingForFixWork is the by-id guard's finding check for a route of
// the fix workflow: it also admits the owner of a live task holding the
// finding (middleware.TaskWorkAsserter).
func (g findingAccessGuard) AssertFindingForFixWork(ctx context.Context, tenantID, findingID shared.ID) (bool, error) {
	return g.findings.AssertFindingForFixWork(ctx, tenantID, findingID)
}

// WithRequestMemo installs the data-scope request memo, so the guard's
// check and the same checks the services repeat cost their queries once per
// request (middleware.RequestMemoInstaller).
func (g findingAccessGuard) WithRequestMemo(ctx context.Context) context.Context {
	return datascope.WithRequestMemo(ctx)
}

// byIDGuardAsserter is the asserter of the by-id data-scope guard (nil
// without a data-scope enforcer: no guard).
func byIDGuardAsserter(svc *Services) middleware.DataScopeAsserter {
	if svc.DataScope == nil {
		return nil
	}
	if svc.Vulnerability == nil {
		return svc.DataScope
	}
	return findingAccessGuard{DataScopeAsserter: svc.DataScope, findings: svc.Vulnerability}
}

// newUserHandler builds the user handler with self-service account deletion.
func newUserHandler(svc *Services, repos *Repositories, console *adminconsole.Service, v *validator.Validator, log *logger.Logger) *handler.UserHandler {
	h := handler.NewUserHandler(svc.User, svc.Tenant, v, log)
	h.SetAdminPromotionExpiry(console.PendingPromotionExpiry)
	if svc.AccountDeletion != nil {
		h.SetAccountDeletion(svc.AccountDeletion)
	}
	if svc.Auth != nil {
		h.SetMembershipAdmission(svc.Auth)
	}
	return h
}

// platformSettings is the console settings store as an interface, nil when
// it is not configured (a typed nil pointer would not compare equal to nil).
func platformSettings(repos *Repositories) platformsetting.Repository {
	if repos.PlatformSetting == nil {
		return nil
	}
	return repos.PlatformSetting
}

// emergingThreatHandler builds the emerging-threat alert API (nil without
// the service or the data scope enforcer: the routes stay unmounted rather
// than unscoped).
func emergingThreatHandler(svc *Services, log *logger.Logger) *handler.EmergingThreatHandler {
	if svc.ThreatAlerts == nil || svc.DataScope == nil {
		return nil
	}
	h := handler.NewEmergingThreatHandler(svc.ThreatAlerts, svc.DataScope, log)
	if svc.ThreatResponse != nil {
		h.SetResponse(svc.ThreatResponse)
	}
	return h
}

// aiAnalysisHandler is nil when the AI agent service is not built.
func aiAnalysisHandler(svc *aianalysis.Service, exec *aianalysis.BuiltinExecutor, knowledge *aiknowledge.Service, log *logger.Logger) *handler.AIAnalysisHandler {
	if svc == nil {
		return nil
	}
	h := handler.NewAIAnalysisHandler(svc, log)
	h.SetExecutor(exec)
	h.SetKnowledge(knowledge)
	return h
}

// platformRoleRoster announces platform role changes through the console's
// roster notice (e-mail to the other administrators and an alert line).
type platformRoleRoster struct{ svc *adminconsole.Service }

func (p platformRoleRoster) NotifyRosterChange(ctx context.Context, actor *admin.AdminUser, kind, summary, ip, userAgent string) {
	p.svc.NotifyRosterChange(ctx, actor, kind, summary, adminconsole.ClientInfo{IP: ip, UserAgent: userAgent})
}

// newThreatIntelHandler builds the threat-intelligence handler and the
// background runner behind its admin sync endpoint.
func newThreatIntelHandler(deps *HandlerDeps, v *validator.Validator, log *logger.Logger) *handler.ThreatIntelHandler {
	h := handler.NewThreatIntelHandler(deps.Services.ThreatIntel, v, log).SetDataScope(deps.Services.DataScope)
	if deps.Services.FeedWatch != nil {
		h.SetFreshness(deps.Services.FeedWatch)
	}
	if runner, configured := newFeedRunner(deps, log); runner != nil {
		h.SetFeedRunner(runner, configured)
	}
	return h
}

// newInboxHandler wires the Inbox summary: the finding, approval and closure
// counts from the vulnerability service, the task count when remediation
// tasks run, and the module gate for the remediation module.
func newInboxHandler(svc *Services, log *logger.Logger) *handler.InboxHandler {
	if svc.Vulnerability == nil {
		return nil
	}
	return handler.NewInboxHandler(newInboxService(svc), log)
}

// newInboxService counts the Inbox queues, for the console and my_work alike.
func newInboxService(svc *Services) *inboxapp.Service {
	var tasks inboxapp.TaskCounter
	if svc.RemediationTask != nil {
		tasks = svc.RemediationTask
	}
	var modules inboxapp.ModuleReader
	if svc.ModuleGate != nil {
		modules = svc.ModuleGate
	}
	inbox := inboxapp.NewService(svc.Vulnerability, tasks, modules)
	if svc.PentestChecklists != nil {
		inbox.WithChecklists(svc.PentestChecklists)
	}
	return inbox
}

// newMCPWorkReaders are the services behind the parts of a finding and
// my_work. A service this server does not run stays nil.
func newMCPWorkReaders(svc *Services) handler.MCPWorkReaders {
	r := handler.MCPWorkReaders{Approvals: svc.Vulnerability, Inbox: newInboxService(svc)}
	if svc.Retest != nil {
		r.Retests = svc.Retest
	}
	if svc.JiraSync != nil {
		r.Tickets = svc.JiraSync
	}
	if svc.RemediationTask != nil {
		r.Tasks = svc.RemediationTask
	}
	return r
}

func newWorkEmailSettingsHandler(svc *Services, log *logger.Logger) *handler.WorkEmailSettingsHandler {
	if svc.WorkMail == nil {
		return nil
	}
	h := handler.NewWorkEmailSettingsHandler(svc.WorkMail, log)
	h.SetAuditService(svc.Audit)
	return h
}

// newRemediationCampaignHandler wires the owner-name lookup the Campaigns list
// uses (current members of the caller's organization only).
func newRemediationCampaignHandler(svc *exposure.RemediationCampaignService, db *postgres.DB, log *logger.Logger) *handler.RemediationCampaignHandler {
	h := handler.NewRemediationCampaignHandler(svc, log)
	h.SetMemberNamer(postgres.NewScopeActorRepository(db))
	return h
}

// newCampaignJobService wires the campaign jobs to both kinds of campaign.
func newCampaignJobService(repos *Repositories, svc *Services) *campaignjobapp.Service {
	// A missing service stays a nil interface, not a nil pointer inside one.
	var tests campaignjobapp.TestCampaigns
	if svc.Pentest != nil {
		tests = svc.Pentest
	}
	var fix campaignjobapp.FixCampaigns
	if svc.RemediationCampaign != nil {
		fix = svc.RemediationCampaign
	}
	return campaignjobapp.NewService(repos.CampaignJob, tests, fix, svc.DataScope)
}

// confirmedRepositories says which repositories are the organization's own.
func confirmedRepositories(cfg *config.Config, db *postgres.DB, repos *Repositories, svc *Services) *confirmedrepo.Service {
	app := "github.com"
	if u, err := url.Parse(cfg.GitHubApp.WebURL); err == nil && u.Host != "" {
		app = u.Host
	}
	return confirmedrepo.New(confirmedrepo.Sources{
		Connections: repos.IntegrationSCMExt, Apps: repos.SCMApp, Pipelines: repos.CIRun,
		Scope: svc.Scope, Roots: postgres.NewVerifiedDomainNameRepository(db), Visible: svc.DataScope, AppHost: app,
	})
}

// newControlLoweringHandler serves the notice period of compensating
// controls, or nothing without the service.
func newControlLoweringHandler(svc *Services, log *logger.Logger) *handler.ControlLoweringHandler {
	if svc.ControlLowering == nil {
		return nil
	}
	h := handler.NewControlLoweringHandler(svc.ControlLowering, log)
	h.SetAuditService(svc.Audit)
	return h
}
