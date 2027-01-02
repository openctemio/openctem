// Package integration implements the application service for the integration bounded context — orchestrates pkg/domain/integration entities and cross-cutting concerns (audit, notifications, RBAC).
package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/app/scancoverage"
	"github.com/openctemio/openctem/server/internal/infra/notifier"
	"github.com/openctemio/openctem/server/internal/infra/scm"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/crypto"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	branchdom "github.com/openctemio/openctem/server/pkg/domain/branch"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	emailpkg "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// validateNotificationWebhookURL rejects an SSRF-unsafe webhook URL for
// providers whose credential IS a URL (Slack/Teams/custom webhook). Defense in
// depth: the notifier clients also dial via httpsec.SafeHTTPClient, but
// validating at create/update gives early feedback and blocks storing an
// internal-targeting URL. No-op for empty credentials or non-URL providers
// (Telegram bot token, Email SMTP config).
func validateNotificationWebhookURL(ctx context.Context, provider integrationdom.Provider, credentials string) error {
	if credentials == "" {
		return nil
	}
	switch provider {
	case integrationdom.ProviderSlack, integrationdom.ProviderTeams, integrationdom.ProviderWebhook:
		if _, err := httpsec.CheckDestination(ctx, credentials, httpsec.ForClass(httpsec.ClassNotifications)); err != nil {
			// One answer for a name that does not resolve and one that leads
			// to an internal address: the difference would tell which names
			// exist in the platform's network.
			if errors.Is(err, httpsec.ErrUnresolvable) || errors.Is(err, httpsec.ErrBlockedDestination) {
				return fmt.Errorf("%w: webhook URL rejected: %s", shared.ErrValidation, httpsec.RefusedHostMessage)
			}
			return fmt.Errorf("%w: webhook URL rejected: %v", shared.ErrValidation, err)
		}
	}
	return nil
}

// testNotificationRateLimit defines the minimum interval between test notifications per integration.
const testNotificationRateLimit = 30 * time.Second

// TransactionDB is the subset of *sql.DB the service needs to open a
// transaction, so an integration and its category extension (SCM /
// notification) can be inserted atomically.
type TransactionDB interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// IntegrationService provides integration operations.
type IntegrationService struct {
	repo                  integrationdom.Repository
	scmExtRepo            integrationdom.SCMExtensionRepository
	notificationExtRepo   integrationdom.NotificationExtensionRepository
	notificationEventRepo outbox.EventRepository
	scmFactory            *scm.ClientFactory
	notificationFactory   notificationClientFactory
	productName           string // instance brand, in notification footers
	encryptor             crypto.Encryptor
	logger                *logger.Logger

	// db enables atomic multi-row create (integration + extension). When nil
	// (e.g. unit tests with in-memory mock repos, where a real *sql.Tx cannot
	// be produced), the create paths fall back to non-transactional inserts.
	db TransactionDB

	// Optional stores for SCM repository import / branch sync (wired via
	// SetRepoImportRepos). nil when import is not configured.
	assetRepo   assetdom.Repository
	repoExtRepo assetdom.RepositoryExtensionRepository
	// repoIdentity finds repositories by their code host id (optional).
	repoIdentity RepositoryIdentity
	renameAudit  RenameAuditor
	branchRepo   branchdom.Repository

	// ticketingTester verifies a ticketing integration's credentials against
	// the provider (Jira today). Without it a ticketing integration can never
	// leave "pending", and the per-tenant client resolver only uses connected
	// integrations — so it would be stored but never used.
	ticketingTester TicketingConnectionTester

	// connRetries tests a ticketing connection again when it did not answer.
	connRetries ConnectionRetryStore
	// issueTypeChecker verifies the issue types chosen for a ticketing
	// integration against the tracker before they are saved.
	issueTypeChecker TicketingIssueTypeChecker

	// jiraSwitch turns "Ticket moves, finding follows" on with a new
	// webhook secret (jira_webhook.go).
	jiraSwitch JiraWebhookSwitch

	// tenableConnector validates Tenable.sc sensor connector configs
	// (RFC-047). nil: Tenable integrations cannot be created.
	tenableConnector  TenableConnectorValidator
	assetAccess       AssetAccess
	connectorManagers ConnectorManagers
	connectors        ConnectorStore

	// Owner notices when an e-mail channel is stopped by the managed service
	// rules (SetRelayPolicyNotices).
	relayOwners RelayOwners
	relayInApp  RelayInAppNotifier
	relayMailer RelayMailer

	// destNotifier tells the other administrators of a changed destination.
	destNotifier DestinationNotifier

	// Rate limiting for test notifications
	testRateLimitMu  sync.RWMutex
	testRateLimitMap map[string]time.Time // integration ID -> last test time
}

// NewIntegrationService creates a new IntegrationService.
// The encryptor is used to encrypt/decrypt integration credentials.
// If encryptor is nil, a no-op encryptor is used (credentials stored in plaintext).
// SetBrand names the instance brand in notifications this service sends
// (docs/architecture/brand.md).
func (s *IntegrationService) SetBrand(b brand.Brand) {
	s.productName = b.DisplayName()
	if f, ok := s.notificationFactory.(interface{ SetBrand(brand.Brand) }); ok {
		f.SetBrand(b)
	}
}

// notificationClientFactory builds the client of a notification channel
// (*notifier.ClientFactory in production).
type notificationClientFactory interface {
	CreateClient(config notifier.Config) (notifier.Client, error)
}

// notificationTestTimeout bounds one connection test of a notification
// channel, below the per-request timeout (SERVER_REQUEST_TIMEOUT, 30 s by
// default): a relay or webhook that never answers is recorded as
// unreachable on the integration and the request still gets its answer,
// instead of a 504 with the integration saved and its state unknown.
var notificationTestTimeout = 15 * time.Second

func (s *IntegrationService) product() string {
	if s.productName == "" {
		return brand.DefaultName
	}
	return s.productName
}

func NewIntegrationService(
	repo integrationdom.Repository,
	scmExtRepo integrationdom.SCMExtensionRepository,
	encryptor crypto.Encryptor,
	log *logger.Logger,
) *IntegrationService {
	encryptor = crypto.OrRefuse(encryptor)
	return &IntegrationService{
		repo:                repo,
		scmExtRepo:          scmExtRepo,
		scmFactory:          scm.NewClientFactory(),
		notificationFactory: notifier.NewClientFactory(),
		encryptor:           encryptor,
		logger:              log.With("service", "integration"),
		testRateLimitMap:    make(map[string]time.Time),
	}
}

// SetNotificationExtensionRepository sets the notification extension repository.
func (s *IntegrationService) SetNotificationExtensionRepository(repo integrationdom.NotificationExtensionRepository) {
	s.notificationExtRepo = repo
}

// TicketingConnectionTester checks a ticketing integration's stored
// credentials against its provider. It is implemented in the infra layer (the
// Jira client resolver) so this package does not depend on a provider client.
// The integration passed in is always one the caller loaded tenant-scoped, and
// the tester builds its client from that integration's own credentials only.
type TicketingConnectionTester interface {
	TestTicketingConnection(ctx context.Context, intg *integrationdom.Integration) (jira.ConnectionTestResult, error)
}

// TicketingIssueTypeChecker checks the issue types chosen in a ticketing
// integration's config (config.ticketing.issue_types) against the tracker,
// with the integration's own credentials: each type exists in the default
// project, is not a sub-task type, and has every required field filled.
// intg is the state about to be saved, loaded tenant-scoped by the caller.
type TicketingIssueTypeChecker interface {
	CheckTicketingIssueTypes(ctx context.Context, intg *integrationdom.Integration) error
}

// SetTicketingIssueTypeChecker wires the issue type check.
func (s *IntegrationService) SetTicketingIssueTypeChecker(c TicketingIssueTypeChecker) {
	s.issueTypeChecker = c
}

// checkIssueTypes runs the issue type check when a ticketing integration's
// default project or issue types change; a passing check clears the recorded
// create refusals (metadata.ticketing_health), which the new choice answers.
func (s *IntegrationService) checkIssueTypes(ctx context.Context, intg *integrationdom.Integration, before map[string]any) error {
	if intg.Category() != integrationdom.CategoryTicketing || s.issueTypeChecker == nil {
		return nil
	}
	if !jira.IssueTypesChanged(before, intg.Config()) {
		return nil
	}
	if err := s.issueTypeChecker.CheckTicketingIssueTypes(ctx, intg); err != nil {
		return err
	}
	if md := intg.Metadata(); md != nil {
		if _, ok := md["ticketing_health"]; ok {
			next := make(map[string]any, len(md))
			for k, v := range md {
				if k != "ticketing_health" {
					next[k] = v
				}
			}
			intg.SetMetadata(next)
		}
	}
	return nil
}

// SetTicketingConnectionTester wires the ticketing connection tester.
func (s *IntegrationService) SetTicketingConnectionTester(t TicketingConnectionTester) {
	s.ticketingTester = t
}

// toSCMProvider maps an integration provider to the SCM client factory's
// provider name. The two vocabularies differ for Azure DevOps ("azure_devops"
// on the integration, "azure" in the factory); a plain conversion made every
// Azure DevOps integration fail with "unsupported SCM provider".
func toSCMProvider(p integrationdom.Provider) scm.Provider {
	if p == integrationdom.ProviderAzureDevOps {
		return scm.ProviderAzure
	}
	return scm.Provider(p)
}

// unsupportedProviderError explains why an integration of provider p is refused.
func unsupportedProviderError(p integrationdom.Provider) error {
	return fmt.Errorf("%w: %s has no client in this version, so an integration for it would never run. Supported providers are listed in the integration settings", integrationdom.ErrProviderNotSupported, p)
}

// SetTransactionDB wires the database handle used to insert an integration and
// its category extension atomically. Without it the create paths degrade to
// non-transactional inserts (used by mock-based unit tests).
func (s *IntegrationService) SetTransactionDB(db TransactionDB) {
	s.db = db
}

// SetOutboxEventRepository sets the notification event repository.
func (s *IntegrationService) SetOutboxEventRepository(repo outbox.EventRepository) {
	s.notificationEventRepo = repo
}

// checkTestRateLimit checks if enough time has passed since the last test notification.
// Returns an error if the rate limit is exceeded.
func (s *IntegrationService) checkTestRateLimit(integrationID string) error {
	s.testRateLimitMu.RLock()
	lastTest, exists := s.testRateLimitMap[integrationID]
	s.testRateLimitMu.RUnlock()

	if exists && time.Since(lastTest) < testNotificationRateLimit {
		remaining := testNotificationRateLimit - time.Since(lastTest)
		return fmt.Errorf("%w: rate limit exceeded, please wait %d seconds before testing again",
			shared.ErrValidation, int(remaining.Seconds()))
	}

	// Update the last test time
	s.testRateLimitMu.Lock()
	s.testRateLimitMap[integrationID] = time.Now()
	s.testRateLimitMu.Unlock()

	return nil
}

// CreateIntegrationInput represents the input for creating an integration.
type CreateIntegrationInput struct {
	TenantID    string
	Name        string
	Description string
	Category    string
	Provider    string
	AuthType    string
	BaseURL     string
	Credentials string // Access token, API key, etc.

	// Config holds non-sensitive provider-specific settings (JSONB), e.g. a
	// Tenable integration's execution_mode / engine.
	Config map[string]any

	// SCM-specific fields
	SCMOrganization string

	// ActorID is the person creating the integration (left out of the
	// destination notice).
	ActorID string
}

// tenableConnectorSyncMinutes is a new Tenable.sc connector's sync interval
// (tenablesc.DefaultSyncIntervalMinutes; not imported, to keep this package
// free of the connector).
const tenableConnectorSyncMinutes = 360

// TenableConnectorValidator validates a Tenable.sc sensor connector config for
// a tenant (tenablesc.Service).
type TenableConnectorValidator interface {
	ValidateConnector(ctx context.Context, tenantID shared.ID, cfg map[string]any) error
	// ValidatePlatformPlacement checks an integration placed on this
	// platform: its address, its new API keys (nil: unchanged) and that the
	// organization may use "This platform" (single organization, the
	// installation's own connector enrolled).
	ValidatePlatformPlacement(ctx context.Context, tenantID shared.ID, baseURL string, credentials *string) error
}

// SetTenableConnector wires the Tenable.sc connector validator; without it
// Tenable integrations are refused.
func (s *IntegrationService) SetTenableConnector(v TenableConnectorValidator) { s.tenableConnector = v }

// CreateIntegration creates a new integration.
func (s *IntegrationService) CreateIntegration(ctx context.Context, input CreateIntegrationInput) (*integrationdom.IntegrationWithSCM, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	// Validate category
	category := integrationdom.Category(input.Category)
	if !category.IsValid() {
		return nil, integrationdom.ErrInvalidCategory
	}

	// Validate provider
	provider := integrationdom.Provider(input.Provider)
	if !provider.IsValid() {
		return nil, integrationdom.ErrInvalidProvider
	}

	// Validate provider matches category
	if provider.Category() != category {
		return nil, integrationdom.ErrProviderCategoryMismatch
	}

	// Refuse providers that are declared but have no client: the row would be
	// accepted, shown as an integration, and then never do anything. Tenable
	// is served only as the Tenable.sc sensor connector (RFC-047), and only
	// when the connector is wired.
	if provider == integrationdom.ProviderTenable {
		if s.tenableConnector == nil {
			return nil, unsupportedProviderError(provider)
		}
	} else if !provider.HasClient() {
		return nil, unsupportedProviderError(provider)
	}

	// Validate auth type
	authType := integrationdom.AuthType(input.AuthType)
	if !authType.IsValid() {
		return nil, integrationdom.ErrInvalidAuthType
	}

	// Tenable integrations: validate execution mode/engine and enforce the
	// security rule that sensor-mode integrations never store credentials in the
	// control plane (RFC-007 §8). Normalize config so it carries explicit
	// execution_mode + engine.
	if provider == integrationdom.ProviderTenable {
		tcfg, cfgErr := scancoverage.ParseTenableConfig(input.Config)
		if cfgErr != nil {
			return nil, fmt.Errorf("%w: %v", shared.ErrValidation, cfgErr)
		}
		if cfgErr := scancoverage.ValidateTenableIntegration(tcfg, input.Credentials != "", input.BaseURL); cfgErr != nil {
			return nil, fmt.Errorf("%w: %v", shared.ErrValidation, cfgErr)
		}
		if err := s.tenableConnector.ValidateConnector(ctx, tenantID, input.Config); err != nil {
			return nil, err
		}
		if tcfg.Placement == scancoverage.PlacementPlatform {
			creds := input.Credentials
			if err := s.tenableConnector.ValidatePlatformPlacement(ctx, tenantID, input.BaseURL, &creds); err != nil {
				return nil, err
			}
		}
		if input.Config == nil {
			input.Config = map[string]any{}
		}
		input.Config["execution_mode"] = string(tcfg.ExecutionMode)
		input.Config["engine"] = string(tcfg.Engine)
	}

	// A ticket's inbound status map may never target a closing status.
	if err := jira.ValidateTicketingConfig(input.Config); err != nil {
		return nil, err
	}
	if err := jira.CheckSyncSwitchMoved(nil, input.Config); err != nil {
		return nil, err
	}

	// Check for duplicate integration name within tenant
	existing, err := s.repo.GetByTenantAndName(ctx, tenantID, input.Name)
	if err != nil && !errors.Is(err, integrationdom.ErrIntegrationNotFound) {
		return nil, fmt.Errorf("check duplicate integration: %w", err)
	}
	if existing != nil {
		return nil, integrationdom.ErrIntegrationNameExists
	}

	// Create new integration
	id := shared.NewID()
	intg := integrationdom.NewIntegration(
		id,
		tenantID,
		input.Name,
		category,
		provider,
		authType,
	)

	if input.Description != "" {
		intg.SetDescription(input.Description)
	}
	if input.BaseURL != "" {
		intg.SetBaseURL(input.BaseURL)
	}
	if len(input.Config) > 0 {
		intg.SetConfig(input.Config)
	}
	if provider == integrationdom.ProviderTenable {
		// The connector syncs on a schedule (every 6 hours by default); the
		// first sync is due at once.
		intg.SetSyncInterval(tenableConnectorSyncMinutes)
		all, accessErr := s.SeesAllAssets(ctx, tenantID)
		if accessErr != nil {
			return nil, fmt.Errorf("connector access: %w", accessErr)
		}
		if !all {
			held := time.Now().UTC().Truncate(time.Microsecond)
			intg.SetScopeHeldAt(&held)
		}
	}
	if input.Credentials != "" {
		// Defense-in-depth: warn loudly when persisting credentials
		// while the encryptor is the NoOp implementation. The server never
		// wires NoOp (initEncryptor requires APP_ENCRYPTION_KEY); this
		// catches a test or tool that does.
		if crypto.IsNoOp(s.encryptor) {
			s.logger.Warn("PERSISTING INTEGRATION CREDENTIAL IN PLAINTEXT — APP_ENCRYPTION_KEY is not configured",
				"tenant_id", input.TenantID,
				"integration_name", input.Name,
				"category", input.Category)
		}
		encrypted, err := s.encryptor.EncryptString(input.Credentials)
		if err != nil {
			return nil, fmt.Errorf("encrypt credentials: %w", err)
		}
		intg.SetCredentials(encrypted)
	}

	// Issue types chosen at connect time are checked like on an update.
	if err := s.checkIssueTypes(ctx, intg, nil); err != nil {
		return nil, err
	}

	if category == integrationdom.CategorySCM {
		if err := requireSCMOrganization(provider, input.SCMOrganization); err != nil {
			return nil, err
		}
	}

	// Build the SCM extension (if any) up front so the integration row and its
	// extension can be inserted in a single transaction.
	var scmExt *integrationdom.SCMExtension
	if category == integrationdom.CategorySCM {
		scmExt = integrationdom.NewSCMExtension(id)
		if input.SCMOrganization != "" {
			scmExt.SetSCMOrganization(input.SCMOrganization)
		}
	}

	if err := s.createIntegrationWithSCM(ctx, intg, scmExt); err != nil {
		return nil, err
	}
	if category == integrationdom.CategoryTicketing {
		s.announceDestination(ctx, intg, input.ActorID, DestinationAdded, nil)
	}

	s.logger.Info("integration created",
		"id", intg.ID().String(),
		"tenant_id", intg.TenantID().String(),
		"category", intg.Category().String(),
		"provider", intg.Provider().String(),
	)

	result := integrationdom.NewIntegrationWithSCM(intg, scmExt)

	// Auto-test the connection after creation for SCM and ticketing
	// integrations, so a working one is marked connected (the ticketing client
	// resolver only uses connected integrations) and a broken one shows why.
	if category == integrationdom.CategorySCM ||
		(category == integrationdom.CategoryTicketing && s.ticketingTester != nil) {
		testedResult, testErr := s.TestIntegration(ctx, intg.ID().String(), input.TenantID)
		if testErr != nil {
			s.logger.Warn("auto-test after creation failed", "error", testErr)
			return result, nil
		}
		return testedResult, nil
	}

	return result, nil
}

// createIntegrationWithSCM persists the integration and, when present, its SCM
// extension. When a transactional DB is wired both rows commit or roll back
// together — a failed extension insert no longer leaves an orphan integration.
// Without a DB (mock-based unit tests) it falls back to sequential inserts with
// a best-effort compensating delete.
func (s *IntegrationService) createIntegrationWithSCM(ctx context.Context, intg *integrationdom.Integration, scmExt *integrationdom.SCMExtension) error {
	if s.db == nil {
		if err := s.repo.Create(ctx, intg); err != nil {
			return fmt.Errorf("create integration: %w", err)
		}
		if scmExt != nil {
			if err := s.scmExtRepo.Create(ctx, scmExt); err != nil {
				return errors.Join(fmt.Errorf("create scm extension: %w", err), s.rollbackCreate(ctx, intg))
			}
		}
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.repo.CreateInTx(ctx, tx, intg); err != nil {
		return fmt.Errorf("create integration: %w", err)
	}
	if scmExt != nil {
		if err := s.scmExtRepo.CreateInTx(ctx, tx, scmExt); err != nil {
			return fmt.Errorf("create scm extension: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// createIntegrationWithNotification persists the integration and, when present,
// its notification extension atomically (see createIntegrationWithSCM). A nil
// extension means no notification-extension repo is wired; only the integration
// is inserted.
func (s *IntegrationService) createIntegrationWithNotification(ctx context.Context, intg *integrationdom.Integration, notifExt *integrationdom.NotificationExtension) error {
	if s.db == nil {
		if err := s.repo.Create(ctx, intg); err != nil {
			return fmt.Errorf("create integration: %w", err)
		}
		if notifExt != nil {
			if err := s.notificationExtRepo.Create(ctx, notifExt); err != nil {
				return errors.Join(fmt.Errorf("create notification extension: %w", err), s.rollbackCreate(ctx, intg))
			}
		}
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.repo.CreateInTx(ctx, tx, intg); err != nil {
		return fmt.Errorf("create integration: %w", err)
	}
	if notifExt != nil {
		if err := s.notificationExtRepo.CreateInTx(ctx, tx, notifExt); err != nil {
			return fmt.Errorf("create notification extension: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// GetIntegration retrieves an integration of tenantID by ID. An integration
// of another tenant is not found: the tenant is part of the signature, so a
// caller cannot read an integration by its id alone.
func (s *IntegrationService) GetIntegration(ctx context.Context, tenantID, id string) (*integrationdom.Integration, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	return s.repo.GetByTenantAndID(ctx, tid, intgID)
}

// GetIntegrationWithSCM retrieves an SCM integration of tenantID with its
// extension; another tenant's integration is not found.
func (s *IntegrationService) GetIntegrationWithSCM(ctx context.Context, tenantID, id string) (*integrationdom.IntegrationWithSCM, error) {
	intg, err := s.GetIntegration(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}

	return s.scmExtRepo.GetIntegrationWithSCM(ctx, intg.ID())
}

// UpdateIntegrationInput represents the input for updating an integration.
type UpdateIntegrationInput struct {
	Name        *string
	Description *string
	Credentials *string
	BaseURL     *string

	// Config replaces non-sensitive provider settings (e.g. Tenable
	// execution_mode/engine). nil = leave unchanged.
	Config map[string]any

	// SCM-specific fields
	SCMOrganization *string

	// ActorID is the person saving the change (left out of the destination
	// notice).
	ActorID string
}

// UpdateIntegration updates an existing integration.
func (s *IntegrationService) UpdateIntegration(ctx context.Context, id string, tenantID string, input UpdateIntegrationInput) (*integrationdom.IntegrationWithSCM, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	// Tenant-scoped fetch: NotFound if it belongs to another tenant (no
	// fetch-then-check window).
	intg, err := s.repo.GetByTenantAndID(ctx, tid, intgID)
	if err != nil {
		return nil, err
	}

	// The stored token was issued for the current host: a new host needs new
	// credentials, so a manager cannot redirect the token to a server they run.
	if err := requireCredentialsForHostChange(intg, input.BaseURL, input.Credentials); err != nil {
		return nil, err
	}
	configBefore, addressBefore := intg.Config(), intg.BaseURL()
	settingsBefore := intg.ConnectorSettings()
	var destBefore *destination
	if intg.Category() == integrationdom.CategoryTicketing {
		d := ticketingDestination(intg)
		destBefore = &d
	}

	// Apply updates to integration
	if input.Name != nil {
		intg.SetName(*input.Name)
	}
	if input.Description != nil {
		intg.SetDescription(*input.Description)
	}

	// Tenable: validate the effective post-update state (mode/engine + whether
	// credentials will be present + base URL) and re-enforce the sensor-mode
	// no-creds rule (RFC-007 §8 R3/R4), then normalize + persist config. This
	// covers mode switches (e.g. direct→sensor must clear creds; →direct needs
	// creds + base_url) and adding creds to a sensor integration.
	if intg.Provider() == integrationdom.ProviderTenable {
		merged := map[string]any{}
		for k, v := range intg.Config() {
			merged[k] = v
		}
		for k, v := range input.Config {
			merged[k] = v
		}
		if err := requireCredentialsForCAChange(intg, intg.Config(), merged, input.Credentials); err != nil {
			return nil, err
		}
		tcfg, cfgErr := scancoverage.ParseTenableConfig(merged)
		if cfgErr != nil {
			return nil, fmt.Errorf("%w: %v", shared.ErrValidation, cfgErr)
		}
		willHaveCreds := intg.CredentialsEncrypted() != ""
		if input.Credentials != nil {
			willHaveCreds = *input.Credentials != ""
		}
		effURL := intg.BaseURL()
		if input.BaseURL != nil {
			effURL = *input.BaseURL
		}
		if cfgErr := scancoverage.ValidateTenableIntegration(tcfg, willHaveCreds, effURL); cfgErr != nil {
			return nil, fmt.Errorf("%w: %v", shared.ErrValidation, cfgErr)
		}
		// A connector's settings (sensor, instance, ...) are re-checked when
		// they change; rows stored before the connector keep loading.
		if input.Config != nil && s.tenableConnector != nil {
			if err := s.tenableConnector.ValidateConnector(ctx, tid, merged); err != nil {
				return nil, err
			}
		}
		// A platform placement's address and keys are checked whenever one
		// of them, or the placement, changes.
		if tcfg.Placement == scancoverage.PlacementPlatform && s.tenableConnector != nil &&
			(input.Config != nil || input.BaseURL != nil || input.Credentials != nil) {
			if err := s.tenableConnector.ValidatePlatformPlacement(ctx, tid, effURL, input.Credentials); err != nil {
				return nil, err
			}
		}
		merged["execution_mode"] = string(tcfg.ExecutionMode)
		merged["engine"] = string(tcfg.Engine)
		intg.SetConfig(merged)
	} else if input.Config != nil {
		// A ticket's inbound status map may never target a closing status.
		if err := jira.ValidateTicketingConfig(input.Config); err != nil {
			return nil, err
		}
		if err := jira.CheckSyncSwitchMoved(configBefore, input.Config); err != nil {
			return nil, err
		}
		intg.SetConfig(input.Config)
	}

	if input.Credentials != nil {
		// Cleared means nothing stored: an encrypted empty text would still
		// count as credentials.
		encrypted := ""
		if *input.Credentials != "" {
			if encrypted, err = s.encryptor.EncryptString(*input.Credentials); err != nil {
				return nil, fmt.Errorf("encrypt credentials: %w", err)
			}
		}
		intg.SetCredentials(encrypted)
	}
	if input.BaseURL != nil {
		intg.SetBaseURL(*input.BaseURL)
	}

	// An edit that clears the organization of an Azure DevOps connection is
	// refused, like creating one without it.
	if intg.IsSCM() && input.SCMOrganization != nil {
		if err := requireSCMOrganization(intg.Provider(), *input.SCMOrganization); err != nil {
			return nil, err
		}
	}

	// What the last test proved is about the old login. This is saved before
	// the new test, so a test that never ends leaves no old proof.
	if intg.Category() == integrationdom.CategoryTicketing &&
		(input.Credentials != nil || intg.BaseURL() != addressBefore || accountOf(intg.Config()) != accountOf(configBefore)) {
		intg.EndProof()
		if s.connRetries != nil && intg.Status() != integrationdom.StatusDisabled {
			// If the process stops during the test below, the retry job ends it.
			next := time.Now().Add(connectionRetryClaim)
			intg.SetNextSyncAt(&next)
		}
	}

	// Chosen issue types are checked against the tracker as they will be
	// saved (new site and credentials included).
	if err := s.checkIssueTypes(ctx, intg, configBefore); err != nil {
		return nil, err
	}

	// Save integration
	if err := s.saveUpdate(ctx, intg, settingsBefore, input.Credentials); err != nil {
		return nil, err
	}
	if destBefore != nil {
		s.announceDestination(ctx, intg, input.ActorID, DestinationChanged, destBefore)
	}

	// Update SCM extension if this is an SCM integration
	var scmExt *integrationdom.SCMExtension
	if intg.IsSCM() && input.SCMOrganization != nil {
		scmExt, err = s.scmExtRepo.GetByIntegrationID(ctx, intgID)
		if err != nil && !errors.Is(err, integrationdom.ErrSCMExtensionNotFound) {
			return nil, fmt.Errorf("get scm extension: %w", err)
		}
		if scmExt != nil {
			scmExt.SetSCMOrganization(*input.SCMOrganization)
			if err := s.scmExtRepo.Update(ctx, scmExt); err != nil {
				return nil, fmt.Errorf("update scm extension: %w", err)
			}
		}
	}

	s.logger.Info("integration updated", "id", intg.ID().String())

	// A ticketing connection whose address, credentials or settings changed is
	// tested again now, so its status is the true one, not the one the old
	// settings earned. A connection turned off stays off.
	if intg.Category() == integrationdom.CategoryTicketing && s.ticketingTester != nil &&
		intg.Provider().HasClient() && intg.Status() != integrationdom.StatusDisabled &&
		(input.BaseURL != nil || input.Credentials != nil || input.Config != nil) {
		return s.testTicketingIntegration(ctx, intg)
	}

	return integrationdom.NewIntegrationWithSCM(intg, scmExt), nil
}

// accountOf is the account a connection stored outside its credentials logs
// in with ("" when the credentials name it).
func accountOf(config map[string]any) string {
	email, _ := config["email"].(string)
	return strings.TrimSpace(email)
}

// DeleteIntegration deletes an integration.
func (s *IntegrationService) DeleteIntegration(ctx context.Context, id string, tenantID string) error {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	// Tenant-scoped existence check: NotFound if it belongs to another tenant.
	if _, err := s.repo.GetByTenantAndID(ctx, tid, intgID); err != nil {
		return err
	}

	// Delete integration (extension tables cascade delete)
	if err := s.repo.Delete(ctx, tid, intgID); err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}

	s.logger.Info("integration deleted", "id", id)

	return nil
}

// ListIntegrationsInput represents the input for listing integrations.
type ListIntegrationsInput struct {
	TenantID  string
	Category  string
	Provider  string
	Status    string
	Search    string
	Page      int
	PerPage   int
	SortBy    string
	SortOrder string
}

// ListIntegrations lists integrations with filtering and pagination.
func (s *IntegrationService) ListIntegrations(ctx context.Context, input ListIntegrationsInput) (integrationdom.ListResult, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return integrationdom.ListResult{}, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	filter := integrationdom.NewFilter()
	filter.TenantID = &tenantID
	filter.Search = input.Search
	filter.Page = input.Page
	filter.PerPage = input.PerPage
	filter.SortBy = input.SortBy
	filter.SortOrder = input.SortOrder

	if input.Category != "" {
		cat := integrationdom.Category(input.Category)
		filter.Category = &cat
	}
	if input.Provider != "" {
		prov := integrationdom.Provider(input.Provider)
		filter.Provider = &prov
	}
	if input.Status != "" {
		stat := integrationdom.Status(input.Status)
		filter.Status = &stat
	}

	return s.repo.List(ctx, filter)
}

// ListSCMIntegrations lists all SCM integrations with their extensions.
func (s *IntegrationService) ListSCMIntegrations(ctx context.Context, tenantID string) ([]*integrationdom.IntegrationWithSCM, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	return s.scmExtRepo.ListIntegrationsWithSCM(ctx, tid)
}

// TestIntegration tests the connection for an integration.
func (s *IntegrationService) TestIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.IntegrationWithSCM, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	// Tenant-scoped fetch: NotFound if it belongs to another tenant.
	intg, err := s.repo.GetByTenantAndID(ctx, tid, intgID)
	if err != nil {
		return nil, err
	}

	// An integration row can predate the create-time HasClient check. Say so
	// plainly rather than pretending it can be tested.
	if !intg.Provider().HasClient() {
		return nil, unsupportedProviderError(intg.Provider())
	}

	if intg.Category() == integrationdom.CategoryTicketing && s.ticketingTester != nil {
		return s.testTicketingIntegration(ctx, intg)
	}

	// Only SCM and ticketing integrations support testing for now
	if !intg.IsSCM() {
		return nil, fmt.Errorf("%w: only SCM and ticketing integrations support connection testing", shared.ErrValidation)
	}

	// Get SCM extension
	scmExt, _ := s.scmExtRepo.GetByIntegrationID(ctx, intgID)

	// Determine base URL
	baseURL := intg.BaseURL()
	if baseURL == "" {
		baseURL = s.getDefaultBaseURL(intg.Provider())
	}

	// Get SCM organization
	scmOrg := ""
	if scmExt != nil {
		scmOrg = scmExt.SCMOrganization()
	}

	credentials, err := s.decryptCredentials(intg)
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after decrypt error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithSCM(intg, scmExt), nil
	}

	// Create SCM client and test connection
	client, err := s.scmFactory.CreateClient(scm.Config{
		Provider:     toSCMProvider(intg.Provider()),
		BaseURL:      baseURL,
		AccessToken:  credentials,
		Organization: scmOrg,
		AuthType:     scm.AuthType(intg.AuthType()),
	})
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after client error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithSCM(intg, scmExt), nil
	}

	// Test the connection
	result, err := client.TestConnection(ctx)
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after test error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithSCM(intg, scmExt), nil
	}

	// Update integration based on result
	if result.Success {
		intg.SetConnected()

		// Update SCM extension with repo count
		if scmExt != nil && result.RepoCount > 0 {
			scmExt.SetRepositoryCount(result.RepoCount)
			scmExt.UpdateLastRepoSync()
			if updateErr := s.scmExtRepo.Update(ctx, scmExt); updateErr != nil {
				s.logger.Warn("Failed to update SCM extension", "error", updateErr)
			}
		}

		// Update stats
		stats := intg.Stats()
		stats.TotalRepositories = result.RepoCount
		intg.SetStats(stats)
	} else {
		cause := result.Cause
		if cause == nil {
			cause = errors.New(result.Message)
		}
		s.recordFailure(intg, cause)
	}

	if err := s.repo.Update(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}

	return integrationdom.NewIntegrationWithSCM(intg, scmExt), nil
}

// TestCredentialsInput represents the input for testing credentials without creating.
type TestIntegrationCredentialsInput struct {
	Category        string
	Provider        string
	BaseURL         string
	AuthType        string
	Credentials     string
	SCMOrganization string
}

// TestIntegrationCredentialsResult represents the result of testing credentials.
type TestIntegrationCredentialsResult struct {
	Success bool
	Message string
	// Code is why a failed test failed (an INTEGRATION_* code); empty on
	// success.
	Code         string
	RepoCount    int
	Organization string
	Username     string
}

// TestIntegrationCredentials tests credentials without persisting an integration.
func (s *IntegrationService) TestIntegrationCredentials(ctx context.Context, input TestIntegrationCredentialsInput) (*TestIntegrationCredentialsResult, error) {
	// Validate category
	category := integrationdom.Category(input.Category)
	if !category.IsValid() {
		return nil, integrationdom.ErrInvalidCategory
	}

	// Only SCM integrations support testing for now
	if category != integrationdom.CategorySCM {
		return nil, fmt.Errorf("%w: only SCM integrations support credential testing", shared.ErrValidation)
	}

	// Validate provider
	provider := integrationdom.Provider(input.Provider)
	if !provider.IsValid() {
		return nil, integrationdom.ErrInvalidProvider
	}

	if err := requireSCMOrganization(provider, input.SCMOrganization); err != nil {
		return nil, err
	}

	// Determine base URL
	baseURL := input.BaseURL
	if baseURL == "" {
		baseURL = s.getDefaultBaseURL(provider)
	}

	// Create SCM client
	client, err := s.scmFactory.CreateClient(scm.Config{
		Provider:     toSCMProvider(provider),
		BaseURL:      baseURL,
		AccessToken:  input.Credentials,
		Organization: input.SCMOrganization,
		AuthType:     scm.AuthType(input.AuthType),
	})
	if err != nil {
		return s.credentialsTestFailure(provider, err), nil
	}

	// Test the connection
	result, err := client.TestConnection(ctx)
	if err != nil {
		return s.credentialsTestFailure(provider, err), nil
	}
	if !result.Success {
		cause := result.Cause
		if cause == nil {
			cause = errors.New(result.Message)
		}
		return s.credentialsTestFailure(provider, cause), nil
	}

	// Extract organization name and username from result
	orgName := ""
	if result.Organization != nil {
		orgName = result.Organization.Name
	}
	username := ""
	if result.User != nil {
		username = result.User.Username
	}

	return &TestIntegrationCredentialsResult{
		Success:      result.Success,
		Message:      result.Message,
		RepoCount:    result.RepoCount,
		Organization: orgName,
		Username:     username,
	}, nil
}

// credentialsTestFailure is the answer of a failed credentials test: a code
// and a safe sentence; the cause goes to the log.
func (s *IntegrationService) credentialsTestFailure(provider integrationdom.Provider, err error) *TestIntegrationCredentialsResult {
	f := ClassifyConnFailure(err)
	// The cause can quote the remote server's answer: redact secrets and strip
	// CR/LF at the log site so it cannot forge a log line.
	cause := strings.ReplaceAll(strings.ReplaceAll(logger.RedactedText(err.Error()), "\n", " "), "\r", " ")
	s.logger.Info("integration credentials test failed", "provider", provider.String(), "code", string(f.Code), "error", cause)
	return &TestIntegrationCredentialsResult{Success: false, Code: string(f.Code), Message: f.Message}
}

// IntegrationListReposInput represents the input for listing repositories from an SCM integration.
type IntegrationListReposInput struct {
	IntegrationID string
	TenantID      string
	Search        string
	Page          int
	PerPage       int
}

// IntegrationListReposResult represents the result of listing repositories.
type IntegrationListReposResult struct {
	Provider     integrationdom.Provider // of the integration
	Repositories []scm.Repository
	Total        int
	HasMore      bool
	NextPage     int
}

// ListSCMRepositories lists repositories from an SCM integration.
func (s *IntegrationService) ListSCMRepositories(ctx context.Context, input IntegrationListReposInput) (*IntegrationListReposResult, error) {
	intgID, err := shared.IDFromString(input.IntegrationID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid integration ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	if intg.TenantID().String() != input.TenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Verify this is an SCM integration
	if !intg.IsSCM() {
		return nil, fmt.Errorf("%w: not an SCM integration", shared.ErrValidation)
	}
	// A disabled integration is not used: no call to the provider with its
	// stored token, and no status change from a read.
	if intg.Status() == integrationdom.StatusDisabled {
		return nil, ErrIntegrationDisabled
	}

	// Get SCM extension for organization
	scmExt, _ := s.scmExtRepo.GetByIntegrationID(ctx, intgID)
	scmOrg := ""
	if scmExt != nil {
		scmOrg = scmExt.SCMOrganization()
	}

	// A connection stored without its organization cannot list anything: say
	// what to fix (400), do not let the provider call fail as a 500.
	if err := requireSCMOrganization(intg.Provider(), scmOrg); err != nil {
		return nil, err
	}

	// Determine base URL
	baseURL := intg.BaseURL()
	if baseURL == "" {
		baseURL = s.getDefaultBaseURL(intg.Provider())
	}

	credentials, err := s.decryptCredentials(intg)
	if err != nil {
		return nil, err
	}

	// Create SCM client
	client, err := s.scmFactory.CreateClient(scm.Config{
		Provider:     toSCMProvider(intg.Provider()),
		BaseURL:      baseURL,
		AccessToken:  credentials,
		Organization: scmOrg,
		AuthType:     scm.AuthType(intg.AuthType()),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create SCM client: %w", err)
	}

	// Set defaults
	perPage := input.PerPage
	if perPage <= 0 || perPage > 100 {
		perPage = 30
	}
	page := input.Page
	if page <= 0 {
		page = 1
	}

	// List repositories
	result, err := client.ListRepositories(ctx, scm.ListOptions{
		Page:    page,
		PerPage: perPage,
		Search:  input.Search,
	})
	if err != nil {
		// If the provider rejected our credentials, reflect that on the
		// integration status so the UI stops showing "Connected" — otherwise
		// the stored status (set at create/last successful test) goes stale and
		// the connection looks healthy while every sync fails.
		if errors.Is(err, scm.ErrAuthFailed) {
			s.recordFailure(intg, err)
			if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
				s.logger.Warn("failed to mark integration credentials invalid", "integration_id", intgID.String(), "error", updateErr)
			}
		}
		return nil, fmt.Errorf("failed to list repositories: %w", err)
	}

	// The provider accepted our credentials. If a previous sync had flipped
	// the integration to error (e.g. an expired token, since recovered), this
	// is the recovery edge back to connected — without it the integration is
	// stuck in error forever and the scheduled syncer (which only walks
	// connected integrations) can never pick it up again.
	if intg.Status() != integrationdom.StatusConnected {
		intg.SetConnected()
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Warn("failed to restore integration connected status", "integration_id", intgID.String(), "error", updateErr)
		}
	}

	// Update repository count if this is the first page and no search filter
	if page == 1 && input.Search == "" && result.Total > 0 && scmExt != nil {
		if scmExt.RepositoryCount() != result.Total {
			scmExt.SetRepositoryCount(result.Total)
			scmExt.UpdateLastRepoSync()
			if updateErr := s.scmExtRepo.Update(ctx, scmExt); updateErr != nil {
				s.logger.Warn("Failed to update repository count", "error", updateErr)
			}

			// Also update integration stats
			stats := intg.Stats()
			stats.TotalRepositories = result.Total
			intg.SetStats(stats)
			intg.UpdateLastSync()
			if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
				s.logger.Warn("Failed to update integration stats", "error", updateErr)
			}
		}
	}

	return &IntegrationListReposResult{
		Provider:     intg.Provider(),
		Repositories: result.Repositories,
		Total:        result.Total,
		HasMore:      result.HasMore,
		NextPage:     result.NextPage,
	}, nil
}

// ErrCredentialsUnreadable: the stored credential does not open under the
// configured APP_ENCRYPTION_KEY (a key mismatch, a corrupt value, or a legacy
// plaintext row; cmd/encrypt-credentials encrypts those). It wraps
// scm.ErrAuthFailed so the API answers "re-enter the credentials".
var ErrCredentialsUnreadable = fmt.Errorf("%w: %w", integrationdom.ErrCredentialsUnreadable, scm.ErrAuthFailed)

// decryptCredentials decrypts the stored credentials of an integration. It
// fails closed: a value that does not decrypt is never used as is, so a key
// mismatch cannot send ciphertext (or a legacy plaintext value) upstream
// (RFC-049 F-8). With the no-op encryptor (tests only) every value
// "decrypts" to itself.
func (s *IntegrationService) decryptCredentials(intg *integrationdom.Integration) (string, error) {
	encrypted := intg.CredentialsEncrypted()
	if encrypted == "" {
		return "", nil
	}
	decrypted, err := s.encryptor.DecryptString(encrypted)
	if err != nil {
		s.logger.Warn("integration credentials cannot be decrypted; not using them",
			"tenant_id", intg.TenantID().String(),
			"integration_id", intg.ID().String(),
		)
		return "", ErrCredentialsUnreadable
	}
	return decrypted, nil
}

// EmailCredentials represents the JSON structure for email SMTP credentials (full input from frontend).
type EmailCredentials struct {
	SMTPHost    string   `json:"smtp_host"`
	SMTPPort    int      `json:"smtp_port"`
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	FromEmail   string   `json:"from_email"`
	FromName    string   `json:"from_name"`
	ToEmails    []string `json:"to_emails"`
	UseTLS      bool     `json:"use_tls"`
	UseSTARTTLS bool     `json:"use_starttls"`
	// SkipVerify is accepted only to refuse it: a tenant may not turn off
	// certificate verification for the relay it sends its SMTP password to
	// (RFC-049 F-5). It is never stored or used.
	SkipVerify bool   `json:"skip_verify"`
	ReplyTo    string `json:"reply_to,omitempty"`
	// OrgMail also sends the organization's business mail (invitation
	// notices, notifications, reports) through this relay, when the platform
	// allows it (email.tenant_relay). Never account security mail: set-password
	// links, password reset, recovery, verification and sign-in notices always
	// use the platform relay. Absent: off for a new integration, unchanged on
	// an update. Turning it on needs an owner or administrator of the
	// organization (the request's CanEnableOrgMail), not only the right to
	// manage integrations.
	OrgMail *bool `json:"org_mail,omitempty"`
}

// ErrOrgMailNeedsAdmin refuses a caller who may manage integrations but is
// not an owner or administrator turning organization mail on for a relay.
var ErrOrgMailNeedsAdmin = fmt.Errorf("%w: only an owner or administrator can send organization mail through this relay", shared.ErrForbidden)

// errSMTPSkipVerify refuses a tenant request to turn off TLS verification.
var errSMTPSkipVerify = fmt.Errorf("%w: skip_verify is not supported: the SMTP server certificate is always verified (use a certificate from a trusted CA)", shared.ErrValidation)

// EmailMetadata represents non-sensitive email config stored in integration.metadata.
// This allows the frontend to display current config when editing without exposing secrets.
type EmailMetadata struct {
	SMTPHost    string   `json:"smtp_host"`
	SMTPPort    int      `json:"smtp_port"`
	FromEmail   string   `json:"from_email"`
	FromName    string   `json:"from_name"`
	ToEmails    []string `json:"to_emails"`
	UseTLS      bool     `json:"use_tls"`
	UseSTARTTLS bool     `json:"use_starttls"`
	ReplyTo     string   `json:"reply_to,omitempty"`
}

// EmailSensitiveCredentials represents sensitive email credentials stored encrypted.
type EmailSensitiveCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// splitEmailCredentials splits full email credentials into metadata (non-sensitive) and sensitive parts.
func splitEmailCredentials(creds *EmailCredentials) (*EmailMetadata, *EmailSensitiveCredentials) {
	metadata := &EmailMetadata{
		SMTPHost:    creds.SMTPHost,
		SMTPPort:    creds.SMTPPort,
		FromEmail:   creds.FromEmail,
		FromName:    creds.FromName,
		ToEmails:    creds.ToEmails,
		UseTLS:      creds.UseTLS,
		UseSTARTTLS: creds.UseSTARTTLS,
		ReplyTo:     creds.ReplyTo,
	}
	sensitive := &EmailSensitiveCredentials{
		Username: creds.Username,
		Password: creds.Password,
	}
	return metadata, sensitive
}

// mergeEmailConfig merges email metadata and sensitive credentials into a full EmailConfig.
func mergeEmailConfig(metadata *EmailMetadata, sensitive *EmailSensitiveCredentials) *notifier.EmailConfig {
	config := &notifier.EmailConfig{
		SMTPHost:    metadata.SMTPHost,
		SMTPPort:    metadata.SMTPPort,
		FromEmail:   metadata.FromEmail,
		FromName:    metadata.FromName,
		ToEmails:    metadata.ToEmails,
		UseTLS:      metadata.UseTLS,
		UseSTARTTLS: metadata.UseSTARTTLS,
		ReplyTo:     metadata.ReplyTo,
	}
	if sensitive != nil {
		config.Username = sensitive.Username
		config.Password = sensitive.Password
	}
	return config
}

// parseEmailCredentials parses JSON email credentials and returns an EmailConfig.
func (s *IntegrationService) parseEmailCredentials(credentials string) (*notifier.EmailConfig, error) {
	var emailCreds EmailCredentials
	if err := json.Unmarshal([]byte(credentials), &emailCreds); err != nil {
		return nil, fmt.Errorf("parse email credentials: %w", err)
	}

	// Validate required fields
	if emailCreds.SMTPHost == "" {
		return nil, fmt.Errorf("SMTP host is required")
	}
	if emailCreds.SMTPPort == 0 {
		return nil, fmt.Errorf("SMTP port is required")
	}
	if err := emailpkg.ValidateTenantRelay(emailCreds.SMTPPort, emailCreds.UseTLS, emailCreds.UseSTARTTLS, emailCreds.Username, emailCreds.Password); err != nil {
		return nil, err
	}
	if emailCreds.FromEmail == "" {
		return nil, fmt.Errorf("sender email is required")
	}
	if len(emailCreds.ToEmails) == 0 {
		return nil, fmt.Errorf("at least one recipient email is required")
	}

	return &notifier.EmailConfig{
		SMTPHost:    emailCreds.SMTPHost,
		SMTPPort:    emailCreds.SMTPPort,
		Username:    emailCreds.Username,
		Password:    emailCreds.Password,
		FromEmail:   emailCreds.FromEmail,
		FromName:    emailCreds.FromName,
		ToEmails:    emailCreds.ToEmails,
		UseTLS:      emailCreds.UseTLS,
		UseSTARTTLS: emailCreds.UseSTARTTLS,
		ReplyTo:     emailCreds.ReplyTo,
	}, nil
}

// buildNotificationConfig builds a notification client config based on the provider and credentials.
func (s *IntegrationService) buildNotificationConfig(intg *integrationdom.Integration, notifExt *integrationdom.NotificationExtension) (notifier.Config, error) {
	// Populate metadata from credentials for backward compatibility (existing integrations)
	s.populateMetadataFromCredentials(intg)

	provider := intg.Provider()
	config := notifier.Config{
		Provider: notifier.Provider(provider.String()),
	}
	credentials, err := s.decryptCredentials(intg)
	if err != nil {
		return config, err
	}

	switch provider {
	case integrationdom.ProviderWebhook:
		config.WebhookURL = credentials
		// A test delivery is signed like a real one, so the receiver's
		// verification can be checked with it.
		secrets, err := integrationdom.SigningSecrets(intg.Metadata(), s.encryptor.DecryptString, time.Now())
		if err != nil {
			return config, err
		}
		config.SigningSecrets = secrets
	case integrationdom.ProviderSlack, integrationdom.ProviderTeams:
		config.WebhookURL = credentials
	case integrationdom.ProviderTelegram:
		config.BotToken = credentials
		// Read chat_id from metadata (new format) or notification extension (legacy)
		metadata := intg.Metadata()
		if chatID, ok := metadata["chat_id"].(string); ok && chatID != "" {
			config.ChatID = chatID
		} else if notifExt != nil && notifExt.ChannelID() != "" {
			// Fallback to notification extension for backward compatibility
			config.ChatID = notifExt.ChannelID()
		}
	case integrationdom.ProviderEmail:
		emailConfig, err := s.buildEmailConfig(intg, credentials)
		if err != nil {
			return config, err
		}
		config.Email = emailConfig
	case integrationdom.ProviderSplunk:
		// Splunk HEC: the secret is the HEC token (credentials); the collector
		// endpoint and optional index/sourcetype are non-sensitive metadata.
		config.Token = credentials
		metadata := intg.Metadata()
		if hecURL, ok := metadata["hec_url"].(string); ok && hecURL != "" {
			config.WebhookURL = hecURL
		}
		if index, ok := metadata["index"].(string); ok {
			config.Index = index
		}
		if sourcetype, ok := metadata["sourcetype"].(string); ok {
			config.Sourcetype = sourcetype
		}
	}

	return config, nil
}

// buildEmailConfig builds email config by merging metadata (non-sensitive) and credentials (sensitive).
// This supports both new format (split storage) and legacy format (all in credentials).
func (s *IntegrationService) buildEmailConfig(intg *integrationdom.Integration, decryptedCredentials string) (*notifier.EmailConfig, error) {
	metadata := intg.Metadata()

	// Check if we have email config in metadata (new format)
	if smtpHost, ok := metadata["smtp_host"].(string); ok && smtpHost != "" {
		// New format: read non-sensitive from metadata, sensitive from credentials
		emailMetadata := &EmailMetadata{
			SMTPHost:    smtpHost,
			FromEmail:   getStringFromMap(metadata, "from_email"),
			FromName:    getStringFromMap(metadata, "from_name"),
			UseTLS:      getBoolFromMap(metadata, "use_tls"),
			UseSTARTTLS: getBoolFromMap(metadata, "use_starttls"),
			ReplyTo:     getStringFromMap(metadata, "reply_to"),
		}

		// Get smtp_port (can be float64 from JSON)
		if port, ok := metadata["smtp_port"].(float64); ok {
			emailMetadata.SMTPPort = int(port)
		} else if port, ok := metadata["smtp_port"].(int); ok {
			emailMetadata.SMTPPort = port
		}

		// Get to_emails array
		if toEmails, ok := metadata["to_emails"].([]any); ok {
			emailMetadata.ToEmails = make([]string, 0, len(toEmails))
			for _, e := range toEmails {
				if email, ok := e.(string); ok {
					emailMetadata.ToEmails = append(emailMetadata.ToEmails, email)
				}
			}
		}

		// Parse sensitive credentials
		var sensitive *EmailSensitiveCredentials
		if decryptedCredentials != "" {
			var creds EmailSensitiveCredentials
			if err := json.Unmarshal([]byte(decryptedCredentials), &creds); err == nil {
				sensitive = &creds
			}
		}

		return mergeEmailConfig(emailMetadata, sensitive), nil
	}

	// Legacy format: all config in credentials (backward compatibility)
	return s.parseEmailCredentials(decryptedCredentials)
}

// Helper functions to safely get values from map[string]any
func getStringFromMap(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func getBoolFromMap(m map[string]any, key string) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

// errEmailCredentialsShape refuses e-mail credentials that are not the JSON
// object of the relay settings (a bare address, for example). The decoder's
// text is not shown: it says nothing a person can act on.
var errEmailCredentialsShape = fmt.Errorf("%w: credentials of an e-mail channel must be a JSON object with smtp_host, smtp_port, from_email and to_emails (and username and password for an authenticated relay)", shared.ErrValidation)

// setEmailCredentials parses email credentials JSON and splits into metadata and encrypted credentials.
// Non-sensitive config (smtp_host, port, from_email, etc.) goes to metadata.
// Sensitive data (username, password) goes to encrypted credentials.
func (s *IntegrationService) setEmailCredentials(intg *integrationdom.Integration, credentialsJSON string, mayEnableOrgMail bool) error {
	var emailCreds EmailCredentials
	if err := json.Unmarshal([]byte(credentialsJSON), &emailCreds); err != nil {
		return errEmailCredentialsShape
	}
	if emailCreds.SkipVerify {
		return errSMTPSkipVerify
	}
	orgMail := emailCreds.OrgMail != nil && *emailCreds.OrgMail
	if orgMail && !mayEnableOrgMail {
		return ErrOrgMailNeedsAdmin
	}

	// Validate required fields
	if emailCreds.SMTPHost == "" {
		return fmt.Errorf("%w: SMTP host is required", shared.ErrValidation)
	}
	if emailCreds.SMTPPort == 0 {
		return fmt.Errorf("%w: SMTP port is required", shared.ErrValidation)
	}
	if err := emailpkg.ValidateTenantRelay(emailCreds.SMTPPort, emailCreds.UseTLS, emailCreds.UseSTARTTLS, emailCreds.Username, emailCreds.Password); err != nil {
		return relayRuleError{err}
	}
	if emailCreds.FromEmail == "" {
		return fmt.Errorf("%w: sender email is required", shared.ErrValidation)
	}
	if len(emailCreds.ToEmails) == 0 {
		return fmt.Errorf("%w: at least one recipient email is required", shared.ErrValidation)
	}

	// Split into metadata and sensitive
	metadata, sensitive := splitEmailCredentials(&emailCreds)

	// Store non-sensitive config in metadata
	intg.SetMetadata(map[string]any{
		"smtp_host":                     metadata.SMTPHost,
		"smtp_port":                     metadata.SMTPPort,
		"from_email":                    metadata.FromEmail,
		"from_name":                     metadata.FromName,
		"to_emails":                     metadata.ToEmails,
		"use_tls":                       metadata.UseTLS,
		"use_starttls":                  metadata.UseSTARTTLS,
		"reply_to":                      metadata.ReplyTo,
		integrationdom.MetaEmailOrgMail: orgMail,
	})

	// Encrypt and store sensitive credentials
	sensitiveJSON, err := json.Marshal(sensitive)
	if err != nil {
		return fmt.Errorf("marshal sensitive credentials: %w", err)
	}
	encrypted, err := s.encryptor.EncryptString(string(sensitiveJSON))
	if err != nil {
		return fmt.Errorf("encrypt credentials: %w", err)
	}
	intg.SetCredentials(encrypted)

	return nil
}

// nextOrgMail is the stored org_mail value after an update: the request's
// choice, else the stored one. Turning it on (it was off) needs an owner or
// administrator; keeping it on, or turning it off, does not.
func nextOrgMail(requested *bool, existing map[string]any, mayEnable bool) (bool, error) {
	stored := getBoolFromMap(existing, integrationdom.MetaEmailOrgMail)
	if requested == nil {
		return stored, nil
	}
	if *requested && !stored && !mayEnable {
		return false, ErrOrgMailNeedsAdmin
	}
	return *requested, nil
}

// updateEmailCredentials updates email credentials, merging with existing metadata if partial update.
//
//nolint:cyclop // field-by-field merge of a partial update
func (s *IntegrationService) updateEmailCredentials(intg *integrationdom.Integration, credentialsJSON string, mayEnableOrgMail bool) error {
	var emailCreds EmailCredentials
	if err := json.Unmarshal([]byte(credentialsJSON), &emailCreds); err != nil {
		return errEmailCredentialsShape
	}
	if emailCreds.SkipVerify {
		return errSMTPSkipVerify
	}

	// Legacy rows keep the relay inside the encrypted credentials; read it
	// so a destination change is detected against the real stored value.
	s.populateMetadataFromCredentials(intg)

	// Get existing metadata to merge
	existingMetadata := intg.Metadata()

	// Use new values if provided, otherwise keep existing
	newMetadata := make(map[string]any)

	// SMTP Host
	if emailCreds.SMTPHost != "" {
		newMetadata["smtp_host"] = emailCreds.SMTPHost
	} else if v, ok := existingMetadata["smtp_host"].(string); ok {
		newMetadata["smtp_host"] = v
	}

	// SMTP Port
	if emailCreds.SMTPPort != 0 {
		if !emailpkg.TenantPortAllowed(emailCreds.SMTPPort) {
			return fmt.Errorf("%w: %w", shared.ErrValidation, emailpkg.ErrTenantPortNotAllowed)
		}
		newMetadata["smtp_port"] = emailCreds.SMTPPort
	} else if v, ok := existingMetadata["smtp_port"].(float64); ok {
		newMetadata["smtp_port"] = int(v)
	} else if v, ok := existingMetadata["smtp_port"].(int); ok {
		newMetadata["smtp_port"] = v
	}

	// From Email
	if emailCreds.FromEmail != "" {
		newMetadata["from_email"] = emailCreds.FromEmail
	} else if v, ok := existingMetadata["from_email"].(string); ok {
		newMetadata["from_email"] = v
	}

	// From Name
	if emailCreds.FromName != "" {
		newMetadata["from_name"] = emailCreds.FromName
	} else if v, ok := existingMetadata["from_name"].(string); ok {
		newMetadata["from_name"] = v
	}

	// To Emails
	if len(emailCreds.ToEmails) > 0 {
		newMetadata["to_emails"] = emailCreds.ToEmails
	} else if v, ok := existingMetadata["to_emails"].([]any); ok {
		newMetadata["to_emails"] = v
	}

	// Boolean flags - use from input (these have default values, so always set)
	newMetadata["use_tls"] = emailCreds.UseTLS
	newMetadata["use_starttls"] = emailCreds.UseSTARTTLS

	// Organization mail through this relay: the request's choice, else the
	// stored one (absent on an integration saved before the flag: off).
	orgMail, err := nextOrgMail(emailCreds.OrgMail, existingMetadata, mayEnableOrgMail)
	if err != nil {
		return err
	}
	newMetadata[integrationdom.MetaEmailOrgMail] = orgMail

	// Reply To
	if emailCreds.ReplyTo != "" {
		newMetadata["reply_to"] = emailCreds.ReplyTo
	} else if v, ok := existingMetadata["reply_to"].(string); ok {
		newMetadata["reply_to"] = v
	}

	// Validate required fields after merge
	smtpHost, _ := newMetadata["smtp_host"].(string)
	if smtpHost == "" {
		return fmt.Errorf("%w: SMTP host is required", shared.ErrValidation)
	}

	smtpPort, _ := newMetadata["smtp_port"].(int)
	if smtpPort == 0 {
		return fmt.Errorf("%w: SMTP port is required", shared.ErrValidation)
	}

	fromEmail, _ := newMetadata["from_email"].(string)
	if fromEmail == "" {
		return fmt.Errorf("%w: sender email is required", shared.ErrValidation)
	}

	// Check to_emails
	hasToEmails := false
	if toEmails, ok := newMetadata["to_emails"].([]string); ok && len(toEmails) > 0 {
		hasToEmails = true
	} else if toEmails, ok := newMetadata["to_emails"].([]any); ok && len(toEmails) > 0 {
		hasToEmails = true
	}
	if !hasToEmails {
		return fmt.Errorf("%w: at least one recipient email is required", shared.ErrValidation)
	}

	// The merged relay must meet the transport rule (on a managed service:
	// submission port, AUTH, TLS), with the stored login counted when the
	// request does not replace it.
	// A request that sends a username or a password replaces the stored login
	// as given; otherwise the stored login stays.
	user, pass := emailCreds.Username, emailCreds.Password
	if user == "" && pass == "" {
		if stored := s.storedEmailLogin(intg); stored != nil {
			user, pass = stored.Username, stored.Password
		}
	}
	if err := emailpkg.ValidateTenantRelay(smtpPort, getBoolFromMap(newMetadata, "use_tls"), getBoolFromMap(newMetadata, "use_starttls"), user, pass); err != nil {
		return relayRuleError{err}
	}

	// A new relay (host, port) or a weaker transport must not inherit the
	// stored username/password: the next delivery would present them to it.
	if err := requireCredentialsForDestinationChange(intg,
		emailDestinationChanged(existingMetadata, newMetadata),
		emailCreds.Username != "" || emailCreds.Password != ""); err != nil {
		return err
	}

	intg.SetMetadata(newMetadata)

	// Handle sensitive credentials - only update if provided
	if emailCreds.Username != "" || emailCreds.Password != "" {
		sensitive := &EmailSensitiveCredentials{
			Username: emailCreds.Username,
			Password: emailCreds.Password,
		}
		sensitiveJSON, err := json.Marshal(sensitive)
		if err != nil {
			return fmt.Errorf("marshal sensitive credentials: %w", err)
		}
		encrypted, err := s.encryptor.EncryptString(string(sensitiveJSON))
		if err != nil {
			return fmt.Errorf("encrypt credentials: %w", err)
		}
		intg.SetCredentials(encrypted)
	}

	return nil
}

// storedEmailLogin is the username and password saved with an e-mail
// integration (nil when none or unreadable).
func (s *IntegrationService) storedEmailLogin(intg *integrationdom.Integration) *EmailSensitiveCredentials {
	enc := intg.CredentialsEncrypted()
	if enc == "" {
		return nil
	}
	plain, err := s.encryptor.DecryptString(enc)
	if err != nil {
		return nil
	}
	var c EmailSensitiveCredentials
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return nil
	}
	return &c
}

// emailDestinationChanged reports whether the SMTP relay moved (host or port)
// or the transport got weaker (TLS or STARTTLS switched off).
func emailDestinationChanged(old, updated map[string]any) bool {
	oldHost, _ := old["smtp_host"].(string)
	newHost, _ := updated["smtp_host"].(string)
	if !strings.EqualFold(strings.TrimSpace(oldHost), strings.TrimSpace(newHost)) {
		return true
	}
	if smtpPortOf(old) != smtpPortOf(updated) {
		return true
	}
	for _, k := range []string{"use_tls", "use_starttls"} {
		if getBoolFromMap(old, k) && !getBoolFromMap(updated, k) {
			return true
		}
	}
	return false
}

func smtpPortOf(m map[string]any) int {
	switch v := m["smtp_port"].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

// TelegramCredentials represents the JSON structure for Telegram credentials (full input from frontend).
type TelegramCredentials struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

// setTelegramCredentials parses Telegram credentials JSON and splits into metadata and encrypted credentials.
// Non-sensitive config (chat_id) goes to metadata.
// Sensitive data (bot_token) goes to encrypted credentials.
func (s *IntegrationService) setTelegramCredentials(intg *integrationdom.Integration, botToken string, chatID string) error {
	// Store chat_id in metadata
	intg.SetMetadata(map[string]any{
		"chat_id": chatID,
	})

	// Encrypt and store bot_token
	if botToken != "" {
		encrypted, err := s.encryptor.EncryptString(botToken)
		if err != nil {
			return fmt.Errorf("encrypt bot token: %w", err)
		}
		intg.SetCredentials(encrypted)
	}

	return nil
}

// updateTelegramCredentials updates Telegram credentials, merging with existing metadata if partial update.
func (s *IntegrationService) updateTelegramCredentials(intg *integrationdom.Integration, botToken string, chatID string) error {
	// Get existing metadata to merge
	existingMetadata := intg.Metadata()
	newMetadata := make(map[string]any)

	// Copy existing metadata
	for k, v := range existingMetadata {
		newMetadata[k] = v
	}

	// Update chat_id if provided
	if chatID != "" {
		newMetadata["chat_id"] = chatID
	}

	intg.SetMetadata(newMetadata)

	// Update bot_token if provided
	if botToken != "" {
		encrypted, err := s.encryptor.EncryptString(botToken)
		if err != nil {
			return fmt.Errorf("encrypt bot token: %w", err)
		}
		intg.SetCredentials(encrypted)
	}

	return nil
}

// populateMetadataFromCredentials extracts non-sensitive config from credentials
// and populates the integration's metadata for backward compatibility.
// This is used when loading existing integrations that have all config in credentials_encrypted.
// Note: This does NOT persist to database - it only populates in-memory for API responses.
func (s *IntegrationService) populateMetadataFromCredentials(intg *integrationdom.Integration) {
	if intg == nil || intg.Category() != integrationdom.CategoryNotification {
		return
	}

	metadata := intg.Metadata()
	provider := intg.Provider()

	switch provider {
	case integrationdom.ProviderEmail:
		// Check if metadata already has email config (new format)
		if _, ok := metadata["smtp_host"].(string); ok {
			return // Already has metadata, no need to populate
		}

		// Try to extract from credentials (legacy format: all config in credentials_encrypted)
		credentials, err := s.decryptCredentials(intg)
		if err != nil || credentials == "" {
			return
		}

		var emailCreds EmailCredentials
		if err := json.Unmarshal([]byte(credentials), &emailCreds); err != nil {
			return // Not valid JSON or not email config
		}

		// Only populate if we have valid email config
		if emailCreds.SMTPHost == "" {
			return
		}

		// Create metadata from credentials (non-sensitive fields only)
		newMetadata := make(map[string]any)
		for k, v := range metadata {
			newMetadata[k] = v
		}
		newMetadata["smtp_host"] = emailCreds.SMTPHost
		newMetadata["smtp_port"] = emailCreds.SMTPPort
		newMetadata["from_email"] = emailCreds.FromEmail
		newMetadata["from_name"] = emailCreds.FromName
		newMetadata["to_emails"] = emailCreds.ToEmails
		newMetadata["use_tls"] = emailCreds.UseTLS
		newMetadata["use_starttls"] = emailCreds.UseSTARTTLS
		if emailCreds.ReplyTo != "" {
			newMetadata["reply_to"] = emailCreds.ReplyTo
		}

		intg.SetMetadata(newMetadata)

	case integrationdom.ProviderTelegram:
		// Check if metadata already has chat_id
		if chatID, ok := metadata["chat_id"].(string); ok && chatID != "" {
			return // Already has metadata
		}

		// For Telegram, chat_id might be stored in notification extension (legacy)
		// We don't handle that here - the notification extension is separate

	case integrationdom.ProviderSlack, integrationdom.ProviderTeams:
		// Check if metadata already has channel_name
		if channelName, ok := metadata["channel_name"].(string); ok && channelName != "" {
			return // Already has metadata
		}

		// For Slack/Teams, channel_name might be stored in notification extension (legacy)
		// We don't handle that here - the notification extension is separate
	}
}

// getDefaultBaseURL returns the default base URL for a provider.
func (s *IntegrationService) getDefaultBaseURL(provider integrationdom.Provider) string {
	switch provider {
	case integrationdom.ProviderGitHub:
		return "https://github.com"
	case integrationdom.ProviderGitLab:
		return "https://gitlab.com"
	case integrationdom.ProviderBitbucket:
		return "https://bitbucket.org"
	case integrationdom.ProviderAzureDevOps:
		return "https://dev.azure.com"
	default:
		return ""
	}
}

// recordFailure stores why a connection failed as a code and a safe
// sentence, and logs the cause (which may name the integration by id, hold an
// upstream body or an internal address) with the integration's ids.
func (s *IntegrationService) recordFailure(intg *integrationdom.Integration, err error) {
	f := ClassifyConnFailure(err)
	s.logger.Warn("integration connection failed",
		"tenant_id", intg.TenantID().String(), "integration_id", intg.ID().String(),
		"provider", intg.Provider().String(), "code", string(f.Code), "error", err)
	intg.SetFailure(string(f.Code), f.Message)
}

// testTicketingIntegration checks a ticketing integration's credentials and
// records the outcome as connected or error, with the reason.
func (s *IntegrationService) testTicketingIntegration(ctx context.Context, intg *integrationdom.Integration) (*integrationdom.IntegrationWithSCM, error) {
	s.recordTicketingTest(ctx, intg, 0, time.Now())
	setConnectionRetries(intg, 0)
	if err := s.repo.Update(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}
	return integrationdom.NewIntegrationWithSCM(intg, nil), nil
}

// recordTicketingTest tests the connection and sets the outcome on it.
// retries is how often it was tested again without an answer.
func (s *IntegrationService) recordTicketingTest(ctx context.Context, intg *integrationdom.Integration, retries int, now time.Time) {
	res, err := s.ticketingTester.TestTicketingConnection(ctx, intg)
	intg.SetNextSyncAt(nil)
	switch {
	case err != nil:
		if !s.recordNoAnswer(intg, err, retries, now) {
			s.recordFailure(intg, err)
		}
	case len(res.MissingRights) > 0:
		intg.SetConnectedWithWarning(integrationdom.StatusCodeMissingRights, strings.Join(res.MissingRights, ","))
	case res.RightsNotChecked:
		intg.SetConnectedWithWarning(integrationdom.StatusCodeRightsNotChecked, "")
	default:
		intg.SetConnected()
	}
}

// SyncIntegration triggers a sync for an integration (updates stats, repo count, etc.)
func (s *IntegrationService) SyncIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.IntegrationWithSCM, error) {
	// For now, sync is the same as test - it verifies connection and updates stats
	return s.TestIntegration(ctx, id, tenantID)
}

// DisableIntegration disables an integration.
func (s *IntegrationService) DisableIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.Integration, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	if intg.TenantID().String() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	intg.SetDisabledByUser(time.Now())

	if err := s.saveStatus(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}

	s.logger.Info("integration disabled", "id", id)

	return intg, nil
}

// DisconnectKeepHistory is "Disconnect and keep history": the way to stop
// using a tracker connection whose issue links must survive. The connection
// is turned off, its credentials and inbound webhook secret are removed (so
// it can neither call the tracker nor accept signed deliveries), and its
// issue links stay, read-only, with their keys, URLs and last status.
// Deleting such a connection is refused (see IntegrationRepository.Delete).
func (s *IntegrationService) DisconnectKeepHistory(ctx context.Context, id string, tenantID string) (*integrationdom.Integration, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	// Tenant-scoped read: another tenant's integration is not found.
	intg, err := s.repo.GetByTenantAndID(ctx, tid, intgID)
	if err != nil {
		return nil, err
	}
	if intg.Category() != integrationdom.CategoryTicketing {
		return nil, fmt.Errorf("%w: only a ticketing connection can be disconnected and keep its history", shared.ErrValidation)
	}

	intg.DisconnectKeepHistory(time.Now())
	if meta := intg.Metadata(); meta != nil {
		delete(meta, jiraWebhookSecretMetaKey)
		intg.SetMetadata(meta)
	}
	if err := s.repo.Update(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}
	s.logger.Info("integration disconnected, history kept", "id", id)
	return intg, nil
}

// EnableIntegration enables an integration.
func (s *IntegrationService) EnableIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.IntegrationWithSCM, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	if intg.TenantID().String() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Reset to pending and test
	intg.SetStatus(integrationdom.StatusPending)
	intg.SetStatusMessage("")

	if err := s.saveStatus(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}

	// Test the connection to update status
	return s.TestIntegration(ctx, id, tenantID)
}

// GetSCMRepositoryInput represents the input for getting a single repository from SCM.
type GetSCMRepositoryInput struct {
	IntegrationID string
	TenantID      string
	FullName      string // owner/repo format
}

// GetSCMRepository gets a single repository from an SCM integration (includes languages).
func (s *IntegrationService) GetSCMRepository(ctx context.Context, input GetSCMRepositoryInput) (*scm.Repository, error) {
	intgID, err := shared.IDFromString(input.IntegrationID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid integration ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	if intg.TenantID().String() != input.TenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Verify this is an SCM integration
	if !intg.IsSCM() {
		return nil, fmt.Errorf("%w: not an SCM integration", shared.ErrValidation)
	}
	// A disabled integration is not used: no call to the provider with its
	// stored token, and no status change from a read.
	if intg.Status() == integrationdom.StatusDisabled {
		return nil, ErrIntegrationDisabled
	}

	// Get SCM extension for organization
	scmExt, _ := s.scmExtRepo.GetByIntegrationID(ctx, intgID)
	scmOrg := ""
	if scmExt != nil {
		scmOrg = scmExt.SCMOrganization()
	}

	// A connection stored without its organization cannot list anything: say
	// what to fix (400), do not let the provider call fail as a 500.
	if err := requireSCMOrganization(intg.Provider(), scmOrg); err != nil {
		return nil, err
	}

	// Determine base URL
	baseURL := intg.BaseURL()
	if baseURL == "" {
		baseURL = s.getDefaultBaseURL(intg.Provider())
	}

	credentials, err := s.decryptCredentials(intg)
	if err != nil {
		return nil, err
	}

	// Create SCM client
	client, err := s.scmFactory.CreateClient(scm.Config{
		Provider:     toSCMProvider(intg.Provider()),
		BaseURL:      baseURL,
		AccessToken:  credentials,
		Organization: scmOrg,
		AuthType:     scm.AuthType(intg.AuthType()),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create SCM client: %w", err)
	}

	// Get the repository (this will also fetch languages)
	repo, err := client.GetRepository(ctx, input.FullName)
	if err != nil {
		return nil, fmt.Errorf("failed to get repository: %w", err)
	}

	return repo, nil
}

// FindSCMIntegrationInput represents the input for finding a matching SCM integration.
type FindSCMIntegrationInput struct {
	TenantID string
	Provider string
	SCMOrg   string
}

// FindSCMIntegration finds a matching SCM integration by provider and organization.
// Returns the first connected integration that matches.
func (s *IntegrationService) FindSCMIntegration(ctx context.Context, input FindSCMIntegrationInput) (*integrationdom.IntegrationWithSCM, error) {
	tid, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	// Get all SCM integrations for tenant
	integrations, err := s.scmExtRepo.ListIntegrationsWithSCM(ctx, tid)
	if err != nil {
		return nil, fmt.Errorf("list scm integrations: %w", err)
	}

	// Find matching integration
	for _, iws := range integrations {
		// iws embeds Integration and has SCM field for extension
		// Check provider matches
		if input.Provider != "" && iws.Provider().String() != input.Provider {
			continue
		}

		// Check organization matches (if specified)
		if input.SCMOrg != "" && iws.SCM != nil && iws.SCM.SCMOrganization() != input.SCMOrg {
			continue
		}

		// Check status is connected
		if iws.Status() != integrationdom.StatusConnected {
			continue
		}

		return iws, nil
	}

	return nil, integrationdom.ErrIntegrationNotFound
}

// ============================================
// NOTIFICATION INTEGRATION METHODS
// ============================================

// ListNotificationIntegrations lists all notification integrations with their extensions.
func (s *IntegrationService) ListNotificationIntegrations(ctx context.Context, tenantID string) ([]*integrationdom.IntegrationWithNotification, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	if s.notificationExtRepo == nil {
		return nil, fmt.Errorf("%w: notification extension repository not configured", shared.ErrValidation)
	}

	result, err := s.notificationExtRepo.ListIntegrationsWithNotification(ctx, tid)
	if err != nil {
		return nil, err
	}

	// Populate metadata from credentials for backward compatibility (existing integrations)
	for _, iwn := range result {
		s.populateMetadataFromCredentials(iwn.Integration)
	}

	return result, nil
}

// GetNotificationIntegration retrieves a notification integration with its extension.
func (s *IntegrationService) GetNotificationIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.IntegrationWithNotification, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	if intg.TenantID().String() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Verify this is a notification integration
	if intg.Category() != integrationdom.CategoryNotification {
		return nil, fmt.Errorf("%w: not a notification integration", shared.ErrValidation)
	}

	// Populate metadata from credentials for backward compatibility (existing integrations)
	s.populateMetadataFromCredentials(intg)

	// Get notification extension
	var notifExt *integrationdom.NotificationExtension
	if s.notificationExtRepo != nil {
		notifExt, _ = s.notificationExtRepo.GetByIntegrationID(ctx, intgID)
	}

	return integrationdom.NewIntegrationWithNotification(intg, notifExt), nil
}

// CreateNotificationIntegrationInput represents the input for creating a notification integration.
type CreateNotificationIntegrationInput struct {
	TenantID    string
	Name        string
	Description string
	Provider    string
	AuthType    string
	Credentials string // Webhook URL, Bot Token, etc.

	// Notification-specific fields
	ChannelID         string
	ChannelName       string
	EnabledSeverities []string // Severity levels to notify on (critical, high, medium, low, info, none)
	EnabledEventTypes []string // Event types to receive notifications for (new_finding, sla_breach, etc.)
	MessageTemplate   string
	// DetailLevel is minimal, standard or full; empty means the default
	// (standard).
	DetailLevel        string
	MinIntervalMinutes int
	// Grouping of similar alerts; nil fields keep the default (grouped,
	// two minutes, urgent alerts at once).
	GroupSimilar       *bool
	GroupWindowMinutes *int
	UrgentAtOnce       *bool

	// Metadata holds non-sensitive provider config (e.g. Splunk HEC
	// hec_url/index/sourcetype). Merged onto any provider-set metadata.
	Metadata map[string]any

	// CanEnableOrgMail is set by the caller's layer when the actor is an
	// owner or administrator of the organization.
	CanEnableOrgMail bool

	// ActorID is the person creating the channel (left out of the notice
	// to the organization's other administrators).
	ActorID string
}

// CreateNotificationIntegration creates a new notification integration.
//
//nolint:cyclop // Complex validation logic for multiple providers
func (s *IntegrationService) CreateNotificationIntegration(ctx context.Context, input CreateNotificationIntegrationInput) (*integrationdom.IntegrationWithNotification, error) {
	// Parse tenant ID
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	level := string(notifymsg.DefaultLevel)
	if input.DetailLevel != "" {
		level = input.DetailLevel
	}
	if err := validateGroupWindow(input.GroupWindowMinutes); err != nil {
		return nil, err
	}
	if err := validateMessageSettings(&input.MessageTemplate, &level); err != nil {
		return nil, err
	}

	// Validate provider
	provider := integrationdom.Provider(input.Provider)
	if !provider.IsValid() || provider.Category() != integrationdom.CategoryNotification {
		return nil, fmt.Errorf("%w: invalid notification provider", shared.ErrValidation)
	}

	// Validate auth type
	authType := integrationdom.AuthType(input.AuthType)
	if !authType.IsValid() {
		return nil, integrationdom.ErrInvalidAuthType
	}

	// Check for duplicate
	existing, err := s.repo.GetByTenantAndName(ctx, tenantID, input.Name)
	if err != nil && !errors.Is(err, integrationdom.ErrIntegrationNotFound) {
		return nil, fmt.Errorf("check duplicate: %w", err)
	}
	if existing != nil {
		return nil, integrationdom.ErrIntegrationNameExists
	}

	// Create integration
	id := shared.NewID()
	intg := integrationdom.NewIntegration(
		id,
		tenantID,
		input.Name,
		integrationdom.CategoryNotification,
		provider,
		authType,
	)

	if input.Description != "" {
		intg.SetDescription(input.Description)
	}

	// SSRF guard for URL-credential providers (Slack/Teams/webhook).
	if err := validateNotificationWebhookURL(ctx, provider, input.Credentials); err != nil {
		return nil, err
	}

	// Handle credentials and metadata based on provider
	switch provider {
	case integrationdom.ProviderEmail:
		// For email: split into metadata (non-sensitive) and credentials (sensitive)
		if input.Credentials != "" {
			if err := s.setEmailCredentials(intg, input.Credentials, input.CanEnableOrgMail); err != nil {
				return nil, err
			}
		}
	case integrationdom.ProviderTelegram:
		// For Telegram: store chat_id in metadata, bot_token in credentials
		if err := s.setTelegramCredentials(intg, input.Credentials, input.ChannelID); err != nil {
			return nil, err
		}
	case integrationdom.ProviderSlack, integrationdom.ProviderTeams:
		// For Slack/Teams: store channel_name in metadata, webhook_url in credentials
		if input.ChannelName != "" {
			intg.SetMetadata(map[string]any{
				"channel_name": input.ChannelName,
			})
		}
		if input.Credentials != "" {
			encrypted, err := s.encryptor.EncryptString(input.Credentials)
			if err != nil {
				return nil, fmt.Errorf("encrypt credentials: %w", err)
			}
			intg.SetCredentials(encrypted)
		}
	default:
		// For other providers (webhook): encrypt and store credentials as-is
		if input.Credentials != "" {
			encrypted, err := s.encryptor.EncryptString(input.Credentials)
			if err != nil {
				return nil, fmt.Errorf("encrypt credentials: %w", err)
			}
			intg.SetCredentials(encrypted)
		}
	}

	// Merge caller-supplied non-sensitive metadata (e.g. Splunk HEC
	// hec_url/index/sourcetype) without clobbering keys a provider already set
	// above (Slack channel_name, Telegram chat_id).
	if len(input.Metadata) > 0 {
		callerMeta, err := sanitizeCallerMetadata(input.Metadata)
		if err != nil {
			return nil, err
		}
		merged := intg.Metadata()
		if merged == nil {
			merged = make(map[string]any, len(callerMeta))
		}
		for k, v := range callerMeta {
			merged[k] = v
		}
		intg.SetMetadata(merged)
	}

	// Build the notification extension (if a repo is wired) up front so the
	// integration row and its extension can be inserted in a single transaction.
	var notifExt *integrationdom.NotificationExtension
	if s.notificationExtRepo != nil {
		notifExt = integrationdom.NewNotificationExtension(id)
		// Note: channel_id and channel_name are now stored in integrations.metadata
		// Set enabled severities
		if len(input.EnabledSeverities) > 0 {
			severities := make([]integrationdom.Severity, 0, len(input.EnabledSeverities))
			for _, s := range input.EnabledSeverities {
				severities = append(severities, integrationdom.Severity(s))
			}
			notifExt.SetEnabledSeverities(severities)
		}
		// Set enabled event types
		if len(input.EnabledEventTypes) > 0 {
			eventTypes := make([]integrationdom.EventType, 0, len(input.EnabledEventTypes))
			for _, et := range input.EnabledEventTypes {
				eventTypes = append(eventTypes, integrationdom.EventType(et))
			}
			notifExt.SetEnabledEventTypes(eventTypes)
		}
		// Both validated above.
		_ = notifExt.SetMessageTemplate(input.MessageTemplate)
		_ = notifExt.SetDetailLevel(notifymsg.Level(level))
		if input.MinIntervalMinutes > 0 {
			notifExt.SetMinIntervalMinutes(input.MinIntervalMinutes)
		}
		notifExt.SetGrouping(applyGrouping(notifExt.Grouping(), input.GroupSimilar, input.GroupWindowMinutes, input.UrgentAtOnce))
	}

	if err := s.createIntegrationWithNotification(ctx, intg, notifExt); err != nil {
		return nil, err
	}
	s.announceDestination(ctx, intg, input.ActorID, DestinationAdded, nil)

	s.logger.Info("notification integration created",
		"id", intg.ID().String(),
		"provider", intg.Provider().String(),
	)

	result := integrationdom.NewIntegrationWithNotification(intg, notifExt)

	// Auto-test the connection
	testedResult, testErr := s.TestNotificationIntegration(ctx, intg.ID().String(), input.TenantID)
	if testErr != nil {
		s.logger.Warn("auto-test after creation failed", "error", testErr)
		return result, nil
	}

	return testedResult, nil
}

// UpdateNotificationIntegrationInput represents the input for updating a notification integration.
type UpdateNotificationIntegrationInput struct {
	Name        *string
	Description *string
	Credentials *string // Webhook URL, Bot Token, etc.

	// Notification-specific fields
	ChannelID          *string
	ChannelName        *string
	EnabledSeverities  []string // Severity levels to notify on (nil = no change)
	EnabledEventTypes  []string // Event types to receive notifications for (nil = no change)
	MessageTemplate    *string
	DetailLevel        *string
	MinIntervalMinutes *int
	// Grouping of similar alerts; nil means "not changed".
	GroupSimilar       *bool
	GroupWindowMinutes *int
	UrgentAtOnce       *bool

	// Metadata, when non-nil, is merged onto the integration's non-sensitive
	// provider config (e.g. Splunk HEC hec_url/index/sourcetype).
	Metadata map[string]any

	// CanEnableOrgMail is set by the caller's layer when the actor is an
	// owner or administrator of the organization.
	CanEnableOrgMail bool

	// ActorID is the person saving the change (left out of the notice to the
	// organization's other administrators).
	ActorID string
}

// validateMessageSettings refuses a message template outside the closed
// variable set (notifymsg) and an unknown detail level, before anything is
// written. Nil means "not changed".
func validateMessageSettings(template, level *string) error {
	if template != nil {
		if err := notifymsg.ValidateTemplate(*template); err != nil {
			return fmt.Errorf("%w: %s", shared.ErrValidation, notifymsg.ValidationMessage(err))
		}
	}
	if level != nil {
		if _, err := notifymsg.ParseLevel(*level); err != nil {
			return fmt.Errorf("%w: %s", shared.ErrValidation, notifymsg.ValidationMessage(err))
		}
	}
	return nil
}

// applyNotificationExtensionUpdates applies updates to a notification extension.
// Note: channel_id and channel_name are now stored in integrations.metadata, not in extension.
func applyNotificationExtensionUpdates(ext *integrationdom.NotificationExtension, input UpdateNotificationIntegrationInput) {
	if input.EnabledSeverities != nil {
		severities := make([]integrationdom.Severity, 0, len(input.EnabledSeverities))
		for _, s := range input.EnabledSeverities {
			severities = append(severities, integrationdom.Severity(s))
		}
		ext.SetEnabledSeverities(severities)
	}
	if input.EnabledEventTypes != nil {
		eventTypes := make([]integrationdom.EventType, 0, len(input.EnabledEventTypes))
		for _, et := range input.EnabledEventTypes {
			eventTypes = append(eventTypes, integrationdom.EventType(et))
		}
		ext.SetEnabledEventTypes(eventTypes)
	}
	// Template and level were validated before any write
	// (validateMessageSettings).
	if input.MessageTemplate != nil {
		_ = ext.SetMessageTemplate(*input.MessageTemplate)
	}
	if input.DetailLevel != nil {
		_ = ext.SetDetailLevel(notifymsg.Level(*input.DetailLevel))
	}
	if input.MinIntervalMinutes != nil {
		ext.SetMinIntervalMinutes(*input.MinIntervalMinutes)
	}
	ext.SetGrouping(applyGrouping(ext.Grouping(), input.GroupSimilar, input.GroupWindowMinutes, input.UrgentAtOnce))
}

// validateGroupWindow refuses a group window outside its bounds before
// anything is written. Nil means "not changed".
func validateGroupWindow(minutes *int) error {
	if minutes == nil {
		return nil
	}
	return integrationdom.ValidateGroupWindow(*minutes)
}

// applyGrouping sets the given grouping fields onto g (nil: unchanged).
func applyGrouping(g integrationdom.Grouping, enabled *bool, windowMinutes *int, urgentAtOnce *bool) integrationdom.Grouping {
	if enabled != nil {
		g.Enabled = *enabled
	}
	if windowMinutes != nil {
		g.WindowMinutes = *windowMinutes
	}
	if urgentAtOnce != nil {
		g.UrgentAtOnce = *urgentAtOnce
	}
	return g
}

// UpdateNotificationIntegration updates an existing notification integration.
//
//nolint:cyclop // Complex validation logic for multiple providers
func (s *IntegrationService) UpdateNotificationIntegration(ctx context.Context, id string, tenantID string, input UpdateNotificationIntegrationInput) (*integrationdom.IntegrationWithNotification, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	if err := validateGroupWindow(input.GroupWindowMinutes); err != nil {
		return nil, err
	}
	if err := validateMessageSettings(input.MessageTemplate, input.DetailLevel); err != nil {
		return nil, err
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership and category
	if intg.TenantID().String() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}
	if intg.Category() != integrationdom.CategoryNotification {
		return nil, fmt.Errorf("%w: not a notification integration", shared.ErrValidation)
	}

	// Where it sends now, read before anything changes (the old value stays
	// in this function and leaves it only as a digest).
	destBefore := s.notificationDestination(intg)

	// Apply updates to base integration (name, description)
	if input.Name != nil {
		intg.SetName(*input.Name)
	}
	if input.Description != nil {
		intg.SetDescription(*input.Description)
	}

	// Handle credentials and metadata based on provider
	provider := intg.Provider()
	oldHecHost := hostOf(getStringFromMap(intg.Metadata(), "hec_url"))
	if input.Credentials != nil {
		if err := validateNotificationWebhookURL(ctx, provider, *input.Credentials); err != nil {
			return nil, err
		}
	}
	switch provider {
	case integrationdom.ProviderEmail:
		// For email: split into metadata (non-sensitive) and credentials (sensitive)
		if input.Credentials != nil && *input.Credentials != "" {
			if err := s.updateEmailCredentials(intg, *input.Credentials, input.CanEnableOrgMail); err != nil {
				return nil, err
			}
		}
	case integrationdom.ProviderTelegram:
		// For Telegram: update chat_id in metadata, bot_token in credentials
		chatID := ""
		if input.ChannelID != nil {
			chatID = *input.ChannelID
		}
		botToken := ""
		if input.Credentials != nil {
			botToken = *input.Credentials
		}
		if chatID != "" || botToken != "" {
			if err := s.updateTelegramCredentials(intg, botToken, chatID); err != nil {
				return nil, err
			}
		}
	case integrationdom.ProviderSlack, integrationdom.ProviderTeams:
		// For Slack/Teams: update channel_name in metadata, webhook_url in credentials
		if input.ChannelName != nil && *input.ChannelName != "" {
			existingMetadata := intg.Metadata()
			newMetadata := make(map[string]any)
			for k, v := range existingMetadata {
				newMetadata[k] = v
			}
			newMetadata["channel_name"] = *input.ChannelName
			intg.SetMetadata(newMetadata)
		}
		if input.Credentials != nil && *input.Credentials != "" {
			encrypted, err := s.encryptor.EncryptString(*input.Credentials)
			if err != nil {
				return nil, fmt.Errorf("encrypt credentials: %w", err)
			}
			intg.SetCredentials(encrypted)
		}
	default:
		// For other providers (webhook): encrypt and store credentials as-is
		if input.Credentials != nil && *input.Credentials != "" {
			encrypted, err := s.encryptor.EncryptString(*input.Credentials)
			if err != nil {
				return nil, fmt.Errorf("encrypt credentials: %w", err)
			}
			intg.SetCredentials(encrypted)
		}
	}

	// Merge caller-supplied non-sensitive metadata (e.g. Splunk HEC
	// hec_url/index/sourcetype) onto whatever the provider branch set above.
	if input.Metadata != nil {
		callerMeta, err := sanitizeCallerMetadata(input.Metadata)
		if err != nil {
			return nil, err
		}
		merged := intg.Metadata()
		if merged == nil {
			merged = make(map[string]any, len(callerMeta))
		}
		for k, v := range callerMeta {
			merged[k] = v
		}
		// The HEC token is sent to hec_url: a new collector host needs a new token.
		if provider == integrationdom.ProviderSplunk {
			newHost := hostOf(getStringFromMap(merged, "hec_url"))
			if err := requireCredentialsForDestinationChange(intg, newHost != oldHecHost,
				input.Credentials != nil && *input.Credentials != ""); err != nil {
				return nil, err
			}
		}
		intg.SetMetadata(merged)
	}

	if err := s.repo.Update(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}
	s.announceDestination(ctx, intg, input.ActorID, DestinationChanged, &destBefore)

	// Update notification extension
	notifExt, err := s.updateNotificationExtension(ctx, intgID, input)
	if err != nil {
		return nil, err
	}

	s.logger.Info("notification integration updated", "id", intg.ID().String())

	result := integrationdom.NewIntegrationWithNotification(intg, notifExt)

	// Auto-test the connection after update
	testedResult, testErr := s.TestNotificationIntegration(ctx, intg.ID().String(), tenantID)
	if testErr != nil {
		s.logger.Warn("auto-test after update failed", "error", testErr)
		return result, nil
	}

	return testedResult, nil
}

// updateNotificationExtension updates the notification extension for an integration.
func (s *IntegrationService) updateNotificationExtension(ctx context.Context, intgID integrationdom.ID, input UpdateNotificationIntegrationInput) (*integrationdom.NotificationExtension, error) {
	if s.notificationExtRepo == nil {
		return nil, nil
	}

	notifExt, err := s.notificationExtRepo.GetByIntegrationID(ctx, intgID)
	if err != nil {
		if errors.Is(err, integrationdom.ErrNotificationExtensionNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get notification extension: %w", err)
	}

	applyNotificationExtensionUpdates(notifExt, input)

	if err := s.notificationExtRepo.Update(ctx, notifExt); err != nil {
		return nil, fmt.Errorf("update notification extension: %w", err)
	}

	return notifExt, nil
}

// TestNotificationIntegration tests the connection for a notification integration.
func (s *IntegrationService) TestNotificationIntegration(ctx context.Context, id string, tenantID string) (*integrationdom.IntegrationWithNotification, error) {
	intgID, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	if intg.TenantID().String() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Verify this is a notification integration
	if intg.Category() != integrationdom.CategoryNotification {
		return nil, fmt.Errorf("%w: not a notification integration", shared.ErrValidation)
	}

	// Rate limit check for test notifications (prevents spam)
	if err := s.checkTestRateLimit(id); err != nil {
		return nil, err
	}

	// Get notification extension
	var notifExt *integrationdom.NotificationExtension
	if s.notificationExtRepo != nil {
		notifExt, _ = s.notificationExtRepo.GetByIntegrationID(ctx, intgID)
	}

	// Build notification client config
	config, err := s.buildNotificationConfig(intg, notifExt)
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after config error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithNotification(intg, notifExt), nil
	}

	// Create notification client
	client, err := s.notificationFactory.CreateClient(config)
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after client error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithNotification(intg, notifExt), nil
	}

	// Test the connection
	// Note: Test notifications are NOT recorded in notification_events (audit trail).
	// They are only for verifying the connection works.
	testCtx, cancel := context.WithTimeout(ctx, notificationTestTimeout)
	result, err := client.TestConnection(testCtx)
	timedOut := testCtx.Err() != nil && ctx.Err() == nil
	cancel()
	if err == nil && timedOut && (result == nil || !result.Success) {
		err = context.DeadlineExceeded // the service did not answer in time
	}
	if err != nil {
		s.recordFailure(intg, err)
		if updateErr := s.repo.Update(ctx, intg); updateErr != nil {
			s.logger.Error("Failed to update integration after test error", "error", updateErr)
		}
		return integrationdom.NewIntegrationWithNotification(intg, notifExt), nil
	}

	// Update integration based on result
	if result.Success {
		intg.SetConnected()
	} else {
		f, ok := classifyMailSignIn(result.Cause)
		if !ok {
			f = ClassifySendFailure(result.Error)
		}
		s.logger.Warn("integration connection test failed",
			"tenant_id", intg.TenantID().String(), "integration_id", intg.ID().String(),
			"provider", intg.Provider().String(), "code", string(f.Code), "error", result.Error)
		intg.SetFailure(string(f.Code), f.Message)
	}

	if err := s.repo.Update(ctx, intg); err != nil {
		return nil, fmt.Errorf("update integration: %w", err)
	}

	return integrationdom.NewIntegrationWithNotification(intg, notifExt), nil
}

// SendNotificationInput represents the input for sending a notification.
type SendNotificationInput struct {
	IntegrationID string
	TenantID      string
	Title         string
	Body          string
	Severity      string // critical, high, medium, low
	// EventType decides whether Severity is filterable at all. Empty means
	// "unknown", and SeverityFilterApplies treats unknown as filterable — the
	// pre-existing behavior for every caller that does not set it.
	EventType string
	URL       string
	Fields    map[string]string
	// IdempotencyKey is the same for every sending of one event; empty: none.
	IdempotencyKey string
	// FindingID is the finding the message is about, if it is about one. The
	// caller has checked that the channel may learn of it.
	FindingID string
}

// SendNotificationResult represents the result of sending a notification.
type SendNotificationResult struct {
	Success   bool
	MessageID string
	// Error can hold what the channel answered; Reason is safe to store and show.
	Error  string
	Reason SendReason
}

// SendReason is why nothing was sent; empty when it was.
type SendReason string

const (
	SendNotConnected  SendReason = "not_connected"
	SendNotConfigured SendReason = "not_configured"
	SendNotDelivered  SendReason = "not_delivered"
	// SendSeverityOff: the channel does not want messages of this severity.
	SendSeverityOff SendReason = "severity_off"
)

// SendNotification sends a notification through a specific integration.
func (s *IntegrationService) SendNotification(ctx context.Context, input SendNotificationInput) (*SendNotificationResult, error) {
	intgID, err := shared.IDFromString(input.IntegrationID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid integration ID", shared.ErrValidation)
	}

	// Validate tenant ID format
	if _, err := shared.IDFromString(input.TenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, intgID)
	if err != nil {
		return nil, err
	}

	// Verify tenant ownership
	if intg.TenantID().String() != input.TenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Verify this is a notification integration
	if intg.Category() != integrationdom.CategoryNotification {
		return nil, fmt.Errorf("%w: not a notification integration", shared.ErrValidation)
	}

	// Verify integration is connected
	if intg.Status() != integrationdom.StatusConnected {
		return &SendNotificationResult{
			Success: false,
			Error:   fmt.Sprintf("integration is not connected (status: %s)", intg.Status()),
			Reason:  SendNotConnected,
		}, nil
	}

	// Get notification extension to check severity settings
	var notifExt *integrationdom.NotificationExtension
	if s.notificationExtRepo != nil {
		notifExt, _ = s.notificationExtRepo.GetByIntegrationID(ctx, intgID)
	}

	// Check if we should notify for this severity. Skipped for event types whose
	// Severity is not a finding severity — see integrationdom.SeverityFilterApplies.
	if notifExt != nil && integrationdom.SeverityFilterApplies(integrationdom.EventType(input.EventType)) &&
		!notifExt.ShouldNotify(input.Severity) {
		return &SendNotificationResult{
			Success: false,
			Error:   fmt.Sprintf("notifications disabled for severity: %s", input.Severity),
			Reason:  SendSeverityOff,
		}, nil
	}

	// Build notification client config
	config, err := s.buildNotificationConfig(intg, notifExt)
	if err != nil {
		return &SendNotificationResult{
			Success: false,
			Error:   fmt.Sprintf("failed to build config: %v", err),
			Reason:  SendNotConfigured,
		}, nil
	}

	// Create notification client
	client, err := s.notificationFactory.CreateClient(config)
	if err != nil {
		if errors.Is(err, emailpkg.ErrTenantRelayPolicy) {
			s.EmailRelayRefused(ctx, intg.TenantID(), intg.ID(), err)
		}
		return &SendNotificationResult{
			Success: false,
			Error:   fmt.Sprintf("failed to create client: %v", err),
			Reason:  SendNotConfigured,
		}, nil
	}

	// Build message
	msg := notifier.Message{
		Title:          input.Title,
		Body:           input.Body,
		Severity:       input.Severity,
		URL:            input.URL,
		Fields:         input.Fields,
		FooterText:     "Sent via " + s.product(),
		EventType:      input.EventType,
		EventVersion:   integrationdom.EventPayloadVersion(integrationdom.EventType(input.EventType)),
		IdempotencyKey: input.IdempotencyKey,
		FindingID:      input.FindingID,
	}

	// Send notification
	// Note: notification_history is DEPRECATED. Audit trail is now in notification_events
	// via the transactional outbox pattern. This SendNotification method is for
	// legacy/direct API calls and does NOT record to notification_events.
	result, err := client.Send(ctx, msg)
	if err != nil {
		return &SendNotificationResult{
			Success: false,
			Error:   fmt.Sprintf("send failed: %v", err),
			Reason:  SendNotDelivered,
		}, nil
	}
	var reason SendReason
	if !result.Success {
		reason = SendNotDelivered
	}

	s.logger.Info("notification sent",
		"integration_id", input.IntegrationID,
		"provider", intg.Provider().String(),
		"success", result.Success,
	)

	return &SendNotificationResult{
		Success:   result.Success,
		MessageID: result.MessageID,
		Error:     result.Error,
		Reason:    reason,
	}, nil
}

// BroadcastNotificationInput represents the input for broadcasting a notification to all connected integrations.
type BroadcastNotificationInput struct {
	TenantID  string
	EventType integrationdom.EventType // Type of event (findings, exposures, scans, alerts)
	Title     string
	Body      string
	Severity  string
	URL       string
	Fields    map[string]string
}

// BroadcastNotification sends a notification to all connected notification integrations.
func (s *IntegrationService) BroadcastNotification(ctx context.Context, input BroadcastNotificationInput) ([]SendNotificationResult, error) {
	// Get all notification integrations
	integrations, err := s.ListNotificationIntegrations(ctx, input.TenantID)
	if err != nil {
		return nil, err
	}

	results := make([]SendNotificationResult, 0, len(integrations))

	for _, iwn := range integrations {
		// Skip non-connected integrations
		if iwn.Status() != integrationdom.StatusConnected {
			continue
		}

		if iwn.Notification != nil {
			// Check if this integration should receive notifications for this
			// severity. Not applied to event types whose Severity is a constant
			// rather than a finding severity — see SeverityFilterApplies.
			if integrationdom.SeverityFilterApplies(input.EventType) &&
				!iwn.Notification.ShouldNotify(input.Severity) {
				continue
			}

			// Check if this integration should receive notifications for this event type
			if input.EventType != "" && !iwn.Notification.ShouldNotifyEventType(input.EventType) {
				continue
			}
		}

		result, err := s.SendNotification(ctx, SendNotificationInput{
			IntegrationID: iwn.ID().String(),
			TenantID:      input.TenantID,
			Title:         input.Title,
			Body:          input.Body,
			Severity:      input.Severity,
			EventType:     string(input.EventType),
			URL:           input.URL,
			Fields:        input.Fields,
		})
		if err != nil {
			results = append(results, SendNotificationResult{
				Success: false,
				Error:   err.Error(),
			})
			continue
		}
		results = append(results, *result)
	}

	return results, nil
}

// NotifyNewFinding sends a notification for a new finding to all connected notification integrations.
// This implements the FindingNotifier interface and is designed to be called asynchronously.
// Any errors are logged but not returned since this is a fire-and-forget operation.
func (s *IntegrationService) NotifyNewFinding(tenantID, title, body, severity, url string) {
	// Create background context for async operation
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	s.logger.Debug("broadcasting new finding notification",
		"tenant_id", tenantID,
		"severity", severity,
	)

	results, err := s.BroadcastNotification(ctx, BroadcastNotificationInput{
		TenantID: tenantID,
		Title:    title,
		Body:     body,
		Severity: severity,
		URL:      url,
	})
	if err != nil {
		s.logger.Error("failed to broadcast finding notification",
			"tenant_id", tenantID,
			"error", err,
		)
		return
	}

	// Log results
	successCount := 0
	for _, r := range results {
		if r.Success {
			successCount++
		}
	}

	if len(results) > 0 {
		s.logger.Info("finding notification broadcasted",
			"tenant_id", tenantID,
			"severity", severity,
			"total_channels", len(results),
			"success_count", successCount,
		)
	}
}

// =============================================================================
// Notification Events (audit trail)
// =============================================================================

// GetNotificationEventsInput represents the input for getting notification events.
type GetNotificationEventsInput struct {
	IntegrationID string
	TenantID      string
	Limit         int
	Offset        int
}

// GetNotificationEventsResult represents the result of getting notification events.
type GetNotificationEventsResult struct {
	Data   []NotificationEventEntry `json:"data"`
	Total  int64                    `json:"total"`
	Limit  int                      `json:"limit"`
	Offset int                      `json:"offset"`
}

// NotificationEventEntry represents a notification event entry in API responses.
type NotificationEventEntry struct {
	ID                    string                        `json:"id"`
	EventType             string                        `json:"event_type"`
	AggregateType         string                        `json:"aggregate_type,omitempty"`
	AggregateID           string                        `json:"aggregate_id,omitempty"`
	Title                 string                        `json:"title"`
	Body                  string                        `json:"body,omitempty"`
	Severity              string                        `json:"severity"`
	URL                   string                        `json:"url,omitempty"`
	Status                string                        `json:"status"`
	IntegrationsTotal     int                           `json:"integrations_total"`
	IntegrationsMatched   int                           `json:"integrations_matched"`
	IntegrationsSucceeded int                           `json:"integrations_succeeded"`
	IntegrationsFailed    int                           `json:"integrations_failed"`
	SendResults           []NotificationEventSendResult `json:"send_results"`
	LastError             string                        `json:"last_error,omitempty"`
	RetryCount            int                           `json:"retry_count"`
	CreatedAt             time.Time                     `json:"created_at"`
	ProcessedAt           time.Time                     `json:"processed_at"`
}

// NotificationEventSendResult represents a single send result to an integration.
type NotificationEventSendResult struct {
	IntegrationID   string    `json:"integration_id"`
	IntegrationName string    `json:"name"`
	Provider        string    `json:"provider"`
	Status          string    `json:"status"`
	MessageID       string    `json:"message_id,omitempty"`
	Error           string    `json:"error,omitempty"`
	SentAt          time.Time `json:"sent_at"`
	// Attempts is how many times the channel was tried (absent in events
	// archived before per-channel delivery).
	Attempts int `json:"attempts,omitempty"`
}

// GetNotificationEvents retrieves notification events for a specific integration.
// This returns events from the new notification_events audit trail.
func (s *IntegrationService) GetNotificationEvents(ctx context.Context, input GetNotificationEventsInput) (*GetNotificationEventsResult, error) {
	if s.notificationEventRepo == nil {
		return &GetNotificationEventsResult{
			Data:   []NotificationEventEntry{},
			Total:  0,
			Limit:  input.Limit,
			Offset: input.Offset,
		}, nil
	}

	// Validate input
	limit := input.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}

	offset := input.Offset
	if offset < 0 {
		offset = 0
	}

	// Verify integration exists and belongs to tenant
	integrationID, err := integrationdom.ParseID(input.IntegrationID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid integration id format", shared.ErrValidation)
	}

	intg, err := s.repo.GetByID(ctx, integrationID)
	if err != nil {
		if errors.Is(err, integrationdom.ErrIntegrationNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("get integration: %w", err)
	}

	if intg.TenantID().String() != input.TenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}

	// Query events that include this integration in send_results
	events, total, err := s.notificationEventRepo.ListByIntegration(ctx, input.IntegrationID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list notification events: %w", err)
	}

	// Convert to API response format
	data := make([]NotificationEventEntry, 0, len(events))
	for _, event := range events {
		entry := NotificationEventEntry{
			ID:                    event.ID().String(),
			EventType:             event.EventType(),
			AggregateType:         event.AggregateType(),
			Title:                 event.Title(),
			Body:                  event.Body(),
			Severity:              event.Severity().String(),
			URL:                   event.URL(),
			Status:                event.Status().String(),
			IntegrationsTotal:     event.IntegrationsTotal(),
			IntegrationsMatched:   event.IntegrationsMatched(),
			IntegrationsSucceeded: event.IntegrationsSucceeded(),
			IntegrationsFailed:    event.IntegrationsFailed(),
			LastError:             PublicDeliveryError(event.LastError()),
			RetryCount:            event.RetryCount(),
			CreatedAt:             event.CreatedAt(),
			ProcessedAt:           event.ProcessedAt(),
		}

		if event.AggregateID() != nil {
			entry.AggregateID = event.AggregateID().String()
		}

		// Convert send results, filtering for this integration only
		sendResults := make([]NotificationEventSendResult, 0)
		for _, sr := range event.SendResults() {
			if sr.IntegrationID == input.IntegrationID {
				sendResults = append(sendResults, NotificationEventSendResult{
					IntegrationID:   sr.IntegrationID,
					IntegrationName: sr.IntegrationName,
					Provider:        sr.Provider,
					Status:          sr.Status,
					MessageID:       sr.MessageID,
					Error:           PublicDeliveryError(sr.Error),
					SentAt:          sr.SentAt,
					Attempts:        sr.Attempts,
				})
			}
		}
		entry.SendResults = sendResults

		data = append(data, entry)
	}

	return &GetNotificationEventsResult{
		Data:   data,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

// rollbackCreate removes an integration whose extension row could not be
// created; a failure is returned so the caller reports it with the cause.
func (s *IntegrationService) rollbackCreate(ctx context.Context, intg *integrationdom.Integration) error {
	if err := s.repo.Delete(ctx, intg.TenantID(), intg.ID()); err != nil {
		return fmt.Errorf("remove partial integration: %w", err)
	}
	return nil
}
