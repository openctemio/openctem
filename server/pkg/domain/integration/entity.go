// Package integration provides public types and helpers reusable across the codebase.
package integration

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ID is a type alias for integration ID.
type ID = shared.ID

// ParseID parses a string into an integration ID.
func ParseID(s string) (ID, error) {
	return shared.IDFromString(s)
}

// Category represents the integration category.
type Category string

const (
	CategorySCM          Category = "scm"
	CategorySecurity     Category = "security"
	CategoryCloud        Category = "cloud"
	CategoryTicketing    Category = "ticketing"
	CategoryNotification Category = "notification"
	CategoryCustom       Category = "custom"
)

// String returns the string representation of the category.
func (c Category) String() string {
	return string(c)
}

// IsValid checks if the category is valid.
func (c Category) IsValid() bool {
	switch c {
	case CategorySCM, CategorySecurity, CategoryCloud, CategoryTicketing, CategoryNotification, CategoryCustom:
		return true
	default:
		return false
	}
}

// Provider represents the integration provider.
type Provider string

// SCM Providers
const (
	ProviderGitHub      Provider = "github"
	ProviderGitLab      Provider = "gitlab"
	ProviderBitbucket   Provider = "bitbucket"
	ProviderAzureDevOps Provider = "azure_devops"
)

// Security Providers
const (
	ProviderWiz         Provider = "wiz"
	ProviderSnyk        Provider = "snyk"
	ProviderTenable     Provider = "tenable"
	ProviderCrowdStrike Provider = "crowdstrike"
	// ProviderDefectDojo is a vulnerability-aggregation front-end whose 200+
	// scanner parsers we ingest via CTIS (RFC-013 co-existence connector).
	ProviderDefectDojo Provider = "defectdojo"
)

// Cloud Providers
const (
	ProviderAWS   Provider = "aws"
	ProviderGCP   Provider = "gcp"
	ProviderAzure Provider = "azure"
)

// Ticketing Providers
const (
	ProviderJira   Provider = "jira"
	ProviderLinear Provider = "linear"
	ProviderAsana  Provider = "asana"
)

// Notification Providers
const (
	ProviderSlack    Provider = "slack"
	ProviderTeams    Provider = "teams"
	ProviderTelegram Provider = "telegram"
	ProviderEmail    Provider = "email"
	ProviderWebhook  Provider = "webhook"
	// ProviderSplunk delivers events to a Splunk HTTP Event Collector (HEC).
	// It is a notification-category provider on purpose: outbound SIEM delivery
	// rides the same notification fan-out (outbox + event/severity filters) as
	// Slack/Teams/webhook. The UI groups it under "SIEM", but the domain
	// category must stay Notification or the notification dispatch — which
	// filters on CategoryNotification — would never route events to it.
	ProviderSplunk Provider = "splunk"
)

// String returns the string representation of the provider.
func (p Provider) String() string {
	return string(p)
}

// IsValid checks if the provider is valid.
func (p Provider) IsValid() bool {
	switch p {
	// SCM
	case ProviderGitHub, ProviderGitLab, ProviderBitbucket, ProviderAzureDevOps:
		return true
	// Security
	case ProviderWiz, ProviderSnyk, ProviderTenable, ProviderCrowdStrike, ProviderDefectDojo:
		return true
	// Cloud
	case ProviderAWS, ProviderGCP, ProviderAzure:
		return true
	// Ticketing
	case ProviderJira, ProviderLinear, ProviderAsana:
		return true
	// Notification
	case ProviderSlack, ProviderTeams, ProviderTelegram, ProviderEmail, ProviderWebhook, ProviderSplunk:
		return true
	default:
		return false
	}
}

// TenableConnectorEnabled is the one switch for the Tenable.sc connector
// (RFC-047), its sync controller and the license-aware coverage scheduler. It
// is on, as Beta: the connector runs as its own image,
// ghcr.io/openctemio/connector-tenable (openctemio/connector-tenable), paired
// like a sensor. Turning it off refuses new Tenable integrations
// (HasClient), stops registering the controllers (internal/server/workers.go) and,
// with the web flag TENABLE_CONNECTOR_ENABLED, hides the connector; stored
// rows are kept.
const TenableConnectorEnabled = true

// HasClient reports whether the platform has a working client for this
// provider — i.e. whether an integration of this provider can actually do
// something once connected.
//
// IsValid is deliberately wider: it also accepts providers that are declared
// (so rows created before this check keep loading) but have no client code
// yet. Creating a new integration requires HasClient, so nothing is accepted
// that would then silently do nothing.
//
// Keep this list in step with the code that consumes each provider:
//   - SCM: internal/infra/scm (GitHub, GitLab, Bitbucket, Azure DevOps)
//   - Security: DefectDojo sync
//   - Ticketing: Jira (internal/infra/jira)
//   - Notification: internal/infra/notifier (incl. the Splunk HEC sink)
//
// Declared without a client: Wiz, Snyk, CrowdStrike, AWS, GCP, Azure,
// Linear, Asana. Tenable has a client only while TenableConnectorEnabled.
func (p Provider) HasClient() bool {
	switch p {
	case ProviderGitHub, ProviderGitLab, ProviderBitbucket, ProviderAzureDevOps:
		return true
	case ProviderDefectDojo:
		return true
	case ProviderTenable:
		return TenableConnectorEnabled
	case ProviderJira:
		return true
	case ProviderSlack, ProviderTeams, ProviderTelegram, ProviderEmail, ProviderWebhook, ProviderSplunk:
		return true
	default:
		return false
	}
}

// Category returns the category for this provider.
func (p Provider) Category() Category {
	switch p {
	case ProviderGitHub, ProviderGitLab, ProviderBitbucket, ProviderAzureDevOps:
		return CategorySCM
	case ProviderWiz, ProviderSnyk, ProviderTenable, ProviderCrowdStrike, ProviderDefectDojo:
		return CategorySecurity
	case ProviderAWS, ProviderGCP, ProviderAzure:
		return CategoryCloud
	case ProviderJira, ProviderLinear, ProviderAsana:
		return CategoryTicketing
	case ProviderSlack, ProviderTeams, ProviderTelegram, ProviderEmail, ProviderWebhook, ProviderSplunk:
		return CategoryNotification
	default:
		return CategoryCustom
	}
}

// Status represents the integration connection status.
type Status string

const (
	StatusPending      Status = "pending"
	StatusConnected    Status = "connected"
	StatusDisconnected Status = "disconnected"
	StatusError        Status = "error"
	StatusExpired      Status = "expired"
	StatusDisabled     Status = "disabled"
)

// String returns the string representation of the status.
func (s Status) String() string {
	return string(s)
}

// IsValid checks if the status is valid.
func (s Status) IsValid() bool {
	switch s {
	case StatusPending, StatusConnected, StatusDisconnected, StatusError, StatusExpired, StatusDisabled:
		return true
	default:
		return false
	}
}

// AuthType represents the authentication type.
type AuthType string

const (
	AuthTypeToken   AuthType = "token"
	AuthTypeOAuth   AuthType = "oauth"
	AuthTypeAPIKey  AuthType = "api_key"
	AuthTypeBasic   AuthType = "basic"
	AuthTypeApp     AuthType = "app"
	AuthTypeIAMRole AuthType = "iam_role"
)

// String returns the string representation of the auth type.
func (a AuthType) String() string {
	return string(a)
}

// IsValid checks if the auth type is valid.
func (a AuthType) IsValid() bool {
	switch a {
	case AuthTypeToken, AuthTypeOAuth, AuthTypeAPIKey, AuthTypeBasic, AuthTypeApp, AuthTypeIAMRole:
		return true
	default:
		return false
	}
}

// Stats represents integration statistics.
type Stats struct {
	TotalAssets       int `json:"total_assets"`
	TotalFindings     int `json:"total_findings"`
	TotalRepositories int `json:"total_repositories,omitempty"`
}

// Integration represents a connection to an external service.
type Integration struct {
	id          ID
	tenantID    ID
	name        string
	description string

	// Classification
	category Category
	provider Provider

	// Connection status
	status        Status
	statusMessage string
	// statusCode is the machine code of the last failure (the
	// INTEGRATION_* codes of pkg/apierror), empty when connected or
	// unknown. The client words the failure from it; statusMessage is the
	// safe English fallback.
	statusCode string

	// Authentication
	authType             AuthType
	baseURL              string
	credentialsEncrypted string

	// scopeHeldAt: since when what the connector syncs waits for somebody
	// with access to all assets before it may enter the scope; nil: it may.
	scopeHeldAt *time.Time

	// Sync tracking
	lastSyncAt          *time.Time
	nextSyncAt          *time.Time
	syncIntervalMinutes int
	syncError           string

	// Flexible configuration
	config   map[string]any
	metadata map[string]any

	// Statistics
	stats Stats

	// Timestamps
	createdAt time.Time
	updatedAt time.Time
	createdBy *ID
}

// NewIntegration creates a new integration.
func NewIntegration(
	id ID,
	tenantID ID,
	name string,
	category Category,
	provider Provider,
	authType AuthType,
) *Integration {
	now := time.Now()
	return &Integration{
		id:                  id,
		tenantID:            tenantID,
		name:                name,
		category:            category,
		provider:            provider,
		authType:            authType,
		status:              StatusPending,
		syncIntervalMinutes: 60,
		config:              make(map[string]any),
		metadata:            make(map[string]any),
		stats:               Stats{},
		createdAt:           now,
		updatedAt:           now,
	}
}

// Reconstruct creates an integration from stored data.
func Reconstruct(
	id ID,
	tenantID ID,
	name string,
	description string,
	category Category,
	provider Provider,
	status Status,
	statusMessage string,
	authType AuthType,
	baseURL string,
	credentialsEncrypted string,
	lastSyncAt *time.Time,
	nextSyncAt *time.Time,
	syncIntervalMinutes int,
	syncError string,
	config map[string]any,
	metadata map[string]any,
	stats Stats,
	createdAt time.Time,
	updatedAt time.Time,
	createdBy *ID,
) *Integration {
	if config == nil {
		config = make(map[string]any)
	}
	if metadata == nil {
		metadata = make(map[string]any)
	}
	return &Integration{
		id:                   id,
		tenantID:             tenantID,
		name:                 name,
		description:          description,
		category:             category,
		provider:             provider,
		status:               status,
		statusMessage:        statusMessage,
		authType:             authType,
		baseURL:              baseURL,
		credentialsEncrypted: credentialsEncrypted,
		lastSyncAt:           lastSyncAt,
		nextSyncAt:           nextSyncAt,
		syncIntervalMinutes:  syncIntervalMinutes,
		syncError:            syncError,
		config:               config,
		metadata:             metadata,
		stats:                stats,
		createdAt:            createdAt,
		updatedAt:            updatedAt,
		createdBy:            createdBy,
	}
}

// Getters

func (i *Integration) ID() ID                       { return i.id }
func (i *Integration) TenantID() ID                 { return i.tenantID }
func (i *Integration) Name() string                 { return i.name }
func (i *Integration) Description() string          { return i.description }
func (i *Integration) Category() Category           { return i.category }
func (i *Integration) Provider() Provider           { return i.provider }
func (i *Integration) Status() Status               { return i.status }
func (i *Integration) StatusMessage() string        { return i.statusMessage }
func (i *Integration) StatusCode() string           { return i.statusCode }
func (i *Integration) AuthType() AuthType           { return i.authType }
func (i *Integration) BaseURL() string              { return i.baseURL }
func (i *Integration) CredentialsEncrypted() string { return i.credentialsEncrypted }
func (i *Integration) LastSyncAt() *time.Time       { return i.lastSyncAt }
func (i *Integration) NextSyncAt() *time.Time       { return i.nextSyncAt }
func (i *Integration) SyncIntervalMinutes() int     { return i.syncIntervalMinutes }
func (i *Integration) SyncError() string            { return i.syncError }
func (i *Integration) Config() map[string]any       { return i.config }
func (i *Integration) Metadata() map[string]any     { return i.metadata }
func (i *Integration) Stats() Stats                 { return i.stats }
func (i *Integration) CreatedAt() time.Time         { return i.createdAt }
func (i *Integration) UpdatedAt() time.Time         { return i.updatedAt }
func (i *Integration) CreatedBy() *ID               { return i.createdBy }

// IsSCM returns true if this is an SCM integration.
func (i *Integration) IsSCM() bool {
	return i.category == CategorySCM
}

// IsConnected returns true if the integration is connected.
func (i *Integration) IsConnected() bool {
	return i.status == StatusConnected
}

// Setters/Mutations

func (i *Integration) SetName(name string) {
	i.name = name
	i.updatedAt = time.Now()
}

func (i *Integration) SetDescription(description string) {
	i.description = description
	i.updatedAt = time.Now()
}

func (i *Integration) SetBaseURL(baseURL string) {
	i.baseURL = baseURL
	i.updatedAt = time.Now()
}

func (i *Integration) SetCredentials(encrypted string) {
	i.credentialsEncrypted = encrypted
	i.updatedAt = time.Now()
}

func (i *Integration) SetStatus(status Status) {
	i.status = status
	i.updatedAt = time.Now()
}

func (i *Integration) SetStatusMessage(message string) {
	i.statusMessage = message
	i.statusCode = ""
	i.updatedAt = time.Now()
}

// SetConnected records a successful connection. A disabled integration stays
// disabled: only EnableIntegration (which resets the status to pending first)
// brings it back, never a read, a test or a sync.
func (i *Integration) SetConnected() {
	if i.status != StatusDisabled {
		i.status = StatusConnected
	}
	i.statusMessage = ""
	i.statusCode = ""
	i.syncError = ""
	now := time.Now()
	i.lastSyncAt = &now
	i.updatedAt = now
}

// EndProof forgets the last connection test: the address, the account or the
// token changed, so what it proved is about another login. The connection is
// not tested until its next test; a disabled one stays disabled.
func (i *Integration) EndProof() {
	i.lastSyncAt, i.nextSyncAt = nil, nil
	i.updatedAt = time.Now()
	if i.status == StatusDisabled {
		return
	}
	i.status = StatusPending
	i.statusMessage, i.statusCode, i.syncError = "", "", ""
}

// SetUnanswered records a connection test that got no answer: neither good nor
// refused. A login that was never proven stays "not tested"; one that was is
// an error. Either way it is tested again at next.
func (i *Integration) SetUnanswered(code, message string, next time.Time) {
	untested := i.lastSyncAt == nil
	i.SetFailure(code, message)
	if i.status == StatusDisabled {
		return
	}
	if untested {
		i.status, i.lastSyncAt = StatusPending, nil
	}
	i.nextSyncAt = &next
}

// AwaitsAnswer reports whether the connection is not usable now but is tested
// again by itself, because its service did not answer. Only a connection test
// sets the time of the next one on such a connection.
func (i *Integration) AwaitsAnswer() bool {
	return i.nextSyncAt != nil && (i.status == StatusPending || i.status == StatusError)
}

// SetConnectedWithWarning records a successful connection that carries a
// warning (a code and its details): the status is connected, as after
// SetConnected, and the next clean test clears the warning.
func (i *Integration) SetConnectedWithWarning(code, message string) {
	i.SetConnected()
	i.statusCode = code
	i.statusMessage = message
}

// SetFailure records a failed connection with its code and a safe
// sentence (never the upstream error's text; that goes to the log). A
// disabled integration stays disabled; the reason is still recorded.
func (i *Integration) SetFailure(code, message string) {
	if i.status != StatusDisabled {
		i.status = StatusError
	}
	i.statusCode = code
	i.syncError = message
	i.statusMessage = message
	now := time.Now()
	i.lastSyncAt = &now
	i.updatedAt = now
}

// StatusCodeDisabledByUser is the status code of a connection a member turned
// off. Its message is "Disabled by user at <RFC 3339 time, UTC>": clients word
// the code in the reader's language and take the time from the message.
const StatusCodeDisabledByUser = "INTEGRATION_DISABLED_BY_USER"

// SetDisabledByUser turns the connection off at the given time, with its
// stable code and an English message that carries the time.
func (i *Integration) SetDisabledByUser(at time.Time) {
	i.status = StatusDisabled
	i.statusMessage = "Disabled by user at " + at.UTC().Format(time.RFC3339)
	i.statusCode = StatusCodeDisabledByUser
	i.updatedAt = time.Now()
}

// StatusCodeDisconnectedKeepHistory is the status code of a tracker
// connection that was disconnected with "Disconnect and keep history": it is
// off, its credentials are gone, and the issue links it made stay as
// read-only history.
const StatusCodeDisconnectedKeepHistory = "INTEGRATION_DISCONNECTED_KEEP_HISTORY"

// DisconnectKeepHistory turns the connection off for good and drops its
// stored credentials, so nothing can reach the tracker with it again until
// new credentials are saved. Its links and settings are kept.
func (i *Integration) DisconnectKeepHistory(at time.Time) {
	i.status = StatusDisabled
	i.statusMessage = "Disconnected at " + at.UTC().Format(time.RFC3339) + "; issue links kept as history"
	i.statusCode = StatusCodeDisconnectedKeepHistory
	i.credentialsEncrypted = ""
	i.updatedAt = time.Now()
}

// RestoreStatusCode sets the stored failure code when the integration is
// read back from storage.
func (i *Integration) RestoreStatusCode(code string) { i.statusCode = code }

// ConnectorSettings are what a connector syncs with and whether it may add to
// the scope, as read before a change of them.
type ConnectorSettings struct {
	Config               map[string]any
	BaseURL              string
	CredentialsEncrypted string
	ScopeHeldAt          *time.Time
}

// ConnectorSettings returns the settings as they are now.
func (i *Integration) ConnectorSettings() ConnectorSettings {
	return ConnectorSettings{Config: i.config, BaseURL: i.baseURL, CredentialsEncrypted: i.credentialsEncrypted, ScopeHeldAt: i.scopeHeldAt}
}

// ScopeHoldChange is what saving a connector's settings does to its hold.
type ScopeHoldChange string

const (
	ScopeHoldKeep    ScopeHoldChange = "keep"
	ScopeHoldSet     ScopeHoldChange = "hold"
	ScopeHoldRelease ScopeHoldChange = "release"
)

// ScopeHeldAt is since when the connector adds nothing to the scope (nil: it may).
func (i *Integration) ScopeHeldAt() *time.Time { return i.scopeHeldAt }

// SetScopeHeldAt sets the mark read from storage or just stored. An update of
// the integration does not write it.
func (i *Integration) SetScopeHeldAt(at *time.Time) { i.scopeHeldAt = at }

func (i *Integration) SetDisconnected() {
	i.status = StatusDisconnected
	i.updatedAt = time.Now()
}

func (i *Integration) SetSyncInterval(minutes int) {
	i.syncIntervalMinutes = minutes
	i.updatedAt = time.Now()
}

// SetNextSyncAt sets when the next scheduled sync is due (nil: not scheduled).
func (i *Integration) SetNextSyncAt(t *time.Time) {
	i.nextSyncAt = t
	i.updatedAt = time.Now()
}

// syncIntervalOrDefault returns the configured sync interval, defaulting to 60
// minutes when unset so a scheduled integration always advances.
func (i *Integration) syncIntervalOrDefault() time.Duration {
	m := i.syncIntervalMinutes
	if m <= 0 {
		m = 60
	}
	return time.Duration(m) * time.Minute
}

// RecordSyncSuccess stamps a successful scheduled sync: lastSyncAt=now,
// nextSyncAt=now+interval, and clears any prior sync error. Status is left
// unchanged (a connected integration stays connected).
func (i *Integration) RecordSyncSuccess() {
	now := time.Now()
	next := now.Add(i.syncIntervalOrDefault())
	i.lastSyncAt = &now
	i.nextSyncAt = &next
	i.syncError = ""
	i.updatedAt = now
}

// RecordSyncFailure records a failed scheduled sync but keeps the integration
// scheduled — nextSyncAt still advances so it retries next interval rather than
// hammering. Only the syncError message is set; the status is not flipped for a
// transient sync error.
func (i *Integration) RecordSyncFailure(errMsg string) {
	now := time.Now()
	next := now.Add(i.syncIntervalOrDefault())
	i.lastSyncAt = &now
	i.nextSyncAt = &next
	i.syncError = errMsg
	i.updatedAt = now
}

func (i *Integration) SetConfig(config map[string]any) {
	i.config = config
	i.updatedAt = time.Now()
}

func (i *Integration) SetMetadata(metadata map[string]any) {
	i.metadata = metadata
	i.updatedAt = time.Now()
}

func (i *Integration) SetStats(stats Stats) {
	i.stats = stats
	i.updatedAt = time.Now()
}

func (i *Integration) UpdateLastSync() {
	now := time.Now()
	i.lastSyncAt = &now
	i.updatedAt = now
}

// StatusCodeMissingRights is the status code of a connected tracker whose
// account lacks a right in the default project. The connection stays
// connected; the message lists the missing rights as comma-separated tokens
// (see_project, create_issues, add_comments, move_issues).
const StatusCodeMissingRights = "INTEGRATION_MISSING_RIGHTS"

// StatusCodeRightsNotChecked is the status code of a connected tracker that
// accepted the login but did not say which rights the account has in the
// default project.
const StatusCodeRightsNotChecked = "INTEGRATION_RIGHTS_NOT_CHECKED"
