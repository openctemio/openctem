package jira

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// clientAdapter adapts the concrete infra *Client to the app-layer
// appjira.Client interface (the two packages declare distinct
// CreateIssueInput/Result types, so the conversion happens here).
type clientAdapter struct {
	c *Client
	// integrationID names the integration the client was built from, so a
	// mapping profile of that integration can be found.
	integrationID shared.ID
}

func (a clientAdapter) CreateIssue(ctx context.Context, in appjira.CreateIssueInput) (*appjira.CreateIssueResult, error) {
	res, err := a.c.CreateIssue(ctx, CreateIssueInput{
		ProjectKey:  in.ProjectKey,
		Summary:     in.Summary,
		Description: in.Description,
		IssueType:   in.IssueType,
		IssueTypeID: in.IssueTypeID,
		Priority:    in.Priority,
		Labels:      in.Labels,
		ParentKey:   in.ParentKey,
		Marker:      infraMarker(in.Marker),
	})
	if err != nil {
		var fr *FieldRejectedError
		if errors.As(err, &fr) {
			if out := appjira.NewFieldRejectedError(fr.Fields); out != nil {
				return nil, out
			}
		}
		return nil, err
	}
	return &appjira.CreateIssueResult{
		ID:        res.ID,
		Key:       res.Key,
		BrowseURL: res.BrowseURL,
	}, nil
}

func (a clientAdapter) GetIssueStatus(ctx context.Context, issueKey string) (string, error) {
	return a.c.GetIssueStatus(ctx, issueKey)
}

func (a clientAdapter) TransitionToStatus(ctx context.Context, issueKey, targetStatus, comment string) error {
	err := a.c.TransitionToStatus(ctx, issueKey, targetStatus, comment)
	// Map the infra sentinel to the app-layer one so the caller can fall back
	// to a comment without importing this package.
	if errors.Is(err, ErrNoMatchingTransition) {
		return appjira.ErrNoMatchingTransition
	}
	return err
}

func (a clientAdapter) AddComment(ctx context.Context, issueKey, body string) (string, error) {
	return a.c.AddComment(ctx, issueKey, body)
}

func (a clientAdapter) ListProjects(ctx context.Context) ([]appjira.ProjectRef, error) {
	projects, err := a.c.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	refs := make([]appjira.ProjectRef, 0, len(projects))
	for _, p := range projects {
		refs = append(refs, appjira.ProjectRef{ID: p.ID, Key: p.Key, Name: p.Name})
	}
	return refs, nil
}

func (a clientAdapter) SiteURL() string { return a.c.SiteURL() }

func (a clientAdapter) SearchIssues(ctx context.Context, text string, projects []string, max int) ([]appjira.IssueRef, error) {
	issues, err := a.c.SearchIssues(ctx, text, projects, max)
	if err != nil {
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			return nil, &httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusTooManyRequests}
		}
		return nil, err
	}
	refs := make([]appjira.IssueRef, 0, len(issues))
	for _, i := range issues {
		refs = append(refs, appjira.IssueRef{Key: i.Key, Summary: i.Summary, Type: i.Type, Status: i.Status, URL: i.BrowseURL})
	}
	return refs, nil
}

func (a clientAdapter) TestConnection(ctx context.Context) error {
	return a.c.TestConnection(ctx)
}

// IntegrationClientResolver resolves a per-tenant Jira client from the tenant's
// ticketing integration. It mirrors the per-tenant SMTP resolver: load the
// tenant's active integration, decrypt its credentials, and build a client on
// demand. Without this, outbound ticket creation is inert (the SyncService is
// wired with a nil static client in production).
type IntegrationClientResolver struct {
	integrationRepo integration.Repository
	decrypt         func(string) (string, error)
	switches        ticketsync.Repository
	logger          *logger.Logger
	// coverage tells the issue type check which destinations have a
	// published mapping profile.
	coverage ProfileCoverage
	// newClient builds a client (NewClient; replaced in tests to reach a
	// local server).
	newClient func(baseURL, email, token string) (*Client, error)
}

// NewIntegrationClientResolver creates a resolver. The encryptor is used to
// decrypt the stored Jira API token; a nil encryptor falls back to treating
// credentials as plaintext (dev only), matching IntegrationService behaviour.
func NewIntegrationClientResolver(repo integration.Repository, encryptor crypto.Encryptor, log *logger.Logger) *IntegrationClientResolver {
	decrypt := func(s string) (string, error) { return s, nil }
	if encryptor != nil {
		decrypt = encryptor.DecryptString
	}
	return &IntegrationClientResolver{
		integrationRepo: repo,
		decrypt:         decrypt,
		logger:          log.With("component", "jira_client_resolver"),
	}
}

// Compile-time check that the resolver satisfies the app-layer interface.
var _ appjira.ClientResolver = (*IntegrationClientResolver)(nil)

// Resolve returns a Jira client for the tenant's first connected Jira
// integration. Returns appjira.ErrNoTicketingIntegration when none is usable.
func (r *IntegrationClientResolver) Resolve(ctx context.Context, tenantID shared.ID) (appjira.Client, error) {
	_, client, err := r.pick(ctx, tenantID)
	return client, err
}

// pick selects the tenant's Jira integration for outbound ticketing: the first
// connected one whose client builds. Resolve and ResolveMapping both use it, so
// the client and the mapping always come from the same integration.
func (r *IntegrationClientResolver) pick(ctx context.Context, tenantID shared.ID) (*integration.Integration, appjira.Client, error) {
	integrations, err := r.integrationRepo.ListByProvider(ctx, tenantID, integration.ProviderJira)
	if err != nil {
		return nil, nil, fmt.Errorf("list jira integrations: %w", err)
	}
	var waiting *appjira.ConnectionWaitingError
	for _, intg := range integrations {
		if intg.Status() != integration.StatusConnected {
			if waiting == nil && intg.AwaitsAnswer() {
				waiting = &appjira.ConnectionWaitingError{IntegrationID: intg.ID()}
			}
			continue
		}
		client, err := r.buildClient(intg)
		if err != nil {
			// Skip misconfigured integrations rather than failing hard — a
			// tenant may have several, only some usable. The reason is logged.
			r.logger.Warn("skipping jira integration: cannot build client",
				"integration_id", intg.ID().String(),
				"tenant_id", tenantID.String(),
				"error", err,
			)
			continue
		}
		return intg, client, nil
	}
	if waiting != nil {
		return nil, nil, waiting
	}
	return nil, nil, appjira.ErrNoTicketingIntegration
}

// byID loads one Jira integration of the tenant. Another tenant's
// integration, a missing one or another provider is
// appjira.ErrNoTicketingIntegration (never a fallback to another one).
func (r *IntegrationClientResolver) byID(ctx context.Context, tenantID, integrationID shared.ID) (*integration.Integration, error) {
	intg, err := r.integrationRepo.GetByTenantAndID(ctx, tenantID, integrationID)
	if err != nil {
		if errors.Is(err, integration.ErrIntegrationNotFound) || errors.Is(err, shared.ErrNotFound) {
			return nil, appjira.ErrNoTicketingIntegration
		}
		return nil, fmt.Errorf("load jira integration: %w", err)
	}
	if intg.TenantID() != tenantID || intg.Provider() != integration.ProviderJira {
		return nil, appjira.ErrNoTicketingIntegration
	}
	return intg, nil
}

// ResolveByID returns the client of one named Jira integration of the
// tenant; it must be connected. Calls that act on an existing link or an
// inbound delivery use it, so the issue is always reached on the site that
// owns it.
func (r *IntegrationClientResolver) ResolveByID(ctx context.Context, tenantID, integrationID shared.ID) (appjira.Client, error) {
	intg, err := r.byID(ctx, tenantID, integrationID)
	if err != nil {
		return nil, err
	}
	if intg.AwaitsAnswer() {
		return nil, &appjira.ConnectionWaitingError{IntegrationID: intg.ID()}
	}
	if intg.Status() != integration.StatusConnected {
		return nil, appjira.ErrNoTicketingIntegration
	}
	return r.buildClient(intg)
}

// ResolveMappingByID loads the mapping of one named Jira integration of the
// tenant, in any status, with its site URL.
func (r *IntegrationClientResolver) ResolveMappingByID(ctx context.Context, tenantID, integrationID shared.ID) (appjira.MappingConfig, error) {
	intg, err := r.byID(ctx, tenantID, integrationID)
	if err != nil {
		return appjira.MappingConfig{}, err
	}
	return r.withSwitches(ctx, intg), nil
}

// SetSwitches wires the store of the connections' switches (nil: every
// switch is off).
func (r *IntegrationClientResolver) SetSwitches(repo ticketsync.Repository) { r.switches = repo }

// withSwitches is an integration's mapping with its switches. A failed read
// is carried on the mapping: only the writes that depend on a switch stop.
func (r *IntegrationClientResolver) withSwitches(ctx context.Context, intg *integration.Integration) appjira.MappingConfig {
	m := mappingOf(intg)
	if r.switches != nil {
		m.Switches, m.SwitchesErr = r.switches.Get(ctx, intg.TenantID(), intg.ID())
	}
	return m
}

// mappingOf is an integration's mapping with its site URL.
func mappingOf(intg *integration.Integration) appjira.MappingConfig {
	m := appjira.ParseMappingConfig(intg.Config())
	m.SiteURL = siteOf(intg)
	return m
}

// siteOf is an integration's base URL (no trailing slash).
func siteOf(intg *integration.Integration) string {
	baseURL := intg.BaseURL()
	if baseURL == "" {
		baseURL = stringFromMap(intg.Config(), "base_url")
	}
	return strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

// Compile-time check that the resolver also satisfies the mapping resolver.
var _ appjira.MappingResolver = (*IntegrationClientResolver)(nil)

// ResolveMapping loads the status/severity mapping for the tenant's first
// connected Jira integration (overlaying config.ticketing onto the defaults).
// Returns appjira.ErrNoTicketingIntegration when none is connected.
func (r *IntegrationClientResolver) ResolveMapping(ctx context.Context, tenantID shared.ID) (appjira.MappingConfig, error) {
	intg, _, err := r.pick(ctx, tenantID)
	if err != nil {
		return appjira.MappingConfig{}, err
	}
	return r.withSwitches(ctx, intg), nil
}

// TestTicketingConnection checks that a ticketing integration's own stored
// credentials authenticate against its Jira site. It is the only way a Jira
// integration reaches "connected" — which Resolve and ResolveMapping require —
// so without it a Jira integration created from the UI stayed pending and was
// skipped by every ticket operation.
//
// The client is built solely from intg (its base URL and decrypted
// credentials); the caller loads intg tenant-scoped, so no other tenant's
// credentials are involved.
func (r *IntegrationClientResolver) TestTicketingConnection(ctx context.Context, intg *integration.Integration) (appjira.ConnectionTestResult, error) {
	if intg.Provider() != integration.ProviderJira {
		return appjira.ConnectionTestResult{}, fmt.Errorf("%w: %s", integration.ErrProviderNotSupported, intg.Provider())
	}
	client, err := r.buildRawClient(intg)
	if err != nil {
		return appjira.ConnectionTestResult{}, err
	}
	if err := client.TestConnection(ctx); err != nil {
		return appjira.ConnectionTestResult{}, err
	}
	// Logged in. With a default project, check the rights the tickets need
	// there. A missing right is a warning, never a failure; so is a check
	// that could not be made.
	project := appjira.ParseMappingConfig(intg.Config()).DefaultProjectKey
	if project == "" {
		return appjira.ConnectionTestResult{}, nil
	}
	missing, cerr := client.CheckProjectRights(ctx, project)
	if cerr != nil {
		r.logger.Warn("jira project rights could not be checked",
			"integration_id", intg.ID().String(), "tenant_id", intg.TenantID().String(),
			"error", logger.SanitizeValue(cerr.Error()))
		return appjira.ConnectionTestResult{RightsNotChecked: true}, nil
	}
	return appjira.ConnectionTestResult{MissingRights: missing}, nil
}

// buildClient assembles a Jira client from an integration's base URL and
// decrypted credentials.
func (r *IntegrationClientResolver) buildClient(intg *integration.Integration) (appjira.Client, error) {
	c, err := r.buildRawClient(intg)
	if err != nil {
		return nil, err
	}
	return clientAdapter{c: c, integrationID: intg.ID()}, nil
}

// resolveCredentials extracts the Jira account email + API token from an
// integration. Jira Cloud basic auth needs both. Supported credential shapes,
// in priority order:
//
//  1. JSON object: {"email":"...","api_token":"..."} (preferred — the UI sends
//     this so both fields travel encrypted together).
//  2. Bare token string, with the email read from config/metadata["email"].
//  3. Legacy packed "email:token" string.
func (r *IntegrationClientResolver) resolveCredentials(intg *integration.Integration) (email, token string, err error) {
	raw := intg.CredentialsEncrypted()
	if raw == "" {
		return "", "", integration.ErrNoCredentials
	}

	dec, derr := r.decrypt(raw)
	if derr != nil {
		// Fail closed: never send an undecryptable value upstream.
		return "", "", integration.ErrCredentialsUnreadable
	}
	dec = strings.TrimSpace(dec)

	// Shape 1: JSON credentials.
	var creds struct {
		Email    string `json:"email"`
		APIToken string `json:"api_token"`
		Token    string `json:"token"`
	}
	if json.Unmarshal([]byte(dec), &creds) == nil && (creds.APIToken != "" || creds.Token != "") {
		email = creds.Email
		token = creds.APIToken
		if token == "" {
			token = creds.Token
		}
	} else {
		// Shape 2: bare token.
		token = dec
	}

	// Email fallback from non-sensitive config/metadata.
	if email == "" {
		email = stringFromMap(intg.Config(), "email")
	}
	if email == "" {
		email = stringFromMap(intg.Metadata(), "email")
	}

	// Shape 3: legacy "email:token" packed form.
	if email == "" && strings.Count(token, ":") == 1 {
		parts := strings.SplitN(token, ":", 2)
		if strings.Contains(parts[0], "@") {
			email, token = parts[0], parts[1]
		}
	}

	if token == "" {
		return "", "", fmt.Errorf("integration %s missing api token", intg.ID())
	}
	if email == "" {
		return "", "", fmt.Errorf("integration %s missing account email (store it in JSON credentials or config)", intg.ID())
	}
	return email, token, nil
}

// stringFromMap reads a string value from a map, tolerating a nil map.
func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
