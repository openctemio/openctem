package jira

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// stubIntegrationRepo implements integration.Repository by embedding the
// interface (so unimplemented methods panic if ever called) and overriding
// only ListByProvider, which is the resolver's single dependency.
type stubIntegrationRepo struct {
	integration.Repository
	byProvider []*integration.Integration
	err        error
}

func (s *stubIntegrationRepo) ListByProvider(_ context.Context, _ integration.ID, _ integration.Provider) ([]*integration.Integration, error) {
	return s.byProvider, s.err
}

func newJiraIntegration(t *testing.T, status integration.Status, baseURL, creds string, config map[string]any) *integration.Integration {
	t.Helper()
	id := shared.NewID()
	tenantID := shared.NewID()
	intg := integration.Reconstruct(
		id, tenantID, "Jira", "", integration.CategoryTicketing, integration.ProviderJira,
		status, "", integration.AuthTypeToken, baseURL, creds,
		nil, nil, 60, "", config, nil, integration.Stats{},
		time.Now(), time.Now(), nil,
	)
	return intg
}

func newResolver(repo integration.Repository) *IntegrationClientResolver {
	// nil encryptor → plaintext passthrough, matching dev behaviour.
	return NewIntegrationClientResolver(repo, nil, logger.NewNop())
}

func TestResolve_NoIntegrations_ReturnsSentinel(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{byProvider: nil})
	_, err := r.Resolve(context.Background(), shared.NewID())
	if !errors.Is(err, appjira.ErrNoTicketingIntegration) {
		t.Fatalf("want ErrNoTicketingIntegration, got %v", err)
	}
	if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("sentinel must wrap ErrValidation for 4xx mapping, got %v", err)
	}
}

func TestResolve_SkipsNonConnected(t *testing.T) {
	disconnected := newJiraIntegration(t, integration.StatusDisconnected,
		"https://acme.atlassian.net", `{"email":"a@b.com","api_token":"tok"}`, nil)
	r := newResolver(&stubIntegrationRepo{byProvider: []*integration.Integration{disconnected}})
	_, err := r.Resolve(context.Background(), shared.NewID())
	if !errors.Is(err, appjira.ErrNoTicketingIntegration) {
		t.Fatalf("disconnected integration must be skipped, got %v", err)
	}
}

func TestResolve_JSONCredentials(t *testing.T) {
	intg := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", `{"email":"sec@acme.com","api_token":"abc123"}`, nil)
	r := newResolver(&stubIntegrationRepo{byProvider: []*integration.Integration{intg}})
	client, err := r.Resolve(context.Background(), shared.NewID())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil client")
	}
}

func TestResolve_BareTokenWithConfigEmail(t *testing.T) {
	intg := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", "rawtoken", map[string]any{"email": "sec@acme.com"})
	r := newResolver(&stubIntegrationRepo{byProvider: []*integration.Integration{intg}})
	if _, err := r.Resolve(context.Background(), shared.NewID()); err != nil {
		t.Fatalf("resolve with bare token + config email: %v", err)
	}
}

func TestResolve_BareTokenMissingEmail_Skipped(t *testing.T) {
	intg := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", "rawtoken", nil)
	r := newResolver(&stubIntegrationRepo{byProvider: []*integration.Integration{intg}})
	_, err := r.Resolve(context.Background(), shared.NewID())
	if !errors.Is(err, appjira.ErrNoTicketingIntegration) {
		t.Fatalf("missing email integration must be skipped → sentinel, got %v", err)
	}
}

func TestResolveCredentials_LegacyPackedForm(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{})
	intg := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", "sec@acme.com:tok123", nil)
	email, token, err := r.resolveCredentials(intg)
	if err != nil {
		t.Fatalf("resolveCredentials: %v", err)
	}
	if email != "sec@acme.com" || token != "tok123" {
		t.Fatalf("packed form parse wrong: email=%q token=%q", email, token)
	}
}

func TestBuildClient_RejectsNonHTTPSBaseURL(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{})
	intg := newJiraIntegration(t, integration.StatusConnected,
		"http://acme.atlassian.net", `{"email":"a@b.com","api_token":"t"}`, nil)
	if _, err := r.buildClient(intg); err == nil {
		t.Fatal("expected non-https base URL to be rejected")
	}
}

func TestTestTicketingConnection_RejectsNonJiraProvider(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{})
	intg := integration.Reconstruct(
		shared.NewID(), shared.NewID(), "Linear", "", integration.CategoryTicketing, integration.ProviderLinear,
		integration.StatusPending, "", integration.AuthTypeToken, "", "tok",
		nil, nil, 60, "", nil, nil, integration.Stats{},
		time.Now(), time.Now(), nil,
	)
	_, err := r.TestTicketingConnection(context.Background(), intg)
	if !errors.Is(err, integration.ErrProviderNotSupported) {
		t.Fatalf("want ErrProviderNotSupported for a non-Jira provider, got %v", err)
	}
}

func TestTestTicketingConnection_MissingEmailFails(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{})
	intg := newJiraIntegration(t, integration.StatusPending,
		"https://acme.atlassian.net", "rawtoken", nil)
	if _, err := r.TestTicketingConnection(context.Background(), intg); err == nil {
		t.Fatal("an integration without an account email must not test as connected")
	}
}

func TestTestTicketingConnection_NoBaseURLFails(t *testing.T) {
	r := newResolver(&stubIntegrationRepo{})
	intg := newJiraIntegration(t, integration.StatusPending,
		"", `{"email":"a@b.com","api_token":"t"}`, nil)
	if _, err := r.TestTicketingConnection(context.Background(), intg); err == nil {
		t.Fatal("an integration without a base URL must not test as connected")
	}
}

// The client and the mapping come from the same integration: when the first
// connected integration cannot build a client, the mapping must not be read
// from it while the client comes from the next one.
func TestResolveMapping_SameIntegrationAsTheClient(t *testing.T) {
	broken := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", "rawtoken", map[string]any{"ticketing": map[string]any{"project_key": "BAD"}})
	good := newJiraIntegration(t, integration.StatusConnected,
		"https://acme.atlassian.net", `{"email":"sec@acme.com","api_token":"abc"}`,
		map[string]any{"ticketing": map[string]any{"project_key": "GOOD"}})
	r := newResolver(&stubIntegrationRepo{byProvider: []*integration.Integration{broken, good}})
	if _, err := r.Resolve(context.Background(), shared.NewID()); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	m, err := r.ResolveMapping(context.Background(), shared.NewID())
	if err != nil {
		t.Fatalf("mapping: %v", err)
	}
	if m.DefaultProjectKey != "GOOD" {
		t.Fatalf("mapping came from another integration than the client: %q", m.DefaultProjectKey)
	}
}

func TestTestTicketingConnection_ChecksLoginThenProjectRights(t *testing.T) {
	site := jiraSite(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"accountId":"5b10"}`)
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/api/2/mypermissions" || r.URL.Query().Get("projectKey") != "SEC" {
			t.Errorf("unexpected request %s", r.URL.String())
		}
		_, _ = io.WriteString(w, `{"permissions":{"BROWSE_PROJECTS":{"havePermission":true},"CREATE_ISSUES":{"havePermission":false},"ADD_COMMENTS":{"havePermission":true},"TRANSITION_ISSUES":{"havePermission":true}}}`)
	})
	defer site.Close()

	r := newResolver(&stubIntegrationRepo{})
	r.newClient = func(baseURL, email, token string) (*Client, error) {
		return newTestClient(site.URL, site.Client()), nil
	}
	creds := `{"email":"a@b.com","api_token":"tok"}`

	withProject := newJiraIntegration(t, integration.StatusPending, "https://acme.atlassian.net", creds,
		map[string]any{"ticketing": map[string]any{"project_key": "SEC"}})
	res, err := r.TestTicketingConnection(context.Background(), withProject)
	if err != nil || len(res.MissingRights) != 1 || res.MissingRights[0] != appjira.RightCreateIssues {
		t.Fatalf("with project: %+v err=%v", res, err)
	}

	// Jira does not answer about the rights: the login is good, the rights
	// are not known.
	down := jiraSite(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"accountId":"5b10"}`)
	}, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	defer down.Close()
	up := r.newClient
	r.newClient = func(string, string, string) (*Client, error) { return newTestClient(down.URL, down.Client()), nil }
	if res, err = r.TestTicketingConnection(context.Background(), withProject); err != nil || !res.RightsNotChecked || len(res.MissingRights) != 0 {
		t.Fatalf("rights not answered: %+v err=%v", res, err)
	}
	r.newClient = up

	// No default project: nothing to check, no warning.
	noProject := newJiraIntegration(t, integration.StatusPending, "https://acme.atlassian.net", creds, nil)
	res, err = r.TestTicketingConnection(context.Background(), noProject)
	if err != nil || len(res.MissingRights) != 0 || res.RightsNotChecked {
		t.Fatalf("no project: %+v err=%v", res, err)
	}
}

// A connection that waits for Jira is told apart from one that does not work,
// and a working one is used before it.
func TestResolve_WaitingConnection(t *testing.T) {
	creds := `{"email":"a@b.com","api_token":"tok"}`
	next := time.Now().Add(time.Minute)
	waits := newJiraIntegration(t, integration.StatusPending, "https://a.atlassian.net", creds, nil)
	waits.SetNextSyncAt(&next)
	refused := newJiraIntegration(t, integration.StatusError, "https://b.atlassian.net", creds, nil)
	works := newJiraIntegration(t, integration.StatusConnected, "https://c.atlassian.net", creds, nil)
	resolve := func(list ...*integration.Integration) error {
		_, err := newResolver(&stubIntegrationRepo{byProvider: list}).Resolve(context.Background(), shared.NewID())
		return err
	}
	var w *appjira.ConnectionWaitingError
	if err := resolve(refused, waits); !errors.As(err, &w) || w.IntegrationID != waits.ID() {
		t.Fatalf("waiting: %v", err)
	}
	if err := resolve(waits, works); err != nil {
		t.Fatalf("a working connection was not used: %v", err)
	}
	if err := resolve(refused); errors.As(err, &w) || !errors.Is(err, appjira.ErrNoTicketingIntegration) {
		t.Fatalf("refused: %v", err)
	}
}
