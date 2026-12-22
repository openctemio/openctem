package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type testerStub struct {
	res   appjira.ConnectionTestResult
	err   error
	calls int
}

func (s *testerStub) TestTicketingConnection(context.Context, *integrationdom.Integration) (appjira.ConnectionTestResult, error) {
	s.calls++
	return s.res, s.err
}

func newTicketingSvc(intg *integrationdom.Integration, tester *testerStub) (*IntegrationService, *oneIntegrationRepo) {
	repo := &oneIntegrationRepo{intg: intg}
	svc := NewIntegrationService(repo, nil, crypto.NewNoOpEncryptor(), logger.NewNop())
	svc.SetTicketingConnectionTester(tester)
	return svc, repo
}

func TestTestIntegration_TicketingLoginRefusedIsAnError(t *testing.T) {
	intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
	intg.SetConnected()
	svc, repo := newTicketingSvc(intg, &testerStub{err: integrationdom.ErrCredentialsInvalid})
	got, err := svc.TestIntegration(context.Background(), intg.ID().String(), intg.TenantID().String())
	if err != nil {
		t.Fatal(err)
	}
	if got.Status() != integrationdom.StatusError || got.StatusCode() != string(apierror.CodeIntegrationAuthFailed) || repo.updated != 1 {
		t.Fatalf("status=%s code=%s updated=%d", got.Status(), got.StatusCode(), repo.updated)
	}
}

func TestTestIntegration_TicketingMissingRightsStayConnectedWithWarning(t *testing.T) {
	intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
	tester := &testerStub{res: appjira.ConnectionTestResult{MissingRights: []string{appjira.RightCreateIssues, appjira.RightMoveIssues}}}
	svc, _ := newTicketingSvc(intg, tester)
	got, err := svc.TestIntegration(context.Background(), intg.ID().String(), intg.TenantID().String())
	if err != nil {
		t.Fatal(err)
	}
	i := got.Integration
	if i.Status() != integrationdom.StatusConnected {
		t.Fatalf("status = %s, a missing right must not turn the connection off", i.Status())
	}
	if i.StatusCode() != integrationdom.StatusCodeMissingRights || i.StatusMessage() != "create_issues,move_issues" {
		t.Fatalf("warning = %q / %q", i.StatusCode(), i.StatusMessage())
	}

	// The next clean test clears the warning.
	tester.res = appjira.ConnectionTestResult{}
	if _, err := svc.TestIntegration(context.Background(), intg.ID().String(), intg.TenantID().String()); err != nil {
		t.Fatal(err)
	}
	if intg.StatusCode() != "" || intg.StatusMessage() != "" || intg.Status() != integrationdom.StatusConnected {
		t.Fatalf("warning not cleared: %q %q", intg.StatusCode(), intg.StatusMessage())
	}
}

func TestTestIntegration_TicketingOfAnotherTenantIsNotTested(t *testing.T) {
	intg := jiraWithTicketing(nil, nil)
	tester := &testerStub{}
	svc, _ := newTicketingSvc(intg, tester)
	_, err := svc.TestIntegration(context.Background(), intg.ID().String(), shared.NewID().String())
	if !errors.Is(err, shared.ErrNotFound) || tester.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, tester.calls)
	}
}

func TestUpdateIntegration_TicketingIsTestedAgainWhenAddressOrCredentialsChange(t *testing.T) {
	ctx := context.Background()
	str := func(s string) *string { return &s }
	cases := []struct {
		name  string
		input UpdateIntegrationInput
		want  int
	}{
		{"credentials", UpdateIntegrationInput{Credentials: str(`{"email":"a@b.test","api_token":"new"}`)}, 1},
		{"address and credentials", UpdateIntegrationInput{BaseURL: str("https://other.atlassian.net"), Credentials: str(`{"email":"a@b.test","api_token":"new"}`)}, 1},
		{"default project", UpdateIntegrationInput{Config: map[string]any{"ticketing": map[string]any{"project_key": "OPS"}}}, 1},
		{"name only", UpdateIntegrationInput{Name: str("Renamed")}, 0},
	}
	for _, c := range cases {
		intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
		intg.SetFailure("INTEGRATION_AUTH_FAILED", "x")
		tester := &testerStub{}
		svc, _ := newTicketingSvc(intg, tester)
		got, err := svc.UpdateIntegration(ctx, intg.ID().String(), intg.TenantID().String(), c.input)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if tester.calls != c.want {
			t.Fatalf("%s: tested %d times, want %d", c.name, tester.calls, c.want)
		}
		if c.want == 1 && got.Status() != integrationdom.StatusConnected {
			t.Fatalf("%s: status after a good test = %s", c.name, got.Status())
		}
	}
}

func TestUpdateIntegration_TicketingEditFailureIsRecordedNotLost(t *testing.T) {
	intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
	intg.SetConnected()
	tester := &testerStub{err: &httpsec.UpstreamStatusError{Provider: "jira", Status: 502}}
	svc, _ := newTicketingSvc(intg, tester)
	tok := `{"email":"a@b.test","api_token":"new"}`
	got, err := svc.UpdateIntegration(context.Background(), intg.ID().String(), intg.TenantID().String(), UpdateIntegrationInput{Credentials: &tok})
	if err != nil {
		t.Fatalf("a failed test is a status, not a refused edit: %v", err)
	}
	if got.Status() != integrationdom.StatusError || got.StatusCode() != string(apierror.CodeIntegrationUpstreamError) {
		t.Fatalf("status=%s code=%s", got.Status(), got.StatusCode())
	}
}

func TestUpdateIntegration_DisabledTicketingIsNotTested(t *testing.T) {
	intg := jiraWithTicketing(nil, nil)
	intg.DisconnectKeepHistory(time.Now())
	tester := &testerStub{}
	svc, _ := newTicketingSvc(intg, tester)
	name := "Renamed"
	tok := "x"
	if _, err := svc.UpdateIntegration(context.Background(), intg.ID().String(), intg.TenantID().String(), UpdateIntegrationInput{Name: &name, Credentials: &tok}); err != nil {
		t.Fatal(err)
	}
	if tester.calls != 0 || intg.StatusCode() != integrationdom.StatusCodeDisconnectedKeepHistory {
		t.Fatalf("calls=%d code=%s", tester.calls, intg.StatusCode())
	}
}

// A ticketing provider with no client is saved as before: it has nothing
// to test, so an edit must not mark it failed.
func TestUpdateIntegration_TicketingWithoutAClientIsNotTested(t *testing.T) {
	intg := integrationdom.Reconstruct(
		shared.NewID(), shared.NewID(), "Tracker", "", integrationdom.CategoryTicketing, integrationdom.ProviderLinear,
		integrationdom.StatusPending, "", integrationdom.AuthTypeToken, "https://tracker.example", "creds",
		nil, nil, 60, "", nil, nil, integrationdom.Stats{},
		time.Now(), time.Now(), nil,
	)
	tester := &testerStub{err: integrationdom.ErrProviderNotSupported}
	svc, _ := newTicketingSvc(intg, tester)
	tok := "x"
	got, err := svc.UpdateIntegration(context.Background(), intg.ID().String(), intg.TenantID().String(), UpdateIntegrationInput{Credentials: &tok})
	if err != nil || tester.calls != 0 || got.Status() != integrationdom.StatusPending {
		t.Fatalf("err=%v calls=%d status=%s", err, tester.calls, got.Status())
	}
}
