package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/apierror"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// retryStore is the one connection of the test, due when its time has come.
type retryStore struct {
	intg     *integrationdom.Integration
	now      time.Time
	lost     bool // another replica claimed it
	claimed  time.Time
	recorded int
}

func (s *retryStore) ListConnectionRetries(_ context.Context, now time.Time, _ int) ([]*integrationdom.Integration, error) {
	if !s.intg.AwaitsAnswer() || s.intg.NextSyncAt().After(now) {
		return nil, nil
	}
	return []*integrationdom.Integration{s.intg}, nil
}

func (s *retryStore) ClaimSyncDue(_ context.Context, _, _ shared.ID, _ *time.Time, next time.Time) (bool, error) {
	s.claimed = next
	return !s.lost, nil
}

func (s *retryStore) RecordConnectionCheck(_ context.Context, _ *integrationdom.Integration, claimed time.Time, _ int) (bool, error) {
	if !claimed.Equal(s.claimed) || claimed.Nanosecond()%1000 != 0 {
		return false, fmt.Errorf("recorded with %v, claimed %v", claimed, s.claimed)
	}
	s.recorded++
	return true, nil
}

var (
	noAnswer = &httpsec.UpstreamStatusError{Provider: "jira", Status: 503}
	refused  = integrationdom.ErrCredentialsInvalid
)

func saveToken(t *testing.T, svc *IntegrationService, intg *integrationdom.Integration) {
	t.Helper()
	tok := `{"email":"a@b.test","api_token":"new"}`
	if _, err := svc.UpdateIntegration(context.Background(), intg.ID().String(), intg.TenantID().String(), UpdateIntegrationInput{Credentials: &tok}); err != nil {
		t.Fatal(err)
	}
}

// A new token while Jira does not answer: not checked yet, and tried again
// with growing gaps until Jira answers.
func TestTicketingRetry_NoAnswerIsTriedUntilJiraAnswers(t *testing.T) {
	for name, err := range map[string]error{"503": noAnswer, "429": &httpsec.UpstreamStatusError{Provider: "jira", Status: 429}, "timeout": context.DeadlineExceeded} {
		t.Run(name, func(t *testing.T) {
			intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
			intg.SetConnected()
			tester := &testerStub{err: err}
			svc, _ := newTicketingSvc(intg, tester)
			store := &retryStore{intg: intg}
			svc.SetConnectionRetryStore(store)
			start := time.Now()
			saveToken(t, svc, intg)
			if intg.Status() != integrationdom.StatusPending || intg.StatusCode() == "" || intg.LastSyncAt() != nil || !intg.AwaitsAnswer() {
				t.Fatalf("after no answer: %s %q, tested %v", intg.Status(), intg.StatusCode(), intg.LastSyncAt())
			}
			now := start
			var gaps []time.Duration
			for range 9 {
				gap := intg.NextSyncAt().Sub(now).Round(time.Minute)
				gaps = append(gaps, gap)
				now = now.Add(gap + time.Second)
				if n, err := svc.RetryTicketingConnections(context.Background(), now); n != 1 || err != nil {
					t.Fatalf("retried %d, %v", n, err)
				}
			}
			for i, want := range []int{1, 2, 4, 8, 16, 32, 60, 60, 60} {
				if gaps[i] != time.Duration(want)*time.Minute {
					t.Fatalf("gaps %v, want 1, 2, 4 ... at most 60 minutes", gaps)
				}
			}
			if intg.Status() != integrationdom.StatusPending || intg.LastSyncAt() != nil {
				t.Fatalf("still no answer: %s, tested %v", intg.Status(), intg.LastSyncAt())
			}

			tester.err = nil
			if _, err := svc.RetryTicketingConnections(context.Background(), now.Add(2*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if intg.Status() != integrationdom.StatusConnected || intg.StatusCode() != "" || intg.LastSyncAt() == nil || intg.NextSyncAt() != nil {
				t.Fatalf("after an answer: %s %q next %v", intg.Status(), intg.StatusCode(), intg.NextSyncAt())
			}
		})
	}
}

// A refused token stops at once and stays stopped, also when the refusal
// comes with a retry.
func TestTicketingRetry_RefusedStaysStopped(t *testing.T) {
	intg := jiraWithTicketing(map[string]any{"project_key": "SEC"}, nil)
	tester := &testerStub{err: refused}
	svc, _ := newTicketingSvc(intg, tester)
	svc.SetConnectionRetryStore(&retryStore{intg: intg})
	stopped := func(when string) {
		t.Helper()
		if intg.Status() != integrationdom.StatusError || intg.StatusCode() != string(apierror.CodeIntegrationAuthFailed) || intg.AwaitsAnswer() {
			t.Fatalf("%s: %s %q, next %v", when, intg.Status(), intg.StatusCode(), intg.NextSyncAt())
		}
		calls := tester.calls
		if n, err := svc.RetryTicketingConnections(context.Background(), time.Now().Add(24*time.Hour)); n != 0 || err != nil || tester.calls != calls {
			t.Fatalf("%s: a refused token was tried again", when)
		}
	}
	saveToken(t, svc, intg)
	stopped("refused at once")

	tester.err = noAnswer
	saveToken(t, svc, intg)
	tester.err = refused
	if n, _ := svc.RetryTicketingConnections(context.Background(), time.Now().Add(2*time.Minute)); n != 1 {
		t.Fatal("not tried")
	}
	stopped("refused by a retry")
}

// Only the replica that claims a connection tests it.
func TestTicketingRetry_OneReplica(t *testing.T) {
	intg := jiraWithTicketing(nil, nil)
	tester := &testerStub{err: noAnswer}
	svc, _ := newTicketingSvc(intg, tester)
	store := &retryStore{intg: intg}
	svc.SetConnectionRetryStore(store)
	saveToken(t, svc, intg)
	calls := tester.calls
	store.lost = true
	if n, err := svc.RetryTicketingConnections(context.Background(), time.Now().Add(time.Hour)); n != 0 || err != nil || tester.calls != calls || store.recorded != 0 {
		t.Fatalf("n=%d calls=%d recorded=%d %v", n, tester.calls-calls, store.recorded, err)
	}
}

// A login that worked before keeps its status word, and heals by itself too.
func TestTicketingRetry_OutageDuringATest(t *testing.T) {
	intg := jiraWithTicketing(nil, nil)
	intg.SetConnected()
	tester := &testerStub{err: noAnswer}
	svc, _ := newTicketingSvc(intg, tester)
	svc.SetConnectionRetryStore(&retryStore{intg: intg})
	if _, err := svc.TestIntegration(context.Background(), intg.ID().String(), intg.TenantID().String()); err != nil {
		t.Fatal(err)
	}
	if intg.Status() != integrationdom.StatusError || !intg.AwaitsAnswer() {
		t.Fatalf("%s, next %v", intg.Status(), intg.NextSyncAt())
	}
	tester.err, tester.res = nil, appjira.ConnectionTestResult{}
	if n, err := svc.RetryTicketingConnections(context.Background(), time.Now().Add(2*time.Minute)); n != 1 || err != nil || intg.Status() != integrationdom.StatusConnected {
		t.Fatalf("n=%d %v status %s", n, err, intg.Status())
	}
}
