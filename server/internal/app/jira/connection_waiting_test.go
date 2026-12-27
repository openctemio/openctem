package jira

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// waitingSites answers like a connection whose test got no answer yet.
type waitingSites struct {
	*twoSites
	id shared.ID
}

func (w waitingSites) Resolve(context.Context, shared.ID) (Client, error) {
	return nil, &ConnectionWaitingError{IntegrationID: w.id}
}

func (w waitingSites) ResolveByID(context.Context, shared.ID, shared.ID) (Client, error) {
	return nil, &ConnectionWaitingError{IntegrationID: w.id}
}

func (w waitingSites) ResolveMapping(context.Context, shared.ID) (MappingConfig, error) {
	return MappingConfig{}, &ConnectionWaitingError{IntegrationID: w.id}
}

// A finding whose ticket is due while the connection waits for Jira is held,
// and the release creates its ticket when Jira answers.
func TestAutoCreate_WaitsForTheConnection(t *testing.T) {
	for name, named := range map[string]bool{"default connection": false, "named connection": true} {
		t.Run(name, func(t *testing.T) {
			h := newRouteHarness(t)
			up := h.svc.clientResolver
			h.svc.SetClientResolver(waitingSites{up.(*twoSites), h.a.intg})
			repo := newMemPolicyRepo(&ticketpolicy.Policy{MinSeverity: "info"})
			gate := NewPolicyGate(h.svc, repo, nil, logger.NewNop())
			in := autoInput(h.repo.finding)
			in.TenantID = h.tenant.String()
			if named {
				in.IntegrationID = h.a.intg.String()
			}
			info, held, err := gate.AutoCreate(context.Background(), in)
			if err != nil || info != nil || held == nil || held.Reason != ticketpolicy.ReasonCreateFailed || held.Detail != "integration_unavailable" {
				t.Fatalf("info %v, held %+v, %v", info, held, err)
			}
			hold, ok := repo.holds[h.repo.finding.ID()]
			if !ok || hold.IntegrationID != h.a.intg {
				t.Fatalf("stored hold %+v", hold)
			}

			repo.due = []ticketpolicy.Candidate{{Hold: hold, Policy: *repo.policy, Signals: ticketpolicy.SignalsOf(h.repo.finding)}}
			if n, _ := gate.ReleaseDue(context.Background(), 10); n != 0 || repo.holds[h.repo.finding.ID()].Detail != "integration_unavailable" {
				t.Fatalf("released %d while waiting, hold %+v", n, repo.holds)
			}
			h.svc.SetClientResolver(up)
			if n, err := gate.ReleaseDue(context.Background(), 10); n != 1 || err != nil || h.a.calls != 1 || len(repo.holds) != 0 {
				t.Fatalf("after Jira answered: released %d, created %d, holds %v, %v", n, h.a.calls, repo.holds, err)
			}
		})
	}
}

// A status move is not dropped: the job gets the error and tries again.
func TestSyncFindingStatus_WaitsForTheConnection(t *testing.T) {
	h := newRouteHarness(t)
	w := waitingSites{h.svc.clientResolver.(*twoSites), h.a.intg}
	h.svc.SetClientResolver(w)
	h.svc.SetMappingResolver(w)
	err := h.svc.SyncFindingStatus(context.Background(), h.tenant, h.repo.finding.ID())
	var waiting interface{ Waiting() bool }
	if !errors.As(err, &waiting) || !waiting.Waiting() || !errors.Is(err, ErrNoTicketingIntegration) {
		t.Fatalf("err = %v, want one that says it waits", err)
	}
}
