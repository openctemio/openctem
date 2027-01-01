package ownersso

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type testedDrafts struct {
	ssodraft.Repository
	d               *ssodraft.Draft
	passed, cleared int
}

func (r *testedDrafts) Get(context.Context, shared.ID, shared.ID) (*ssodraft.Draft, error) {
	return r.d, nil
}

func (r *testedDrafts) RecordPass(context.Context, shared.ID, shared.ID, int, ssodraft.Test) (bool, error) {
	r.passed++
	return true, nil
}

func (r *testedDrafts) ClearPass(context.Context, shared.ID, shared.ID, int) error {
	r.cleared++
	return nil
}

// A finished test is stored against its revision and audited without the
// address that signed in.
func TestOwnerSetup_AuditHasNoAddress(t *testing.T) {
	repo := &testedDrafts{d: &ssodraft.Draft{ID: shared.NewID(), TenantID: shared.NewID(), Provider: "entra_id", Revision: 2}}
	trail := &auditTrail{}
	s := NewService(Deps{Drafts: repo, OrganizationLog: trail}, logger.NewNop())
	by := shared.NewID()

	for _, o := range []ssodraft.TestOutcome{
		{By: by, Passed: true, Account: "someone@example.com", At: time.Now()},
		{By: by, Reason: "client_refused", ClearsPass: true, At: time.Now()},
		{By: by, Reason: "canceled", At: time.Now()},
	} {
		if err := s.FinishedTest(context.Background(), repo.d.TenantID, repo.d.ID, 2, o); err != nil {
			t.Fatal(err)
		}
	}
	if repo.passed != 1 || repo.cleared != 1 {
		t.Errorf("passes stored %d, cleared %d", repo.passed, repo.cleared)
	}
	if len(trail.events) != 3 || trail.contexts[0].ActorID != by.String() ||
		trail.contexts[0].TenantID != repo.d.TenantID.String() {
		t.Fatalf("audit %+v %+v", trail.contexts, trail.events)
	}
	if all := fmt.Sprintf("%+v %+v", trail.contexts, trail.events); strings.Contains(all, "example.com") {
		t.Errorf("the audit log holds the address: %s", all)
	}
}
