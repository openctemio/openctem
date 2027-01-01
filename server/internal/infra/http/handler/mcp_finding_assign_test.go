package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ownerFake plans one owner and answers the write with err.
type ownerFake struct {
	fakeActs
	err     error
	starts  bool
	planned []vulnerability.FindingStatus
}

func (o *ownerFake) PlanOwnerAssignment(_ context.Context, _, _, _ string, as vulnerability.FindingStatus) (*finding.OwnerAssignment, error) {
	o.planned = append(o.planned, as)
	id := shared.NewID()
	return &finding.OwnerAssignment{UserID: &id, StartsWork: o.starts}, nil
}

func (o *ownerFake) AssignToAssetOwner(context.Context, string, string, string) (*finding.OwnerAssignment, error) {
	return nil, o.err
}

// The owner went away between the check and the write: the answer says that
// the status changed and the assignee did not.
func TestUpdateFindings_StatusWithoutTheAssigneeIsSaid(t *testing.T) {
	b := newManyBench(t, 2)
	o := &ownerFake{err: finding.ErrOwnerNone}
	b.h.SetFindingAssigners(o, o)
	entry := func(id string) string {
		return `{"finding_id":"` + id + `","status":"confirmed","assignee":"asset_owner"}`
	}
	perms := append([]string{"findings:assign"}, bulkPerms...)
	for _, args := range []string{entry(b.ids[0]), entry(b.ids[0]) + "," + entry(b.ids[1])} {
		_, text, _ := b.call(t, perms, `{"changes":[`+args+`]}`)
		if !strings.Contains(text, answerPartlyDone) || !strings.Contains(text, "not_assigned") || !strings.Contains(text, "no owner") {
			t.Errorf("%.700s", text)
		}
	}
	if len(o.planned) == 0 || o.planned[0] != vulnerability.FindingStatusConfirmed {
		t.Errorf("planned for the status %v, want the one it gets", o.planned)
	}
}

// Where giving a finding to its owner starts work, the page says what follows
// the start, as for any start; where nothing moves it says nothing.
func TestUpdateFindings_AssigningSaysWhatFollowsTheStart(t *testing.T) {
	for starts, want := range map[bool]string{true: "tickets automations", false: ""} {
		h, m, id := statusTool(t)
		m.tickets, m.automations = true, true
		o := &ownerFake{starts: starts}
		h.SetFindingAssigners(o, o)
		ctx := connectionWith(t, working(mcpoauth.ScopeWrite), nil, "findings:assign", "findings:status")
		args := json.RawMessage(`{"changes":[{"finding_id":"` + id + `","assignee":"asset_owner"}]}`)
		c, err := h.planFindingStatus(ctx, wtTenant, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(c.View.Follows, " "); got != want {
			t.Errorf("starts work %v: follows %q, want %q", starts, got, want)
		}
	}
}

// Each part of an entry needs its own right.
func TestUpdateFindings_NeedsTheRightOfEachPart(t *testing.T) {
	for _, c := range []struct {
		entry string
		perms []string
		needs string
	}{
		{`"assignee":"me"`, []string{"findings:status"}, "findings:assign"},
		{`"status":"confirmed"`, []string{"findings:assign"}, "findings:status"},
		{`"status":"confirmed","assignee":"none"`, []string{"findings:status"}, "findings:assign"},
	} {
		b := newManyBench(t, 1)
		b.h.SetFindingAssigners(fakeActs{}, fakeActs{})
		_, got, _ := b.call(t, append([]string{"findings:read"}, c.perms...), `{"changes":[{"finding_id":"`+b.ids[0]+`",`+c.entry+`}]}`)
		if !strings.Contains(got, mcpErrPermissionDenied) || !strings.Contains(got, c.needs) || len(b.moved) != 0 {
			t.Errorf("%s with %v: %.500s", c.entry, c.perms, got)
		}
	}
}

// A finding of a pentest is given to people in its campaign, never here.
func TestUpdateFindings_APentestFindingIsAssignedInItsCampaign(t *testing.T) {
	b := newManyBench(t, 1)
	o := &ownerFake{}
	b.h.SetFindingAssigners(o, o)
	f := makePentestFinding(t)
	for _, to := range []string{assignMe, assignNone, assignOwner} {
		left, err := b.h.mayAssign(b.ctx([]string{"findings:assign"}), wtTenant, &findingStep{f: f}, findingChange{FindingID: f.ID().String(), Assignee: to})
		if left != leftNotAllowed || err == nil || !strings.Contains(err.Error(), "assigned in its campaign") {
			t.Errorf("%s: %q, %v", to, left, err)
		}
	}
	if len(o.planned) != 0 {
		t.Error("an owner was looked up for a finding that cannot be assigned here")
	}
}
