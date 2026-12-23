package jira

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A stored move comments on the issue of each task it touched that has one:
// counts and task titles only, on the tenant's own active links.
func TestTaskMoveComments(t *testing.T) {
	src := newTask(remediation.TaskStateInProgress)
	s, c, links, store := taskSync(t, src)
	dst := newTask(remediation.TaskStateInProgress)
	dst.Title = "Patch the VPN"
	store.tasks[dst.ID] = dst
	open := buildFinding(t)
	s.findingRepo = &egressRepo{stubFindingRepo: stubFindingRepo{finding: open}, byID: map[shared.ID]*vulnerability.Finding{open.ID(): open}}
	store.members[src.ID] = []shared.ID{open.ID()}
	tid := shared.NewID()
	other := shared.NewID()

	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: src.ID}); err != nil {
		t.Fatal(err)
	}
	// The target task's only link is another tenant's: no comment there.
	links.rows = append(links.rows, &ticketlink.Link{ID: shared.NewID(), TenantID: other, IntegrationID: c.intg,
		TaskID: &dst.ID, ExternalKey: "OTHER-1", State: ticketlink.StateActive, Role: ticketlink.RoleOwn})
	c.comments = nil

	n := NewTaskMoveCommenter(s)
	n.run = func(f func()) { f() }
	n.TaskMembersMoved(context.Background(), remediation.TaskMoveEvent{TenantID: tid, Kind: remediation.MoveKindMove,
		FromTaskID: src.ID, FromTitle: src.Title, ToTaskID: &dst.ID, ToTitle: dst.Title, Findings: 2})

	if len(c.comments) != 1 || !strings.Contains(c.comments[0], "2 findings moved to task") || !strings.Contains(c.comments[0], "Patch the VPN") {
		t.Fatalf("comments = %q, want one on the source issue", c.comments)
	}

	// No findings moved: nothing is posted.
	c.comments = nil
	n.TaskMembersMoved(context.Background(), remediation.TaskMoveEvent{TenantID: tid, FromTaskID: src.ID, Findings: 0})
	if len(c.comments) != 0 {
		t.Fatalf("comments on an empty move: %q", c.comments)
	}

	// A deleted or unlinked issue gets no comment.
	for _, l := range links.rows {
		l.State = ticketlink.StateUnlinked
	}
	n.TaskMembersMoved(context.Background(), remediation.TaskMoveEvent{TenantID: tid, FromTaskID: src.ID, Findings: 1})
	if len(c.comments) != 0 {
		t.Fatalf("comments on an unlinked issue: %q", c.comments)
	}
}

// moveGate is two tasks, each with an active issue, a finding any tracker may
// have (open) and one the outbound gate refuses (red, a TLP:RED engagement).
type moveGate struct {
	n         *TaskMoveCommenter
	c         *linkClient
	store     *taskStore
	src, dst  *remediation.Task
	open, red shared.ID
	tenant    shared.ID
}

func newMoveGate(t *testing.T) *moveGate {
	t.Helper()
	src, dst := newTask(remediation.TaskStateInProgress), newTask(remediation.TaskStateInProgress)
	src.Title, dst.Title = "Source title", "Target title"
	s, c, links, store := taskSync(t, src)
	store.tasks[dst.ID] = dst
	tid := shared.NewID()
	for key, id := range map[string]*shared.ID{"SRC-1": &src.ID, "DST-1": &dst.ID} {
		links.rows = append(links.rows, &ticketlink.Link{ID: shared.NewID(), TenantID: tid, IntegrationID: c.intg,
			TaskID: id, ExternalKey: key, State: ticketlink.StateActive, Role: ticketlink.RoleOwn})
	}
	open := buildFinding(t)
	campaign, err := pentest.NewCampaign(tid, "engagement")
	if err != nil {
		t.Fatal(err)
	}
	campaign.SetProfile(nil, "", "", pentest.TLPRed)
	red, err := vulnerability.NewFinding(tid, shared.NewID(), vulnerability.FindingSourcePentest, "manual", vulnerability.SeverityHigh, "secret")
	if err != nil {
		t.Fatal(err)
	}
	cid := campaign.ID()
	red.SetPentestCampaignID(&cid)
	s.findingRepo = &egressRepo{stubFindingRepo: stubFindingRepo{finding: open},
		byID: map[shared.ID]*vulnerability.Finding{open.ID(): open, red.ID(): red}}
	s.SetEgressGate(ticketing.NewEgressGate(nil, egressCampaigns{cid: campaign}))
	n := NewTaskMoveCommenter(s)
	n.run = func(f func()) { f() }
	return &moveGate{n: n, c: c, store: store, src: src, dst: dst, open: open.ID(), red: red.ID(), tenant: tid}
}

// Each comment names the other task, whose title is often a finding's title:
// one gate over the findings of both tasks (and those taken out) decides for
// both issues.
func TestTaskMoveComments_GateCoversBothTasks(t *testing.T) {
	type ids = []shared.ID
	for _, tc := range []struct {
		name     string
		kind     remediation.MoveKind
		noTarget bool
		setup    func(g *moveGate) (src, dst, left ids)
		readErr  bool
		want     int
	}{
		{name: "all allowed", kind: remediation.MoveKindMove, want: 2,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, ids{g.open}, ids{g.open} }},
		{name: "refused only in the target", kind: remediation.MoveKindMove,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, ids{g.red, g.open}, ids{g.open} }},
		{name: "refused only in the source", kind: remediation.MoveKindMove,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.red}, ids{g.open}, ids{g.open} }},
		{name: "merge empties the source", kind: remediation.MoveKindMerge,
			setup: func(g *moveGate) (ids, ids, ids) { return nil, ids{g.red}, nil }},
		{name: "detach of a refused finding", kind: remediation.MoveKindDetach, noTarget: true,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, nil, ids{g.red} }},
		{name: "detach without the ids", kind: remediation.MoveKindDetach, noTarget: true,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, nil, nil }},
		{name: "allowed detach", kind: remediation.MoveKindDetach, noTarget: true, want: 1,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, nil, ids{g.open} }},
		{name: "no findings to check", kind: remediation.MoveKindMerge,
			setup: func(g *moveGate) (ids, ids, ids) { return nil, nil, nil }},
		{name: "a finding that cannot be loaded", kind: remediation.MoveKindMove,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, ids{g.open, shared.NewID()}, ids{g.open} }},
		{name: "unreadable target members", kind: remediation.MoveKindMove, readErr: true,
			setup: func(g *moveGate) (ids, ids, ids) { return ids{g.open}, ids{g.open}, ids{g.open} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newMoveGate(t)
			src, dst, left := tc.setup(g)
			g.store.members[g.src.ID], g.store.members[g.dst.ID] = src, dst
			if tc.readErr {
				g.store.memberErr = map[shared.ID]error{g.dst.ID: errors.New("db down")}
			}
			ev := remediation.TaskMoveEvent{TenantID: g.tenant, Kind: tc.kind, FromTaskID: g.src.ID, FromTitle: g.src.Title,
				ToTaskID: &g.dst.ID, ToTitle: g.dst.Title, Findings: 1, LeftIDs: left}
			if tc.noTarget {
				ev.ToTaskID, ev.ToTitle = nil, ""
			}
			// The person who moved them may not see every finding: the gate
			// still reads all of them.
			ctx := shared.WithFindingViewer(context.Background(), shared.FindingViewer{UserID: shared.NewID()})
			g.n.TaskMembersMoved(ctx, ev)
			if len(g.c.comments) != tc.want {
				t.Fatalf("comments = %q, want %d", g.c.comments, tc.want)
			}
			if g.store.narrowed {
				t.Fatal("the members were read narrowed to a viewer")
			}
		})
	}
}

// The background work runs under safego: a panic in it is recovered and the
// process keeps running.
func TestTaskMoveCommenter_RecoversAPanic(t *testing.T) {
	s, _, _, _ := taskSync(t, newTask(remediation.TaskStateInProgress))
	n := NewTaskMoveCommenter(s)
	done := make(chan struct{})
	n.run(func() {
		defer close(done)
		panic("boom")
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the background work did not run")
	}
}
