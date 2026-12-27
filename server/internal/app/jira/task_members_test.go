package jira

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// withMembers gives the task the finding of the returned id as its member and
// a finding read that knows only that one.
func withMembers(t *testing.T, s *SyncService, store *taskStore, taskID shared.ID) shared.ID {
	t.Helper()
	f := buildFinding(t)
	s.findingRepo = &egressRepo{stubFindingRepo: stubFindingRepo{finding: f}, byID: map[shared.ID]*vulnerability.Finding{f.ID(): f}}
	store.members[taskID] = []shared.ID{f.ID()}
	return f.ID()
}

// A listed finding that cannot be loaded (it was deleted between the two
// reads) may be the one the gate refuses: no issue. The next attempt lists
// the findings again and creates it.
func TestCreateTaskIssue_AMissingFindingSendsNothing(t *testing.T) {
	task := newTask(remediation.TaskStateOpen)
	s, c, links, store := taskSync(t, task)
	known := withMembers(t, s, store, task.ID)
	in := CreateTaskIssueInput{TenantID: shared.NewID(), TaskID: task.ID}

	store.members[task.ID] = []shared.ID{known, shared.NewID()}
	if _, err := s.CreateTaskIssue(context.Background(), in); !errors.Is(err, ticketing.ErrFindingsNotChecked) {
		t.Fatalf("error %v", err)
	}
	if c.calls != 0 || len(links.rows) != 0 {
		t.Fatalf("%d tracker calls, %d links", c.calls, len(links.rows))
	}

	store.members[task.ID] = []shared.ID{known}
	if _, err := s.CreateTaskIssue(context.Background(), in); err != nil {
		t.Fatalf("the next attempt: %v", err)
	}
	if len(links.rows) != 1 {
		t.Fatalf("%d links", len(links.rows))
	}
}

// The same for the status of an existing issue: nothing is sent, the state is
// not recorded as pushed, and the next pass sends it.
func TestSyncTaskIssue_AMissingFindingIsTriedAgain(t *testing.T) {
	s, c, links, task, tid := linkedTask(t, remediation.TaskStateOpen)
	store := s.taskReader.(*taskStore)
	known := withMembers(t, s, store, task.ID)
	task.State = remediation.TaskStateInProgress

	store.members[task.ID] = []shared.ID{known, shared.NewID()}
	if err := s.SyncTaskIssue(context.Background(), tid, task.ID); !errors.Is(err, ticketing.ErrFindingsNotChecked) {
		t.Fatalf("error %v", err)
	}
	if len(c.transitions)+len(c.comments) != 0 || links.rows[0].LastPushedState != "open" {
		t.Fatalf("sent %v %v, link %+v", c.transitions, c.comments, links.rows[0])
	}

	store.members[task.ID] = []shared.ID{known}
	if err := s.SyncTaskIssue(context.Background(), tid, task.ID); err != nil {
		t.Fatal(err)
	}
	if len(c.transitions) != 1 || links.rows[0].LastPushedState != "in_progress" {
		t.Fatalf("the next pass sent %v, link %+v", c.transitions, links.rows[0])
	}
}

// A finding listed twice is one finding, not a missing one.
func TestTaskEgressMembers_CountsDistinctFindings(t *testing.T) {
	task := newTask(remediation.TaskStateOpen)
	s, _, _, store := taskSync(t, task)
	known := withMembers(t, s, store, task.ID)
	store.members[task.ID] = []shared.ID{known, known}
	if got, err := s.taskEgressMembers(context.Background(), shared.NewID(), task.ID); err != nil || len(got) != 1 {
		t.Fatalf("%d findings, %v", len(got), err)
	}
}
