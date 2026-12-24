package jira

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// exposureMember makes a data exposure finding the member of task.
func exposureMember(t *testing.T, s *SyncService, store *taskStore, taskID shared.ID, title string) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "zap", vulnerability.SeverityHigh, title)
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle(title)
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	s.findingRepo = &egressRepo{stubFindingRepo: stubFindingRepo{finding: f}, byID: map[shared.ID]*vulnerability.Finding{f.ID(): f}}
	store.members[taskID] = []shared.ID{f.ID()}
	return f
}

func TestCreateTaskIssue_TextOfADataExposure(t *testing.T) {
	task := newTask(remediation.TaskStateOpen)
	task.Title, task.ActionTitle = "Records of Jane Doe", "Records of Jane Doe"
	task.Description = "Ask a@example.com or 0901234567 first."
	s, c, _, store := taskSync(t, task)
	exposureMember(t, s, store, task.ID, "Records of Jane Doe")
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: shared.NewID(), TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if c.lastInput.Summary != "Data exposure finding" {
		t.Errorf("summary %q", c.lastInput.Summary)
	}
	for _, bad := range []string{"Jane Doe", "a@example.com", "0901234567"} {
		if strings.Contains(c.lastInput.Description, bad) {
			t.Errorf("%q in:\n%s", bad, c.lastInput.Description)
		}
	}
	if !strings.Contains(c.lastInput.Description, "Ask ") || !strings.Contains(c.lastInput.Description, " first.") {
		t.Errorf("the person's words are gone:\n%s", c.lastInput.Description)
	}
}

// An issue made before with the full text is found by its marker, not by its
// text: no second one. A pass over an unchanged task sends nothing.
func TestTaskIssue_OldTextIsNeitherDuplicatedNorRewritten(t *testing.T) {
	s, c, links, task, tid := markTaskSync(t)
	task.Title = "Records of Jane Doe"
	c.loseReply = true
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err == nil {
		t.Fatal("want the lost response")
	}
	c.loseReply = false
	store := s.taskReader.(*taskStore)
	exposureMember(t, s, store, task.ID, "Records of Jane Doe") // from here on the text differs
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || len(links.rows) != 1 {
		t.Fatalf("%d issues created, %d linked; want the first one adopted", c.creates, len(links.rows))
	}
	for range 3 {
		if err := s.SyncTaskIssue(context.Background(), tid, task.ID); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.transitions)+len(c.comments) != 0 {
		t.Fatalf("an unchanged task was written to: %v %v", c.transitions, c.comments)
	}
}

// A move names the other task: its title follows the rule of both tasks.
func TestTaskMoveComments_TitleOfADataExposure(t *testing.T) {
	g := newMoveGate(t)
	f := exposureMember(t, g.n.sync, g.store, g.src.ID, "Records of Jane Doe")
	g.store.members[g.dst.ID] = []shared.ID{f.ID()}
	g.n.TaskMembersMoved(context.Background(), remediation.TaskMoveEvent{TenantID: g.tenant, Kind: remediation.MoveKindMove,
		FromTaskID: g.src.ID, FromTitle: "Records of Jane Doe", ToTaskID: &g.dst.ID, ToTitle: "Call 0901234567", Findings: 1, LeftIDs: []shared.ID{f.ID()}})
	all := strings.Join(g.c.comments, "\n")
	if len(g.c.comments) != 2 || !strings.Contains(all, "Data exposure finding") || !strings.Contains(all, "Call ") {
		t.Fatalf("comments %q", g.c.comments)
	}
	if strings.Contains(all, "Jane Doe") || strings.Contains(all, "0901234567") {
		t.Errorf("a comment carries the value: %q", g.c.comments)
	}
}
