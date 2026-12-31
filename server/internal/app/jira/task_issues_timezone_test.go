package jira

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestTicketDueDate_TenantTimezone(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		t.Fatal(err)
	}
	task := newTask(remediation.TaskStateOpen)
	due := time.Date(2027, 1, 4, 20, 0, 0, 0, time.UTC)
	task.Deadline = &due
	s, c, _, _ := taskSync(t, task)
	tid := shared.NewID()
	s.SetTimezoneResolver(func(_ context.Context, got shared.ID) *time.Location {
		if got != tid {
			t.Errorf("time zone asked for %s, want %s", got, tid)
		}
		return loc
	})
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.lastInput.Description, "*Due:* 2027-01-05") {
		t.Errorf("description has not the organization's day:\n%s", c.lastInput.Description)
	}
}
