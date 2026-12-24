package server

import (
	"context"
	"testing"

	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// narrowingTasks hides one member from a viewer who is not an administrator,
// as the member list does with a finding the viewer may not see.
type narrowingTasks struct {
	members []shared.ID
	hidden  shared.ID
}

func (r narrowingTasks) GetTask(context.Context, shared.ID, shared.ID) (*remediationdom.Task, error) {
	return nil, remediationdom.ErrTaskNotFound
}

func (r narrowingTasks) ListMembers(ctx context.Context, _, _ shared.ID, _ remediationdom.MemberFilter, page pagination.Pagination) (pagination.Result[remediationdom.TaskMember], error) {
	v, recorded := shared.FindingViewerOf(ctx)
	var out []remediationdom.TaskMember
	for _, id := range r.members {
		if id == r.hidden && recorded && !v.Admin {
			continue
		}
		out = append(out, remediationdom.TaskMember{FindingID: id})
	}
	return pagination.NewResult(out, int64(len(out)), page), nil
}

// The outbound gate checks every finding of the task, whoever asks.
func TestTaskIssueReader_EgressMembersIgnoreTheViewer(t *testing.T) {
	tasks := narrowingTasks{members: []shared.ID{shared.NewID(), shared.NewID()}}
	tasks.hidden = tasks.members[1]
	ctx := shared.WithFindingViewer(context.Background(), shared.FindingViewer{UserID: shared.NewID()})
	ids, err := taskIssueReader{repo: tasks}.EgressMemberIDs(ctx, shared.NewID(), shared.NewID())
	if err != nil || len(ids) != 2 {
		t.Fatalf("%d of 2 findings: %v", len(ids), err)
	}
}
