package server

import (
	"context"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	appticketmap "github.com/openctemio/openctem/server/internal/app/ticketmap"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ticketMappingObjects loads the objects a mapping preview renders. Every
// read is tenant-scoped; a task is read through the caller's data scope (a
// restricted caller sees it only with a finding in scope) and its members are
// filtered by scope again in the mapping service.
type ticketMappingObjects struct {
	findings *postgres.FindingRepository
	assets   *postgres.AssetRepository
	users    *postgres.UserRepository
	tasks    *remediationapp.TaskService
	taskRepo *postgres.RemediationTaskRepository
}

var _ appticketmap.ObjectSource = ticketMappingObjects{}

func (o ticketMappingObjects) Finding(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error) {
	return o.findings.GetByID(ctx, tenantID, id)
}

func (o ticketMappingObjects) Asset(ctx context.Context, tenantID, id shared.ID) (*appticketmap.AssetInfo, error) {
	a, err := o.assets.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	env, _ := a.Properties()["environment"].(string)
	return &appticketmap.AssetInfo{Name: a.Name(), Type: string(a.Type()), Criticality: string(a.Criticality()),
		Tags: a.Tags(), Environment: env}, nil
}

func (o ticketMappingObjects) User(ctx context.Context, _ shared.ID, id shared.ID) (*appticketmap.UserInfo, error) {
	u, err := o.users.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return &appticketmap.UserInfo{ID: id.String(), Email: u.Email(), Name: u.Name()}, nil
}

func (o ticketMappingObjects) Task(ctx context.Context, tenantID, id shared.ID) (*remediation.Task, error) {
	return o.tasks.GetTask(ctx, tenantID, id)
}

func (o ticketMappingObjects) TaskMembers(ctx context.Context, tenantID, id shared.ID, limit int) ([]*vulnerability.Finding, int64, error) {
	res, err := o.taskRepo.ListMembers(ctx, tenantID, id,
		remediation.MemberFilter{Role: remediation.MemberRolePrimary}, pagination.New(1, limit))
	if err != nil {
		return nil, 0, err
	}
	ids := make([]shared.ID, 0, len(res.Data))
	for _, m := range res.Data {
		ids = append(ids, m.FindingID)
	}
	findings, err := o.findings.GetByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, 0, err
	}
	return findings, res.Total, nil
}

// TaskTextMembers reads every finding of the task as the outbound gate does:
// all pages, not narrowed to the person asking, and all of them or an error.
func (o ticketMappingObjects) TaskTextMembers(ctx context.Context, tenantID, id shared.ID) ([]*vulnerability.Finding, error) {
	ctx = shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	ids, err := taskIssueReader{repo: o.taskRepo}.EgressMemberIDs(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return ticketing.LoadFindings(ctx, o.findings, tenantID, ids)
}

// ticketMappingScope adapts the data-scope enforcer to the mapping service.
type ticketMappingScope struct{ e *datascope.Enforcer }

var _ appticketmap.ScopeChecker = ticketMappingScope{}

func (s ticketMappingScope) AssertFinding(ctx context.Context, tenantID, findingID shared.ID) error {
	if err := s.e.AssertFindingCampaign(ctx, tenantID, findingID); err != nil {
		return err
	}
	return s.e.AssertFinding(ctx, tenantID, findingID)
}

func (s ticketMappingScope) AsReader(ctx context.Context) context.Context {
	return s.e.WithFindingViewer(ctx)
}

func (s ticketMappingScope) FilterFindings(ctx context.Context, tenantID shared.ID, ids []shared.ID) (func(shared.ID) bool, bool, error) {
	scope, err := s.e.Resolve(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	keep, err := s.e.FilterFindings(ctx, scope, ids)
	if err != nil {
		return nil, false, err
	}
	member, err := s.e.FilterFindingCampaigns(ctx, tenantID, ids)
	if err != nil {
		return nil, false, err
	}
	both := func(id shared.ID) bool { return keep(id) && member(id) }
	return both, scope.Restricted() || slices.ContainsFunc(ids, func(id shared.ID) bool { return !both(id) }), nil
}
