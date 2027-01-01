// Package campaignjob serves the jobs of a campaign: who may read them, add
// them, move them and link findings to them
// (docs/architecture/campaigns.md, "Jobs").
package campaignjob

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/campaign"
	dom "github.com/openctemio/openctem/server/pkg/domain/campaignjob"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrCampaignNotFound is the one answer for a campaign that does not exist and
// one the caller may not read.
var ErrCampaignNotFound = fmt.Errorf("%w: campaign not found", shared.ErrNotFound)

const dayLayout = "2006-01-02"

// testRoles are the campaign team roles that do work on a Test campaign. An
// observer reads only and a client sees no job.
var testRoles = []string{
	string(pentest.CampaignRoleLead), string(pentest.CampaignRoleTester), string(pentest.CampaignRoleReviewer),
}

// TestCampaigns is what the service asks about Test campaigns.
type TestCampaigns interface {
	GetCampaign(ctx context.Context, tenantID, campaignID string) (*pentest.Campaign, error)
	GetUserCampaignRole(ctx context.Context, tenantID, campaignID, userID string) (pentest.CampaignRole, error)
}

// FixCampaigns is what the service asks about Fix campaigns.
type FixCampaigns interface {
	Access(ctx context.Context, tenantID, campaignID shared.ID) (exposure.CampaignAccess, error)
}

// Actor is who asks, as the request's authentication says.
type Actor struct {
	TenantID shared.ID
	// UserID is nil for an organization API key: a key is not a person, so it
	// holds no job and reports none done.
	UserID *shared.ID
	Admin  bool
	// The caller's permissions, administrators and agent limits included.
	TestRead, TestWrite, FixRead, FixWrite bool
	// Kinds the caller may read now (permission and module).
	Kinds map[campaign.Kind]bool
	// Via is where the request came from, kept with every history line and
	// with a finished job.
	Via string
}

// Campaign is what a reader of jobs is told about their campaign.
type Campaign struct {
	Kind   campaign.Kind
	ID     shared.ID
	Name   string
	Status string
	Start  *time.Time
	End    *time.Time
}

// access is the caller's rights on one campaign.
type access struct {
	ref    dom.Ref
	info   Campaign
	role   pentest.CampaignRole // Test only
	manage bool
	ownOf  *shared.ID // not nil: only the jobs of this user or their groups
}

// Service implements the campaign job use cases.
type Service struct {
	repo  dom.Repository
	tests TestCampaigns
	fix   FixCampaigns
	scope *datascope.Enforcer // nil: every caller unrestricted (tests)
	now   func() time.Time
}

// NewService creates the service. tests, fix or scope may be nil.
func NewService(repo dom.Repository, tests TestCampaigns, fix FixCampaigns, scope *datascope.Enforcer) *Service {
	return &Service{repo: repo, tests: tests, fix: fix, scope: scope, now: time.Now}
}

func (s *Service) open(ctx context.Context, a Actor, campaignID shared.ID) (access, error) {
	if a.Kinds[campaign.KindTest] && a.TestRead && s.tests != nil {
		acc, found, err := s.openTest(ctx, a, campaignID)
		if err != nil || found {
			return acc, err
		}
	}
	if a.Kinds[campaign.KindFix] && a.FixRead && s.fix != nil {
		return s.openFix(ctx, a, campaignID)
	}
	return access{}, ErrCampaignNotFound
}

// openTest reports found=false when the id is no Test campaign of the
// organization.
func (s *Service) openTest(ctx context.Context, a Actor, campaignID shared.ID) (access, bool, error) {
	c, err := s.tests.GetCampaign(ctx, a.TenantID.String(), campaignID.String())
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok try the other kind; one 404 for all refusals
		return access{}, false, nil
	}
	if err != nil {
		return access{}, false, err
	}
	var role pentest.CampaignRole
	if a.UserID != nil {
		role, err = s.tests.GetUserCampaignRole(ctx, a.TenantID.String(), campaignID.String(), a.UserID.String())
		if err != nil && !errors.Is(err, shared.ErrNotFound) { //errmap:ok not found means "not on the team"
			return access{}, false, err
		}
		if err != nil {
			role = ""
		}
	}
	if !a.Admin && role != pentest.CampaignRoleObserver && !slices.Contains(testRoles, string(role)) {
		return access{}, true, ErrCampaignNotFound
	}
	return access{
		ref: dom.Ref{TenantID: a.TenantID, Kind: campaign.KindTest, CampaignID: campaignID},
		info: Campaign{
			Kind: campaign.KindTest, ID: campaignID, Name: c.Name(), Status: string(c.Status()),
			Start: c.StartDate(), End: c.EndDate(),
		},
		role:   role,
		manage: a.UserID != nil && a.TestWrite && (a.Admin || role == pentest.CampaignRoleLead),
	}, true, nil
}

func (s *Service) openFix(ctx context.Context, a Actor, campaignID shared.ID) (access, error) {
	got, err := s.fix.Access(ctx, a.TenantID, campaignID)
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok one 404 for all refusals
		return access{}, ErrCampaignNotFound
	}
	if err != nil {
		return access{}, err
	}
	c := got.Campaign
	acc := access{
		ref: dom.Ref{TenantID: a.TenantID, Kind: campaign.KindFix, CampaignID: campaignID},
		info: Campaign{
			Kind: campaign.KindFix, ID: campaignID, Name: c.Name(), Status: string(c.Status()),
			Start: c.StartDate(), End: c.DueDate(),
		},
		manage: a.FixWrite && got.Editable,
	}
	if !got.Restricted {
		return acc, nil
	}
	// A restricted reader sees the jobs assigned to them or their groups, and
	// through one of those also a campaign that is otherwise hidden from them.
	if a.UserID == nil {
		return access{}, ErrCampaignNotFound
	}
	acc.ownOf = a.UserID
	if !got.Visible {
		sum, err := s.repo.Summary(ctx, acc.ref, acc.ownOf)
		if err != nil {
			return access{}, err
		}
		if sum.Total == 0 {
			return access{}, ErrCampaignNotFound
		}
	}
	return acc, nil
}

// writable refuses changes to a finished campaign. A Test campaign on hold
// takes changes to its jobs but no new ones.
func (acc access) writable(existing bool) error {
	if acc.ref.Kind == campaign.KindTest {
		return pentest.RequireCampaignWritable(pentest.CampaignStatus(acc.info.Status), existing)
	}
	switch remediation.CampaignStatus(acc.info.Status) {
	case remediation.CampaignStatusCompleted, remediation.CampaignStatusCanceled:
		return fmt.Errorf("%w: the campaign is %s", shared.ErrForbidden, acc.info.Status)
	}
	return nil
}

// addsOnlyOwn reports a member who may add a job only for themselves.
func (acc access) addsOnlyOwn(a Actor) bool {
	return acc.ref.Kind == campaign.KindTest && a.UserID != nil && a.TestWrite &&
		(acc.role == pentest.CampaignRoleTester || acc.role == pentest.CampaignRoleReviewer)
}

// works reports whether the caller does this job: its assignee or a member of
// the assignee group.
func (s *Service) works(ctx context.Context, a Actor, acc access, j *dom.Job) (bool, error) {
	if a.UserID == nil {
		return false, nil
	}
	if acc.ref.Kind == campaign.KindTest {
		if !a.TestWrite || (!a.Admin && !slices.Contains(testRoles, string(acc.role))) {
			return false, nil
		}
	}
	if j.AssigneeUserID != nil && *j.AssigneeUserID == *a.UserID {
		return true, nil
	}
	if j.AssigneeGroupID == nil {
		return false, nil
	}
	return s.repo.IsGroupMember(ctx, a.TenantID, *j.AssigneeGroupID, *a.UserID)
}

// get loads a job the caller may read.
func (s *Service) get(ctx context.Context, a Actor, acc access, jobID shared.ID) (*dom.Job, error) {
	j, err := s.repo.Get(ctx, acc.ref, jobID)
	if err != nil {
		return nil, err
	}
	if acc.ownOf == nil {
		return j, nil
	}
	if j.AssigneeUserID != nil && *j.AssigneeUserID == *acc.ownOf {
		return j, nil
	}
	if j.AssigneeGroupID != nil {
		ok, err := s.repo.IsGroupMember(ctx, a.TenantID, *j.AssigneeGroupID, *acc.ownOf)
		if err != nil {
			return nil, err
		}
		if ok {
			return j, nil
		}
	}
	return nil, dom.ErrNotFound
}

// viewer resolves which findings the caller may see.
func (s *Service) viewer(ctx context.Context, tenantID shared.ID) (context.Context, *shared.DataScope, error) {
	if s.scope == nil {
		return ctx, nil, nil
	}
	scope, err := s.scope.Resolve(ctx, tenantID)
	if err != nil {
		return ctx, nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.scope.WithFindingViewer(ctx), scope, nil
}

func (s *Service) withFindings(ctx context.Context, acc access, jobs ...*dom.Job) error {
	if len(jobs) == 0 {
		return nil
	}
	ctx, scope, err := s.viewer(ctx, acc.ref.TenantID)
	if err != nil {
		return err
	}
	ids := make([]shared.ID, len(jobs))
	for i, j := range jobs {
		ids[i] = j.ID
	}
	seen, hidden, err := s.repo.Findings(ctx, acc.ref, ids, scope)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		j.FindingIDs, j.HiddenFindings = seen[j.ID], hidden[j.ID]
	}
	return nil
}

// ListInput filters a job list. Empty values do not filter.
type ListInput struct {
	State    string
	Assignee string // "me" or a user id
	Overdue  bool
	Cursor   string
}

// Page is one page of a campaign's jobs.
type Page struct {
	Campaign   Campaign
	Jobs       []*dom.Job
	NextCursor string
}

// List pages the jobs the caller may read, in the order they were added.
func (s *Service) List(ctx context.Context, a Actor, campaignID shared.ID, in ListInput) (Page, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return Page{}, err
	}
	f := dom.ListFilter{State: dom.State(in.State), Overdue: in.Overdue, OwnOf: acc.ownOf, Limit: dom.PageSize + 1}
	if in.State != "" && !f.State.IsValid() {
		return Page{}, fmt.Errorf("%w: unknown state", shared.ErrValidation)
	}
	switch in.Assignee {
	case "":
	case "me":
		if a.UserID == nil {
			return Page{Campaign: acc.info, Jobs: []*dom.Job{}}, nil
		}
		f.AssigneeID = a.UserID
	default:
		id, err := shared.IDFromString(in.Assignee)
		if err != nil {
			return Page{}, fmt.Errorf("%w: assignee must be \"me\" or a user id", shared.ErrValidation)
		}
		f.AssigneeID = &id
	}
	if in.Cursor != "" {
		n, err := strconv.ParseInt(in.Cursor, 10, 64)
		if err != nil || n < 0 {
			return Page{}, fmt.Errorf("%w: invalid cursor", shared.ErrValidation)
		}
		f.AfterSeq = n
	}
	jobs, err := s.repo.List(ctx, acc.ref, f)
	if err != nil {
		return Page{}, err
	}
	page := Page{Campaign: acc.info, Jobs: jobs}
	if len(jobs) > dom.PageSize {
		page.Jobs = jobs[:dom.PageSize]
		page.NextCursor = strconv.FormatInt(page.Jobs[dom.PageSize-1].Seq, 10)
	}
	return page, s.withFindings(ctx, acc, page.Jobs...)
}

// Get returns one job.
func (s *Service) Get(ctx context.Context, a Actor, campaignID, jobID shared.ID) (Campaign, *dom.Job, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return Campaign{}, nil, err
	}
	j, err := s.get(ctx, a, acc, jobID)
	if err != nil {
		return Campaign{}, nil, err
	}
	return acc.info, j, s.withFindings(ctx, acc, j)
}

// Summary counts the jobs the caller may read.
func (s *Service) Summary(ctx context.Context, a Actor, campaignID shared.ID) (dom.Summary, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return dom.Summary{}, err
	}
	return s.repo.Summary(ctx, acc.ref, acc.ownOf)
}

// NewItem is one job to add.
type NewItem struct {
	Title           string
	Description     string
	AssigneeUserID  string
	AssigneeGroupID string
	DueDate         string // YYYY-MM-DD
}

// Create adds the jobs, all or none.
func (s *Service) Create(ctx context.Context, a Actor, campaignID shared.ID, items []NewItem) (Campaign, []*dom.Job, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return Campaign{}, nil, err
	}
	ownOnly := !acc.manage && acc.addsOnlyOwn(a)
	if !acc.manage && !ownOnly {
		return Campaign{}, nil, fmt.Errorf("%w: you may not add jobs to this campaign", shared.ErrForbidden)
	}
	if err := acc.writable(false); err != nil {
		return Campaign{}, nil, err
	}
	if len(items) == 0 || len(items) > dom.MaxPerBatch {
		return Campaign{}, nil, fmt.Errorf("%w: add between 1 and %d jobs at a time", shared.ErrValidation, dom.MaxPerBatch)
	}
	jobs := make([]*dom.Job, 0, len(items))
	checked := map[string]bool{}
	for _, it := range items {
		title, err := dom.CheckText(it.Title, it.Description)
		if err != nil {
			return Campaign{}, nil, err
		}
		j := &dom.Job{
			ID: shared.NewID(), TenantID: a.TenantID, Kind: acc.ref.Kind, CampaignID: campaignID,
			Title: title, Description: it.Description, State: dom.StateOpen, Version: 1, CreatedBy: a.UserID,
		}
		if j.AssigneeUserID, j.AssigneeGroupID, err = parseAssignee(it.AssigneeUserID, it.AssigneeGroupID); err != nil {
			return Campaign{}, nil, err
		}
		if ownOnly && (j.AssigneeUserID == nil || *j.AssigneeUserID != *a.UserID) {
			return Campaign{}, nil, fmt.Errorf("%w: only the campaign lead assigns jobs to others; add the job for yourself", shared.ErrForbidden)
		}
		if err := s.checkAssignee(ctx, acc, j.AssigneeUserID, j.AssigneeGroupID, checked); err != nil {
			return Campaign{}, nil, err
		}
		if j.DueDate, err = parseDay(it.DueDate); err != nil {
			return Campaign{}, nil, err
		}
		jobs = append(jobs, j)
	}
	if err := s.repo.Create(ctx, acc.ref, jobs, event(a, "created", nil)); err != nil {
		return Campaign{}, nil, err
	}
	ids := make([]shared.ID, len(jobs))
	for i, j := range jobs {
		ids[i] = j.ID
	}
	// Read back for the assignee names.
	for i, id := range ids {
		if jobs[i].AssigneeUserID == nil && jobs[i].AssigneeGroupID == nil {
			continue
		}
		stored, err := s.repo.Get(ctx, acc.ref, id)
		if err != nil {
			return Campaign{}, nil, err
		}
		jobs[i] = stored
	}
	return acc.info, jobs, nil
}

// UpdateInput changes a job; a nil field stays as it is and an empty assignee
// or due date clears it.
type UpdateInput struct {
	Version         *int
	Title           *string
	Description     *string
	AssigneeUserID  *string
	AssigneeGroupID *string
	DueDate         *string
	State           *string
	StateNote       *string
	Result          *string
	Conclusion      *string
}

func (in UpdateInput) editsDetails() bool {
	return in.Title != nil || in.Description != nil || in.AssigneeUserID != nil ||
		in.AssigneeGroupID != nil || in.DueDate != nil
}

// Update changes a job the caller manages or, for its state and result, one
// they work on.
func (s *Service) Update(ctx context.Context, a Actor, campaignID, jobID shared.ID, in UpdateInput) (Campaign, *dom.Job, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return Campaign{}, nil, err
	}
	j, err := s.get(ctx, a, acc, jobID)
	if err != nil {
		return Campaign{}, nil, err
	}
	if err := s.mayUpdate(ctx, a, acc, j, in); err != nil {
		return Campaign{}, nil, err
	}
	if err := acc.writable(true); err != nil {
		return Campaign{}, nil, err
	}
	if in.Version == nil {
		return Campaign{}, nil, fmt.Errorf("%w: version is required", shared.ErrValidation)
	}
	if *in.Version != j.Version {
		return Campaign{}, nil, dom.ErrVersion
	}
	data := map[string]any{}
	if err := s.applyDetails(ctx, acc, j, in, data); err != nil {
		return Campaign{}, nil, err
	}
	kind, err := s.applyState(a, j, in, data)
	if err != nil {
		return Campaign{}, nil, err
	}
	if len(data) > 0 {
		if err := s.repo.Update(ctx, acc.ref, j, event(a, kind, data)); err != nil {
			return Campaign{}, nil, err
		}
		if j, err = s.repo.Get(ctx, acc.ref, jobID); err != nil {
			return Campaign{}, nil, err
		}
	}
	return acc.info, j, s.withFindings(ctx, acc, j)
}

func (s *Service) mayUpdate(ctx context.Context, a Actor, acc access, j *dom.Job, in UpdateInput) error {
	if acc.manage {
		return nil
	}
	canceling := in.State != nil && (dom.State(*in.State) == dom.StateCanceled || j.State == dom.StateCanceled)
	if !in.editsDetails() && !canceling {
		works, err := s.works(ctx, a, acc, j)
		if err != nil {
			return err
		}
		if works {
			return nil
		}
	}
	return fmt.Errorf("%w: you may not make this change to the job", shared.ErrForbidden)
}

func (s *Service) applyDetails(ctx context.Context, acc access, j *dom.Job, in UpdateInput, data map[string]any) error {
	title, description := j.Title, j.Description
	if in.Title != nil {
		title = *in.Title
	}
	if in.Description != nil {
		description = *in.Description
	}
	if in.Title != nil || in.Description != nil {
		checked, err := dom.CheckText(title, description)
		if err != nil {
			return err
		}
		if checked != j.Title {
			data["title"] = checked
		}
		if description != j.Description {
			data["description"] = true
		}
		j.Title, j.Description = checked, description
	}
	if in.DueDate != nil {
		due, err := parseDay(*in.DueDate)
		if err != nil {
			return err
		}
		j.DueDate = due
		data["due_date"] = *in.DueDate
	}
	if in.AssigneeUserID == nil && in.AssigneeGroupID == nil {
		return nil
	}
	return s.applyAssignee(ctx, acc, j, in, data)
}

func (s *Service) applyAssignee(ctx context.Context, acc access, j *dom.Job, in UpdateInput, data map[string]any) error {
	user, group, err := parseAssignee(deref(in.AssigneeUserID), deref(in.AssigneeGroupID))
	if err != nil {
		return err
	}
	// Naming one kind of assignee replaces the other; an empty value clears
	// only its own kind.
	if user == nil && in.AssigneeUserID == nil && group == nil {
		user = j.AssigneeUserID
	}
	if group == nil && in.AssigneeGroupID == nil && user == nil {
		group = j.AssigneeGroupID
	}
	if sameID(user, j.AssigneeUserID) && sameID(group, j.AssigneeGroupID) {
		return nil
	}
	if err := s.checkAssignee(ctx, acc, user, group, map[string]bool{}); err != nil {
		return err
	}
	data["assignee_user_id"], data["assignee_group_id"] = idString(user), idString(group)
	j.AssigneeUserID, j.AssigneeGroupID = user, group
	return nil
}

// applyState applies a state move and the result, and names the history line.
func (s *Service) applyState(a Actor, j *dom.Job, in UpdateInput, data map[string]any) (string, error) {
	from, to := j.State, j.State
	if in.State != nil {
		to = dom.State(*in.State)
	}
	moved := to != from
	if moved && (!to.IsValid() || !dom.CanMove(from, to)) {
		return "", fmt.Errorf("%w: the job cannot move to this state", shared.ErrValidation)
	}
	if in.StateNote != nil && (!moved || to != dom.StateCanceled) {
		return "", fmt.Errorf("%w: a state note is the reason of a cancel", shared.ErrValidation)
	}
	if (in.Result != nil || in.Conclusion != nil) && to != dom.StateDone {
		return "", fmt.Errorf("%w: a result belongs to finished work", shared.ErrValidation)
	}
	switch {
	case to == dom.StateDone && (moved || in.Result != nil || in.Conclusion != nil):
		return s.applyDone(a, j, in, data, moved)
	case !moved:
		if len(data) > 0 && (in.AssigneeUserID != nil || in.AssigneeGroupID != nil) {
			return "assigned", nil
		}
		return "updated", nil
	}
	data["from"], data["to"] = string(from), string(to)
	if to == dom.StateCanceled {
		note := strings.TrimSpace(deref(in.StateNote))
		if note == "" || utf8.RuneCountInString(note) > dom.MaxText {
			return "", fmt.Errorf("%w: give a reason of at most %d characters for the cancel", shared.ErrValidation, dom.MaxText)
		}
		j.StateNote, data["reason"] = note, note
	} else {
		j.StateNote = ""
	}
	if from == dom.StateDone {
		// The earlier result stays in the history.
		data["previous_result"], data["previous_conclusion"] = string(j.Result), j.Conclusion
		j.Result, j.Conclusion, j.DoneBy, j.DoneAt, j.DoneVia = "", "", nil, nil, ""
	}
	j.State = to
	return "state_changed", nil
}

func (s *Service) applyDone(a Actor, j *dom.Job, in UpdateInput, data map[string]any, moved bool) (string, error) {
	if a.UserID == nil {
		return "", fmt.Errorf("%w: a person reports a job done, not an API key", shared.ErrForbidden)
	}
	result, conclusion := j.Result, j.Conclusion
	if in.Result != nil {
		result = dom.Result(*in.Result)
	}
	if in.Conclusion != nil {
		conclusion = strings.TrimSpace(*in.Conclusion)
	}
	switch result {
	case dom.ResultFull:
	case dom.ResultPartial, dom.ResultNotPossible:
		if conclusion == "" {
			return "", fmt.Errorf("%w: say in the conclusion what was left out", shared.ErrValidation)
		}
	default:
		return "", fmt.Errorf("%w: result must be full, partial or not_possible", shared.ErrValidation)
	}
	if utf8.RuneCountInString(conclusion) > dom.MaxText {
		return "", fmt.Errorf("%w: the conclusion must be at most %d characters", shared.ErrValidation, dom.MaxText)
	}
	if !moved {
		data["previous_result"], data["previous_conclusion"] = string(j.Result), j.Conclusion
	}
	data["from"], data["to"] = string(j.State), string(dom.StateDone)
	data["result"], data["conclusion"] = string(result), conclusion
	now := s.now().UTC()
	j.State, j.Result, j.Conclusion, j.StateNote = dom.StateDone, result, conclusion, ""
	j.DoneBy, j.DoneAt, j.DoneVia = a.UserID, &now, a.Via
	return "state_changed", nil
}

// Link links findings to a job the caller manages or works on.
func (s *Service) Link(ctx context.Context, a Actor, campaignID, jobID shared.ID, findingIDs []string) (Campaign, *dom.Job, error) {
	if len(findingIDs) == 0 || len(findingIDs) > dom.MaxFindings {
		return Campaign{}, nil, fmt.Errorf("%w: link between 1 and %d findings at a time", shared.ErrValidation, dom.MaxFindings)
	}
	ids := make([]shared.ID, 0, len(findingIDs))
	for _, raw := range findingIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			return Campaign{}, nil, dom.ErrFindingNotFound
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return s.changeLinks(ctx, a, campaignID, jobID, func(ctx context.Context, acc access, scope *shared.DataScope) error {
		return s.repo.Link(ctx, acc.ref, jobID, ids, scope, event(a, "finding_linked", map[string]any{"count": len(ids)}))
	})
}

// Unlink removes one finding from a job.
func (s *Service) Unlink(ctx context.Context, a Actor, campaignID, jobID, findingID shared.ID) (Campaign, *dom.Job, error) {
	return s.changeLinks(ctx, a, campaignID, jobID, func(ctx context.Context, acc access, scope *shared.DataScope) error {
		return s.repo.Unlink(ctx, acc.ref, jobID, findingID, scope,
			event(a, "finding_unlinked", map[string]any{"finding_id": findingID.String()}))
	})
}

func (s *Service) changeLinks(ctx context.Context, a Actor, campaignID, jobID shared.ID,
	change func(context.Context, access, *shared.DataScope) error,
) (Campaign, *dom.Job, error) {
	acc, err := s.open(ctx, a, campaignID)
	if err != nil {
		return Campaign{}, nil, err
	}
	j, err := s.get(ctx, a, acc, jobID)
	if err != nil {
		return Campaign{}, nil, err
	}
	if !acc.manage {
		works, err := s.works(ctx, a, acc, j)
		if err != nil {
			return Campaign{}, nil, err
		}
		if !works {
			return Campaign{}, nil, fmt.Errorf("%w: you may not change the findings of this job", shared.ErrForbidden)
		}
	}
	if err := acc.writable(true); err != nil {
		return Campaign{}, nil, err
	}
	vctx, scope, err := s.viewer(ctx, a.TenantID)
	if err != nil {
		return Campaign{}, nil, err
	}
	if err := change(vctx, acc, scope); err != nil {
		return Campaign{}, nil, err
	}
	return acc.info, j, s.withFindings(ctx, acc, j)
}

// checkAssignee refuses an assignee who could not do the job. It never adds
// anyone to a campaign.
func (s *Service) checkAssignee(ctx context.Context, acc access, user, group *shared.ID, checked map[string]bool) error {
	var (
		key string
		ok  bool
		err error
	)
	switch {
	case user != nil:
		if key = "u:" + user.String(); checked[key] {
			return nil
		}
		ok, err = s.userMayHold(ctx, acc, *user)
	case group != nil:
		if key = "g:" + group.String(); checked[key] {
			return nil
		}
		if acc.ref.Kind == campaign.KindTest {
			ok, err = s.repo.GroupHasCampaignRole(ctx, acc.ref, *group, testRoles)
		} else {
			ok, err = s.repo.GroupInTenant(ctx, acc.ref.TenantID, *group)
		}
	default:
		return nil
	}
	if err != nil {
		return err
	}
	if !ok {
		if acc.ref.Kind == campaign.KindTest {
			return fmt.Errorf("%w: the assignee is not a lead, tester or reviewer of this campaign; add them to the campaign first", shared.ErrValidation)
		}
		return fmt.Errorf("%w: the assignee must be an active member who may read remediation work, or a group of the organization", shared.ErrValidation)
	}
	checked[key] = true
	return nil
}

func (s *Service) userMayHold(ctx context.Context, acc access, user shared.ID) (bool, error) {
	if acc.ref.Kind == campaign.KindFix {
		return s.repo.UserHoldsPermission(ctx, acc.ref.TenantID, user, permission.RemediationRead.String())
	}
	role, err := s.tests.GetUserCampaignRole(ctx, acc.ref.TenantID.String(), acc.ref.CampaignID.String(), user.String())
	if errors.Is(err, shared.ErrNotFound) { //errmap:ok not on the team
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.Contains(testRoles, string(role)), nil
}

func event(a Actor, kind string, data map[string]any) dom.Event {
	actorType := "user"
	if a.UserID == nil {
		actorType = "api_key"
	}
	return dom.Event{Kind: kind, ActorID: a.UserID, ActorType: actorType, Via: a.Via, Data: data}
}

func parseAssignee(user, group string) (*shared.ID, *shared.ID, error) {
	if user != "" && group != "" {
		return nil, nil, fmt.Errorf("%w: a job is assigned to one person or one group", shared.ErrValidation)
	}
	parse := func(raw string) (*shared.ID, error) {
		if raw == "" {
			return nil, nil
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid assignee id", shared.ErrValidation)
		}
		return &id, nil
	}
	u, err := parse(user)
	if err != nil {
		return nil, nil, err
	}
	g, err := parse(group)
	if err != nil {
		return nil, nil, err
	}
	return u, g, nil
}

func parseDay(raw string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(dayLayout, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: a date is written YYYY-MM-DD", shared.ErrValidation)
	}
	return &t, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func sameID(a, b *shared.ID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func idString(id *shared.ID) string {
	if id == nil {
		return ""
	}
	return id.String()
}
