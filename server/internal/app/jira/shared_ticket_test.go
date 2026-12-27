package jira

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const sharedIssue = "https://x.atlassian.net/browse/SEC-1"

// ticketFindings are the findings of one organization, looked up by id and by
// the ticket addresses they carry.
type ticketFindings struct {
	vulnerability.FindingRepository
	rows    []*vulnerability.Finding
	listErr error
	readErr error
	lost    shared.ID // listed, but gone when it is read
}

func (r *ticketFindings) GetByID(_ context.Context, _, id shared.ID) (*vulnerability.Finding, error) {
	for _, f := range r.rows {
		if f.ID() == id {
			return f, nil
		}
	}
	return nil, shared.ErrNotFound
}

func (r *ticketFindings) GetByIDs(_ context.Context, _ shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	if r.readErr != nil {
		return nil, r.readErr
	}
	var out []*vulnerability.Finding
	for _, f := range r.rows {
		for _, id := range ids {
			if f.ID() == id && id != r.lost {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

func (r *ticketFindings) ListIDsByWorkItemURI(_ context.Context, _ shared.ID, uri string, limit int) ([]shared.ID, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	var out []shared.ID
	for _, f := range r.rows {
		for _, u := range f.WorkItemURIs() {
			if u == uri && len(out) < limit {
				out = append(out, f.ID())
			}
		}
	}
	return out, nil
}

// onIssue is a finding in status, linked to the shared issue.
func onIssue(title string, status vulnerability.FindingStatus, reason vulnerability.ClosureReason, urls ...string) *vulnerability.Finding {
	now := time.Now().UTC()
	d := vulnerability.FindingData{
		ID: shared.NewID(), TenantID: shared.NewID(), AssetID: shared.NewID(),
		Source: vulnerability.FindingSourceDAST, ToolName: "tool", Severity: vulnerability.SeverityHigh,
		Title: title, Message: title, Status: status, ClosureReason: string(reason), WorkItemURIs: urls,
		FirstDetectedAt: now, LastSeenAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if status.IsClosed() {
		d.ResolvedAt = &now
	}
	return vulnerability.ReconstituteFinding(d)
}

type onceKeys map[string]bool

func (k onceKeys) FirstDelivery(_ context.Context, key string, _ time.Duration) (bool, error) {
	first := !k[key]
	k[key] = true
	return first, nil
}

func (k onceKeys) ReleaseDelivery(_ context.Context, key string) error { delete(k, key); return nil }

func ticketService(r *ticketFindings, c Client) *SyncService {
	s := NewSyncService(r, c, logger.NewNop())
	s.SetWorkItemFindingLister(r)
	s.SetRefusalCommentGuard(onceKeys{})
	return s
}

const (
	stResolved  = vulnerability.FindingStatusResolved
	stFP        = vulnerability.FindingStatusFalsePositive
	stDuplicate = vulnerability.FindingStatusDuplicate
	fixed       = vulnerability.ClosureReasonFixed
)

// allMapped moves an issue for every verdict, so a test sees which one won.
func allMapped() MappingConfig {
	m := enabledMapping()
	m.StatusOutbound["false_positive"] = "Rejected"
	m.StatusOutbound["duplicate"] = "Duplicate"
	m.StatusOutbound["fix_applied"] = "In Review"
	return m
}

func TestSharedTicket_MovesOnlyWhenNobodyElseNeedsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		pushed *vulnerability.Finding
		others []*vulnerability.Finding
		move   string // "" = stays
	}{
		"alone": {pushed: onIssue("A", stResolved, fixed, sharedIssue), move: "Done"},
		"two findings, one closed": {pushed: onIssue("A", stResolved, fixed, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stConfirmed, "", sharedIssue)}},
		"two findings, one claimed fixed": {pushed: onIssue("A", stClaimed, "", sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stConfirmed, "", sharedIssue)}},
		"a draft counts as open": {pushed: onIssue("A", stResolved, fixed, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", vulnerability.FindingStatusDraft, "", sharedIssue)}},
		"the ticket of a duplicate belongs to the survivor": {pushed: onIssue("A", stDuplicate, vulnerability.ClosureReasonDuplicate, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stConfirmed, "", "https://x.atlassian.net/browse/SEC-9", sharedIssue)}},
		"the last one closes": {pushed: onIssue("A", stResolved, fixed, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stResolved, fixed, sharedIssue)}, move: "Done"},
		"the last one is no weakness, another was fixed": {pushed: onIssue("A", stFP, "", sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stResolved, fixed, sharedIssue)}, move: "Done"},
		"nothing was fixed: the last verdict": {pushed: onIssue("A", stFP, "", sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stDuplicate, "", sharedIssue)}, move: "Rejected"},
		"an asset that is gone is no fix": {pushed: onIssue("A", stFP, "", sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stResolved, vulnerability.ClosureReasonObsoleteAsset, sharedIssue)}, move: "Rejected"},
		"another waits for its check": {pushed: onIssue("A", stResolved, fixed, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stClaimed, "", sharedIssue)}, move: "In Review"},
		"out of scope last, another was fixed": {pushed: onIssue("A", stResolved, vulnerability.ClosureReasonOutOfScope, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stResolved, fixed, sharedIssue)}, move: "Done"},
		"out of scope, another is open": {pushed: onIssue("A", stResolved, vulnerability.ClosureReasonOutOfScope, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stConfirmed, "", sharedIssue)}},
		"another ticket is another matter": {pushed: onIssue("A", stResolved, fixed, sharedIssue),
			others: []*vulnerability.Finding{onIssue("B", stConfirmed, "", "https://x.atlassian.net/browse/SEC-10")}, move: "Done"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &recordingClient{curStatus: "To Do"}
			s := ticketService(&ticketFindings{rows: append([]*vulnerability.Finding{tc.pushed}, tc.others...)}, c)
			tenant := shared.NewID()
			for range 2 { // a job that runs again says nothing twice
				if err := s.SyncFindingStatusToTicket(context.Background(), tenant, tc.pushed.ID(), allMapped()); err != nil {
					t.Fatal(err)
				}
				if tc.move != "" {
					break
				}
			}
			if tc.move != "" {
				if len(c.transitions) != 1 || c.transitions[0] != tc.move {
					t.Fatalf("moved to %v, want %q; comments %q", c.transitions, tc.move, c.comments)
				}
				return
			}
			if len(c.transitions) != 0 {
				t.Fatalf("work of others is still open, but the issue moved to %v", c.transitions)
			}
			if len(c.comments) != 1 {
				t.Fatalf("want one comment, got %q", c.comments)
			}
		})
	}
}

// The comment names the finding that changed. Whoever reads the issue may not
// see the others: it does not name them and does not say how many there are.
func TestSharedTicket_CommentSaysNothingAboutOthers(t *testing.T) {
	a := onIssue("Open redirect", stFP, "", sharedIssue)
	comment := func(others ...*vulnerability.Finding) string {
		c := &recordingClient{curStatus: "To Do"}
		s := ticketService(&ticketFindings{rows: append([]*vulnerability.Finding{a}, others...)}, c)
		if err := s.SyncFindingStatusToTicket(context.Background(), shared.NewID(), a.ID(), allMapped()); err != nil {
			t.Fatal(err)
		}
		if len(c.comments) != 1 {
			t.Fatalf("comments %q", c.comments)
		}
		return c.comments[0]
	}
	one := comment(onIssue("Hidden pentest result", stConfirmed, "", sharedIssue))
	three := comment(onIssue("Hidden pentest result", stConfirmed, "", sharedIssue), onIssue("Another one", stConfirmed, "", sharedIssue),
		onIssue("A third", stClaimed, "", sharedIssue))
	if !strings.Contains(one, "Open redirect") || !strings.Contains(one, "false positive") {
		t.Errorf("the comment does not say what changed: %q", one)
	}
	if strings.Contains(one, "Hidden") || one != three {
		t.Errorf("the comment tells about the others:\n%q\n%q", one, three)
	}
}

func TestSharedTicket_CommentSwitchOff(t *testing.T) {
	a := onIssue("A", stResolved, fixed, sharedIssue)
	c := &recordingClient{curStatus: "To Do"}
	s := ticketService(&ticketFindings{rows: []*vulnerability.Finding{a, onIssue("B", stConfirmed, "", sharedIssue)}}, c)
	m := allMapped()
	m.Switches.CheckResultComments = false
	if err := s.SyncFindingStatusToTicket(context.Background(), shared.NewID(), a.ID(), m); err != nil {
		t.Fatal(err)
	}
	if len(c.transitions)+len(c.comments) != 0 {
		t.Fatalf("moved %v, commented %q", c.transitions, c.comments)
	}
}

// When the others cannot be read nothing moves, and the job tries again.
func TestSharedTicket_ReadFails(t *testing.T) {
	down := errors.New("database is away")
	a, b := onIssue("A", stResolved, fixed, sharedIssue), onIssue("B", stConfirmed, "", sharedIssue)
	for name, r := range map[string]*ticketFindings{
		"list":        {listErr: down},
		"read":        {readErr: down},
		"one is gone": {lost: b.ID()},
	} {
		t.Run(name, func(t *testing.T) {
			r.rows = []*vulnerability.Finding{a, b}
			c := &recordingClient{curStatus: "To Do"}
			if err := ticketService(r, c).SyncFindingStatusToTicket(context.Background(), shared.NewID(), a.ID(), allMapped()); err == nil {
				t.Error("no error: the job would not run again")
			}
			if len(c.transitions)+len(c.comments) != 0 {
				t.Errorf("moved %v, commented %q", c.transitions, c.comments)
			}
		})
	}
}

// Findings are also on an issue by their link record, and as members of the
// task the issue belongs to.
func TestSharedTicket_LinkRecordsAndTasks(t *testing.T) {
	tenant := shared.NewID()
	a, b := onIssue("A", stResolved, fixed), onIssue("B", stConfirmed, "")
	task := shared.NewID()
	c := &siteClient{intg: shared.NewID(), site: "https://x.atlassian.net"}
	c.curStatus = "To Do"
	res := &twoSites{tenant: tenant, byID: map[shared.ID]*siteClient{c.intg: c}, first: c}
	own := findingLink(t, tenant, c.intg, a.ID(), c.site, "SEC-1", "100")
	taskLink, err := ticketlink.New(tenant, c.intg, ticketlink.ForTask(task), "SEC-1", "100", c.site, sharedIssue,
		ticketlink.RoleOwn, ticketlink.SourcePlatform, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]*ticketlink.Link{
		"link record": findingLink(t, tenant, c.intg, b.ID(), c.site, "SEC-1", "100"),
		"task":        taskLink,
	} {
		t.Run(name, func(t *testing.T) {
			c.transitions, c.comments = nil, nil
			s := ticketService(&ticketFindings{rows: []*vulnerability.Finding{a, b}}, nil)
			s.SetClientResolver(res)
			s.SetMappingResolver(res)
			s.SetLinkStore(&memLinks{rows: []*ticketlink.Link{own, other}})
			s.SetTaskSources(nil, &taskStore{members: map[shared.ID][]shared.ID{task: {b.ID()}}})
			if err := s.SyncFindingStatusToTicket(context.Background(), tenant, a.ID(), allMapped()); err != nil {
				t.Fatal(err)
			}
			if len(c.transitions) != 0 {
				t.Fatalf("moved to %v", c.transitions)
			}
		})
	}
}

// The organization's own field mapping follows the same rule.
func TestSharedTicket_PublishedMapping(t *testing.T) {
	a, b := onIssue("A", stResolved, fixed, sharedIssue), onIssue("B", stConfirmed, "", sharedIssue)
	for name, tc := range map[string]struct {
		dryRun   bool
		comments int
	}{"held": {comments: 1}, "dry run writes nothing": {dryRun: true}} {
		t.Run(name, func(t *testing.T) {
			c := &profileClient{status: "4", issueType: "10001", integration: shared.NewID()}
			s := ticketService(&ticketFindings{rows: []*vulnerability.Finding{a, b}}, c)
			s.SetProfileSource(&stubProfiles{status: &ProfileStatus{ProfileID: shared.NewID(), State: "verified", DryRun: tc.dryRun,
				Target:   &ticketmap.StatusTarget{StatusID: "10", Resolution: "Done"},
				Workflow: ticketmap.Workflow{Statuses: wfStatuses, Transitions: wfTransitions}}})
			if err := s.SyncFindingStatusToTicket(context.Background(), shared.NewID(), a.ID(), allMapped()); err != nil {
				t.Fatal(err)
			}
			if len(c.steps) != 0 || len(c.comments) != tc.comments {
				t.Fatalf("steps %v, comments %q", c.steps, c.comments)
			}
		})
	}
}

// A finding is listed by its address and by its link record. It counts once
// against the limit.
func TestSharedTicket_CountsEachFindingOnce(t *testing.T) {
	tenant := shared.NewID()
	c := &siteClient{intg: shared.NewID(), site: "https://x.atlassian.net"}
	c.curStatus = "To Do"
	res := &twoSites{tenant: tenant, byID: map[shared.ID]*siteClient{c.intg: c}, first: c}
	rows := make([]*vulnerability.Finding, 0, 250)
	links := make([]*ticketlink.Link, 0, 250)
	for range 250 {
		f := onIssue("A", stResolved, fixed, sharedIssue)
		rows = append(rows, f)
		links = append(links, findingLink(t, tenant, c.intg, f.ID(), c.site, "SEC-1", "100"))
	}
	s := ticketService(&ticketFindings{rows: rows}, nil)
	s.SetClientResolver(res)
	s.SetMappingResolver(res)
	s.SetLinkStore(&memLinks{rows: links})
	if err := s.SyncFindingStatusToTicket(context.Background(), tenant, rows[0].ID(), allMapped()); err != nil {
		t.Fatal(err)
	}
	if len(c.transitions) != 1 || c.transitions[0] != "Done" {
		t.Fatalf("moved to %v, want Done; comments %q", c.transitions, c.comments)
	}
}

// A full page of links may be cut: an open finding can be missing from it, so
// the issue stays, also when the links read add no finding.
func TestSharedTicket_AFullPageOfLinksHolds(t *testing.T) {
	tenant := shared.NewID()
	c := &siteClient{intg: shared.NewID(), site: "https://x.atlassian.net"}
	c.curStatus = "To Do"
	res := &twoSites{tenant: tenant, byID: map[shared.ID]*siteClient{c.intg: c}, first: c}
	a := onIssue("A", stResolved, fixed, sharedIssue)
	links := []*ticketlink.Link{findingLink(t, tenant, c.intg, a.ID(), c.site, "SEC-1", "100")}
	for len(links) < ticketlink.MaxLinksPerIssue {
		l, err := ticketlink.New(tenant, c.intg, ticketlink.ForTask(shared.NewID()), "SEC-1", "100", c.site, sharedIssue,
			ticketlink.RoleOwn, ticketlink.SourcePlatform, nil)
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, l)
	}
	s := ticketService(&ticketFindings{rows: []*vulnerability.Finding{a}}, nil)
	s.SetClientResolver(res)
	s.SetMappingResolver(res)
	s.SetLinkStore(&memLinks{rows: links})
	s.SetTaskSources(nil, &taskStore{members: map[shared.ID][]shared.ID{}})
	if err := s.SyncFindingStatusToTicket(context.Background(), tenant, a.ID(), allMapped()); err != nil {
		t.Fatal(err)
	}
	if len(c.transitions) != 0 {
		t.Fatalf("the list of links was cut, but the issue moved to %v", c.transitions)
	}
}
