package jira

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
)

// trackerIssue is an issue on the fake tracker with its marker property.
type trackerIssue struct {
	id, key string
	marker  IssueMarker
}

// markTracker is a tracker that keeps what was created (with the marker the
// create request carried) and can lose the create response.
type markTracker struct {
	linkClient
	issues    []trackerIssue
	creates   int
	loseReply bool
	findErr   error
}

func (c *markTracker) CreateIssue(_ context.Context, in CreateIssueInput) (*CreateIssueResult, error) {
	c.creates++
	n := len(c.issues) + 1
	is := trackerIssue{id: fmt.Sprintf("%d", 10000+n), key: fmt.Sprintf("%s-%d", in.ProjectKey, n)}
	if in.Marker != nil {
		is.marker = *in.Marker
	}
	c.issues = append(c.issues, is)
	if c.loseReply {
		return nil, errors.New("context deadline exceeded (Client.Timeout exceeded while awaiting headers)")
	}
	return &CreateIssueResult{ID: is.id, Key: is.key, BrowseURL: c.SiteURL() + "/browse/" + is.key}, nil
}

func (c *markTracker) FindIssuesByMarker(_ context.Context, m IssueMarker) ([]MarkedIssue, error) {
	if c.findErr != nil {
		return nil, c.findErr
	}
	var out []MarkedIssue
	for _, is := range c.issues {
		// The label carries only the object id: the property is compared by
		// the caller.
		if is.marker.Object == m.Object {
			out = append(out, MarkedIssue{ID: is.id, Key: is.key, BrowseURL: c.SiteURL() + "/browse/" + is.key, Marker: is.marker})
		}
	}
	return out, nil
}

// passGuard lets every attempt through (the per-task lock expired).
type passGuard struct{}

func (passGuard) FirstDelivery(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}

func markTaskSync(t *testing.T) (*SyncService, *markTracker, *memLinks, *remediation.Task, shared.ID) {
	t.Helper()
	task := newTask(remediation.TaskStateInProgress)
	s, _, links, _ := taskSync(t, task)
	c := &markTracker{linkClient: linkClient{intg: shared.NewID()}}
	s.jiraClient = c
	s.SetRefusalCommentGuard(passGuard{})
	return s, c, links, task, shared.NewID()
}

// The create response is lost (Jira created the issue): the retry finds the
// issue by its marker and records it; no second issue is created.
func TestCreateTaskIssue_LostResponseIsAdopted(t *testing.T) {
	s, c, links, task, tid := markTaskSync(t)
	c.loseReply = true
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err == nil {
		t.Fatal("want the lost response as an error")
	}
	if c.creates != 1 || len(links.rows) != 0 {
		t.Fatalf("creates %d links %d", c.creates, len(links.rows))
	}
	if m := c.issues[0].marker; m.Object != task.ID.String() || m.Kind != MarkerKindTask || m.Integration != c.intg.String() {
		t.Fatalf("the create carried marker %+v", m)
	}
	c.loseReply = false
	l, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || l.ExternalKey != c.issues[0].key || l.ExternalID != c.issues[0].id {
		t.Fatalf("retry: creates %d, link %+v; want the first issue adopted", c.creates, l)
	}
}

// The issue was created but its link could not be recorded: the next
// attempt adopts it (no orphan, no duplicate).
func TestCreateTaskIssue_UnrecordedLinkIsAdopted(t *testing.T) {
	s, c, links, task, tid := markTaskSync(t)
	links.createErr = errors.New("db down")
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err == nil {
		t.Fatal("want the record error")
	}
	links.createErr = nil
	l, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || l.ExternalKey != c.issues[0].key {
		t.Fatalf("creates %d link %+v", c.creates, l)
	}
}

// An issue carrying the label but a marker of another object, kind or
// integration (another tenant's integration on the same site, a copied
// label), or an issue outside the configured projects, is never adopted.
func TestCreateTaskIssue_ForeignMarkerNotAdopted(t *testing.T) {
	s, c, _, task, tid := markTaskSync(t)
	obj := task.ID.String()
	c.issues = []trackerIssue{
		{id: "1", key: "SEC-1", marker: IssueMarker{Object: obj, Kind: MarkerKindTask, Integration: shared.NewID().String()}},
		{id: "2", key: "SEC-2", marker: IssueMarker{Object: obj, Kind: MarkerKindFinding, Integration: c.intg.String()}},
		{id: "3", key: "SEC-3", marker: IssueMarker{Object: obj}},
		{id: "4", key: "HR-4", marker: IssueMarker{Object: obj, Kind: MarkerKindTask, Integration: c.intg.String()}},
	}
	l, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || l.ExternalKey == "SEC-1" || l.ExternalKey == "SEC-2" || l.ExternalKey == "SEC-3" || l.ExternalKey == "HR-4" {
		t.Fatalf("adopted a foreign issue: creates %d link %s", c.creates, l.ExternalKey)
	}
}

// Without the lookup a retry could duplicate the issue: the create is
// refused instead.
func TestCreateTaskIssue_LookupFailureRefuses(t *testing.T) {
	s, c, _, task, tid := markTaskSync(t)
	c.findErr = errors.New("jira 503")
	if _, err := s.CreateTaskIssue(context.Background(), CreateTaskIssueInput{TenantID: tid, TaskID: task.ID}); err == nil || c.creates != 0 {
		t.Fatalf("err %v creates %d; want refused before any create", err, c.creates)
	}
}

// A finding's ticket: a lost response is adopted on retry, in the same
// project only; the link and the ticket URL are recorded.
func TestCreateTicketFromFinding_LostResponseIsAdopted(t *testing.T) {
	f := buildFinding(t)
	repo := &stubFindingRepo{finding: f}
	c := &markTracker{linkClient: linkClient{intg: shared.NewID()}, loseReply: true}
	s := newSync(repo, c)
	links := &memLinks{}
	s.SetLinkStore(links)
	tid := f.TenantID()
	in := CreateTicketInput{TenantID: tid.String(), FindingID: f.ID().String(), ProjectKey: "SEC"}
	if _, err := s.CreateTicketFromFinding(context.Background(), in); err == nil {
		t.Fatal("want the lost response as an error")
	}
	c.loseReply = false
	info, err := s.CreateTicketFromFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || info.TicketKey != c.issues[0].key {
		t.Fatalf("creates %d ticket %+v", c.creates, info)
	}
	if len(links.rows) != 1 || links.rows[0].ExternalKey != c.issues[0].key || len(repo.updatedURIs) != 1 {
		t.Fatalf("links %+v uris %v", links.rows, repo.updatedURIs)
	}
	// Another project: the SEC issue is not adopted, a new one is created.
	in.ProjectKey = "OPS"
	if _, err := s.CreateTicketFromFinding(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if c.creates != 2 {
		t.Fatalf("creates %d, want a new issue in OPS", c.creates)
	}
}

// The default project changes after a finding got its ticket: the ticket
// this integration already made for the finding, in a project that is still
// configured, is adopted. A second ticket in the new project would leave the
// finding with two.
func TestCreateTicketFromFinding_TicketInAnotherConfiguredProjectIsAdopted(t *testing.T) {
	f := buildFinding(t)
	repo := &stubFindingRepo{finding: f}
	c := &markTracker{linkClient: linkClient{intg: shared.NewID()}}
	s := newSync(repo, c)
	s.SetLinkStore(&memLinks{})
	tid := f.TenantID()
	in := CreateTicketInput{TenantID: tid.String(), FindingID: f.ID().String()}

	mapping := func(def string) fixedMapping {
		m := DefaultMappingConfig()
		m.DefaultProjectKey = def
		return fixedMapping(m)
	}
	s.SetMappingResolver(mapping("SEC"))
	first, err := s.CreateTicketFromFinding(context.Background(), in)
	if err != nil || first.TicketKey != "SEC-1" {
		t.Fatalf("first: %+v %v", first, err)
	}

	// The default moves to OPS; SEC stays configured (a mapping profile uses it).
	s.SetMappingResolver(mapping("OPS"))
	s.SetProfileSource(&stubProfiles{projects: []string{"SEC"}})
	second, err := s.CreateTicketFromFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || second.TicketKey != "SEC-1" {
		t.Fatalf("creates %d, ticket %+v: the existing ticket must be adopted", c.creates, second)
	}

	// The configured projects cannot be read: no second ticket on a guess.
	s.SetProfileSource(&stubProfiles{projErr: errors.New("db down")})
	if got, err := s.CreateTicketFromFinding(context.Background(), in); err == nil || c.creates != 1 {
		t.Fatalf("creates %d, ticket %+v, %v: want an error and no new ticket", c.creates, got, err)
	}

	// SEC no longer configured anywhere: the platform does not act on its
	// issues any more, so a new ticket is made in the project in use.
	s.SetProfileSource(&stubProfiles{})
	third, err := s.CreateTicketFromFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if c.creates != 2 || third.TicketKey == "SEC-1" {
		t.Fatalf("creates %d, ticket %+v: a ticket of a project no longer configured is not adopted", c.creates, third)
	}
}

// The same when the organization's saved routes choose the project: a route is
// not the caller naming a project. A project the caller names counts alone.
func TestCreateTicketFromFinding_RoutedProjectIsNotANamedOne(t *testing.T) {
	f := buildFinding(t)
	f.SetTags([]string{"pci"})
	c := &markTracker{linkClient: linkClient{intg: shared.NewID()}}
	s := newSync(&stubFindingRepo{finding: f}, c)
	s.SetLinkStore(&memLinks{})
	s.SetProfileSource(&stubProfiles{projects: []string{"SEC", "OPS"}})
	routes := &memRoutes{tenant: f.TenantID(), facts: map[shared.ID]ticketroute.AssetFacts{}}
	s.SetTicketRoutes(routes)
	in := CreateTicketInput{TenantID: f.TenantID().String(), FindingID: f.ID().String()}
	route := func(project string) {
		routes.set = saved(toRoute("pci", ticketroute.Conditions{Tag: []string{"pci"}}, c.intg, project))
	}
	route("SEC")
	if first, err := s.CreateTicketFromFinding(context.Background(), in); err != nil || first.TicketKey != "SEC-1" {
		t.Fatalf("first: %+v %v", first, err)
	}
	f.SetWorkItemURIs(nil)

	route("OPS")
	if again, err := s.CreateTicketFromFinding(context.Background(), in); err != nil || c.creates != 1 || again.TicketKey != "SEC-1" {
		t.Fatalf("creates %d, ticket %+v, %v: the existing ticket must be adopted", c.creates, again, err)
	}
	in.ProjectKey = "OPS"
	if named, err := s.CreateTicketFromFinding(context.Background(), in); err != nil || c.creates != 2 || named.TicketKey == "SEC-1" {
		t.Fatalf("creates %d, ticket %+v, %v: a project the caller names counts alone", c.creates, named, err)
	}
}

// A finding that already has two tickets: the one in the project in use is
// returned, whatever order the tracker answers in. With none there, the oldest
// of the others is.
func TestCreateTicketFromFinding_TicketInTheTargetProjectWins(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issues []string // key by id, in the order of the answer
		ids    []string
		want   string
	}{
		{"the other ticket first in the answer", []string{"SEC-1", "OPS-2"}, []string{"10001", "10002"}, "OPS-2"},
		{"two in the target, the newer first", []string{"SEC-1", "OPS-9", "OPS-2"}, []string{"9", "10009", "10002"}, "OPS-2"},
		{"none in the target, the newer first", []string{"DEV-3", "SEC-1"}, []string{"10003", "9999"}, "SEC-1"},
		{"one no longer configured is older", []string{"OLD-1", "SEC-4"}, []string{"10001", "10004"}, "SEC-4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := buildFinding(t)
			c := &markTracker{linkClient: linkClient{intg: shared.NewID()}}
			for i, key := range tc.issues {
				c.issues = append(c.issues, trackerIssue{id: tc.ids[i], key: key,
					marker: IssueMarker{Object: f.ID().String(), Kind: MarkerKindFinding, Integration: c.intg.String()}})
			}
			s := newSync(&stubFindingRepo{finding: f}, c)
			s.SetLinkStore(&memLinks{})
			m := DefaultMappingConfig()
			m.DefaultProjectKey = "OPS"
			s.SetMappingResolver(fixedMapping(m))
			s.SetProfileSource(&stubProfiles{projects: []string{"SEC", "DEV"}})
			got, err := s.CreateTicketFromFinding(context.Background(), CreateTicketInput{TenantID: f.TenantID().String(), FindingID: f.ID().String()})
			if err != nil {
				t.Fatal(err)
			}
			if c.creates != 0 || got.TicketKey != tc.want {
				t.Fatalf("creates %d, ticket %s, want %s and nothing created", c.creates, got.TicketKey, tc.want)
			}
		})
	}
}
