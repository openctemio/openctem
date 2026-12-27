package jira

// Whether a ticketing connection works, line by line
// (docs/specs/ticketing-connection-page.md). It asks no tracker: it words
// what the connection test, the creates and the reading of changes stored.
// The answer holds codes and times; the sentences are the console's.

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
)

// ProofLasts is how long a good answer of the tracker counts as a proof of
// the login. Older, it is not a good sign any more.
const ProofLasts = 24 * time.Hour

// States of a connection.
const (
	StateWorking        = "working"
	StateNeedsAttention = "needs_attention"
	StateNotWorking     = "not_working"
	StateDisconnected   = "disconnected"
)

// Results of a line.
const (
	ResultGood    = "good"
	ResultProblem = "problem"
	// ResultNeutral: nothing wrong, and nothing proven.
	ResultNeutral = "neutral"
	// ResultWaiting: not known until the login works.
	ResultWaiting = "waiting"
	ResultOff     = "off"
)

// Lines of a connection, in the order they are shown.
const (
	LineLogin       = "login"
	LineRights      = "rights"
	LineToJira      = "to_jira"
	LineFromJira    = "from_jira"
	LineLastTicket  = "last_ticket"
	LineLastProblem = "last_problem"
)

// Codes used by more than one rule.
const (
	codeNever = "never"
	// codeNoAnswer: never proven, because Jira did not answer the test. It is
	// tested again by itself.
	codeNoAnswer = "no_answer"
	codeNone     = "none"
)

// knownRights are the rights the console has a sentence for.
var knownRights = []string{RightSeeProject, RightCreateIssues, RightAddComments, RightMoveIssues}

// LastTicket is the newest ticket the platform created on a connection.
type LastTicket struct {
	Key       string
	URL       string
	CreatedAt time.Time
}

// TicketRefusal is a create the tracker refused because of fields.
type TicketRefusal struct {
	Kind      string
	IssueType string
	Fields    []string
	At        time.Time
}

// ConnectionFacts is what is stored about one connection.
type ConnectionFacts struct {
	IntegrationID shared.ID
	Name          string
	Status        string
	StatusCode    string
	StatusMessage string
	// TestedAt is the last connection test, good or failed (last_sync_at: for
	// a Jira connection only its test writes it).
	TestedAt          *time.Time
	HasDefaultProject bool
	// Mapping is the connection's own ticketing config.
	Mapping    MappingConfig
	Switches   ticketsync.Settings
	Reads      ReadState
	LastTicket *LastTicket
	Refusals   []TicketRefusal
	// Waiting counts the findings whose create failed and is tried again.
	Waiting      int
	WaitingSince *time.Time
}

// StatusLine is one line: its result, a code for the sentence and the values
// the sentence needs.
type StatusLine struct {
	ID     string     `json:"id"`
	Result string     `json:"result"`
	Code   string     `json:"code"`
	At     *time.Time `json:"at,omitempty"`
	// StatusCode is the failure code of the connection test.
	StatusCode string `json:"status_code,omitempty"`
	// Rights are the missing rights by name; MoreRights counts the ones the
	// console has no name for.
	Rights       []string `json:"rights,omitempty"`
	MoreRights   int      `json:"more_rights,omitempty"`
	EverySeconds int      `json:"every_seconds,omitempty"`
	Project      string   `json:"project,omitempty"`
	TicketKey    string   `json:"ticket_key,omitempty"`
	TicketURL    string   `json:"ticket_url,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	IssueType    string   `json:"issue_type,omitempty"`
	Fields       []string `json:"fields,omitempty"`
	// Waiting counts the findings of the whole organization that wait.
	Waiting int `json:"waiting,omitempty"`
}

// ConnectionStatus says whether a connection works.
type ConnectionStatus struct {
	IntegrationID string `json:"integration_id"`
	State         string `json:"state"`
	// LoginProvenAt is the newest good answer of the tracker.
	LoginProvenAt *time.Time `json:"login_proven_at,omitempty"`
	// CheckDue: that answer is too old to count, or there was none.
	CheckDue bool         `json:"check_due"`
	Lines    []StatusLine `json:"lines"`
	// Projects are the projects tickets go to, on the page of one connection.
	Projects []ConnectionMapping `json:"projects,omitempty"`
	// UnknownRights are right names without a sentence, for the log.
	UnknownRights []string `json:"-"`
}

// ConnectionMapping is a project tickets go to and what the tracker receives
// there: from a field mapping, or the built-in full text without one.
type ConnectionMapping struct {
	ProjectKey string `json:"project_key"`
	// MappingID, Kind and IssueType are empty for a project without a mapping.
	MappingID string `json:"mapping_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	IssueType string `json:"issue_type,omitempty"`
	// Version is the published version; 0: not published.
	Version int  `json:"version"`
	LogOnly bool `json:"log_only"`
	// Level is title_only, summary or full.
	Level string `json:"level"`
}

// connectionProjects joins the mappings with the other projects tickets go to.
// A mapping that is not published, or only logs, sends the built-in full text.
func connectionProjects(mappings []ConnectionMapping, others []string) []ConnectionMapping {
	out := []ConnectionMapping{}
	mapped := map[string]bool{}
	for _, m := range mappings {
		if m.Version == 0 || m.LogOnly || m.Level == "" {
			m.Level = string(ticketmap.MinFull)
		}
		if m.Kind == IssueKindFinding {
			mapped[strings.ToUpper(m.ProjectKey)] = true
		}
		out = append(out, m)
	}
	for _, p := range others {
		if p = strings.ToUpper(strings.TrimSpace(p)); p != "" && !mapped[p] {
			mapped[p] = true
			out = append(out, ConnectionMapping{ProjectKey: p, Level: string(ticketmap.MinFull)})
		}
	}
	slices.SortStableFunc(out, func(a, b ConnectionMapping) int { return strings.Compare(a.ProjectKey, b.ProjectKey) })
	return out
}

// ConnectionStatusStore reads the stored facts.
type ConnectionStatusStore interface {
	ListFacts(ctx context.Context, tenantID shared.ID, id *shared.ID) ([]ConnectionFacts, error)
	ListMappings(ctx context.Context, tenantID, id shared.ID) ([]ConnectionMapping, error)
}

// StatusService says whether connections work.
type StatusService struct {
	store ConnectionStatusStore
	sync  *SyncService
	now   func() time.Time
}

// NewStatusService builds the service.
func NewStatusService(store ConnectionStatusStore, sync *SyncService) *StatusService {
	return &StatusService{store: store, sync: sync, now: time.Now}
}

// List describes every Jira connection of the tenant.
func (s *StatusService) List(ctx context.Context, tenantID shared.ID) ([]ConnectionStatus, error) {
	facts, err := s.store.ListFacts(ctx, tenantID, nil)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectionStatus, 0, len(facts))
	now := s.now()
	for _, f := range facts {
		out = append(out, DescribeConnection(f, now))
	}
	return out, nil
}

// Get describes one Jira connection of the tenant with its projects; another
// tenant's, or one that is not Jira, is shared.ErrNotFound.
func (s *StatusService) Get(ctx context.Context, tenantID, id shared.ID) (ConnectionStatus, error) {
	facts, err := s.store.ListFacts(ctx, tenantID, &id)
	if err != nil {
		return ConnectionStatus{}, err
	}
	if len(facts) == 0 {
		return ConnectionStatus{}, shared.ErrNotFound
	}
	out := DescribeConnection(facts[0], s.now())
	mappings, err := s.store.ListMappings(ctx, tenantID, id)
	if err != nil {
		return ConnectionStatus{}, err
	}
	others := []string{facts[0].Mapping.DefaultProjectKey}
	for _, r := range facts[0].Mapping.Routing {
		others = append(others, r.ProjectKey)
	}
	if s.sync != nil {
		routed, err := s.sync.routeProjects(ctx, tenantID, id)
		if err != nil {
			return ConnectionStatus{}, err
		}
		others = append(others, routed...)
	}
	out.Projects = connectionProjects(mappings, others)
	return out, nil
}

// DescribeConnection words the stored facts at one moment.
func DescribeConnection(f ConnectionFacts, now time.Time) ConnectionStatus {
	changes := DescribeChanges(f.Reads, now)
	out := ConnectionStatus{IntegrationID: f.IntegrationID.String(), LoginProvenAt: f.provenAt()}
	login := loginLine(f, changes, out.LoginProvenAt, now)
	disconnected := login.Result == ResultOff
	out.CheckDue = login.Result == ResultNeutral
	// Without a login nothing behind it is known.
	blind := disconnected || login.Result == ResultProblem || login.Code == codeNever || login.Code == codeNoAnswer

	rights, unknown := rightsLine(f, now)
	out.UnknownRights = unknown
	out.Lines = []StatusLine{login, rights, toJiraLine(f.Switches), fromJiraLine(changes), lastTicketLine(f), lastProblemLine(f)}
	if blind {
		for i, l := range out.Lines {
			switch l.ID {
			case LineRights, LineToJira, LineFromJira:
				out.Lines[i] = StatusLine{ID: l.ID, Result: ResultWaiting, Code: "after_login"}
			}
		}
	}

	switch {
	case disconnected:
		out.State = StateDisconnected
	case login.Result == ResultProblem:
		out.State = StateNotWorking
	case out.CheckDue || slices.ContainsFunc(out.Lines, func(l StatusLine) bool { return l.Result == ResultProblem }):
		out.State = StateNeedsAttention
	default:
		out.State = StateWorking
	}
	return out
}

// goodTestAt is the time of the connection test when it was good. Any other
// status than connected means that the test failed or did not end.
func (f ConnectionFacts) goodTestAt() *time.Time {
	if f.Status != "connected" {
		return nil
	}
	return f.TestedAt
}

// provenAt is the newest moment the tracker accepted the login: a good test,
// a ticket created, or an answer to reading changes. A webhook message is the
// tracker calling us and proves nothing about our login. A connection that is
// not tested has a new address, account or token: what is older proves nothing.
func (f ConnectionFacts) provenAt() *time.Time {
	if f.Status == "pending" {
		return nil
	}
	newest := f.goodTestAt()
	take := func(t *time.Time) {
		if t != nil && (newest == nil || t.After(*newest)) {
			newest = t
		}
	}
	if f.LastTicket != nil {
		take(&f.LastTicket.CreatedAt)
	}
	take(f.Reads.LastSuccessAt)
	return newest
}

func loginLine(f ConnectionFacts, changes ChangesFromJira, proven *time.Time, now time.Time) StatusLine {
	l := StatusLine{ID: LineLogin, At: proven}
	switch f.Status {
	case "disconnected", "disabled":
		l.Result, l.Code = ResultOff, f.Status
		return l
	case "error", "expired":
		l.Result, l.Code, l.StatusCode, l.At = ResultProblem, "failed", f.StatusCode, f.TestedAt
		return l
	}
	switch {
	case changes.State == ChangesProblem && changes.Problem == ReadProblemLogin:
		// The newest word of the tracker, whatever the test said before.
		l.Result, l.Code = ResultProblem, "refused_reading"
	case changes.State == ChangesProblem && changes.Problem == ReadProblemNoToken:
		l.Result, l.Code = ResultProblem, ReadProblemNoToken
	case f.Status == "pending" && f.StatusCode != "": // only a test without an answer leaves both
		l.Result, l.Code, l.StatusCode = ResultNeutral, codeNoAnswer, f.StatusCode
	case proven == nil:
		l.Result, l.Code = ResultNeutral, codeNever
	case now.Sub(*proven) > ProofLasts:
		l.Result, l.Code = ResultNeutral, "old"
	default:
		l.Result, l.Code = ResultGood, "proven"
	}
	return l
}

func rightsLine(f ConnectionFacts, now time.Time) (StatusLine, []string) {
	tested := f.goodTestAt()
	l := StatusLine{ID: LineRights, At: tested}
	switch {
	case f.StatusCode == integration.StatusCodeMissingRights:
		l.Result, l.Code = ResultProblem, "missing"
		var unknown []string
		for _, name := range strings.Split(f.StatusMessage, ",") {
			switch name = strings.TrimSpace(name); {
			case name == "":
			case slices.Contains(knownRights, name):
				l.Rights = append(l.Rights, name)
			default:
				unknown = append(unknown, name)
			}
		}
		if l.MoreRights = len(unknown); len(l.Rights) == 0 && l.MoreRights == 0 {
			l.MoreRights = 1 // the test said so without a name
		}
		return l, unknown
	case !f.HasDefaultProject:
		l.Result, l.Code = ResultNeutral, "no_project"
	case f.StatusCode == integration.StatusCodeRightsNotChecked:
		l.Result, l.Code = ResultNeutral, "unchecked"
	case tested == nil || now.Sub(*tested) > ProofLasts:
		// Only the test reads the rights; a ticket created proves one of them.
		l.Result, l.Code = ResultNeutral, "old"
	default:
		l.Result, l.Code = ResultGood, "all"
	}
	return l, nil
}

func toJiraLine(sw ticketsync.Settings) StatusLine {
	l := StatusLine{ID: LineToJira, Result: ResultGood, Code: "on"}
	switch {
	case !sw.TicketFollowsFinding:
		l.Result, l.Code = ResultOff, "off"
	case !sw.TicketFollowsUnmapped:
		l.Code = "on_mapped"
	}
	return l
}

func fromJiraLine(c ChangesFromJira) StatusLine {
	l := StatusLine{ID: LineFromJira, At: c.LastReadAt}
	switch c.State {
	case ChangesOff:
		l.Result, l.Code, l.At = ResultOff, "off", nil
		if c.LastIgnoredMessageAt != nil {
			l.Result, l.Code, l.At = ResultNeutral, "off_ignored", c.LastIgnoredMessageAt
		}
	case ChangesPaused:
		l.Result, l.Code = ResultOff, "paused"
	case ChangesOn:
		l.Result, l.Code, l.EverySeconds = ResultGood, c.Via, c.ReadEverySeconds
	case ChangesProblem:
		l.Result, l.Code, l.Project, l.EverySeconds = ResultProblem, c.Problem, c.ProblemProject, c.ReadEverySeconds
	default: // waiting for the first ticket, or asking for the first time
		l.Result, l.Code = ResultNeutral, c.State
	}
	return l
}

func lastTicketLine(f ConnectionFacts) StatusLine {
	if f.LastTicket == nil {
		return StatusLine{ID: LineLastTicket, Result: ResultNeutral, Code: codeNone}
	}
	return StatusLine{ID: LineLastTicket, Result: ResultGood, Code: "created", At: &f.LastTicket.CreatedAt,
		TicketKey: f.LastTicket.Key, TicketURL: f.LastTicket.URL}
}

// lastProblemLine is the newest refusal, a problem only while no ticket was
// created after it; else the creates that failed and wait.
func lastProblemLine(f ConnectionFacts) StatusLine {
	l := StatusLine{ID: LineLastProblem, Result: ResultNeutral, Code: codeNone}
	after := func(t time.Time) bool { return f.LastTicket == nil || t.After(f.LastTicket.CreatedAt) }
	for i := range f.Refusals {
		r := &f.Refusals[i]
		if l.At != nil && !r.At.After(*l.At) {
			continue
		}
		l.Code, l.At, l.Kind, l.IssueType, l.Fields = "solved", &r.At, r.Kind, r.IssueType, r.Fields
	}
	switch {
	case l.At != nil && after(*l.At):
		l.Result, l.Code, l.Waiting = ResultProblem, "refused", f.Waiting
	case f.Waiting > 0 && f.WaitingSince != nil && after(*f.WaitingSince):
		l = StatusLine{ID: LineLastProblem, Result: ResultProblem, Code: "waiting", At: f.WaitingSince, Waiting: f.Waiting}
	}
	return l
}
