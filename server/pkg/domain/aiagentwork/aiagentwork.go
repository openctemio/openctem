// Package aiagentwork is the work a person gives to an AI agent they connected
// themselves (docs/specs/agent-work.md). The platform keeps the record and the
// agent asks for it: nothing here runs a model, reads a target or gives a right.
package aiagentwork

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Kind is what an agent is asked to do with a finding. The list is closed: the
// task is written by the server, never by the person or the finding.
type Kind string

const (
	// KindCheck asks whether the finding is real.
	KindCheck Kind = "check"
	// KindFixSteps asks for the steps that fix it.
	KindFixSteps Kind = "fix_steps"
)

// Kinds are all of them, in the order they are shown.
func Kinds() []Kind { return []Kind{KindCheck, KindFixSteps} }

// Valid reports whether k is a kind of work.
func (k Kind) Valid() bool { return slices.Contains(Kinds(), k) }

// UseCase is the use case of k in the ledger of AI runs.
func (k Kind) UseCase() string {
	if k == KindFixSteps {
		return "remediation"
	}
	return "triage"
}

// RunKind is the kind of run of k in the ledger.
func (k Kind) RunKind() string {
	if k == KindFixSteps {
		return "handoff_fix.v1"
	}
	return "handoff_check.v1"
}

// StopReason is why open work ended without an answer.
type StopReason string

const (
	StoppedByPerson       StopReason = "by_person"
	StoppedGivenToOther   StopReason = "given_to_other"
	StoppedDisconnected   StopReason = "disconnected"
	StoppedNotAllowed     StopReason = "not_allowed"
	StoppedPersonLeft     StopReason = "person_left"
	StoppedNoAccess       StopReason = "no_access"
	StoppedFindingClosed  StopReason = "finding_closed"
	StoppedOutOfScope     StopReason = "out_of_scope"
	StoppedFindingDeleted StopReason = "finding_deleted"
	StoppedNoAnswer       StopReason = "no_answer"
)

// AboutAPerson reports whether the reason says something about the giver that
// their colleagues do not read.
func (r StopReason) AboutAPerson() bool { return r == StoppedNoAccess || r == StoppedPersonLeft }

// Outcome is what became of one finding of a giving.
type Outcome string

const (
	OutcomeMade        Outcome = "made"
	OutcomeAlreadyOpen Outcome = "already_open"
	OutcomeBusy        Outcome = "busy"
	OutcomeRefused     Outcome = "refused"
)

// Codes of a refused finding.
const (
	RefusedNotFound      = "NOT_FOUND"
	RefusedKind          = "FINDING_KIND_NOT_ALLOWED"
	RefusedClosed        = "FINDING_CLOSED"
	RefusedOutOfScope    = "FINDING_OUT_OF_SCOPE"
	RefusedAIAgentCannot = "AGENT_CANNOT_OPEN"
	maxVersion           = 64
	maxCWEs              = 100
	maxDeclaredSkills    = 20
	maxSkillName         = 64
	describeCallsWindow  = time.Hour
)

const (
	// MaxFindings is how many findings one giving may name.
	MaxFindings = 200
	// MaxOpen is how much open work one connection may have.
	MaxOpen = 1000
	// MaxNote is the length of a note, in characters.
	MaxNote = 500
	// MaxDescribeCalls is how often an application may describe itself in
	// DescribeWindow.
	MaxDescribeCalls = 10
	DescribeWindow   = describeCallsWindow
	// SilentAfter is when work nobody took, of an application that did not ask
	// for work either, no longer keeps a finding from another agent.
	SilentAfter = time.Hour
	// MaxAge is how long work waits without a sign of the agent.
	MaxAge = 7 * 24 * time.Hour
)

var (
	// ErrNotConnected: the person has no live connection to the application.
	ErrNotConnected = fmt.Errorf("%w: agent not connected", shared.ErrConflict)
	// ErrOff: an administrator switched work off for the application.
	ErrOff = fmt.Errorf("%w: agent work is off", shared.ErrForbidden)
	// ErrKindNotAgreed: the person did not agree to this kind of work, or the
	// application says it cannot do it.
	ErrKindNotAgreed = fmt.Errorf("%w: kind of work not agreed", shared.ErrForbidden)
	// ErrTooMuchOpen: the connection has MaxOpen pieces of work already.
	ErrTooMuchOpen = fmt.Errorf("%w: too much open work", shared.ErrConflict)
	// ErrDescribedTooOften: more than MaxDescribeCalls in DescribeWindow.
	ErrDescribedTooOften = errors.New("described too often")
	// ErrNotFound: absent, of another organization, or not the caller's.
	ErrNotFound = fmt.Errorf("%w: agent work not found", shared.ErrNotFound)
)

// Skill is what an application says about one kind of work it can do.
type Skill struct {
	// TouchesTarget: it may send requests to the target. An application that
	// does not say so counts as one that does. No check relies on a "no".
	TouchesTarget bool `json:"touches_target"`
	// CWEIDs are the weakness classes it names, for a hint only.
	CWEIDs []string `json:"cwe_ids,omitempty"`
}

// Connection is a person's agreement with one application they connected, and
// what the application says about itself.
type Connection struct {
	Client shared.ID
	// AgreedAt is zero until the person decided for the first time.
	AgreedAt time.Time
	Agreed   []Kind
	// Declared is nil until the application described itself. A kind that is
	// missing from a declaration is one it cannot do.
	Declared map[Kind]Skill
	Open     int
}

// Declares reports whether the application can do k by its own word; one that
// never described itself leaves the choice to the person.
func (c Connection) Declares(k Kind) bool {
	if c.Declared == nil {
		return true
	}
	_, ok := c.Declared[k]
	return ok
}

// May reports whether the person can give k to the application: they agreed to
// it, and the application did not leave it out.
func (c Connection) May(k Kind) bool { return slices.Contains(c.Agreed, k) && c.Declares(k) }

// Ticked reports whether k is ticked when the person is asked. What the
// application declares is ticked in advance once, before they ever decided.
func (c Connection) Ticked(k Kind) bool {
	if c.AgreedAt.IsZero() {
		_, ok := c.Declared[k]
		return ok
	}
	return slices.Contains(c.Agreed, k)
}

// Skill is what the application says about k; silence means that it may send
// requests to the target.
func (c Connection) Skill(k Kind) Skill {
	if s, ok := c.Declared[k]; ok {
		return s
	}
	return Skill{TouchesTarget: true}
}

// ParseKinds reads kinds of a request, each once, in the order they are shown.
func ParseKinds(in []string) ([]Kind, error) {
	out := []Kind{}
	for _, s := range in {
		if !Kind(s).Valid() {
			return nil, fmt.Errorf("%w: unknown kind of work", shared.ErrValidation)
		}
	}
	for _, k := range Kinds() {
		if slices.Contains(in, string(k)) {
			out = append(out, k)
		}
	}
	return out, nil
}

// DeclaredSkill is one skill as an application sends it.
type DeclaredSkill struct {
	Kind          string   `json:"kind"`
	TouchesTarget *bool    `json:"touches_target"`
	CWEIDs        []string `json:"cwe_ids"`
}

var cweID = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}$`)

// ParseSkills reads a declaration. A kind this server does not know is left out,
// not refused, so a newer application works with an older server.
func ParseSkills(version string, in []DeclaredSkill) (map[Kind]Skill, error) {
	if len(in) > maxDeclaredSkills {
		return nil, fmt.Errorf("%w: at most %d skills", shared.ErrValidation, maxDeclaredSkills)
	}
	if len(version) > maxVersion || safetext.SingleLine(version, maxVersion) != version {
		return nil, fmt.Errorf("%w: version is one line of at most %d characters", shared.ErrValidation, maxVersion)
	}
	out := map[Kind]Skill{}
	for _, d := range in {
		if d.Kind == "" || len(d.Kind) > maxSkillName {
			return nil, fmt.Errorf("%w: every skill names its kind", shared.ErrValidation)
		}
		if len(d.CWEIDs) > maxCWEs {
			return nil, fmt.Errorf("%w: at most %d weakness classes for each skill", shared.ErrValidation, maxCWEs)
		}
		for _, c := range d.CWEIDs {
			if !cweID.MatchString(c) {
				return nil, fmt.Errorf("%w: a weakness class is written CWE-79", shared.ErrValidation)
			}
		}
		if !Kind(d.Kind).Valid() {
			continue
		}
		s := Skill{TouchesTarget: d.TouchesTarget == nil || *d.TouchesTarget}
		if len(d.CWEIDs) > 0 {
			s.CWEIDs = slices.Clone(d.CWEIDs)
			slices.Sort(s.CWEIDs)
			s.CWEIDs = slices.Compact(s.CWEIDs)
		}
		out[Kind(d.Kind)] = s
	}
	return out, nil
}

// CheckNote refuses a note that is too long, holds characters a person cannot
// see, or holds a secret: it goes to a program outside the platform.
func CheckNote(note string) error {
	switch {
	case utf8.RuneCountInString(note) > MaxNote:
		return fmt.Errorf("%w: a note has at most %d characters", shared.ErrValidation, MaxNote)
	case safetext.Clean(note) != strings.ReplaceAll(note, "\r\n", "\n"):
		return fmt.Errorf("%w: the note has characters that cannot be seen", shared.ErrValidation)
	case len(safetext.FindSecrets(note)) > 0:
		return fmt.Errorf("%w: the note looks like it has a password or key", shared.ErrValidation)
	}
	return nil
}

// FindingFacts is what decides whether a finding may be given at all.
type FindingFacts struct {
	Source     vulnerability.FindingSource
	Status     vulnerability.FindingStatus
	OutOfScope bool
	// Campaign: it belongs to a pentest campaign.
	Campaign bool
}

// StaysWithPeople reports whether the finding is of a kind whose readers are
// chosen one by one, so no outside application gets it as work.
func (f FindingFacts) StaysWithPeople() bool {
	return f.Campaign || slices.Contains(PeopleSources(), f.Source)
}

// PeopleSources are the sources whose findings stay with people.
func PeopleSources() []vulnerability.FindingSource {
	return []vulnerability.FindingSource{vulnerability.FindingSourcePentest, vulnerability.FindingSourceBugBounty, vulnerability.FindingSourceRedTeam,
		vulnerability.FindingSourceIncident, vulnerability.FindingSourceThreatIntel}
}

// Refused is the code a finding is refused with, or "".
func (f FindingFacts) Refused() string {
	switch {
	case f.StaysWithPeople():
		return RefusedKind
	case f.OutOfScope:
		return RefusedOutOfScope
	case slices.Contains(vulnerability.ClosedFindingStatuses(), f.Status):
		return RefusedClosed
	}
	return ""
}

// Gift is findings a person gives to one of their applications.
type Gift struct {
	Tenant, Person, Client shared.ID
	AIAgentName            string
	Kind                   Kind
	Batch                  shared.ID
	Note                   string
	DueOn                  *time.Time
	Independent            bool
	// Findings the person may give: their rights were checked.
	Findings []shared.ID
}

// Taker is the agent that is on a finding.
type Taker struct {
	Work        shared.ID
	AIAgentName string
	// BuiltIn: an agent of the platform, given by nobody in particular.
	BuiltIn     bool
	GivenBy     shared.ID
	GivenByName string
	Since       time.Time
}

// Given is what became of one finding.
type Given struct {
	Finding shared.ID
	Outcome Outcome
	Code    string
	// Work is the new record, or the one that was open already.
	Work shared.ID
	// Taker is set for OutcomeBusy.
	Taker *Taker
	// IndependentPossible: a second look beside the taker can be asked for.
	IndependentPossible bool
}

// Work is one piece of work as a person reads it.
type Work struct {
	ID, Finding, Batch shared.ID
	Kind               Kind
	Status             string
	StopReason         StopReason
	AIAgentName        string
	GivenBy            shared.ID
	GivenByName        string
	Note               string
	DueOn              *time.Time
	Independent        bool
	CreatedAt          time.Time
	EndedAt            *time.Time
	// ReplacedBy is the work that took over.
	ReplacedBy shared.ID
}

// Told is a giver whose silent work went to another agent.
type Told struct {
	Tenant, Person shared.ID
	AIAgentName    string
	Findings       int
	Finding        shared.ID
}

// OpenWork is the open work of one person and one of their applications. The
// finding of Works[i] is Findings[i].
type OpenWork struct {
	Tenant, Person, Client shared.ID
	Works, Findings        []shared.ID
}

// Ended is work that ended and is not in the audit log yet.
type Ended struct {
	Tenant, Work, Finding shared.ID
	Kind                  Kind
	AIAgentName           string
	Reason                StopReason
	ReplacedBy            shared.ID
	// StoppedBy is the person who ended it, when a person did.
	StoppedBy shared.ID
	At        time.Time
}

// Repository stores the work and the agreements.
type Repository interface {
	// Connections are the person's agreements by application.
	Connections(ctx context.Context, tenant, person shared.ID) (map[shared.ID]Connection, error)
	// Agree stores which kinds the person agreed to, brings the live sign-ins of
	// the application in line and ends open work of the other kinds. live asks
	// for a live connection (ErrNotConnected). It reports whether anything changed.
	Agree(ctx context.Context, tenant, person, client shared.ID, kinds []Kind, live bool) (changed bool, err error)
	// Describe stores what an application says it can do, and reports whether
	// that is new. ErrDescribedTooOften leaves the stored words.
	Describe(ctx context.Context, tenant, person, client shared.ID, version string, skills map[Kind]Skill) (Connection, bool, error)

	// Facts reads the findings of the organization among ids.
	Facts(ctx context.Context, tenant shared.ID, ids []shared.ID) (map[shared.ID]FindingFacts, error)
	// Give stores a gift: one agent at a time for each finding and kind.
	Give(ctx context.Context, g Gift) ([]Given, error)
	// OfFinding lists the work on a finding, the newest first.
	OfFinding(ctx context.Context, tenant, finding shared.ID) ([]Work, error)
	// Stop ends one piece of work for the person by, their own only unless
	// anybodys is set. Work that ended already is left as it is. The caller writes
	// the entry for the audit log and says so with StopRecorded within a minute;
	// after that WriteEnded hands it over.
	Stop(ctx context.Context, tenant, work, by shared.ID, anybodys bool) (stopped bool, err error)
	StopRecorded(ctx context.Context, tenant, work shared.ID) error

	// OpenClients are the applications with open work, by organization.
	OpenClients(ctx context.Context) (map[shared.ID][]mcpoauth.Client, error)
	// EndOfClient ends the open work of an application in one organization.
	EndOfClient(ctx context.Context, tenant, client shared.ID, why StopReason) (int, error)
	// OpenWork is all open work, by person and application.
	OpenWork(ctx context.Context) ([]OpenWork, error)
	// EndWork ends open work of one person and application.
	EndWork(ctx context.Context, tenant, person, client shared.ID, works []shared.ID, why StopReason) (int, error)
	// WriteEnded hands all work that ended to write, which records it. A piece
	// write fails for holds back no other and is handed over again next time.
	WriteEnded(ctx context.Context, write func(Ended) error) error
	// EndOverdue ends open work nobody can do any more.
	EndOverdue(ctx context.Context) (int, error)
	// TellGivers hands the givers who have to hear that their work went to
	// another agent to tell, each until tell succeeds once.
	TellGivers(ctx context.Context, tell func(Told) error) error
}
