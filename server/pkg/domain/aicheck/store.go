package aicheck

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Reasons why a finding of a check is not asked. Every one is counted and named.
const (
	LeftOutHidden   = "asset_out_of_scope"
	LeftOutNoAccess = "no_access"
	LeftOutClosed   = "closed"
	LeftOutKind     = "kind_not_chosen"
	LeftOutPolicy   = "not_allowed_for_ai"
	LeftOutNothing  = "nothing_to_send"
	LeftOutTooLarge = "too_large"
	// LeftOutNoCode: a finding in code without a line of it, and
	// LeftOutNothingRecorded: another one whose scanner recorded nothing that shows
	// it. The answer could only be a guess, so they are asked only when a person
	// wants that.
	LeftOutNoCode          = "no_code"
	LeftOutNothingRecorded = "nothing_recorded"
	// LeftOutWithAI: another work of the organization has the finding.
	LeftOutWithAI = "already_with_ai"
	// LeftOutAnswered: the finding got an answer after the work was made, so it
	// is not asked again.
	LeftOutAnswered = "answered_since"
)

// New is a check that is to be made.
type New struct {
	ID, Tenant, Person shared.ID
	// Prepare: people also decide groups from the check; else it only advises.
	Prepare bool
	Again   bool
	// WithoutProof: also ask about findings of which nothing is recorded.
	WithoutProof bool
	LimitTokens  int64
	Hours        Hours
}

// Item is what a finding needs to be asked.
type Item struct {
	Finding shared.ID
	Kind    string
	Tool    string
	Check   string
	// Parameter is the weak parameter of a web finding, "place:name".
	Parameter string
	// Input is the hash of what is sent for it and of its identity.
	Input string
	// Key is the same for findings that are answered together.
	Key string
	// ThisOnly: a later check does not use its answer again: it is not clear what
	// it is about, or the value it is about is hidden.
	ThisOnly bool
	// Tokens is about what asking it takes, a second question included.
	Tokens int
	// NoGround says why its answer cannot be "likely false positive"; empty: it can.
	NoGround NoGround
	// LeftOut: it is not asked, for this reason. The rest may be empty then.
	LeftOut string
}

// NoGround is why nothing that is sent can show a false positive.
type NoGround string

const (
	// GroundSwitchOff: the connection gets nothing a scanner recorded.
	GroundSwitchOff NoGround = "evidence_off"
	// GroundDataLevel: the data level of AI triage holds back what is needed.
	GroundDataLevel NoGround = "data_level"
	// GroundNotRecorded: there is nothing, or nothing usable.
	GroundNotRecorded NoGround = "not_recorded"
	// GroundTooFewLines: lines of code are there, and too few around the place.
	GroundTooFewLines NoGround = "too_few_lines"
	// GroundNever: a leaked secret, what a person wrote, a text with orders.
	GroundNever NoGround = "never"
	// GroundValueHidden: it is about a credential, and its value is hidden.
	GroundValueHidden NoGround = "value_hidden"
)

// Stored is a check with what its worker needs.
type Stored struct {
	Check
	ID, Tenant shared.ID
	// StartedBy is who began it, Runner whose rights hold now. Zero: gone.
	StartedBy, Runner shared.ID
	Hours             Hours
	Kinds             []string
	Again, Prepare    bool
	WithoutProof      bool
	Connection        string // a fingerprint; what the trial was made with
	PreparedWith      string // the fingerprint the questions and the estimate go by
	// Model gave the answers so far.
	Model string
	Slow  bool
	// Careful: the model answered too few questions a while ago, so few are asked
	// at once until it is steady again, or for two hours. Unsteady: it has not been
	// steady since then, and people know. LastEnds are the last 20 ends, a letter
	// each, the oldest first.
	Careful     bool
	Unsteady    bool
	LastEnds    string
	LimitTokens int64
	UsedTokens  int64
	HeldSince   *time.Time
	// TryAt is when the connection that refused is asked again.
	TryAt *time.Time
	// NotOpened: nobody who may run it has opened it for three days, by the clock
	// of the database.
	NotOpened bool
}

// Question is a question whose run has ended, or that waits.
type Question struct {
	ID, Run shared.ID
	// Finding is the one it was asked with. Zero: deleted.
	Finding shared.ID
	InTrial bool
	// Done: the model answered. Code is why not.
	Done bool
	Code string
	// Tokens the run took, Model that answered.
	Tokens int64
	Model  string
	// Verdict the platform kept for the run; empty: none was stored.
	Decided
	Quote string // of its first reason
	// Others: the model answered another question of the check since this one was
	// asked.
	Others bool
	// Strikes is how often it ended by its own fault. Alone: its end says nothing
	// about the connection any more, for it ended so before. Excused: it was the
	// connection's fault for so long that the question answers for itself now.
	Strikes        int
	Refused        int // times the connection refused it, one after the other
	Alone, Excused bool
}

// Member is a finding of a question.
type Member struct {
	Finding shared.ID
	Input   string
}

// Settled is how a question ended for each of its findings.
type Settled struct {
	Question Question
	Outcome  Outcome
	// Later is how long it is not asked again. Strike: the end is held against it.
	// Unanswered: it was asked and got no answer, whoever's fault that was.
	Later              time.Duration
	Strike, Unanswered bool
	// Reason is the ReasonKey of the answer's first quote.
	Reason string
	// Answered get the answer. Apart have changed: each is asked by itself, under
	// its new input. LeftOut are not asked any more, and why.
	Answered []shared.ID
	Apart    []Member
	LeftOut  map[shared.ID]string
}

// Counts are the numbers of a check.
type Counts struct {
	Total, LeftOut, Questions int
	// Answered are findings with an answer, Failed those a person has to look at
	// without one.
	Answered, Failed int
	// HeldBack are those of the Answered whose answer is not shown before the
	// finding of the trial with the same question is judged.
	HeldBack int
	// InQueue are questions that wait or run now, Waiting those not asked yet.
	InQueue, Waiting int
	// Of the InQueue, Asking are at the model now and InLine wait for their turn
	// there.
	Asking, InLine           int
	TrialWaiting, TrialAsked int
	Reasons                  map[string]int
	// Failures counts the Failed by the code of their last run.
	Failures map[string]int
	Verdicts map[Verdict]int
	// ValueHidden are findings the AI is not asked about, answered or not yet.
	ValueHidden int
}

// Place is where the organization's questions go now.
type Place struct {
	// Connection is the queue's name of it. Fingerprint changes with everything
	// that makes it another one: address, sign-in, model, what may be sent.
	Connection, Fingerprint string
	// SavedAt is when the connection was last saved, with its key: whoever saves it
	// may have put right why it refused.
	SavedAt time.Time
	// AskTime is how long the small question may take there, asked twice.
	AskTime time.Duration
	// Held: nothing may be asked now, for this reason.
	Held Held
	// Paused: an administrator stopped the AI work. What waits stays.
	Paused bool
}

// Working is a check that is not over, or that still waits for runs.
type Working struct {
	Tenant, Check shared.ID
	State         State
}

// Store keeps the checks. Every method works on one organization.
type Store interface {
	// Create stores the check and its findings. known counts those that exist.
	Create(ctx context.Context, c New, findings []shared.ID) (known int, err error)
	// Unprepared lists findings that still need an Item.
	Unprepared(ctx context.Context, tenant, check shared.ID, n int) ([]shared.ID, error)
	Prepare(ctx context.Context, tenant, check shared.ID, items []Item) error
	// Reuse takes over answers of earlier checks that still hold: the same
	// finding with the same content, made with this connection.
	Reuse(ctx context.Context, tenant, check shared.ID, fingerprint string) error
	// PrepareWith begins the preparation anew for this fingerprint, and forgets what
	// was prepared before. ErrNotNow once the check has begun.
	PrepareWith(ctx context.Context, tenant, check shared.ID, fingerprint string) error
	// Ready orders the questions and picks the trial. Nothing to ask: it is done.
	Ready(ctx context.Context, tenant, check shared.ID) error

	Get(ctx context.Context, tenant, check shared.ID) (*Stored, error)
	Counts(ctx context.Context, tenant, check shared.ID) (Counts, error)
	// Change applies one step of the rules while nobody else changes the check.
	Change(ctx context.Context, tenant, check shared.ID, step func(*Check) error) (*Stored, error)
	// Start begins the trial, or puts the check in line behind the one that runs.
	Start(ctx context.Context, tenant, check shared.ID) (*Stored, error)
	// NextInLine starts the oldest check in line when none runs.
	NextInLine(ctx context.Context, tenant shared.ID) error

	// Run begins the rest for these kinds. The findings of others are left out.
	Run(ctx context.Context, tenant, check shared.ID, kinds []string) (*Stored, error)
	// TakeOver continues a check that stands still because its person lost their
	// rights, under the rights of an administrator.
	TakeOver(ctx context.Context, tenant, check, person shared.ID) (*Stored, error)
	SetLimit(ctx context.Context, tenant, check shared.ID, tokens int64) error
	// Seen notes that somebody who may run the check is there, once an hour.
	Seen(ctx context.Context, tenant, check shared.ID) error
	// SetSlow notes that it asks few questions at a time, or no longer does.
	SetSlow(ctx context.Context, tenant, check shared.ID, slow bool) error
	// SetCareful notes that few questions are asked at once from now on, or no longer.
	SetCareful(ctx context.Context, tenant, check shared.ID, careful bool) error
	// Excuse takes back what was held against questions since a person or the
	// check itself last continued, and against these: it was the connection.
	Excuse(ctx context.Context, tenant, check shared.ID, questions []shared.ID) error
	// SetTryAt stores when a check that asks first (Check.AsksFirst) tries again.
	SetTryAt(ctx context.Context, tenant, check shared.ID, at time.Time) error
	// TakeTry lets one check ask the small question of a connection that refused
	// after since, for as long as until; the others wait for what it says. saved:
	// the connection was saved then, which ends the wait before the next question.
	TakeTry(ctx context.Context, connection string, now, until, since, saved time.Time) (Try, error)
	// Tried stores what the small question taken at `taken` said, unless another one
	// was asked since.
	Tried(ctx context.Context, connection string, taken time.Time, said Tried, next time.Time) error
	// SetConnection stores what the trial is made with.
	SetConnection(ctx context.Context, tenant, check shared.ID, fingerprint string) error
	// Working lists the checks of every organization a worker has to look at.
	Working(ctx context.Context) ([]Working, error)

	// Ask puts waiting questions into the queue until `most` of the check are
	// there. The questions keep their place when the server dies in between.
	Ask(ctx context.Context, tenant, check shared.ID, connection string, most int) (asked int, err error)
	// Ended lists questions whose run has ended and that are not settled.
	Ended(ctx context.Context, tenant, check shared.ID) ([]Question, error)
	Members(ctx context.Context, tenant, question shared.ID) ([]Member, error)
	// Settle writes how a question ended. A second call changes nothing.
	Settle(ctx context.Context, tenant, check shared.ID, s Settled) error
	// Newest lists how the last questions ended, the newest first, since a person
	// last continued the check.
	Newest(ctx context.Context, tenant, check shared.ID) ([]Outcome, error)

	// Judge stores what a person says of a finding of the trial, once, and gives
	// the AI's answer. shared.ErrNotFound: it is not in the trial or not answered.
	Judge(ctx context.Context, tenant, check, finding, person shared.ID, v Verdict) (Decided, error)
	// Judged lists the trial with both answers.
	Judged(ctx context.Context, tenant, check shared.ID) ([]Judged, error)
}
