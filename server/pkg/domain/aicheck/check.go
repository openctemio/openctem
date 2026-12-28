package aicheck

import (
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	// FirstPart is how many findings of the rest are asked before a person
	// looks at them.
	FirstPart = 500
	// Portion is how many questions of a check wait in the queue at once.
	Portion = 20
	// FewPortion is how many while it goes carefully, or slowly.
	FewPortion = 5
	// Strikes is how often a question may end without an answer of the model,
	// while the model answers others, before it goes to a person.
	Strikes = 3

	// Groups that wait for a person. A check of 13,000 findings runs through a
	// night in which nobody decides.
	slowAbove = 5000
	fastBelow = 4000

	refusalsInARow = 3
	failWindow     = 20
)

func (c *Check) over() bool { return c.State == StateDone || c.State == StateStopped }

// Start begins the trial of a prepared check, also one that waited in line.
func (c *Check) Start() error {
	if c.State != StateReady && c.State != StateLine {
		return ErrNotNow
	}
	c.State = StateTrial
	return nil
}

// TrialAnswered: every question of the trial has ended; left findings wait
// for a person's judgement.
func (c *Check) TrialAnswered(left int) error {
	if c.State != StateTrial {
		return ErrNotNow
	}
	c.State, c.TrialLeft = StateReview, left
	return nil
}

// EnlargeTrial asks more findings before the person decides about the rest.
func (c *Check) EnlargeTrial() error {
	if c.State != StateReview {
		return ErrNotNow
	}
	c.State = StateTrial
	return nil
}

// Run begins the rest. Only a person calls it.
func (c *Check) Run() error {
	if c.State != StateReview {
		return ErrNotNow
	}
	if c.TrialLeft > 0 {
		return ErrTrialOpen
	}
	c.State = StateRunning
	return nil
}

// Hold makes the check stand still. The first reason stays, but what needs a
// person holds where it would have gone on by itself.
func (c *Check) Hold(why Held) error {
	if c.over() || why == "" {
		return ErrNotNow
	}
	if c.Held == "" || c.ContinuesByItself() && slices.Contains(needsAPerson, why) {
		c.Held = why
		c.Refusing = c.Refusing || why == HeldProvider
	}
	return nil
}

var needsAPerson = []Held{HeldPerson, HeldNotOpened, HeldNotAllowed, HeldNoAccess, HeldChanged}

// GoOn continues without a person. SECURITY: never what a person has to continue,
// also when they paused it a moment ago.
func (c *Check) GoOn() error {
	if c.over() || !c.ContinuesByItself() {
		return ErrNotNow
	}
	c.Held = ""
	return nil
}

// Continue goes on where the check stood still. After another model or
// connection that is a new trial.
func (c *Check) Continue() error {
	if c.over() {
		return ErrNotNow
	}
	switch c.Held {
	case HeldChanged:
		c.State, c.TrialLeft = StateTrial, 0
	case HeldFirst:
		c.FirstSeen = true
	}
	c.Held, c.Refusing = "", false
	return nil
}

// Finish ends a check whose questions have all ended.
func (c *Check) Finish() error {
	if c.State != StateRunning {
		return ErrNotNow
	}
	c.State, c.Held = StateDone, ""
	return nil
}

// Stop ends the check for good.
func (c *Check) Stop() error {
	if c.State == StateDone {
		return ErrNotNow
	}
	c.State = StateStopped
	return nil
}

// Asks reports whether new questions may be put into the queue.
func (c *Check) Asks() bool {
	return c.Held == "" && (c.State == StateTrial || c.State == StateRunning)
}

// ContinuesByItself: a used-up month, a model that does not answer and a
// connection that refuses can end without a person.
func (c *Check) ContinuesByItself() bool {
	return c.Held == HeldBudget || c.Held == HeldAway || c.Held == HeldProvider
}

// FirstPartDone reports whether the check has to stand still for a person's
// look at the first part.
func (c *Check) FirstPartDone() bool {
	return c.State == StateRunning && !c.FirstSeen && c.AskedAfterTrial >= FirstPart
}

// Outcome is how one question ended.
type Outcome string

// Outcomes of a question.
const (
	Answered Outcome = "answered"
	Failed   Outcome = "failed"
	// Refused: the connection refused the sign-in, the address or the quota.
	Refused Outcome = "refused"
	// NotAsked: the run ended before the model was called. It says nothing.
	NotAsked Outcome = "not_asked"
	// OwnFault: the server of the model gave an error or no answer in time for this
	// question, and answered others.
	OwnFault Outcome = "own_fault"
)

// lastEnds are the newest ends that say something.
func lastEnds(newest []Outcome) []Outcome {
	ends := make([]Outcome, 0, failWindow)
	for _, o := range newest {
		if o != NotAsked && len(ends) < failWindow {
			ends = append(ends, o)
		}
	}
	return ends
}

// MostlyAway tells from the newest outcomes, the newest first, whether so many
// questions got no answer that it is the connection, whoever was answered in
// between.
func MostlyAway(newest []Outcome) bool {
	bad := 0
	for _, o := range lastEnds(newest) {
		if o == OwnFault || o == Refused {
			bad++
		}
	}
	return bad*2 >= failWindow
}

// The letters of Stored.LastEnds.
const (
	EndAnswered = "a"
	EndUnusable = "f"
	EndNone     = "x" // no answer, whoever's fault it was
)

// Steady reports from the last ends that the model answers well enough to go at
// full speed again: fewer than 5 of 20 got none. Half would let it swing between
// fast and few. It reads the ends, not the questions: one that was tried again and
// answered would hide how often it was not.
func Steady(ends string) bool {
	return len(ends) >= failWindow && strings.Count(ends, EndNone)*4 < failWindow
}

// HoldAfter tells from the newest outcomes, the newest first, whether the check
// has to stand still. Another model is needed only when half of the answers
// cannot be used; together with errors it is the connection.
func HoldAfter(newest []Outcome) Held {
	asked := lastEnds(newest)
	row, bad, unusable := 0, 0, 0
	for i, o := range asked {
		if o == Refused && row == i {
			row++
		}
		if o != Answered {
			bad++
		}
		if o == Failed {
			unusable++
		}
	}
	switch {
	case row >= refusalsInARow:
		return HeldProvider
	case len(asked) == failWindow && unusable*2 >= failWindow:
		return HeldAnswersFail
	case len(asked) == failWindow && bad*2 >= failWindow:
		return HeldAway
	}
	return ""
}

// Pace gives how many questions may wait at once while so many groups wait for
// a person, and whether the check is slow now.
func Pace(groupsWaiting int, slow bool) (int, bool) {
	if groupsWaiting > slowAbove || (slow && groupsWaiting >= fastBelow) {
		return FewPortion, true
	}
	return Portion, false
}

// Hours are the minutes of the day in which a check asks. The zero value is
// day and night.
type Hours struct {
	From, To int
	Zone     *time.Location
}

const minutesPerDay = 24 * 60

func (h Hours) always() bool { return h.From == 0 && h.To == 0 }

// Valid reports hours that cannot be used.
func (h Hours) Valid() error {
	switch {
	case h.always():
		return nil
	case h.Zone == nil:
		return errors.New("hours need a time zone")
	case h.From < 0 || h.To < 0 || h.From > minutesPerDay || h.To > minutesPerDay:
		return errors.New("hours are minutes of one day")
	case h.From == h.To:
		return errors.New("the hours are empty")
	}
	return nil
}

// Open reports whether the check may ask at that moment.
func (h Hours) Open(at time.Time) bool {
	if h.always() {
		return true
	}
	l := at.In(h.Zone)
	m := l.Hour()*60 + l.Minute()
	if h.From < h.To {
		return m >= h.From && m < h.To
	}
	return m >= h.From || m < h.To
}

// Next is the moment from which the check may ask: now, or the next opening.
func (h Hours) Next(now time.Time) time.Time {
	if h.Open(now) {
		return now
	}
	l := now.In(h.Zone)
	for day := range 3 {
		at := time.Date(l.Year(), l.Month(), l.Day()+day, h.From/60, h.From%60, 0, 0, h.Zone)
		if !at.Before(now) {
			return at
		}
	}
	return now
}
