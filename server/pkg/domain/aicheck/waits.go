package aicheck

import "time"

// How long a check that goes on by itself waits before it tries again.
const (
	// AwayRetry: the model did not answer.
	AwayRetry = 10 * time.Minute
	// RefusedRetry: the connection refused. A small question without finding data is
	// asked first.
	RefusedRetry = 30 * time.Minute
	// KeyRetry: it refused the key again, or the findings and not the small
	// question. Seldom, so that no account is locked for it.
	KeyRetry = 2 * time.Hour
)

// Tried is what the small question of a connection said.
type Tried struct {
	Answered bool
	// Away: nobody was there to refuse. It is down, or it took the question and had
	// no answer in the time a question about a finding gets.
	Away bool
	// Known is false when it could not be asked, or nothing can be said yet.
	Known bool
	// KeyRefused: the connection does not accept the sign-in.
	KeyRefused bool
}

// Again is how long nobody asks the connection the small question after this one.
func (t Tried) Again() time.Duration {
	switch {
	case !t.Known, t.Away, t.Answered: // it answered and can be away the next minute
		return AwayRetry
	case t.KeyRefused:
		return KeyRetry
	}
	return RefusedRetry
}

// Try is the small question to a connection as the checks that wait for it see it.
type Try struct {
	// Take: this check asks it now.
	Take bool
	// Answered, Away and Refused say how it ended since the check stands still; none
	// of them while it is being asked.
	Answered, Away, Refused bool
	// Next is when the connection may be asked again.
	Next time.Time
}

// AsksFirst: the connection refused and has answered nothing since. SECURITY: what
// stands at its address is not known, so no finding goes there before it has
// answered the small question, also when it says nothing at all meanwhile.
func (c *Check) AsksFirst() bool {
	return c.Refusing && (c.Held == HeldProvider || c.Held == HeldAway)
}

// Turn changes why a check stands still that asks first: the connection refuses,
// or nobody answers there.
func (c *Check) Turn(why Held) bool {
	if !c.AsksFirst() || c.Held == why || why != HeldProvider && why != HeldAway {
		return false
	}
	c.Held = why
	return true
}

// NextTry is when a check that stands still tries again by itself; nil: a person
// continues it, or it goes on when there is budget.
func (s *Stored) NextTry() *time.Time {
	if s.HeldSince == nil || s.Held != HeldAway && s.Held != HeldProvider {
		return nil
	}
	if s.AsksFirst() && s.TryAt != nil {
		return s.TryAt
	}
	at := s.HeldSince.Add(AwayRetry)
	if s.Held == HeldProvider {
		at = s.HeldSince.Add(RefusedRetry)
	}
	return &at
}
