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
	// Known is false when it could not be asked, or nothing can be said yet.
	Known bool
	// KeyRefused: the connection does not accept the sign-in.
	KeyRefused bool
}

// Again is how long nobody asks the connection the small question after this one.
func (t Tried) Again() time.Duration {
	switch {
	case !t.Known:
		return AwayRetry
	case t.KeyRefused:
		return KeyRetry
	}
	return RefusedRetry
}

// NextTry is when a check that stands still tries again by itself; nil: a person
// continues it, or it goes on when there is budget.
func (s *Stored) NextTry() *time.Time {
	if s.HeldSince == nil {
		return nil
	}
	at := s.HeldSince.Add(AwayRetry)
	switch s.Held {
	case HeldAway:
	case HeldProvider:
		if at = s.HeldSince.Add(RefusedRetry); s.TryAt != nil {
			at = *s.TryAt
		}
	default:
		return nil
	}
	return &at
}
