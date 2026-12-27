package aicheck

import "time"

// Ended says how many questions ended, between which two moments.
type Ended struct {
	N           int
	First, Last time.Time
}

// Speed is what the time left is measured by.
type Speed struct {
	// Left is how many questions the check still asks before it stops for a person
	// or ends; in the trial, those of the trial.
	Left int
	// Hour ended in the last hour, Trial in the trial, Earlier in the organization's
	// last check on the same connection.
	Hour, Trial, Earlier Ended
}

// enoughToMeasure is how many ended questions say something about the next ones.
const enoughToMeasure = 10

// TimeLeft gives the working time left in seconds and what it was measured by;
// nil when nothing was measured or nothing is left.
func (s Speed) TimeLeft() (seconds *int64, basis string) {
	if s.Left <= 0 {
		return nil, ""
	}
	for _, m := range []struct {
		e     Ended
		basis string
	}{{s.Hour, "last_hour"}, {s.Trial, "trial"}, {s.Earlier, "earlier_check"}} {
		over := m.e.Last.Sub(m.e.First)
		if m.e.N < enoughToMeasure || over <= 0 {
			continue
		}
		left := max(int64(over.Seconds()*float64(s.Left)/float64(m.e.N-1)+0.5), 1)
		return &left, m.basis
	}
	return nil, ""
}
