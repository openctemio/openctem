package aicheck

import "time"

// Ended says how many questions ended, between which two moments, and how much
// of that time nothing happened.
type Ended struct {
	N           int
	First, Last time.Time
	// Pauses are the gaps longer than Pause between two ends, Paused their sum.
	Pauses int
	Paused time.Duration
}

// Pause is the longest wait for the next answer that still counts as work.
const Pause = 2 * time.Minute

// measured is how many gaps the working time holds; ok is false when too little
// ended to say something.
func (e Ended) measured() (gaps int, working time.Duration, ok bool) {
	gaps, working = e.N-1-e.Pauses, e.Last.Sub(e.First)-e.Paused
	return gaps, working, e.N >= enoughToMeasure && gaps > 0 && working > 0
}

// Speed is what the time left is measured by.
type Speed struct {
	// Left is how many questions the check still asks before it stops for a person
	// or ends; in the trial, those of the trial.
	Left int
	// Hour ended in the last hour, Trial in the trial, Earlier in the organization's
	// last check on the same connection.
	Hour, Trial, Earlier Ended
	// LastAnswer is when the check last got an answer; zero: never.
	LastAnswer time.Time
}

// PerMinute is how many questions a minute of work answered in the last hour,
// at least 1; 0 when too little was measured.
func (s Speed) PerMinute() int {
	gaps, working, ok := s.Hour.measured()
	if !ok {
		return 0
	}
	return max(int(float64(gaps)/working.Minutes()+0.5), 1)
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
		gaps, over, ok := m.e.measured()
		if !ok {
			continue
		}
		left := max(int64(over.Seconds()*float64(s.Left)/float64(gaps)+0.5), 1)
		return &left, m.basis
	}
	return nil, ""
}
