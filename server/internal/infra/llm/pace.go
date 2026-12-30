package llm

import "time"

// A connection whose administrator chose no number of places finds it: it starts
// low, tries more while work waits, and keeps what brings more answers in the same
// time (docs/specs/ai-speed-adjusts-itself.md).

const (
	// MaxFoundPlaces is the most a connection finds by itself.
	MaxFoundPlaces = 16
	// DemandFor is how long a call that found no place counts as work that waits.
	DemandFor = 3 * PlaceRetry
	// RestAfterNoGain and RestAfterCut are when more is tried again. After a cut it
	// is twice as long each time that try ends with a cut too, at most LongestRest.
	RestAfterNoGain = 10 * time.Minute
	RestAfterCut    = 10 * time.Minute
	LongestRest     = 2 * time.Hour
	// CutAgainWithin: a connection goes back one by one to the number it had
	// before a cut, unless it was cut so shortly before: then that was too many.
	CutAgainWithin = 2 * RestAfterCut
	// RoundsAnew is how often a round of answers begins anew because a question was
	// late in it: that one held a place, and the time says nothing about the others.
	RoundsAnew = 3
)

// PlaceSteps are the numbers that are tried.
var PlaceSteps = []int{2, 4, 6, 10, MaxFoundPlaces}

// Found is the places argument of a PlaceStore for a connection that finds its
// number, beginning with start. Any positive argument is a chosen number.
func Found(start int) int { return -start }

// PlaceRange reads that argument: where it starts and the most it can become.
func PlaceRange(places int) (start, most int) {
	if places < 0 {
		return min(-places, MaxFoundPlaces), MaxFoundPlaces
	}
	return places, places
}

// placesArg is the argument for a connection.
func placesArg(chosen int, provider string) int {
	n := PlacesFor(chosen, provider)
	if chosen > 0 {
		return n
	}
	return Found(n)
}

// nextStep is the next number worth a try: it lets clearly more background calls
// run than n, or there is no difference to measure. n when there is none.
func nextStep(n int) int {
	for _, s := range PlaceSteps {
		if 10*BackgroundPlaces(s) >= 14*BackgroundPlaces(n) {
			return s
		}
	}
	return n
}

// pace is what a connection learned about its number. The store in Redis
// (redis.AIPlaces) does the same in one script.
type pace struct {
	now   int       // places it gets; 0: the start
	good  int       // answers since the last step back up after a cut
	back  int       // the number before the cut; 0: the start
	cut   time.Time // the last cut
	asked time.Time // the last call that found no place
	count int       // answers of this round; below 0 calls from before it still end
	began time.Time
	anew  int           // how often this round began anew
	from  int           // while more is tried: the number before
	took  time.Duration // and how long a round took with it
	rest  time.Time     // no try before
	pause time.Duration // how long it rested after the last cut; 0 once a try helped
}

func (p *pace) places(start int) int {
	if p.now > 0 {
		return min(p.now, MaxFoundPlaces)
	}
	return start
}

func (p *pace) set(n int) { p.now, p.count = n, -n }

// waits notes a call that found no place. After a time without one a round begins
// anew: its time would hold the pause.
func (p *pace) waits(start int, now time.Time) {
	if now.Sub(p.asked) > DemandFor {
		p.count = -p.places(start)
	}
	p.asked = now
}

// disturbed begins the round anew: one question in it was late.
func (p *pace) disturbed(start int) {
	if n := p.places(start); p.now > 0 && n >= max(start, p.back) && p.anew < RoundsAnew {
		p.anew++
		p.count = -n
	}
}

// late halves the places.
func (p *pace) late(start int, now time.Time) {
	if p.from > 0 && p.pause > 0 {
		p.pause = min(2*p.pause, LongestRest)
	} else {
		p.pause = max(p.pause, RestAfterCut)
	}
	switch {
	case p.from > 0:
		p.back = p.from // what was tried never helped
	case !p.cut.IsZero() && now.Sub(p.cut) < CutAgainWithin:
		p.back = 0
	default:
		p.back = p.places(start)
	}
	p.set(max(1, p.places(start)/2))
	p.good, p.cut, p.from, p.anew, p.rest = 0, now, 0, 0, now.Add(p.pause)
}

// answer notes an answer and decides after a round of them.
func (p *pace) answer(start int, now time.Time) {
	n := p.places(start)
	if n < max(start, p.back) {
		if p.good++; p.good >= AnswersForOneMore {
			p.good = 0
			p.set(n + 1)
		}
		return
	}
	if p.now == 0 || now.Sub(p.asked) > DemandFor {
		// Without work that waits the time says nothing about the model.
		p.set(n)
		return
	}
	switch p.count++; {
	case p.count == 0:
		p.began = now
		return
	case p.count < AnswersForOneMore:
		return
	}
	p.anew = 0
	took := now.Sub(p.began)
	was, is := BackgroundPlaces(p.from), BackgroundPlaces(n)
	if p.from > 0 && 2*int64(was)*int64(p.took) < int64(was+is)*int64(took) {
		p.set(p.from)
		p.from, p.rest = 0, now.Add(RestAfterNoGain)
		return
	}
	if p.from > 0 {
		p.from, p.pause = 0, 0
	}
	if next := nextStep(n); next > n && !now.Before(p.rest) {
		p.from, p.took = n, took
		n = next
	}
	p.set(n)
}
