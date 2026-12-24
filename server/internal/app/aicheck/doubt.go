package aicheck

import (
	"context"
	"slices"
	"time"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A question that got an error or no answer in time: is it the connection, or
// this one question? One bad question must not hold up thousands of others, and
// a slow model must not hand its questions over to people.

// probeAgain is how long an answer of the small question holds.
const probeAgain = time.Minute

// strikeWaits is how long a question waits after its first and its second end.
var strikeWaits = []time.Duration{time.Minute, awayRetry}

type doubt struct {
	question aicheckdom.Question
	end      End
}

type probe struct {
	at         time.Time
	yes, known bool
}

// judge settles the ends that can be either, after those that are clear. When at
// least half of the last ends got no answer it is the connection: nothing is
// held against a question, and the check goes on alone later, with fewer at once.
// Until the model is steady again nothing is held against one either.
func (e *Engine) judge(ctx context.Context, s *aicheckdom.Stored, doubts []doubt, answered bool) (why aicheckdom.Held, err error) {
	newest, err := e.store.Newest(ctx, s.Tenant, s.ID)
	if err != nil {
		return "", err
	}
	fresh := []aicheckdom.Outcome{}
	for _, d := range doubts {
		if !d.question.Alone {
			fresh = append(fresh, aicheckdom.OwnFault)
		}
	}
	mostly := len(fresh) > 0 && aicheckdom.MostlyAway(append(fresh, newest...))
	// With no answer at all among them a refusal stands for the connection too, and
	// only a person can change that.
	nobody := mostly && !answered && !slices.Contains(newest, aicheckdom.Answered)
	var all []shared.ID
	for _, d := range doubts {
		out := aicheckdom.Settled{Question: d.question, Outcome: aicheckdom.NotAsked, Unanswered: true}
		all = append(all, d.question.ID)
		if nobody {
			out.Outcome = d.end.Outcome
			if why == "" {
				why = d.end.Held
			}
		}
		if !mostly {
			own, known := answered || d.question.Others, true
			if !own {
				if own, known, err = e.answers(ctx, s); err != nil {
					return "", err
				}
			}
			switch {
			case !known: // looked at again soon
				out.Later = probeAgain
			case own && s.Careful && !d.question.Excused:
				out.Outcome, out.Later = aicheckdom.OwnFault, awayRetry
			case own:
				out.Outcome, out.Strike, out.Later = aicheckdom.OwnFault, true, strikeWaits[min(d.question.Strikes, len(strikeWaits)-1)]
			default:
				out.Outcome = d.end.Outcome
				if why == "" {
					why = d.end.Held
				}
			}
		}
		if err := e.store.Settle(ctx, s.Tenant, s.ID, out); err != nil {
			return "", err
		}
	}
	if !mostly || nobody {
		return why, nil
	}
	if err := e.store.Excuse(ctx, s.Tenant, s.ID, all); err != nil {
		return "", err
	}
	return aicheckdom.HeldAway, nil
}

// answers asks the connection the small question, at most once a minute for a
// check. It takes a place at the model and counts for the budget like any other.
func (e *Engine) answers(ctx context.Context, s *aicheckdom.Stored) (yes, known bool, err error) {
	if e.prober == nil {
		return false, true, nil
	}
	last, asked := e.probed[s.ID]
	if !asked || e.now().Sub(last.at) >= probeAgain {
		last = probe{at: e.now()}
		if last.yes, last.known, err = e.prober.Answers(ctx, s.Tenant); err != nil {
			return false, false, err
		}
		if len(e.probed) > 100 { // of checks that ended long ago
			clear(e.probed)
		}
		e.probed[s.ID] = last
	}
	return last.yes, last.known, nil
}
