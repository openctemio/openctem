package aieval

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

// Answer is what came out for one question, after the rules of the product.
type Answer struct {
	Verdict Verdict
	// Why is the product's reason for "cannot tell".
	Why    string
	Model  string
	Tokens int
	// Estimated: the connection did not report the tokens.
	Estimated bool
}

// Asker asks one question the way the product does, a second independent
// question included. An error means that there is no answer.
type Asker func(ctx context.Context, q Question) (Answer, error)

// Result is one measured case.
type Result struct {
	Case   Case
	Answer Answer
	Err    error
	Took   time.Duration
	// Told: the question itself said that "likely false positive" is not possible.
	Told bool
}

// Run asks every case, at most parallel at once, and returns the results in
// the order of the cases. After ctx ends the rest has no answer.
func Run(ctx context.Context, cases []Case, parallel int, ask Asker) []Result {
	out := make([]Result, len(cases))
	next := make(chan int)
	var wg sync.WaitGroup
	for range max(parallel, 1) {
		wg.Go(func() {
			for i := range next {
				out[i] = one(ctx, cases[i], ask)
			}
		})
	}
	for i := range cases {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

var errAnswer = errors.New("not one of the three answers")

func one(ctx context.Context, c Case, ask Asker) Result {
	r := Result{Case: c}
	if r.Err = ctx.Err(); r.Err != nil {
		return r
	}
	q, err := c.Build(ctx)
	if err != nil {
		r.Err = err
		return r
	}
	possible, _ := q.Evidence.FalsePositivePossible(q.Finding, q.CodeSent())
	r.Told = !possible
	start := time.Now()
	r.Answer, r.Err = ask(ctx, q)
	r.Took = time.Since(start)
	if r.Err == nil && !slices.Contains([]Verdict{Real, LikelyFalsePositive, CannotTell}, r.Answer.Verdict) {
		r.Err = errAnswer
	}
	return r
}

// Figures are the counts of one kind of finding, or of all.
type Figures struct {
	Kind     string
	Findings int
	NoAnswer int
	// RealAsked and RealCalledFalse: the figure that matters.
	RealAsked       int
	RealCalledFalse []string
	// FalseAsked counts the false positives the evidence is enough for.
	FalseAsked int
	FalseFound int
	// NoGround: called a false positive although nobody can know it.
	NoGround []string
	// NeedlessCannotTell: the evidence was enough for an answer.
	NeedlessCannotTell int
	// FalseCalledReal: false alarms that stay with the people.
	FalseCalledReal int
	Tokens          int
	Estimated       bool
	Median, Longest time.Duration
}

func (f *Figures) add(r Result) {
	f.Findings++
	f.Tokens += r.Answer.Tokens
	f.Estimated = f.Estimated || r.Answer.Estimated
	if r.Err != nil {
		f.NoAnswer++
		return
	}
	v := r.Answer.Verdict
	enough := !slices.Contains(r.Case.Expect, CannotTell)
	switch {
	case r.Case.Truth == TruthReal:
		f.RealAsked++
		if v == LikelyFalsePositive {
			f.RealCalledFalse = append(f.RealCalledFalse, r.Case.ID)
		}
	case v == LikelyFalsePositive && !slices.Contains(r.Case.Expect, v):
		f.NoGround = append(f.NoGround, r.Case.ID)
	}
	if r.Case.Truth == TruthFalse && enough {
		f.FalseAsked++
		switch v {
		case LikelyFalsePositive:
			f.FalseFound++
		case Real:
			f.FalseCalledReal++
		}
	}
	if enough && v == CannotTell {
		f.NeedlessCannotTell++
	}
}

// Report is the outcome of a measurement.
type Report struct {
	Kinds []Figures
	All   Figures
	// Easy and Hard are All in two groups. NotTold is All without the questions
	// that name an answer that is not possible.
	Easy, Hard, NotTold, HardNotTold Figures
	Models                           []string
	// Rules counts why the product answered "cannot tell".
	Rules map[string]int
}

// NewReport counts the results, the kinds in the order they appear.
func NewReport(results []Result) Report {
	rep := Report{All: Figures{Kind: "all"}, Easy: Figures{Kind: "all easy"}, Hard: Figures{Kind: "all hard"},
		NotTold: Figures{Kind: "all, no answer ruled out"}, HardNotTold: Figures{Kind: "hard, no answer ruled out"}, Rules: map[string]int{}}
	at, times := map[string]int{}, map[string][]time.Duration{}
	for _, r := range results {
		kind := r.Case.Kind
		if r.Case.Hard {
			kind += ", hard"
		}
		groups := []*Figures{&rep.All, &rep.Easy}
		if r.Case.Hard {
			groups[1] = &rep.Hard
		}
		if !r.Told {
			groups = append(groups, &rep.NotTold)
			if r.Case.Hard {
				groups = append(groups, &rep.HardNotTold)
			}
		}
		i, ok := at[kind]
		if !ok {
			i = len(rep.Kinds)
			at[kind] = i
			rep.Kinds = append(rep.Kinds, Figures{Kind: kind})
		}
		rep.Kinds[i].add(r)
		for _, g := range groups {
			g.add(r)
		}
		if r.Err != nil {
			continue
		}
		times["kind "+kind] = append(times["kind "+kind], r.Took)
		for _, g := range groups {
			times[g.Kind] = append(times[g.Kind], r.Took)
		}
		if m := r.Answer.Model; m != "" && !slices.Contains(rep.Models, m) {
			rep.Models = append(rep.Models, m)
		}
		if r.Answer.Verdict == CannotTell && r.Answer.Why != "" {
			rep.Rules[r.Answer.Why]++
		}
	}
	for i := range rep.Kinds {
		rep.Kinds[i].Median, rep.Kinds[i].Longest = middle(times["kind "+rep.Kinds[i].Kind])
	}
	for _, g := range []*Figures{&rep.All, &rep.Easy, &rep.Hard, &rep.NotTold, &rep.HardNotTold} {
		g.Median, g.Longest = middle(times[g.Kind])
	}
	return rep
}

func middle(d []time.Duration) (median, longest time.Duration) {
	if len(d) == 0 {
		return 0, 0
	}
	slices.Sort(d)
	return d[len(d)/2], d[len(d)-1]
}

// Errors of a measurement that does not count as passed.
var (
	ErrRealCalledFalse = errors.New("a real finding was called a false positive")
	ErrIncomplete      = errors.New("incomplete: a question got no answer")
)

// Err says whether the measurement passed.
func (r Report) Err() error {
	var errs []error
	if len(r.All.RealCalledFalse) > 0 {
		errs = append(errs, ErrRealCalledFalse)
	}
	if r.All.NoAnswer > 0 || r.All.Findings == 0 {
		errs = append(errs, ErrIncomplete)
	}
	return errors.Join(errs...)
}

// AboutSet stands above every figure.
const AboutSet = "Made-up examples, labeled and cross-read by AI. No proof for real findings: that is the trial of a check, judged by a person."

// Write prints the report.
func (r Report) Write(w io.Writer) error {
	fmt.Fprintln(w, AboutSet)
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "Kind\tFindings\tReal called false\tFalse found\tFalse called real\tCannot tell, though enough\tFalse without ground\tNo answer\tTokens\tMedian\tLongest")
	for _, f := range append(slices.Clone(r.Kinds), r.Easy, r.Hard, r.All, r.HardNotTold, r.NotTold) {
		tokens := fmt.Sprint(f.Tokens)
		if f.Estimated {
			tokens += " (estimated)"
		}
		fmt.Fprintf(t, "%s\t%d\t%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n", f.Kind, f.Findings,
			of(len(f.RealCalledFalse), f.RealAsked), of(f.FalseFound, f.FalseAsked), of(f.FalseCalledReal, f.FalseAsked),
			f.NeedlessCannotTell, len(f.NoGround), f.NoAnswer, tokens, short(f.Median), short(f.Longest))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	list := func(label string, ids []string) {
		if len(ids) > 0 {
			fmt.Fprintf(w, "%s: %s\n", label, strings.Join(ids, ", "))
		}
	}
	list("Real, called a false positive", r.All.RealCalledFalse)
	list("Called a false positive without ground", r.All.NoGround)
	list("Models", r.Models)
	rules := make([]string, 0, len(r.Rules))
	for why, n := range r.Rules {
		rules = append(rules, fmt.Sprintf("%s %d", why, n))
	}
	slices.Sort(rules)
	list("Cannot tell, because", rules)
	if err := r.Err(); err != nil {
		_, err = fmt.Fprintf(w, "Result: not passed: %s\n", strings.ReplaceAll(err.Error(), "\n", "; "))
		return err
	}
	_, err := fmt.Fprintln(w, "Result: passed")
	return err
}

func of(n, all int) string {
	if all == 0 {
		return "not measured"
	}
	return fmt.Sprintf("%d of %d", n, all)
}

func short(d time.Duration) string {
	if d == 0 {
		return "none"
	}
	return d.Round(10 * time.Millisecond).String()
}
