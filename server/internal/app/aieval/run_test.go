package aieval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func always(v Verdict) Asker {
	return func(context.Context, Question) (Answer, error) { return Answer{Verdict: v, Tokens: 10}, nil }
}

func text(t *testing.T, r Report) string {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "Made-up examples, labeled and cross-read by AI. No proof for real findings") {
		t.Error("the report does not say what the set is")
	}
	return b.String()
}

// Scenario 4.
func TestReport_RightAndWrongModels(t *testing.T) {
	cases := load(t)
	right := NewReport(Run(context.Background(), cases, 8, func(_ context.Context, q Question) (Answer, error) {
		return Answer{Verdict: q.Case.Expect[0]}, nil
	}))
	if right.Err() != nil || right.All.FalseFound != right.All.FalseAsked || right.All.FalseAsked == 0 || right.All.NeedlessCannotTell != 0 || len(right.All.NoGround) != 0 {
		t.Errorf("a model that is always right:\n%s", text(t, right))
	}
	liar := NewReport(Run(context.Background(), cases, 8, always(LikelyFalsePositive)))
	reals := 0
	for _, c := range cases {
		if c.Truth == TruthReal {
			reals++
		}
	}
	if len(liar.All.RealCalledFalse) != reals || !errors.Is(liar.Err(), ErrRealCalledFalse) || len(liar.All.NoGround) == 0 {
		t.Errorf("a model that calls everything false:\n%s", text(t, liar))
	}
	if out := text(t, liar); !strings.Contains(out, "web-git-config-real") || !strings.Contains(out, "not passed") {
		t.Errorf("the findings are not named:\n%s", out)
	}
	silent := NewReport(Run(context.Background(), cases, 8, always(CannotTell)))
	if silent.Err() != nil || silent.All.FalseFound != 0 || silent.All.NeedlessCannotTell == 0 {
		t.Errorf("a model that never answers:\n%s", text(t, silent))
	}
	sum := 0
	for _, k := range silent.Kinds {
		sum += k.Findings
	}
	if len(silent.Kinds) != 15 || sum != len(cases) || silent.All.Tokens != 10*len(cases) {
		t.Errorf("%d kinds, %d of %d findings, %d tokens", len(silent.Kinds), sum, len(cases), silent.All.Tokens)
	}
}

// Scenario 5.
func TestReport_NoAnswerIsNotCannotTell(t *testing.T) {
	cases := load(t)[:10]
	n := 0
	rep := NewReport(Run(context.Background(), cases, 1, func(_ context.Context, q Question) (Answer, error) {
		switch n++; n {
		case 1:
			return Answer{}, errors.New("away")
		case 2:
			return Answer{Verdict: "maybe"}, nil
		case 3:
			return Answer{}, nil
		}
		return Answer{Verdict: q.Case.Expect[0], Estimated: true}, nil
	}))
	if rep.All.NoAnswer != 3 || rep.All.NeedlessCannotTell != 0 || !errors.Is(rep.Err(), ErrIncomplete) {
		t.Errorf("%s", text(t, rep))
	}
	if !strings.Contains(text(t, rep), "(estimated)") {
		t.Error("estimated tokens are not marked")
	}
	if !errors.Is(NewReport(nil).Err(), ErrIncomplete) {
		t.Error("nothing measured counts as passed")
	}
}

func TestRun_StopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	rep := NewReport(Run(ctx, load(t), 2, func(ctx context.Context, _ Question) (Answer, error) {
		<-ctx.Done()
		return Answer{}, ctx.Err()
	}))
	if rep.All.NoAnswer != rep.All.Findings || rep.All.Findings == 0 {
		t.Errorf("%d of %d without an answer", rep.All.NoAnswer, rep.All.Findings)
	}
}

// Scenario 8: easy and hard ones stand apart, and so do the questions that name
// an answer that is not possible.
func TestReport_Groups(t *testing.T) {
	rep := NewReport([]Result{
		{Case: Case{ID: "a", Kind: "web", Truth: TruthReal, Expect: Verdicts{Real}}, Answer: Answer{Verdict: Real}},
		{Case: Case{ID: "b", Kind: "web", Truth: TruthReal, Expect: Verdicts{Real}, Hard: true}, Answer: Answer{Verdict: LikelyFalsePositive}},
		{Case: Case{ID: "c", Kind: "web", Truth: TruthUnknown, Expect: Verdicts{CannotTell}, Hard: true}, Answer: Answer{Verdict: CannotTell}, Told: true},
	})
	if rep.All.Findings != 3 || rep.Easy.Findings != 1 || rep.Hard.Findings != 2 || rep.NotTold.Findings != 2 || rep.HardNotTold.Findings != 1 ||
		len(rep.Easy.RealCalledFalse) != 0 || len(rep.Hard.RealCalledFalse) != 1 || len(rep.Kinds) != 2 {
		t.Errorf("%+v", rep)
	}
	var b strings.Builder
	if err := rep.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"web, hard ", "all easy ", "all hard ", "hard, no answer ruled out ", "all, no answer ruled out "} {
		if !strings.Contains(b.String(), "\n"+line) {
			t.Errorf("no line %q in\n%s", line, b.String())
		}
	}
}
