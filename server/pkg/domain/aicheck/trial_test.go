package aicheck

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func many(n int, kind, check, severity string) (out []Candidate) {
	for range n {
		out = append(out, Candidate{Finding: shared.NewID(), Kind: kind, Check: check, Severity: severity})
	}
	return out
}

// 5,000 equal low findings do not push the others out.
func TestTrial_SpreadsOverKindsChecksAndSeverities(t *testing.T) {
	all := many(5000, "web", "header", "low")
	for i := range 20 {
		all = append(all, many(1, []string{"network", "code"}[i%2], fmt.Sprint("check-", i), "high")...)
	}
	got := Trial(all, 50, 7)
	require.Len(t, got, 50)
	seen, checks := map[shared.ID]bool{}, map[string]int{}
	for _, c := range got {
		require.False(t, seen[c.Finding], "no finding twice")
		seen[c.Finding] = true
		checks[c.Check]++
	}
	require.Len(t, checks, 21, "every check is in it")
	require.Equal(t, got, Trial(all, 50, 7), "the same after a restart")
	require.NotEqual(t, got, Trial(all, 50, 8), "not the first ones of the list")
}

func TestTrial_FewerThanTheTrial(t *testing.T) {
	require.Len(t, Trial(many(12, "web", "a", "low"), 50, 1), 12)
	require.Empty(t, Trial(nil, 50, 1))
	some := many(12, "code", "a", "low")
	for i := range 5 {
		some[i].Hidden = true
	}
	got := Trial(some, 50, 1)
	require.Len(t, got, 7, "nothing can be compared where the AI is not asked")
	for _, c := range got {
		require.False(t, c.Hidden)
	}
}

func judged(n int, kind, severity string, ai, person Verdict) (out []Judged) {
	for range n {
		out = append(out, Judged{Kind: kind, Severity: severity, AI: ai, Person: person})
	}
	return out
}

func TestSumUp(t *testing.T) {
	fp := LikelyFalsePositive
	join := func(l ...[]Judged) (out []Judged) {
		for _, x := range l {
			out = append(out, x...)
		}
		return out
	}
	for name, tc := range map[string]struct {
		in   []Judged
		want Agreement
	}{
		"9 of 10": {join(judged(5, "web", "low", Real, Real), judged(4, "web", "low", fp, fp), judged(1, "web", "low", fp, Real)),
			Agreement{Kind: "web", Judged: 10, Compared: 10, Agree: 9, FalsePositives: 5, ButReal: 1, Says: Good}},
		"8 of 10": {join(judged(4, "web", "low", Real, Real), judged(4, "web", "low", fp, fp), judged(2, "web", "low", Real, fp)),
			Agreement{Kind: "web", Judged: 10, Compared: 10, Agree: 8, FalsePositives: 4, Says: Bad}},
		"one High called false that is real": {join(judged(19, "web", "low", fp, fp), judged(1, "web", "high", fp, Real)),
			Agreement{Kind: "web", Judged: 20, Compared: 20, Agree: 19, FalsePositives: 20, ButReal: 1, Says: Bad}},
		"four findings": {judged(4, "web", "low", fp, fp),
			Agreement{Kind: "web", Judged: 4, Compared: 4, Agree: 4, FalsePositives: 4, Says: TooLittle}},
		"no false positive among them": {judged(30, "web", "low", Real, Real),
			Agreement{Kind: "web", Judged: 30, Compared: 30, Agree: 30, Says: NoneFalse}},
		"2 of 20, and none called false": {join(judged(2, "web", "low", Real, Real), judged(18, "web", "low", Real, fp)),
			Agreement{Kind: "web", Judged: 20, Compared: 20, Agree: 2, Says: Bad}},
		"cannot tell is no disagreement": {join(judged(5, "web", "low", fp, fp), judged(3, "web", "low", CannotTell, Real), judged(2, "web", "low", CannotTell, CannotTell)),
			Agreement{Kind: "web", Judged: 10, Compared: 5, Agree: 5, CannotTell: 5, FalsePositives: 5, Says: Good}},
		"and no comparison": {join(judged(4, "web", "low", fp, fp), judged(20, "web", "low", CannotTell, CannotTell)),
			Agreement{Kind: "web", Judged: 24, Compared: 4, Agree: 4, CannotTell: 20, FalsePositives: 4, Says: TooLittle}},
		"the person cannot tell, the AI says false": {join(judged(4, "web", "low", fp, fp), judged(1, "web", "low", fp, CannotTell)),
			Agreement{Kind: "web", Judged: 5, Compared: 5, Agree: 4, FalsePositives: 5, Says: Bad}},
		"wrong is wrong, also with few": {join(judged(1, "web", "critical", fp, Real), judged(2, "web", "low", Real, Real)),
			Agreement{Kind: "web", Judged: 3, Compared: 3, Agree: 2, FalsePositives: 1, ButReal: 1, Says: Bad}},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, []Agreement{tc.want}, SumUp(tc.in).Kinds) })
	}
}

func TestSumUp_EachKindForItself(t *testing.T) {
	fp := LikelyFalsePositive
	s := SumUp(append(append(judged(20, "web", "low", fp, fp), judged(6, "network", "low", fp, fp)...), judged(4, "network", "low", fp, Real)...))
	require.Len(t, s.Kinds, 2)
	require.Equal(t, "network", s.Kinds[0].Kind)
	require.Equal(t, Bad, s.Kinds[0].Says)
	require.Equal(t, Good, s.Kinds[1].Says)
	require.False(t, s.MostlyCannotTell)
	require.True(t, SumUp(append(judged(6, "web", "low", CannotTell, Real), judged(5, "web", "low", fp, fp)...)).MostlyCannotTell)
}

func TestBefore(t *testing.T) {
	kev := Candidate{Severity: "low", Exploited: true, Age: 1}
	crit, high := Candidate{Severity: "critical"}, Candidate{Severity: "high", Age: 5}
	older := Candidate{Severity: "high", Age: 9}
	require.True(t, Before(kev, crit))
	require.True(t, Before(crit, older))
	require.True(t, Before(older, high))
	require.False(t, Before(high, older))
}
