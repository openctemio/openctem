package aicheck

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// TrialSize is how many findings a person judges before the rest.
	TrialSize = 50
	// Enlarge is how many findings of a kind are added at a time.
	Enlarge = 10

	fewestCompared = 5
	passPercent    = 90
)

// Candidate is a finding of a check, as far as the order needs it.
type Candidate struct {
	Finding   shared.ID
	Kind      string // web, network, code and so on
	Check     string // the check of the tool
	Severity  string
	Exploited bool
	Age       int64
	// Hidden: its value is hidden, so the AI is not asked and nothing can be
	// compared.
	Hidden bool
}

func rank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info", "none":
		return 5
	}
	return 4
}

// Before orders the questions: known exploited, severity, the oldest.
func Before(a, b Candidate) bool {
	if a.Exploited != b.Exploited {
		return a.Exploited
	}
	if rank(a.Severity) != rank(b.Severity) {
		return rank(a.Severity) < rank(b.Severity)
	}
	return a.Age > b.Age
}

// shuffled is a place that looks random and is the same after a restart.
func shuffled(seed uint64, id shared.ID) string {
	b := binary.BigEndian.AppendUint64(nil, seed)
	h := sha256.Sum256(append(b, id.String()...))
	return string(h[:])
}

// Trial picks n findings: one of each kind, check and severity in turn, so that
// a check with thousands of equal findings does not push the others out. One the
// AI is not asked about is not in it.
func Trial(all []Candidate, n int, seed uint64) []Candidate {
	type box struct {
		key   string
		first string
		in    []Candidate
	}
	boxes := map[string]*box{}
	places := make(map[shared.ID]string, len(all))
	left := 0
	for _, c := range all {
		if c.Hidden {
			continue
		}
		left++
		k := c.Kind + "\x00" + c.Check + "\x00" + c.Severity
		if boxes[k] == nil {
			boxes[k] = &box{key: k}
		}
		boxes[k].in = append(boxes[k].in, c)
		places[c.Finding] = shuffled(seed, c.Finding)
	}
	order := make([]*box, 0, len(boxes))
	for _, b := range boxes {
		slices.SortFunc(b.in, func(x, y Candidate) int { return strings.Compare(places[x.Finding], places[y.Finding]) })
		b.first = places[b.in[0].Finding]
		order = append(order, b)
	}
	slices.SortFunc(order, func(x, y *box) int { return strings.Compare(x.first, y.first) })
	var out []Candidate
	for round := 0; len(out) < min(n, left); round++ {
		for _, b := range order {
			if round < len(b.in) && len(out) < n {
				out = append(out, b.in[round])
			}
		}
	}
	return out
}

// Judged is a finding of the trial with both answers.
type Judged struct {
	Kind, Severity string
	Exploited      bool
	AI, Person     Verdict
}

// Says is what the trial tells about a kind.
type Says string

// What a trial can say.
const (
	Good      Says = "good"
	Bad       Says = "bad"
	TooLittle Says = "too_little"
	// NoneFalse: they agree, and the AI called none of them a false positive. How
	// good it is at that is not known.
	NoneFalse Says = "none_false"
)

// Agreement holds the numbers of one kind. An honest "cannot tell" is no
// disagreement and no comparison: Agree counts among the Compared, where the AI
// said real or likely false positive.
type Agreement struct {
	Kind           string
	Judged         int
	Compared       int
	Agree          int
	CannotTell     int
	FalsePositives int // the AI's likely false positives
	ButReal        int // of these, the ones the person called real
	Says           Says
}

// Summary is the result of a trial.
type Summary struct {
	Kinds []Agreement
	// MostlyCannotTell: the AI could not tell for more than half.
	MostlyCannotTell bool
}

// SumUp compares the AI with the person, for each kind.
func SumUp(all []Judged) Summary {
	kinds, danger, unsure := map[string]*Agreement{}, map[string]bool{}, 0
	for _, j := range all {
		a := kinds[j.Kind]
		if a == nil {
			a = &Agreement{Kind: j.Kind}
			kinds[j.Kind] = a
		}
		a.Judged++
		if j.AI == CannotTell {
			a.CannotTell++
		} else {
			a.Compared++
			if j.AI == j.Person {
				a.Agree++
			}
		}
		switch j.AI {
		case CannotTell:
			unsure++
		case LikelyFalsePositive:
			a.FalsePositives++
			if j.Person == Real {
				a.ButReal++
				danger[j.Kind] = danger[j.Kind] || AskTwice(j.Severity, j.Exploited)
			}
		}
	}
	s := Summary{MostlyCannotTell: unsure*2 > len(all)}
	for k, a := range kinds {
		switch {
		case danger[k]:
			a.Says = Bad
		case a.Compared < fewestCompared:
			a.Says = TooLittle
		case a.Agree*100 < a.Compared*passPercent:
			a.Says = Bad
		case a.FalsePositives == 0:
			a.Says = NoneFalse
		default:
			a.Says = Good
		}
		s.Kinds = append(s.Kinds, *a)
	}
	slices.SortFunc(s.Kinds, func(x, y Agreement) int { return strings.Compare(x.Kind, y.Kind) })
	return s
}
