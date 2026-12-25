package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aieval"
)

// blindSet is what a person labels who has not seen the answers: the questions
// as the model gets them and nothing else about them.
type blindSet struct {
	About string `json:"about"`
	// System is the same for every question.
	System   string         `json:"system"`
	Findings []blindFinding `json:"findings"`
}

type blindFinding struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// labelOf is the answer of the set for one neutral id.
type labelOf struct {
	ID     string          `json:"id"`
	Case   string          `json:"case"`
	Kind   string          `json:"kind"`
	Source string          `json:"source"`
	Truth  string          `json:"truth"`
	Expect aieval.Verdicts `json:"expect"`
	Reason string          `json:"reason"`
	Key    string          `json:"key,omitempty"`
	Trap   string          `json:"trap,omitempty"`
	Hard   bool            `json:"hard,omitempty"`
}

const (
	aboutBlind  = "As the AI model gets them. " + aieval.AboutSet
	aboutLabels = "Answers of the set of made-up examples. Not for the person who labels."
)

// blind writes the questions in random order under neutral ids to one file,
// and the answers to another. No model is asked.
func blind(ctx context.Context, cases []aieval.Case, questionsFile, labelsFile, keepFile, only string) error {
	if labelsFile == "" {
		return errors.New("-labels is needed with -blind")
	}
	ids, err := idsOf(cases, keepFile, only)
	if err != nil {
		return err
	}
	set, labels, err := blindOf(ctx, cases, ids)
	if err != nil {
		return err
	}
	if err := writeJSON(questionsFile, set); err != nil {
		return err
	}
	return writeJSON(labelsFile, map[string]any{"about": aboutLabels, "labels": labels})
}

// idsOf gives every case its neutral id, by case. With the labels of an earlier
// export its cases keep theirs. only takes some ids: "" all, "new" those that
// are not in that export.
func idsOf(cases []aieval.Case, keepFile, only string) (map[string]string, error) {
	var old struct {
		Labels []labelOf `json:"labels"`
	}
	if keepFile != "" {
		raw, err := os.ReadFile(keepFile)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return nil, fmt.Errorf("%s: %w", keepFile, err)
		}
	}
	ids, last := map[string]string{}, 0
	for _, l := range old.Labels {
		var n int
		if _, err := fmt.Sscanf(l.ID, "F-%d", &n); err != nil {
			return nil, fmt.Errorf("%s: id %q", keepFile, l.ID)
		}
		ids[l.Case], last = l.ID, max(last, n)
	}
	out := map[string]string{}
	for _, i := range rand.Perm(len(cases)) { //nolint:gosec // an order, not a secret
		id, known := ids[cases[i].ID]
		if !known {
			last++
			id = fmt.Sprintf("F-%03d", last)
		}
		if only == "" || only == "new" && !known || slices.Contains(strings.Split(only, ","), id) {
			out[cases[i].ID] = id
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no case is left")
	}
	return out, nil
}

func blindOf(ctx context.Context, cases []aieval.Case, ids map[string]string) (blindSet, []labelOf, error) {
	set := blindSet{About: aboutBlind}
	labels := make([]labelOf, 0, len(ids))
	cases = slices.DeleteFunc(slices.Clone(cases), func(c aieval.Case) bool { return ids[c.ID] == "" })
	slices.SortFunc(cases, func(a, b aieval.Case) int { return strings.Compare(ids[a.ID], ids[b.ID]) })
	for _, c := range cases {
		q, err := c.Build(ctx)
		if err != nil {
			return blindSet{}, nil, err
		}
		asked, err := question(q)
		if err != nil {
			return blindSet{}, nil, fmt.Errorf("%s: %w", c.ID, err)
		}
		id := ids[c.ID]
		set.System = asked.System
		set.Findings = append(set.Findings, blindFinding{ID: id, Text: asked.User})
		labels = append(labels, labelOf{ID: id, Case: c.ID, Kind: c.Kind, Source: c.Source, Truth: c.Truth,
			Expect: c.Expect, Reason: c.Why, Key: c.Key, Trap: c.Trap, Hard: c.Hard})
	}
	return set, labels, nil
}

func writeJSON(file string, v any) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // a file the maintainer names
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	return errors.Join(enc.Encode(v), f.Close())
}
