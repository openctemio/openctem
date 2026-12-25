package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aieval"
)

// The file for the person who labels holds every question and no answer.
func TestBlind_NothingTellsTheAnswer(t *testing.T) {
	set, err := pick(options{findings: testdata + "/findings"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	questions, answers := filepath.Join(dir, "q.json"), filepath.Join(dir, "a.json")
	if err := blind(context.Background(), set, questions, answers, "", ""); err != nil {
		t.Fatal(err)
	}
	var q struct {
		About, System string
		Findings      []map[string]string
	}
	var a struct{ Labels []labelOf }
	read(t, questions, &q)
	read(t, answers, &a)
	if len(q.Findings) != len(set) || len(a.Labels) != len(set) || q.System == "" {
		t.Fatalf("%d questions, %d labels of %d", len(q.Findings), len(a.Labels), len(set))
	}
	byID := map[string]aieval.Case{}
	for _, c := range set {
		byID[c.ID] = c
	}
	sameOrder := 0
	for i, f := range q.Findings {
		l := a.Labels[i]
		c := byID[l.Case]
		// A name of a machine later in the title is masked.
		start := strings.Join(strings.Fields(c.Title)[:2], " ")
		if len(f) != 2 || f["id"] != l.ID || !strings.Contains(f["text"], start) {
			t.Fatalf("%s: %d fields, label %s of %s", f["id"], len(f), l.ID, l.Case)
		}
		if l.Truth != c.Truth || l.Reason != c.Why {
			t.Errorf("%s: label and case differ", l.Case)
		}
		for _, hint := range []string{c.ID, c.Why} {
			if hint != "" && strings.Contains(f["text"], hint) {
				t.Errorf("%s: the question holds %q", l.Case, hint)
			}
		}
		if set[i].ID == l.Case {
			sameOrder++
		}
	}
	if sameOrder > len(set)/4 {
		t.Errorf("%d of %d stand where they stood in the set", sameOrder, len(set))
	}
}

func TestBlind_NeedsAFileForTheLabels(t *testing.T) {
	if err := blind(context.Background(), nil, filepath.Join(t.TempDir(), "q.json"), "", "", ""); err == nil {
		t.Fatal("no error")
	}
}

// A second export after a change keeps the ids of the first.
func TestBlind_KeepsTheIDs(t *testing.T) {
	set, err := pick(options{findings: testdata + "/findings"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	questions, first, second := filepath.Join(dir, "q.json"), filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	labels := func(cases []aieval.Case, file, keep, only string) map[string]string {
		if err := blind(context.Background(), cases, questions, file, keep, only); err != nil {
			t.Fatal(err)
		}
		var a struct{ Labels []labelOf }
		read(t, file, &a)
		out := map[string]string{}
		for _, l := range a.Labels {
			out[l.Case] = l.ID
		}
		return out
	}
	old := labels(set[:20], first, "", "")
	all := labels(set[5:30], second, first, "")
	seen := map[string]bool{}
	for _, c := range set[5:30] {
		if want := old[c.ID]; all[c.ID] == "" || want != "" && all[c.ID] != want || seen[all[c.ID]] {
			t.Errorf("%s: %q, was %q", c.ID, all[c.ID], want)
		}
		seen[all[c.ID]] = true
	}
	for _, c := range set[:5] {
		if seen[old[c.ID]] {
			t.Errorf("the id of %s, which is gone, was given to another", c.ID)
		}
	}
	if some := labels(set[:30], second, first, old[set[3].ID]); len(some) != 1 || some[set[3].ID] != old[set[3].ID] {
		t.Errorf("one asked for, got %v", some)
	}
	if fresh := labels(set[:30], second, first, "new"); len(fresh) != 10 {
		t.Errorf("%d new ones, want 10", len(fresh))
	}
}

func read(t *testing.T, file string, v any) {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}
