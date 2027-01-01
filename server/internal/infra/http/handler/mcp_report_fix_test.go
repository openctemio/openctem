package handler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// fixBench answers PlanFix from its findings and records what is written.
type fixBench struct {
	fakeActs
	all     map[string]*vulnerability.Finding
	written []string
}

func (b *fixBench) add(t *testing.T) string {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []vulnerability.FindingStatus{vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress} {
		if err := f.TransitionStatus(s, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	b.all[f.ID().String()] = f
	return f.ID().String()
}

func (b *fixBench) PlanFix(_ context.Context, _, _, _ string, ids []string) (*finding.FixPlan, error) {
	p := &finding.FixPlan{Mine: map[shared.ID]bool{}}
	for _, id := range ids {
		if f := b.all[id]; f != nil {
			p.Findings, p.Mine[f.ID()] = append(p.Findings, f), true
		}
	}
	return p, nil
}

func (b *fixBench) BulkFixApplied(_ context.Context, _, _ string, in finding.BulkFixAppliedInput) (*finding.BulkFixAppliedResult, error) {
	b.written = append(b.written, in.Filter.FindingIDs...)
	return &finding.BulkFixAppliedResult{Updated: len(in.Filter.FindingIDs)}, nil
}

// The call names three findings that all fit by now; its page showed two to
// report and one that stays.
func TestReportFix_ThePressReportsOnlyWhatWasShown(t *testing.T) {
	b := &fixBench{all: map[string]*vulnerability.Finding{}}
	h := &MCPHandler{acts: MCPActServices{Fixes: b}}
	one, two := b.add(t), b.add(t)
	stays := b.add(t)
	raw, err := json.Marshal(map[string]any{"finding_ids": []string{one, two, stays}, "note": "patched"})
	if err != nil {
		t.Fatal(err)
	}
	press := func(shown map[string]any) (string, error) {
		b.written = nil
		out, err := h.toolReportFix(withShownChange(t.Context(), shown), shared.NewID().String(), raw)
		text, _ := json.Marshal(out)
		return string(text), err
	}
	shown := map[string]any{
		"by_severity": map[string][]string{"high": {one, two}},
		"left_out":    map[string][]string{fixNotInProgress: {stays}},
	}
	out, err := press(shown)
	want := []string{one, two}
	slices.Sort(want)
	slices.Sort(b.written)
	if err != nil || !slices.Equal(b.written, want) {
		t.Fatalf("written %v, want %v: %v", b.written, want, err)
	}
	if !strings.Contains(out, stays) || !strings.Contains(out, fixNotInProgress) {
		t.Errorf("the answer does not name the one that stays: %s", out)
	}

	// A page that named nothing, or findings of another call, runs nothing.
	for name, s := range map[string]map[string]any{
		"nothing shown": {}, "another call": {"by_severity": map[string][]string{"high": {shared.NewID().String()}}},
	} {
		if _, err := press(s); err == nil || len(b.written) > 0 {
			t.Errorf("%s: written %v, %v", name, b.written, err)
		}
	}

	// One of the two moved since the page was compared: all or none.
	delete(b.all, two)
	if _, err := press(shown); !errors.Is(err, shared.ErrConflict) || len(b.written) > 0 {
		t.Errorf("one moved: written %v, %v", b.written, err)
	}
}
