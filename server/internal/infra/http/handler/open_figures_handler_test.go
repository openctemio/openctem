package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type summaryFigures struct {
	mcpFigureReader
	summary module.ExecutiveSummary
}

func (f summaryFigures) GetExecutiveSummary(context.Context, shared.ID, int) (*module.ExecutiveSummary, error) {
	return &f.summary, nil
}

func openSummary() *module.ExecutiveSummary {
	since := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	return &module.ExecutiveSummary{FindingsTotal: 10, SLABreached: 1, Open: &vulnerability.OpenFigures{
		Work: 4, Informational: 6, Held: 2, NotSeenLately: 3, Rule: vulnerability.OpenRule,
		CountedThisWaySince: &since, Before: &vulnerability.OpenBefore{Total: 10},
	}}
}

type failingFigures struct{ mcpFigureReader }

func (failingFigures) GetOpenFigures(context.Context, shared.ID, []string) (*vulnerability.OpenFigures, error) {
	return nil, errors.New("count failed")
}

// The block is an extra: when it cannot be counted, finding_stats answers
// without it.
func TestFindingStats_AnswersWithoutTheOpenBlock(t *testing.T) {
	h := newTestMCP(&fakeFindingReader{})
	h.reads = MCPReads{Figures: failingFigures{}}
	got, refused := toolPayload(t, h, "finding_stats", `{}`)
	if refused != "" {
		t.Fatalf("the tool failed: %s", refused)
	}
	if _, number := got["open"].(float64); !number {
		t.Errorf("open = %v, want the plain count", got["open"])
	}
}

// The exports and the assistant's tools give the work as the open figure and
// the informational findings beside it, with what changed.
func TestOpenFigures_ExportsAndTools(t *testing.T) {
	note := "Informational findings are now counted apart. Before: 10. Now: 4 open, plus 6 informational. No finding was closed or deleted."

	t.Run("csv", func(t *testing.T) {
		rows := openFiguresCSV(openSummary())
		for _, want := range [][]string{{"open_work", "4"}, {"open_informational", "6"}, {"open_held", "2"},
			{"open_not_seen_lately", "3"}, {"open_counting_changed_on", "2027-01-02"}, {"open_counting_change", note}} {
			if !slices.ContainsFunc(rows, func(r []string) bool { return slices.Equal(r, want) }) {
				t.Errorf("no row %v in %v", want, rows)
			}
		}
		lowered := openSummary()
		lowered.LoweredToInformational = 5
		if !slices.ContainsFunc(openFiguresCSV(lowered), func(r []string) bool {
			return slices.Equal(r, []string{"lowered_to_informational", "5"})
		}) {
			t.Error("no row for the findings lowered to informational")
		}
		var page bytes.Buffer
		if err := renderExecutiveSummaryHTML(&page, lowered, "now"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(page.String(), "5 lowered to informational in the period") {
			t.Error("the page does not say what was lowered")
		}
		s := openSummary()
		s.Open.Before = nil
		if rows := openFiguresCSV(s); len(rows) != 4 {
			t.Errorf("nothing to explain, rows %v", rows)
		}
	})

	t.Run("print", func(t *testing.T) {
		var out bytes.Buffer
		if err := renderExecutiveSummaryHTML(&out, openSummary(), "now"); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Open findings", "Plus 6 informational", "3 not seen lately", "2 held for a check",
			note, "Counted this way since 2027-01-02.", "1 past the deadline"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("the page does not say %q", want)
			}
		}
	})

	t.Run("get_program_figures", func(t *testing.T) {
		h := &MCPHandler{reads: MCPReads{Figures: summaryFigures{summary: *openSummary()}}}
		v, err := h.figuresOf(context.Background(), shared.NewID(), figuresSummary, 30, true)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Open          vulnerability.OpenFigures `json:"open"`
			FindingsTotal *int                      `json:"findings_total"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Open.Work != 4 || got.Open.Informational != 6 || got.FindingsTotal != nil {
			t.Errorf("summary section: %s", raw)
		}
	})

	t.Run("finding_stats says both", func(t *testing.T) {
		say := statsSay(map[string]any{"open": openSummary().Open, "left_out": map[string]int64{"informational": 6}})
		if !strings.HasPrefix(say, "Open findings 4, plus 6 informational. 2 held for a check.") || strings.Count(say, "informational") != 1 {
			t.Errorf("say = %q", say)
		}
	})
}
