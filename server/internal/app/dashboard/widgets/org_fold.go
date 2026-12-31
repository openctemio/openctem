package widgets

// Small groups on an organization dashboard: what a restricted viewer is
// shown of a breakdown. Spec: docs/specs/dashboard-names-by-viewer.md.

import (
	"math"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
)

const metricNewAssets = "surface.new_assets"

// foldWidget applies the group rules of an organization dashboard to one
// widget, on a copy: a stored value is never changed.
//
//   - A count by group or a count matrix is folded for a restricted viewer
//     along the dimensions that name a group; fixed scales are kept. The rows
//     a limit cut are in "Other" for everyone.
//   - A weekly count split by team folds the same way.
//   - A rate, duration or median row built on too few items is left out.
//   - Fixed bands, parts and overlapping causes name no one and are kept.
func foldWidget(w *WidgetValue, m dashboard.Metric, restricted bool) {
	counted := m.Kind == dashboard.MetricKindCount || m.ID == metricNewAssets
	// Whether group-by i names a group; asset types do not. A value that does
	// not say what it is grouped by is folded.
	named := func(i int) bool {
		return m.ID != metricNewAssets && (i >= len(w.GroupBy) || w.GroupBy[i].NamesGroup())
	}
	switch {
	case w.Matrix != nil:
		if restricted && counted {
			w.Matrix = foldMatrix(w.Matrix, named(0), named(1))
		}
	case w.Category == nil:
	case counted:
		w.Category = foldGroups(w.Category, restricted && named(0))
	case m.ID == dashboard.MetricTicketsPerTeamWeek:
		if restricted {
			w.Category = foldTeams(w.Category)
		}
	case restricted:
		w.Category = leaveOutThinRows(w.Category)
	}
}

// foldGroups folds a count by group. What the total holds beyond the rows is
// what a limit cut.
func foldGroups(c *CategoryValue, restricted bool) *CategoryValue {
	keys := make([]string, len(c.Rows))
	counts := make([]int64, len(c.Rows))
	var shown int64
	for i, r := range c.Rows {
		keys[i], counts[i] = r.Key, int64(math.Round(r.Value))
		shown += counts[i]
	}
	cut := max(int64(math.Round(c.Total))-shown, 0)

	if !restricted {
		if cut == 0 {
			return c
		}
		out := *c
		out.Rows = append(make([]CategoryRow, 0, len(c.Rows)+1), c.Rows...)
		for i := range out.Rows {
			if out.Rows[i].Key == dashboard.OtherGroup {
				out.Rows[i].Value += float64(cut)
				out.Rows[i].Previous, out.Rows[i].Drill = nil, ""
				return &out
			}
		}
		out.Rows = append(out.Rows, CategoryRow{Key: dashboard.OtherGroup, Value: float64(cut)})
		return &out
	}

	folded, other, split := dashboard.FoldCounts(keys, counts, cut)
	if !split {
		return &CategoryValue{Rows: []CategoryRow{}, Total: c.Total, Unsplit: true}
	}
	out := &CategoryValue{Rows: make([]CategoryRow, 0, len(c.Rows)+1), Total: c.Total}
	var previous float64
	compared := cut == 0
	for i, r := range c.Rows {
		if folded[i] {
			if r.Previous == nil {
				compared = false
			} else {
				previous += *r.Previous
			}
			continue
		}
		r.Previous = shownFigure(r.Previous)
		out.Rows = append(out.Rows, r)
	}
	if other > 0 {
		row := CategoryRow{Key: dashboard.OtherGroup, Value: float64(other)}
		if compared {
			row.Previous = shownFigure(&previous)
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// shownFigure drops a count of one group that is under the floor.
func shownFigure(p *float64) *float64 {
	if p == nil || (*p > 0 && *p < dashboard.SmallGroupFloor) {
		return nil
	}
	return p
}

// foldTeams folds the weekly issues per team by the issues (N) behind each
// row; the "other" row adds the weekly figures of the teams it takes.
func foldTeams(c *CategoryValue) *CategoryValue {
	keys := make([]string, len(c.Rows))
	counts := make([]int64, len(c.Rows))
	for i, r := range c.Rows {
		keys[i] = r.Key
		if r.N != nil {
			counts[i] = *r.N
		}
	}
	folded, other, split := dashboard.FoldCounts(keys, counts, 0)
	if !split {
		return &CategoryValue{Rows: []CategoryRow{}, Total: c.Total, Unsplit: true}
	}
	out := &CategoryValue{Rows: make([]CategoryRow, 0, len(c.Rows)+1), Total: c.Total}
	var weeklyOther float64
	for i, r := range c.Rows {
		if folded[i] {
			weeklyOther += r.Value
			continue
		}
		out.Rows = append(out.Rows, r)
	}
	if other > 0 {
		out.Rows = append(out.Rows, CategoryRow{Key: dashboard.OtherGroup, Value: round1(weeklyOther), N: &other})
	}
	return out
}

// leaveOutThinRows removes the rows built on fewer items than the floor (N)
// and says so, without saying how many.
func leaveOutThinRows(c *CategoryValue) *CategoryValue {
	thin := func(r CategoryRow) bool { return r.N != nil && *r.N < dashboard.SmallGroupFloor }
	out := *c
	out.Rows = keep(c.Rows, func(r CategoryRow) bool { return !thin(r) })
	if len(out.Rows) == len(c.Rows) {
		return c
	}
	out.RowsLeftOut = true
	return &out
}

// foldMatrix folds a count matrix.
func foldMatrix(m *MatrixValue, rowsNamed, colsNamed bool) *MatrixValue {
	cells := make([][]int64, len(m.Cells))
	for i, line := range m.Cells {
		cells[i] = make([]int64, len(line))
		for j, n := range line {
			if n != nil {
				cells[i][j] = *n
			}
		}
	}
	f := dashboard.FoldMatrix(m.Rows, m.Cols, cells, rowsNamed, colsNamed)
	return &MatrixValue{
		Rows: f.Rows, Cols: f.Cols, Cells: f.Cells, Unsplit: f.Unsplit, Total: f.Total,
		RowTotals: f.RowTotals, ColTotals: f.ColTotals,
	}
}
