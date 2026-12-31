package widgets

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func metricOf(t *testing.T, id string) dashboard.Metric {
	t.Helper()
	m, ok := dashboard.LookupMetric(id)
	if !ok {
		t.Fatalf("no metric %s", id)
	}
	return m
}

func asJSON(v any) string {
	out, _ := json.Marshal(v)
	return string(out)
}

func num(n float64) *float64 { return &n }

func count(n int64) *int64 { return &n }

// The rules of each widget shape, for a restricted viewer and for a viewer
// who sees everything.
func TestFoldWidget(t *testing.T) {
	groups := func(total float64, rows ...CategoryRow) WidgetValue {
		return WidgetValue{Category: &CategoryValue{Rows: rows, Total: total}}
	}
	by := func(v WidgetValue, gb ...dashboard.Dimension) WidgetValue {
		v.GroupBy = gb
		return v
	}
	row := func(key string, v float64) CategoryRow { return CategoryRow{Key: key, Value: v, Drill: "/x?" + key} }
	rate := func(key string, v float64, n int64) CategoryRow {
		return CategoryRow{Key: key, Value: v, N: count(n)}
	}
	for _, tc := range []struct {
		name       string
		metric     string
		restricted bool
		in         WidgetValue
		want       WidgetValue
	}{
		{
			name: "count group-by: small groups go to other, which opens no list", metric: "findings.open", restricted: true,
			in:   by(groups(33, row("a", 20), row("b", 10), row("c", 2), row("d", 1)), dashboard.DimSource),
			want: by(groups(33, row("a", 20), CategoryRow{Key: "other", Value: 13}), dashboard.DimSource),
		},
		{
			name: "count group-by: rows cut by the limit are in other", metric: "findings.open", restricted: true,
			in:   by(groups(40, row("a", 20), row("b", 10)), dashboard.DimSource),
			want: by(groups(40, row("a", 20), row("b", 10), CategoryRow{Key: "other", Value: 10}), dashboard.DimSource),
		},
		{
			name: "count group-by: a few cut rows take the smallest shown group", metric: "findings.open", restricted: true,
			in:   by(groups(32, row("a", 20), row("b", 10)), dashboard.DimSource),
			want: by(groups(32, row("a", 20), CategoryRow{Key: "other", Value: 12}), dashboard.DimSource),
		},
		{
			name: "count group-by: rows cut by the limit are in other for everyone", metric: "findings.open",
			in:   by(groups(32, row("a", 20), row("b", 10)), dashboard.DimSource),
			want: by(groups(32, row("a", 20), row("b", 10), CategoryRow{Key: "other", Value: 2}), dashboard.DimSource),
		},
		{
			name: "count group-by: a viewer who sees everything gets every group", metric: "findings.open",
			in: by(groups(3, row("a", 2), row("b", 1)), dashboard.DimSource), want: by(groups(3, row("a", 2), row("b", 1)), dashboard.DimSource),
		},
		{
			name: "count group-by: under five in total, only the total", metric: "findings.open", restricted: true,
			in:   by(groups(3, row("a", 2), row("b", 1)), dashboard.DimSource),
			want: by(WidgetValue{Category: &CategoryValue{Rows: []CategoryRow{}, Total: 3, Unsplit: true}}, dashboard.DimSource),
		},
		{
			name: "count group-by: a small figure of the previous window is dropped", metric: "findings.open", restricted: true,
			in:   by(groups(20, CategoryRow{Key: "a", Value: 20, Previous: num(3)}, CategoryRow{Key: "b", Value: 0, Previous: num(8)}), dashboard.DimSource),
			want: by(groups(20, CategoryRow{Key: "a", Value: 20}, CategoryRow{Key: "b", Value: 0, Previous: num(8)}), dashboard.DimSource),
		},
		{
			name: "rate rows built on under five items are left out", metric: "compliance.benchmarks", restricted: true,
			in:   groups(80, rate("a", 90, 40), rate("b", 50, 4)),
			want: WidgetValue{Category: &CategoryValue{Rows: []CategoryRow{rate("a", 90, 40)}, Total: 80, RowsLeftOut: true}},
		},
		{
			name: "rate rows: a viewer who sees everything gets them all", metric: "compliance.benchmarks",
			in: groups(80, rate("a", 90, 40), rate("b", 50, 4)), want: groups(80, rate("a", 90, 40), rate("b", 50, 4)),
		},
		{
			name: "fixed bands are not folded", metric: "certificates.expiry", restricted: true,
			in: groups(12, row(BandExpired, 2), row(BandWithin7d, 10)), want: groups(12, row(BandExpired, 2), row(BandWithin7d, 10)),
		},
		{
			name: "overlapping kinds are not folded", metric: "findings.closure_quality", restricted: true,
			in: groups(3, row(ClosureByPerson, 2), row(ClosureReopened, 1)), want: groups(3, row(ClosureByPerson, 2), row(ClosureReopened, 1)),
		},
		{
			name: "fixed buckets are not folded", metric: dashboard.MetricTicketsFindingsPerTicket, restricted: true,
			in: groups(30, row(TicketFindings1, 28), row(TicketFindings2to4, 2)), want: groups(30, row(TicketFindings1, 28), row(TicketFindings2to4, 2)),
		},
		{
			name: "a split by team folds", metric: dashboard.MetricTicketsPerTeamWeek, restricted: true,
			in: groups(8, CategoryRow{Key: "t1", Label: "One", Value: 5, N: count(20)},
				CategoryRow{Key: "t2", Label: "Two", Value: 2.5, N: count(10)},
				CategoryRow{Key: "t3", Label: "Three", Value: 0.5, N: count(2)}),
			want: groups(8, CategoryRow{Key: "t1", Label: "One", Value: 5, N: count(20)},
				CategoryRow{Key: "other", Value: 3, N: count(12)}),
		},
		{
			name: "count group-by: severity is a fixed scale and never folds", metric: "findings.open", restricted: true,
			in:   by(groups(12, row("critical", 2), row("high", 10)), dashboard.DimSeverity),
			want: by(groups(12, row("critical", 2), row("high", 10)), dashboard.DimSeverity),
		},
		{
			name: "count group-by: rows cut from a fixed scale are in other", metric: "findings.open", restricted: true,
			in:   by(groups(3, row("breached", 2)), dashboard.DimSLAState),
			want: by(groups(3, row("breached", 2), CategoryRow{Key: "other", Value: 1}), dashboard.DimSLAState),
		},
		{
			name: "asset types name no one", metric: "surface.new_assets", restricted: true,
			in: groups(3, row("host", 2), row("domain", 1)), want: groups(3, row("host", 2), row("domain", 1)),
		},
		{
			name: "matrix: a source with a small cell keeps its total", metric: "findings.open", restricted: true,
			in: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"critical", "high"}, Cols: []string{"a", "b"},
				Cells: [][]*int64{{count(2), count(8)}, {count(9), count(9)}}}}, dashboard.DimSeverity, dashboard.DimSource),
			want: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"critical", "high"}, Cols: []string{"a", "b"},
				Cells: [][]*int64{{nil, count(8)}, {nil, count(9)}}, ColTotals: []*int64{count(11), nil}}}, dashboard.DimSeverity, dashboard.DimSource),
		},
		{
			name: "matrix: fixed scales never fold", metric: "findings.age_bands", restricted: true,
			in: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"critical"}, Cols: []string{"0_7d"},
				Cells: [][]*int64{{count(2)}}}}, dashboard.DimSeverity, dashboard.DimAgeBand),
			want: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"critical"}, Cols: []string{"0_7d"},
				Cells: [][]*int64{{count(2)}}}}, dashboard.DimSeverity, dashboard.DimAgeBand),
		},
		{
			name: "matrix: under five in total, only the total", metric: "findings.open", restricted: true,
			in: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"r"}, Cols: []string{"a"}, Cells: [][]*int64{{count(3)}}}},
				dashboard.DimSource, dashboard.DimSeverity),
			want: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{}, Cols: []string{}, Cells: [][]*int64{}, Unsplit: true, Total: 3}},
				dashboard.DimSource, dashboard.DimSeverity),
		},
		{
			name: "matrix: a viewer who sees everything gets every cell", metric: "findings.open",
			in:   by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"r"}, Cols: []string{"a"}, Cells: [][]*int64{{count(3)}}}}, dashboard.DimSource, dashboard.DimSeverity),
			want: by(WidgetValue{Matrix: &MatrixValue{Rows: []string{"r"}, Cols: []string{"a"}, Cells: [][]*int64{{count(3)}}}}, dashboard.DimSource, dashboard.DimSeverity),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := asJSON(tc.in)
			got := tc.in
			foldWidget(&got, metricOf(t, tc.metric), tc.restricted)
			if asJSON(got) != asJSON(tc.want) {
				t.Errorf("got  %s\nwant %s", asJSON(got), asJSON(tc.want))
			}
			if asJSON(tc.in) != stored {
				t.Error("the stored value was changed")
			}
		})
	}
}

// The teams past the row limit are kept as one "other" row, so the rows
// shown add up to the total for everyone.
func TestTicketsPerTeamWeek_TeamsPastTheLimitAreOther(t *testing.T) {
	rows := make([]dashboard.TicketTeamRow, 0, maxTeamRows+2)
	for i := range maxTeamRows + 2 {
		id := shared.NewID()
		rows = append(rows, dashboard.TicketTeamRow{GroupID: &id, Name: id.String(), Tickets: int64(100 - i)})
	}
	s := NewService(nil, nil, &ctemFacts{ticketTeams: rows}, nil)
	fixedNow(s)
	v := s.widget(context.Background(), 0, surfaceWidget(dashboard.MetricTicketsPerTeamWeek, "7d", ""), true, orgScope(shared.NewID()))
	if v.Category == nil || len(v.Category.Rows) != maxTeamRows+1 {
		t.Fatalf("%+v", v.Category)
	}
	last := v.Category.Rows[maxTeamRows]
	if last.Key != dashboard.OtherGroup || last.N == nil || *last.N != 179 || last.Value != 179 {
		t.Errorf("other row %+v", last)
	}
}
