package dashboard

import (
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestFoldSmallGroups(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   map[string]int
		want map[string]int
	}{
		{"one small group takes the next smallest with it", map[string]int{"a": 40, "b": 3}, map[string]int{"other": 43}},
		{"small groups still under the floor together", map[string]int{"a": 40, "b": 3, "c": 1}, map[string]int{"other": 44}},
		{"small groups reaching the floor together", map[string]int{"a": 40, "b": 3, "c": 2}, map[string]int{"a": 40, "other": 5}},
		{"under the floor in total: no split", map[string]int{"a": 4}, map[string]int{}},
		{"several groups under the floor in total", map[string]int{"a": 2, "b": 2}, map[string]int{}},
		{"nothing small", map[string]int{"a": 5, "b": 5}, map[string]int{"a": 5, "b": 5}},
		{"empty", map[string]int{}, map[string]int{}},
		{"a zero stays a zero", map[string]int{"a": 9, "b": 0}, map[string]int{"a": 9, "b": 0}},
		{"an existing other group takes the small ones", map[string]int{"other": 40, "b": 3, "c": 30}, map[string]int{"other": 43, "c": 30}},
		{"an existing small other group", map[string]int{"other": 2, "b": 30, "c": 8}, map[string]int{"other": 10, "b": 30}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := map[string]int{}
			for k, v := range tc.in {
				in[k] = v
			}
			if got := FoldSmallGroups(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, in) {
				t.Error("the input was changed")
			}
		})
	}
}

// No shown group of a fold holds 1 to 4, and what the total says beyond the
// shown groups is 0 or at least the floor.
func TestFoldCounts_NeverIsolatesASmallGroup(t *testing.T) {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // test data
	for i := 0; i < 5000; i++ {
		var keys []string
		var counts []int64
		total := int64(r.Intn(3) * r.Intn(8)) // rows cut by a limit
		rest := total
		for k := 0; k < r.Intn(7); k++ {
			keys = append(keys, strconv.Itoa(k))
			counts = append(counts, int64(r.Intn(12)))
			total += counts[k]
		}
		folded, other, split := FoldCounts(keys, counts, rest)
		if !split {
			if total == 0 || total >= SmallGroupFloor {
				t.Fatalf("%v rest %d: not split", counts, rest)
			}
			continue
		}
		var shown int64
		for k, n := range counts {
			if folded[k] {
				continue
			}
			if n > 0 && n < SmallGroupFloor {
				t.Fatalf("%v rest %d: %d is shown", counts, rest, n)
			}
			shown += n
		}
		if other != total-shown || (other > 0 && other < SmallGroupFloor) {
			t.Fatalf("%v rest %d: other %d, total %d, shown %d", counts, rest, other, total, shown)
		}
	}
}

// matrixText writes a folded matrix as one line per row: "name: n n -". A line
// without its split ends with "=total"; totals of columns are a last line.
func matrixText(m FoldedMatrix) string {
	if m.Unsplit {
		return "total " + strconv.FormatInt(m.Total, 10)
	}
	text := func(c *int64) string {
		if c == nil {
			return "-"
		}
		return strconv.FormatInt(*c, 10)
	}
	lines := []string{strings.Join(m.Cols, " ")}
	for i, row := range m.Rows {
		cells := make([]string, len(m.Cells[i]))
		for j, c := range m.Cells[i] {
			cells[j] = text(c)
		}
		line := row + ": " + strings.Join(cells, " ")
		if m.RowTotals != nil && m.RowTotals[i] != nil {
			line += " =" + text(m.RowTotals[i])
		}
		lines = append(lines, line)
	}
	if m.ColTotals != nil {
		totals := make([]string, len(m.ColTotals))
		for j, c := range m.ColTotals {
			totals[j] = text(c)
		}
		lines = append(lines, "totals: "+strings.Join(totals, " "))
	}
	return strings.Join(lines, "; ")
}

func TestFoldMatrix(t *testing.T) {
	severities := []string{"critical", "high"}
	for _, tc := range []struct {
		name                 string
		rowsNamed, colsNamed bool
		rows, cols           []string
		cells                [][]int64
		want                 string
	}{
		{"nothing small", true, false, []string{"r"}, severities, [][]int64{{9, 0}}, "critical high; r: 9 0"},
		{
			"fixed scales on both sides are never folded", false, false,
			[]string{"critical"}, []string{"0_7d", "8_30d"}, [][]int64{{2, 1}},
			"0_7d 8_30d; critical: 2 1",
		},
		{
			"severity by team: small teams go together into other, the severities stay", true, false,
			[]string{"a", "b", "c"}, severities, [][]int64{{30, 30}, {0, 3}, {2, 0}},
			"critical high; a: 30 30; other: - - =5",
		},
		{
			"a team with a small cell keeps its total and loses its split", true, false,
			[]string{"a", "b"}, severities, [][]int64{{20, 2}, {9, 0}},
			"critical high; a: - - =22; b: 9 0",
		},
		{
			"teams folded together keep their split when no cell of it is small", true, false,
			[]string{"a", "b", "c", "d"}, severities, [][]int64{{30, 30}, {3, 1}, {3, 1}, {0, 4}},
			"critical high; a: 30 30; other: 6 6",
		},
		{
			"named columns: the same along the columns", false, true,
			severities, []string{"a", "b", "c"}, [][]int64{{20, 9, 2}, {2, 8, 1}},
			"a other; critical: - 11; high: - 9; totals: 22 -",
		},
		{
			"both named: groups fold on both sides, then a row with a small cell is unsplit", true, true,
			[]string{"r", "s"}, []string{"a", "b", "c"}, [][]int64{{20, 7, 1}, {9, 9, 1}},
			"a other; r: 20 8; s: 9 10",
		},
		{"under the floor in total", true, false, []string{"r", "s"}, severities, [][]int64{{1, 0}, {0, 3}}, "total 4"},
		{"all zero", true, false, []string{"r"}, []string{"a"}, [][]int64{{0}}, "a; r: 0"},
		{
			"an existing other row is merged into the fold", true, false,
			[]string{"other", "r"}, severities, [][]int64{{1, 1}, {9, 6}},
			"critical high; other: 10 7",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := matrixText(FoldMatrix(tc.rows, tc.cols, tc.cells, tc.rowsNamed, tc.colsNamed))
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// Along a folded axis no shown cell and no total is 1 to 4, nothing is lost,
// and a matrix under the floor shows no split.
func TestFoldMatrix_NeverShowsASmallGroup(t *testing.T) {
	r := rand.New(rand.NewSource(2)) //nolint:gosec // test data
	for i := 0; i < 20000; i++ {
		names := func(n int) []string {
			out := make([]string, n)
			for k := range out {
				out[k] = strconv.Itoa(k)
			}
			return out
		}
		rows, cols := names(1+r.Intn(5)), names(1+r.Intn(5))
		cells := make([][]int64, len(rows))
		var total int64
		for a := range cells {
			cells[a] = make([]int64, len(cols))
			for b := range cells[a] {
				if r.Intn(2) == 0 {
					cells[a][b] = int64(r.Intn(9))
					total += cells[a][b]
				}
			}
		}
		rowsNamed := r.Intn(2) == 0
		colsNamed := !rowsNamed || r.Intn(2) == 0
		m := FoldMatrix(rows, cols, cells, rowsNamed, colsNamed)
		if m.Unsplit {
			if total == 0 || total >= SmallGroupFloor || m.Total != total || len(m.Rows)+len(m.Cols)+len(m.Cells) != 0 {
				t.Fatalf("%v: %+v", cells, m)
			}
			continue
		}
		// The named lines: rows, or columns when only they name groups.
		lines, totals := m.Cells, m.RowTotals
		if !rowsNamed {
			totals = m.ColTotals
			lines = make([][]*int64, len(m.Cols))
			for b := range lines {
				for a := range m.Rows {
					lines[b] = append(lines[b], m.Cells[a][b])
				}
			}
		}
		var sum int64
		for k, line := range lines {
			var lineSum int64
			for _, c := range line {
				if c == nil {
					if totals == nil || totals[k] == nil {
						t.Fatalf("%v: a cell is missing without a total: %s", cells, matrixText(m))
					}
					continue
				}
				if *c > 0 && *c < SmallGroupFloor {
					t.Fatalf("%v: a shown cell is %d: %s", cells, *c, matrixText(m))
				}
				lineSum += *c
			}
			if totals != nil && totals[k] != nil {
				lineSum = *totals[k]
			}
			if lineSum > 0 && lineSum < SmallGroupFloor {
				t.Fatalf("%v: a group of %d: %s", cells, lineSum, matrixText(m))
			}
			sum += lineSum
		}
		if sum != total {
			t.Fatalf("%v: shown %d of %d: %s", cells, sum, total, matrixText(m))
		}
	}
}
