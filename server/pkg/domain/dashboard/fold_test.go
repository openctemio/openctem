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

// matrixText writes a folded matrix as one line per row: "name: n n -".
func matrixText(m FoldedMatrix) string {
	if m.Unsplit {
		return "total " + strconv.FormatInt(m.Total, 10)
	}
	lines := []string{strings.Join(m.Cols, " ")}
	for i, row := range m.Rows {
		cells := make([]string, len(m.Cells[i]))
		for j, c := range m.Cells[i] {
			cells[j] = "-"
			if c != nil {
				cells[j] = strconv.FormatInt(*c, 10)
			}
		}
		lines = append(lines, row+": "+strings.Join(cells, " "))
	}
	return strings.Join(lines, "; ")
}

func TestFoldMatrix(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rows, cols []string
		cells      [][]int64
		want       string
	}{
		{"nothing small", []string{"r"}, []string{"a", "b"}, [][]int64{{9, 0}}, "a b; r: 9 0"},
		{
			"small cells go to the row's other column, and a zero stays a zero",
			[]string{"r", "s"}, []string{"a", "b", "c", "d"},
			[][]int64{{20, 3, 2, 0}, {9, 8, 7, 6}},
			"a b c d other; r: 20 - - 0 5; s: 9 8 7 6 0",
		},
		{
			"one small cell takes the next smallest of its row",
			[]string{"r"}, []string{"a", "b", "c"}, [][]int64{{20, 7, 1}}, "a other; r: 20 8",
		},
		{
			"a small row folds, with the next smallest until five",
			[]string{"r", "s", "t"}, []string{"a", "b"},
			[][]int64{{30, 30}, {6, 0}, {1, 1}},
			"a b other; r: 30 30 0; other: - - 8",
		},
		{"under the floor in total", []string{"r", "s"}, []string{"a", "b"}, [][]int64{{1, 0}, {0, 3}}, "total 4"},
		{"all zero", []string{"r"}, []string{"a"}, [][]int64{{0}}, "a; r: 0"},
		{
			"an existing other row and column are merged into the fold",
			[]string{"other", "r"}, []string{"a", "other"},
			[][]int64{{1, 1}, {9, 1}},
			"other; other: 12",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := matrixText(FoldMatrix(tc.rows, tc.cols, tc.cells))
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// No shown cell is 1 to 4, the shown cells still add up to the total, and a
// matrix under the floor shows no split.
func TestFoldMatrix_NeverShowsASmallCell(t *testing.T) {
	r := rand.New(rand.NewSource(2)) //nolint:gosec // test data
	for i := 0; i < 5000; i++ {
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
		m := FoldMatrix(rows, cols, cells)
		if m.Unsplit {
			if total == 0 || total >= SmallGroupFloor || m.Total != total || len(m.Rows)+len(m.Cols)+len(m.Cells) != 0 {
				t.Fatalf("%v: %+v", cells, m)
			}
			continue
		}
		var shown int64
		for _, line := range m.Cells {
			if len(line) != len(m.Cols) {
				t.Fatalf("%v: %s", cells, matrixText(m))
			}
			for _, c := range line {
				if c == nil {
					continue
				}
				if *c > 0 && *c < SmallGroupFloor {
					t.Fatalf("%v: a shown cell is %d: %s", cells, *c, matrixText(m))
				}
				shown += *c
			}
		}
		if shown != total || (total > 0 && total < SmallGroupFloor) {
			t.Fatalf("%v: shown %d of %d: %s", cells, shown, total, matrixText(m))
		}
	}
}
