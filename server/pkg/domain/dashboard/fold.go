package dashboard

import (
	"slices"
	"strings"
)

// Small groups. A restricted viewer of an organization figure is shown no
// count of 1 to 4 for one group of a dimension that names something (see
// Dimension.NamesGroup): small groups are folded into "Other", and the groups
// shown plus "Other" always add up to the total, so the total cannot give a
// small group back. A fixed scale (severity, SLA state, age) names no one and
// is never folded. Spec: docs/specs/dashboard-names-by-viewer.md.

// SmallGroupFloor is the smallest count a restricted viewer is shown for one
// group of a breakdown.
const SmallGroupFloor = 5

// OtherGroup is the group small ones are folded into.
const OtherGroup = "other"

// FoldCounts decides which groups move into "Other". rest is a count already
// outside the groups (the rows cut by a limit). Every group of 1 to 4 moves,
// as does a group already called "other"; while "Other" then holds 1 to 4,
// the next smallest group moves too. A zero stays a zero. split is false when
// the whole is 1 to 4: no group is shown at all.
func FoldCounts(keys []string, counts []int64, rest int64) (folded []bool, other int64, split bool) {
	folded = make([]bool, len(counts))
	total := rest
	for _, n := range counts {
		total += n
	}
	if small(total) {
		return folded, 0, false
	}
	other = rest
	for i, n := range counts {
		if small(n) || keys[i] == OtherGroup {
			folded[i] = true
			other += n
		}
	}
	for small(other) {
		next := -1
		for i, n := range counts {
			if folded[i] || n == 0 {
				continue
			}
			if next < 0 || n < counts[next] || (n == counts[next] && keys[i] < keys[next]) {
				next = i
			}
		}
		if next < 0 {
			break
		}
		folded[next] = true
		other += counts[next]
	}
	return folded, other, true
}

func small(n int64) bool { return n > 0 && n < SmallGroupFloor }

// FoldSmallGroups folds a count by group. It returns a new map, empty when
// the whole is 1 to 4.
func FoldSmallGroups(groups map[string]int) map[string]int {
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, strings.Compare)
	counts := make([]int64, len(keys))
	for i, k := range keys {
		counts[i] = int64(groups[k])
	}
	folded, other, split := FoldCounts(keys, counts, 0)
	out := make(map[string]int, len(groups))
	if !split {
		return out
	}
	for i, k := range keys {
		if !folded[i] {
			out[k] = groups[k]
		}
	}
	if other > 0 {
		out[OtherGroup] = int(other)
	}
	return out
}

// FoldedMatrix is a count matrix after folding.
type FoldedMatrix struct {
	Rows, Cols []string
	// Cells[row][col]; nil is a cell of a line sent without its split.
	Cells [][]*int64
	// Unsplit: the matrix is 1 to 4 in total, so only Total is shown.
	Unsplit bool
	Total   int64
	// RowTotals and ColTotals give the total of a line sent without its
	// split, and nil for the others. At most one of the two is set.
	RowTotals, ColTotals []*int64
}

// FoldMatrix folds a count matrix along the axes that name a group. Small
// groups of such an axis go together into "Other". Then a line (a row, or a
// column when only the columns name groups) that still has a cell of 1 to 4
// keeps its total and loses its split. With neither axis named nothing is
// folded.
func FoldMatrix(rows, cols []string, cells [][]int64, rowsNamed, colsNamed bool) FoldedMatrix {
	if !rowsNamed && !colsNamed {
		return FoldedMatrix{Rows: rows, Cols: cols, Cells: pointers(cells)}
	}
	var total int64
	for _, line := range cells {
		total += sum(line)
	}
	if small(total) {
		return FoldedMatrix{Rows: []string{}, Cols: []string{}, Cells: [][]*int64{}, Unsplit: true, Total: total}
	}
	if !rowsNamed {
		t := FoldMatrix(cols, rows, transpose(cells, len(cols)), true, false)
		out := FoldedMatrix{Rows: rows, Cols: t.Rows, Cells: make([][]*int64, len(rows)), ColTotals: t.RowTotals}
		for i := range rows {
			out.Cells[i] = make([]*int64, len(t.Rows))
			for j := range t.Rows {
				out.Cells[i][j] = t.Cells[j][i]
			}
		}
		return out
	}

	rows, cells = mergeSmall(rows, cells)
	if colsNamed {
		var byCol [][]int64
		cols, byCol = mergeSmall(cols, transpose(cells, len(cols)))
		cells = transpose(byCol, len(rows))
	}
	out := FoldedMatrix{Rows: rows, Cols: cols, Cells: pointers(cells)}
	for i, line := range cells {
		if !slices.ContainsFunc(line, small) {
			continue
		}
		if out.RowTotals == nil {
			out.RowTotals = make([]*int64, len(cells))
		}
		n := sum(line)
		out.RowTotals[i] = &n
		clear(out.Cells[i])
	}
	return out
}

// mergeSmall merges the small lines of an axis into one "other" line, last.
func mergeSmall(names []string, lines [][]int64) ([]string, [][]int64) {
	sums := make([]int64, len(lines))
	width := 0
	for i, line := range lines {
		sums[i], width = sum(line), len(line)
	}
	folded, _, _ := FoldCounts(names, sums, 0)
	outNames := make([]string, 0, len(names)+1)
	out := make([][]int64, 0, len(lines)+1)
	other := make([]int64, width)
	for i, line := range lines {
		if !folded[i] {
			outNames, out = append(outNames, names[i]), append(out, line)
			continue
		}
		for j, n := range line {
			other[j] += n
		}
	}
	if sum(other) > 0 {
		outNames, out = append(outNames, OtherGroup), append(out, other)
	}
	return outNames, out
}

func sum(line []int64) int64 {
	var total int64
	for _, n := range line {
		total += n
	}
	return total
}

// transpose turns lines of the given width into width lines.
func transpose(lines [][]int64, width int) [][]int64 {
	out := make([][]int64, width)
	for j := range out {
		out[j] = make([]int64, len(lines))
		for i := range lines {
			out[j][i] = lines[i][j]
		}
	}
	return out
}

func pointers(cells [][]int64) [][]*int64 {
	out := make([][]*int64, len(cells))
	for i, line := range cells {
		out[i] = make([]*int64, len(line))
		for j := range line {
			n := line[j]
			out[i][j] = &n
		}
	}
	return out
}
