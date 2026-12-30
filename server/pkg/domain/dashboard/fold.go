package dashboard

import (
	"slices"
	"strings"
)

// Small groups. A restricted viewer of an organization figure is shown no
// count of 1 to 4 for one group: small groups are folded into "Other", and
// the groups shown plus "Other" always add up to the total, so the total
// cannot give a small group back. Spec: docs/specs/dashboard-names-by-viewer.md.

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
	// Cells[row][col]; nil is a count moved into "Other".
	Cells [][]*int64
	// Unsplit: the matrix is 1 to 4 in total, so only Total is shown.
	Unsplit bool
	Total   int64
}

// FoldMatrix folds a count matrix until no shown cell is 1 to 4. A row under
// the floor joins the "Other" row (which takes further rows until it reaches
// the floor); then the small cells of each row move into the "Other" column.
// The shown cells add up to the matrix's total.
func FoldMatrix(rows, cols []string, cells [][]int64) FoldedMatrix {
	sums := make([]int64, len(rows))
	var total int64
	for i := range cells {
		for _, n := range cells[i] {
			sums[i] += n
		}
		total += sums[i]
	}
	if small(total) {
		return FoldedMatrix{Rows: []string{}, Cols: []string{}, Cells: [][]*int64{}, Unsplit: true, Total: total}
	}

	moved, _, _ := FoldCounts(rows, sums, 0)
	names := make([]string, 0, len(rows)+1)
	lines := make([][]int64, 0, len(rows)+1)
	other := make([]int64, len(cols))
	var otherSum int64
	for i := range rows {
		if !moved[i] {
			names, lines = append(names, rows[i]), append(lines, cells[i])
			continue
		}
		otherSum += sums[i]
		for j, n := range cells[i] {
			other[j] += n
		}
	}
	if otherSum > 0 {
		names, lines = append(names, OtherGroup), append(lines, other)
	}

	// Fold inside each row. A nil cell has moved into the row's "Other".
	folded := make([][]*int64, len(lines))
	rest := make([]int64, len(lines))
	var anyRest bool
	for i, line := range lines {
		gone, sum, _ := FoldCounts(cols, line, 0)
		folded[i] = make([]*int64, len(cols))
		for j := range line {
			if !gone[j] {
				n := line[j]
				folded[i][j] = &n
			}
		}
		rest[i] = sum
		anyRest = anyRest || sum > 0
	}

	// A column with nothing left to show is dropped.
	var keep []int
	for j, c := range cols {
		if c == OtherGroup {
			continue
		}
		if slices.ContainsFunc(folded, func(line []*int64) bool { return line[j] != nil }) {
			keep = append(keep, j)
		}
	}
	out := FoldedMatrix{Rows: names, Cols: make([]string, 0, len(keep)+1), Cells: make([][]*int64, len(lines))}
	for _, j := range keep {
		out.Cols = append(out.Cols, cols[j])
	}
	if anyRest {
		out.Cols = append(out.Cols, OtherGroup)
	}
	for i := range lines {
		for _, j := range keep {
			out.Cells[i] = append(out.Cells[i], folded[i][j])
		}
		if anyRest {
			n := rest[i]
			out.Cells[i] = append(out.Cells[i], &n)
		}
	}
	return out
}
