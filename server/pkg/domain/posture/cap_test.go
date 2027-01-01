package posture

import "testing"

// oneCritical is a surface of n assets with one confirmed takeover.
func oneCritical(n int64) Sums {
	return Sums{Assets: n, Points: [6]float64{0, 10}, Issues: [6]int64{0, 1}, Critical: [6]int64{0, 1}}
}

// An open critical exposure holds the grade at C however large and clean
// the rest of the surface is.
func TestComputeCapsGradeWithOpenCritical(t *testing.T) {
	s := Compute(oneCritical(1000))
	if s.Grade != "C" || s.Value != 79 || s.CapReason != CapOpenCritical || s.CapCount != 1 {
		t.Fatalf("got %d %s, cap %q x%d", s.Value, s.Grade, s.CapReason, s.CapCount)
	}
	// A grade already at C stays, and says what keeps it from B.
	c := Compute(Sums{Assets: 10, Points: [6]float64{35}, Critical: [6]int64{0, 2}})
	if c.Grade != "C" || c.CapReason != CapOpenCritical || c.CapCount != 2 || c.Value != int(c.Raw) {
		t.Fatalf("grade C: got %d %s, cap %q x%d", c.Value, c.Grade, c.CapReason, c.CapCount)
	}
	// Below C the cap holds nothing down.
	f := Compute(Sums{Assets: 10, Points: [6]float64{1e6, 1e6}, Critical: [6]int64{0, 1}})
	if f.CapReason != "" || f.CapCount != 0 {
		t.Fatalf("grade F: cap %q x%d", f.CapReason, f.CapCount)
	}
}

// The plan of a capped grade starts with what lifts the cap, even when its
// points alone would not need fixing.
func TestFixPlanNamesCappingItems(t *testing.T) {
	sums := oneCritical(50)
	if v := Compute(Sums{Assets: 50, Points: sums.Points}).Value; v != 92 {
		t.Fatalf("uncapped score = %d, want 92", v)
	}
	sums.Points[0] = 40
	items := []Item{
		{AssetID: "a", Category: CatVulnerabilities, Points: 40, Issues: 4},
		{AssetID: "b", Category: CatHijackable, Points: 10, Issues: 1, Critical: 1},
	}
	p := FixPlan(sums, items)
	if p.Target != "B" || len(p.Steps) == 0 || p.Steps[0].Item.AssetID != "b" {
		t.Fatalf("plan = %+v", p)
	}
	if !p.Reached || p.Steps[len(p.Steps)-1].GradeAfter != "B" && p.Steps[len(p.Steps)-1].GradeAfter != "A" {
		t.Fatalf("plan does not reach B: %+v", p)
	}
}

// Category gains and risk reductions count what the cap holds back.
func TestCapInGainsAndReductions(t *testing.T) {
	total := oneCritical(1000)
	gains := CategoryGains(total)
	if len(gains) != 1 || gains[0].ScoreAfter != 100 || gains[0].GradeAfter != "A" {
		t.Fatalf("gains = %+v", gains)
	}
	r := Reductions(total, []LevelSums{{Criticality: "medium", Sums: total}})
	// 100 - 79: the points themselves are worth less than one.
	if r[2].Gain != 21 {
		t.Fatalf("medium gain = %v, want 21", r[2].Gain)
	}
}

// A capping item below the plan candidates is still counted and listed.
func TestMergeCritical(t *testing.T) {
	groups := []GroupRow{{RootDomain: "example.com", Criticality: "medium"}}
	items := []Item{{AssetID: "a", Category: CatHijackable, Points: 10, Issues: 1}}
	critical := []CriticalItem{
		{RootDomain: "example.com", Criticality: "medium", Item: Item{AssetID: "a", Category: CatHijackable, Points: 10, Issues: 1, Critical: 1}},
		{RootDomain: "example.com", Criticality: "medium", Item: Item{AssetID: "b", Category: CatCloudStorage, Points: 10, Issues: 1, Critical: 2}},
	}
	groups, items = MergeCritical(groups, items, critical)
	if n := groups[0].Sums.CriticalCount(); n != 3 {
		t.Errorf("group counts %d critical, want 3", n)
	}
	if len(items) != 2 || items[0].Critical != 1 || items[1].AssetID != "b" {
		t.Errorf("items = %+v", items)
	}
}
