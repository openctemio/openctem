package aiact

import "testing"

func TestStrictestAndLoosest(t *testing.T) {
	for _, c := range []struct {
		ways              []Way
		strictest, lowest Way
	}{
		{nil, WayNever, WayNever},
		{[]Way{WayRun}, WayRun, WayRun},
		{[]Way{WayRun, WayAsk}, WayAsk, WayRun},
		{[]Way{WayNever, WayAsk}, WayNever, WayAsk},
		{[]Way{WayNever, WayRun, WayAsk}, WayNever, WayRun},
		{[]Way{"new", WayAsk}, WayNever, WayAsk},
		{[]Way{"new"}, WayNever, WayNever},
	} {
		if s, l := Strictest(c.ways...), Loosest(c.ways...); s != c.strictest || l != c.lowest {
			t.Errorf("%v: strictest %s, loosest %s", c.ways, s, l)
		}
	}
}
