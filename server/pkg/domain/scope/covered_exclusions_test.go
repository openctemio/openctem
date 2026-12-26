package scope

import (
	"fmt"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// docs/specs/out-of-scope-list.md R11.
func TestCoveredExclusions(t *testing.T) {
	tenant, now := shared.NewID(), time.Now().UTC()
	week, month := now.AddDate(0, 0, 7), now.AddDate(0, 1, 0)
	past := now.AddDate(0, 0, -1)
	type rule struct {
		typ     ExclusionType
		pattern string
		kind    ExclusionKind
		ends    *time.Time
		status  Status
	}
	const name, addr, cidr, rng = ExclusionTypeDomain, ExclusionTypeIPAddress, ExclusionTypeCIDR, ExclusionTypeIPRange
	const ours, skip = ExclusionKindNotOurs, ExclusionKindDoNotScan
	for _, c := range []struct {
		name  string
		rules []rule
		want  map[int]int // index of the covered rule: index of what covers it
	}{
		{"a name below a wildcard", []rule{{name, "*.example.com", ours, nil, ""}, {name, "a.b.Example.com.", ours, nil, ""}, {name, "example.com", ours, nil, ""}}, map[int]int{1: 0, 2: 0}},
		{"not a look-alike, not the parent of an exact name", []rule{{name, "*.example.com", ours, nil, ""}, {name, "notexample.com", ours, nil, ""}, {name, "shop.example.org", ours, nil, ""}, {name, "*.shop.example.org", ours, nil, ""}}, map[int]int{2: 3}},
		{"another reason", []rule{{name, "*.example.com", skip, nil, ""}, {name, "a.example.com", ours, nil, ""}}, nil},
		{"the wider one ends earlier", []rule{{name, "*.example.com", ours, &week, ""}, {name, "a.example.com", ours, nil, ""}, {name, "b.example.com", ours, &month, ""}, {name, "c.example.com", ours, &week, ""}}, map[int]int{3: 0}},
		{"the wider one is not in effect", []rule{{name, "*.example.com", ours, nil, StatusInactive}, {name, "a.example.com", ours, nil, ""}, {name, "*.example.net", ours, &past, ""}, {name, "a.example.net", ours, nil, ""}}, nil},
		{"addresses", []rule{{cidr, "192.0.2.0/24", skip, nil, ""}, {addr, "192.0.2.9", skip, nil, ""}, {rng, "192.0.2.10-192.0.2.20", skip, nil, ""}, {addr, "198.51.100.1", skip, nil, ""}, {cidr, "2001:db8::/64", skip, nil, ""}, {addr, "2001:db8::5", skip, nil, ""}}, map[int]int{1: 0, 2: 0, 5: 4}},
		{"two that say the same: the older stays", []rule{{name, "*.example.com", skip, nil, ""}, {name, "**.example.com", skip, nil, ""}, {cidr, "192.0.2.0/24", skip, nil, ""}, {rng, "192.0.2.0-192.0.2.255", skip, nil, ""}}, map[int]int{1: 0, 3: 2}},
		{"two that say the same: the longer stays", []rule{{name, "*.example.com", skip, &week, ""}, {name, "**.example.com", skip, nil, ""}}, map[int]int{0: 1}},
		{"only names and addresses", []rule{{name, "*.example.com", skip, nil, ""}, {ExclusionTypeURL, "https://a.example.com/x", skip, nil, ""}, {ExclusionTypeRepository, "github.com/example/*", skip, nil, ""}, {ExclusionTypeRepository, "github.com/example/api", skip, nil, ""}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := make([]*Exclusion, len(c.rules))
			for i, r := range c.rules {
				if r.status == "" {
					r.status = StatusActive
				}
				in[i] = ReconstituteExclusion(shared.NewID(), tenant, r.typ, r.pattern, "r", r.status, r.ends, "a", &now, "c", now.Add(time.Duration(i)*time.Second), now)
				in[i].SetKind(r.kind)
			}
			got := CoveredExclusions(in)
			if len(got) != len(c.want) {
				t.Errorf("%d covered, want %d", len(got), len(c.want))
			}
			for b, a := range c.want {
				if by := got[in[b].ID()]; by == nil || by.ID() != in[a].ID() {
					t.Errorf("%s is covered by %v, want %s", c.rules[b].pattern, by, c.rules[a].pattern)
				}
			}
		})
	}
}

// 5,000 rules, 1,000 of them ranges, are compared on every read of the list.
func BenchmarkCoveredExclusions(b *testing.B) {
	tenant, now := shared.NewID(), time.Now().UTC()
	in := make([]*Exclusion, 0, 5000)
	for i := range 5000 {
		typ, p := ExclusionTypeDomain, fmt.Sprintf("h%d.z%d.example.com", i, i%50)
		switch {
		case i%5 == 0:
			typ, p = ExclusionTypeCIDR, fmt.Sprintf("10.%d.%d.0/28", i/250, i%250)
		case i%5 == 1:
			typ, p = ExclusionTypeIPAddress, fmt.Sprintf("10.%d.%d.7", i/250, i%250)
		}
		in = append(in, ReconstituteExclusion(shared.NewID(), tenant, typ, p, "r", StatusActive, nil, "a", &now, "c", now, now))
	}
	for b.Loop() {
		CoveredExclusions(in)
	}
}
