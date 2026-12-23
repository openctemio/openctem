package assetlist

import (
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The inventory leaves out-of-scope assets out unless the filter asks for
// them by name.
func TestWithAssetDefaults(t *testing.T) {
	const exclude = "NOT out_of_scope_hides(a.out_of_scope_kind)"
	actor := filterspec.SystemActor(shared.NewID(), "test")
	for _, c := range []struct {
		query   string
		hides   bool
		alsoAny bool // some out-of-scope assets are asked for by name
	}{
		{"", true, false},
		{"q=shop", true, false},
		{"type=host&criticality=high", true, false},
		{"id_not=00000000-0000-0000-0000-000000000009", true, false},
		{"status=active", true, false},
		{"status_not=archived", true, false},
		{"scope_status=in_scope", true, false},
		{"monitoring_state=pending_decision,unvalidated&attribution=all", true, false},
		{"attribution=approved", true, false},
		{"status=active,archived", true, true},
		{"attribution=rejected", true, true},
		{"monitoring_state=inactive", true, true},
		{"id=00000000-0000-0000-0000-000000000009", false, false},
		{"out_of_scope=include", false, false},
		{"out_of_scope=only", false, false},
		{"scope_status=excluded", false, false},
		{"monitoring_state=irrelevant", false, false},
		{"monitoring_state=out_of_scope", false, false},
	} {
		q, err := url.ParseQuery(c.query)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := filterspec.ParseValues(q, Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatalf("%s: %v", c.query, err)
		}
		w, err := filterspec.Compile(WithAssetDefaults(spec), Fields, actor)
		if err != nil {
			t.Fatalf("%s: %v", c.query, err)
		}
		if got := strings.Contains(w.SQL, exclude); got != c.hides {
			t.Errorf("%q hides out-of-scope assets = %v, want %v", c.query, got, c.hides)
		}
		if got := strings.Contains(strings.ReplaceAll(w.SQL, ")", ""), strings.ReplaceAll(exclude, ")", "")+" OR "); got != c.alsoAny {
			t.Errorf("%q keeps those asked for = %v, want %v\n%s", c.query, got, c.alsoAny, w.SQL)
		}
		if got := ListsOutOfScope(spec); got != (!c.hides || c.alsoAny) {
			t.Errorf("ListsOutOfScope(%q) = %v", c.query, got)
		}
	}
}
