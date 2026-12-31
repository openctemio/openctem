package postgres

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Every quick view, plus the informational_hidden count of each view that
// leaves informational findings out, is one column of one statement: together
// they must stay within maxFindingFacets, or counting all views fails.
func TestQuickViewsFitOneFacetCount(t *testing.T) {
	views := append(vulnerability.FindingQuickViews(false), vulnerability.FindingQuickViewsOnRequest(false)...)
	var keys []string
	// One statement per related_to value (CountQuickViewsIn).
	columns := map[string]int{}
	for _, v := range views {
		q, err := url.ParseQuery(v.Params)
		if err != nil {
			t.Fatalf("view %s: %v", v.Key, err)
		}
		keys = append(keys, v.Key)
		columns[q.Get("related_to")]++
		if strings.Contains(v.Params, vulnerability.ExcludeInformationalParam) {
			columns[q.Get("related_to")]++
		}
	}
	for _, k := range []string{"waiting_check", "waiting_fix", "being_retested"} {
		if !slices.Contains(keys, k) {
			t.Errorf("no quick view %s", k)
		}
	}
	for rel, n := range columns {
		if n > maxFindingFacets {
			t.Errorf("the quick views with related_to=%q need %d facets, more than maxFindingFacets = %d", rel, n, maxFindingFacets)
		}
	}
}
