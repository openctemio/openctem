package postgres

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Every quick view, plus the informational_hidden count of each view that
// leaves informational findings out, is one column of one statement: together
// they must stay within maxFindingFacets, or counting all views fails.
func TestQuickViewsFitOneFacetCount(t *testing.T) {
	var keys []string
	columns := 0
	for _, v := range vulnerability.FindingQuickViews(false) {
		keys = append(keys, v.Key)
		columns++
		if strings.Contains(v.Params, vulnerability.ExcludeInformationalParam) {
			columns++
		}
	}
	for _, k := range []string{"waiting_check", "waiting_fix", "being_retested"} {
		if !slices.Contains(keys, k) {
			t.Errorf("no quick view %s", k)
		}
	}
	if columns > maxFindingFacets {
		t.Errorf("the quick views need %d facets, more than maxFindingFacets = %d", columns, maxFindingFacets)
	}
}
