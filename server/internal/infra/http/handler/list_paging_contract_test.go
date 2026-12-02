package handler

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/certificate"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/posture"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/technology"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Every list on the shared filter contract takes the paging params, in strict
// mode (an unknown param is 400): the page and the page size are never
// filters. A page past the offset limit is refused naming `page`, and the
// contract states the limit the web's pager stops at (web/src/lib/list-reach.ts).
func TestEveryFilterspecList_AcceptsPagingParams(t *testing.T) {
	registries := map[string]*filterspec.Registry{
		"findings": vulnerability.FindingFields, "assets": assetlist.Fields, "assets (scanned)": assetlist.FieldsFor(true),
		"asset fields": asset.AssetFields, "scans": scan.Fields, "scan runs": scanrun.RunFields,
		"certificates": certificate.Fields, "exposure items": exposure.ItemFields, "posture": posture.Fields,
		"technologies": technology.Fields, "web endpoints": webendpoint.Fields, "web endpoint events": webendpoint.EventFields,
	}
	for name, reg := range registries {
		t.Run(name, func(t *testing.T) {
			for _, qs := range []string{"page=2", "per_page=25", "page=2&per_page=25", "page=2&per_page=100&q=x", "cursor=abc", "view=v"} {
				q, _ := url.ParseQuery(qs)
				if _, err := filterspec.ParseValues(q, reg, filterspec.Options{Unknown: filterspec.UnknownStrict}); err != nil {
					t.Errorf("?%s = %v, want accepted", qs, err)
				}
			}
			d := reg.Describe(func(string) bool { return true })
			for _, p := range []string{"page", "per_page", "sort", "q"} {
				if !slices.Contains(d.Reserved, p) {
					t.Errorf("contract reserved %v lacks %s", d.Reserved, p)
				}
			}
			if d.Limits["max_offset"] != 10000 {
				t.Errorf("max_offset = %d, the web pager (list-reach.ts MAX_LIST_OFFSET) stops at 10000", d.Limits["max_offset"])
			}
			q, _ := url.ParseQuery("page=401&per_page=25")
			_, err := filterspec.ParseValues(q, reg, filterspec.Options{Unknown: filterspec.UnknownStrict})
			if err == nil || !strings.Contains(err.Error(), "page") {
				t.Errorf("page 401 of 25 = %v, want refused naming page", err)
			}
			q, _ = url.ParseQuery("page=400&per_page=25")
			if _, err := filterspec.ParseValues(q, reg, filterspec.Options{Unknown: filterspec.UnknownStrict}); err != nil {
				t.Errorf("page 400 of 25 (the last reachable) = %v, want accepted", err)
			}
		})
	}
}
