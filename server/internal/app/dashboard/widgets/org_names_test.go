package widgets

import (
	"testing"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Every metric kind says whether it carries names, and every kind that does
// is limited per viewer on an organization dashboard. A new kind fails here
// until it is classified and handled.
func TestCatalog_EveryNamingMetricIsLimited(t *testing.T) {
	// The payload of each naming kind, filled with one named row or title.
	payload := map[dashboard.MetricKind]WidgetValue{
		dashboard.MetricKindItems:  {Items: &ItemsValue{Rows: []ItemRow{{Title: "t", AssetName: "a"}}}},
		dashboard.MetricKindPaths:  {Paths: &PathsValue{Rows: []PathRow{{Name: "a"}}}},
		dashboard.MetricKindLevers: {Levers: &LeversValue{Levers: []Lever{{Title: "t"}}}},
		dashboard.MetricKindBrief:  {Brief: &BriefValue{Items: []BriefItem{{Lever: &Lever{Title: "t"}}}}},
		dashboard.MetricKindBreakdown: {Metric: metricCampaignProgress,
			Category: &CategoryValue{Rows: []CategoryRow{{Key: "k", Label: "c"}}}},
	}
	for _, m := range dashboard.Catalog() {
		if _, ok := kindCarriesNames[m.Kind]; !ok {
			t.Errorf("metric %s: kind %s is not classified in kindCarriesNames", m.ID, m.Kind)
		}
		if !carriesNames(m) {
			continue
		}
		w, ok := payload[m.Kind]
		if !ok {
			t.Errorf("metric %s names things; add its kind %s to limitNames and to this test", m.ID, m.Kind)
			continue
		}
		namedRead{}.apply(&w)
		if !w.NamesLimited ||
			(w.Items != nil && len(w.Items.Rows) > 0) ||
			(w.Paths != nil && len(w.Paths.Rows) > 0) ||
			(w.Category != nil && len(w.Category.Rows) > 0) ||
			(w.Levers != nil && w.Levers.Levers[0].Title != "") ||
			(w.Brief != nil && w.Brief.Items[0].Lever.Title != "") {
			t.Errorf("metric %s: a viewer who sees nothing still gets names: %+v", m.ID, w)
		}
	}
}

func TestLimitNames_DoesNotChangeItsInput(t *testing.T) {
	lever := &Lever{Title: "t"}
	in := &BriefValue{Items: []BriefItem{{Lever: lever}}}
	levers := &LeversValue{Levers: []Lever{{Title: "t"}}}
	w := WidgetValue{Brief: in, Levers: levers}
	namedRead{}.apply(&w)
	if lever.Title != "t" || in.Items[0].Lever != lever || levers.Levers[0].Title != "t" {
		t.Error("the stored value was changed")
	}
}

func TestCatalog_PersonMetricRefused(t *testing.T) {
	if !refusedOnOrganization(dashboard.Metric{AboutPerson: true}) {
		t.Error("a metric about a person is accepted on an organization dashboard")
	}
}

func TestCatalog_MetricNeedsItsPermission(t *testing.T) {
	m := dashboard.Metric{Needs: permission.AttackPathsRead}
	none := dashboardapp.Caller{Has: func(string) bool { return false }}
	if !lacksNeeds(m, none) {
		t.Error("a reader without the permission gets the metric")
	}
	if lacksNeeds(m, dashboardapp.Caller{Has: func(p string) bool { return p == permission.AttackPathsRead.String() }}) {
		t.Error("a reader with the permission is refused")
	}
	paths, ok := dashboard.LookupMetric("attack_paths.to_crown_jewels")
	if !ok || paths.Needs != permission.AttackPathsRead {
		t.Errorf("attack paths need %q", paths.Needs)
	}
}
