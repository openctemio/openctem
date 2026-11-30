package dashboard_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The web console's dashboard templates (web/src/features/dashboards/templates.json)
// are typed widget configs copied into stored dashboards. Every widget must
// pass the same validation a save does, so a template is never refused.
func TestWebDashboardTemplatesAreValidSpecs(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "web", "src", "features", "dashboards", "templates.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read templates: %v", err)
	}
	var templates []struct {
		Key     string `json:"key"`
		Columns int    `json:"columns"`
		Widgets []struct {
			WidgetType string         `json:"widget_type"`
			W          int            `json:"w"`
			H          int            `json:"h"`
			Config     map[string]any `json:"config"`
		} `json:"widgets"`
	}
	if err := json.Unmarshal(raw, &templates); err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	if len(templates) == 0 {
		t.Fatal("no templates")
	}
	keys := map[string]bool{}
	for _, tpl := range templates {
		if keys[tpl.Key] {
			t.Errorf("template %q twice", tpl.Key)
		}
		keys[tpl.Key] = true
		if tpl.Columns < 1 || tpl.Columns > 4 {
			t.Errorf("%s: columns %d", tpl.Key, tpl.Columns)
		}
		ids := map[string]bool{}
		widgets := make([]dashboard.Widget, 0, len(tpl.Widgets))
		for i, w := range tpl.Widgets {
			spec, err := dashboard.ParseWidgetSpec(w.WidgetType, w.Config)
			if err != nil {
				t.Errorf("%s widget %d: %v", tpl.Key, i, err)
				continue
			}
			if ids[spec.ID] {
				t.Errorf("%s: widget id %s twice", tpl.Key, spec.ID)
			}
			ids[spec.ID] = true
			if w.W < 1 || w.W > 12 || w.H < 1 || w.H > 6 {
				t.Errorf("%s widget %d: size %dx%d", tpl.Key, i, w.W, w.H)
			}
			widgets = append(widgets, dashboard.Widget{WidgetType: w.WidgetType, X: 0, Y: i, W: w.W, H: w.H, Config: w.Config})
		}
		if _, err := dashboard.NewDashboard(shared.NewID(), shared.NewID(), tpl.Key, "", tpl.Columns, widgets); err != nil {
			t.Errorf("%s: as a dashboard: %v", tpl.Key, err)
		}
	}
}

// Every catalog metric has a translated name and definition in the web
// console (en and vi), so a metric added here never shows as a raw id.
func TestCatalogMetricsAreNamedInTheWebConsole(t *testing.T) {
	for _, locale := range []string{"en", "vi"} {
		path := filepath.Join("..", "..", "..", "..", "web", "src", "lib", "i18n", "dictionaries", locale, "dashboards.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", locale, err)
		}
		var dict map[string]string
		if err := json.Unmarshal(raw, &dict); err != nil {
			t.Fatalf("parse %s: %v", locale, err)
		}
		for _, m := range dashboard.Catalog() {
			base := "dashboards.metric." + strings.ReplaceAll(m.ID, ".", "_")
			for _, k := range []string{base + ".name", base + ".definition"} {
				if strings.TrimSpace(dict[k]) == "" {
					t.Errorf("%s: %s has no %s", locale, m.ID, k)
				}
			}
		}
	}
}

// webTemplate is a template of web/src/features/dashboards/templates.json as
// the checks below read it.
type webTemplate struct {
	Key     string `json:"key"`
	Widgets []struct {
		TitleKey string `json:"title_key"`
		Config   struct {
			ID   string `json:"id"`
			Data struct {
				Metric string `json:"metric"`
			} `json:"data"`
		} `json:"config"`
	} `json:"widgets"`
}

func readWebTemplates(t *testing.T) []webTemplate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "web", "src", "features", "dashboards", "templates.json"))
	if err != nil {
		t.Fatalf("read templates: %v", err)
	}
	var out []webTemplate
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	return out
}

// Every persona the product serves has a template, every catalog metric is
// on at least one template (ingest.intake is the source part of the
// exposure flow, which a template shows instead), and no template depends
// on modules for most of its widgets: with every optional module off, it
// still tells its story.
func TestWebDashboardTemplatesCoverPersonasMetricsAndModules(t *testing.T) {
	templates := readWebTemplates(t)
	keys := map[string]bool{}
	used := map[string]bool{}
	for _, tpl := range templates {
		keys[tpl.Key] = true
		gated := 0
		for _, w := range tpl.Widgets {
			m, ok := dashboard.LookupMetric(w.Config.Data.Metric)
			if !ok {
				t.Errorf("%s/%s: metric %q is not in the catalog", tpl.Key, w.Config.ID, w.Config.Data.Metric)
				continue
			}
			used[m.ID] = true
			if m.Module != "" {
				gated++
			}
		}
		if 2*gated > len(tpl.Widgets) {
			t.Errorf("%s: %d of %d widgets read an optional module", tpl.Key, gated, len(tpl.Widgets))
		}
	}
	for _, persona := range []string{"ctem", "executive", "program", "remediation", "triage", "appsec", "surface", "intel", "operations", "compliance"} {
		if !keys[persona] {
			t.Errorf("no %s template", persona)
		}
	}
	shownElsewhere := map[string]string{"ingest.intake": "exposure.flow"}
	for _, m := range dashboard.Catalog() {
		if used[m.ID] {
			continue
		}
		if via, ok := shownElsewhere[m.ID]; ok && used[via] {
			continue
		}
		t.Errorf("metric %s is on no template", m.ID)
	}
}

// A template widget with its own title (a filter that narrows the metric)
// names it in English and Vietnamese, and every template has a name and a
// description in both.
func TestWebDashboardTemplatesAreNamed(t *testing.T) {
	templates := readWebTemplates(t)
	for _, locale := range []string{"en", "vi"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "web", "src", "lib", "i18n", "dictionaries", locale, "dashboards.json"))
		if err != nil {
			t.Fatalf("read %s: %v", locale, err)
		}
		var dict map[string]string
		if err := json.Unmarshal(raw, &dict); err != nil {
			t.Fatalf("parse %s: %v", locale, err)
		}
		for _, tpl := range templates {
			base := "dashboards.template." + tpl.Key
			for _, k := range []string{base + ".name", base + ".description"} {
				if strings.TrimSpace(dict[k]) == "" {
					t.Errorf("%s: no %s", locale, k)
				}
			}
			for _, w := range tpl.Widgets {
				if w.TitleKey == "" {
					continue
				}
				k := base + ".widget." + w.TitleKey
				if title := strings.TrimSpace(dict[k]); title == "" || len([]rune(title)) > 120 {
					t.Errorf("%s: %s/%s title %s: %q", locale, tpl.Key, w.Config.ID, k, title)
				}
			}
		}
	}
}
