package ticketmap

import (
	"fmt"
	"testing"
)

// shapedScreen is a synthetic create screen: required choice fields with
// English and Vietnamese options, a multiselect of 280 coded systems with a
// "new system" fallback, a name with a trailing space, and optional text
// fields. Names are invented.
func shapedScreen() ProjectMeta {
	systems := make([]AllowedValue, 0, 281)
	for i := 1; i <= 280; i++ {
		systems = append(systems, AllowedValue{ID: fmt.Sprint(30000 + i), Name: fmt.Sprintf("APP%03d/Cổng dịch vụ số %d", i, i)})
	}
	systems = append(systems, AllowedValue{ID: "39999", Name: "Hệ thống mới"})
	opt := func(names ...string) []AllowedValue {
		out := make([]AllowedValue, 0, len(names))
		for i, n := range names {
			out = append(out, AllowedValue{ID: fmt.Sprint(i + 1), Name: n})
		}
		return out
	}
	text := FieldSchema{Type: "string"}
	return ProjectMeta{ProjectKey: "SEC", IssueTypeID: "10200", IssueType: "Finding", Fields: []FieldMeta{
		{ID: "project", Name: "Project", Required: true, Schema: FieldSchema{Type: "project"}},
		{ID: "issuetype", Name: "Issue Type", Required: true, Schema: FieldSchema{Type: "issuetype"}},
		{ID: "summary", Name: "Summary", Required: true, Schema: FieldSchema{Type: "string", System: "summary"}},
		{ID: "description", Name: "Description", Required: true, Schema: FieldSchema{Type: "string", System: "description"}},
		{ID: "priority", Name: "Priority", Required: true, HasDefault: true, Default: "Medium", Schema: FieldSchema{Type: "priority"},
			AllowedValues: opt("Highest", "High", "Medium", "Low", "Lowest")},
		{ID: "customfield_100", Name: "Severity", Required: true, Schema: FieldSchema{Type: "option"},
			AllowedValues: opt("Critical", "High", "Medium", "Low", "Informational")},
		{ID: "customfield_101", Name: "Hệ thống bị ảnh hưởng", Required: true, Schema: FieldSchema{Type: "array", Items: "option"}, AllowedValues: systems},
		{ID: "customfield_102", Name: "Finding Source", Required: true, Schema: FieldSchema{Type: "option"},
			AllowedValues: opt("Pentest", "Redteam", "VA scan", "CI scan", "Khảo sát bề mặt", "Đánh giá cấu hình", "Xác minh lại", "Threat intel", "Loại khác")},
		{ID: "customfield_103", Name: "Target Environment", Required: true, Schema: FieldSchema{Type: "option"},
			AllowedValues: opt("Production", "Staging", "UAT")},
		{ID: "customfield_104", Name: "Affected Assets", Required: true, Schema: text},
		{ID: "customfield_105", Name: "Location Finding ", Required: true, Schema: text},
		{ID: "customfield_106", Name: "Impact", Schema: text},
		{ID: "customfield_107", Name: "Remediation", Schema: text},
		{ID: "customfield_108", Name: "References", Schema: text},
		{ID: "customfield_109", Name: "Steps to Reproduce", Schema: text},
		{ID: "customfield_110", Name: "Proof of Concept", Schema: text},
		{ID: "customfield_111", Name: "Finding link", Schema: FieldSchema{Type: "string", Custom: "url"}},
		{ID: "customfield_112", Name: "Participants", Schema: FieldSchema{Type: "array", Items: "user"}},
		{ID: "parent", Name: "Parent", Schema: FieldSchema{Type: "issuelink"}},
	}}
}

func suggestionOf(states []FieldState, id string) *Suggestion {
	for _, s := range states {
		if s.FieldID == id {
			return s.Suggestion
		}
	}
	return nil
}

func TestSuggest_ShapedScreen(t *testing.T) {
	meta := shapedScreen()
	states := FieldStates(ObjectFinding, Spec{Minimization: MinSummary}, meta)

	attr := map[string]string{
		"customfield_100": "finding.severity",
		"customfield_101": attrAssetSystems,
		"customfield_102": attrSourceKind,
		"customfield_103": attrEnvironment,
		"customfield_104": "finding.asset_name",
		"customfield_105": "finding.location",
		"customfield_107": "finding.fix_guidance",
		"customfield_108": "finding.cve_ids",
		"customfield_111": "finding.url",
		"priority":        "finding.severity",
	}
	for id, want := range attr {
		s := suggestionOf(states, id)
		if s == nil || s.Row.Source.Attr != want {
			t.Errorf("%s: want %s, got %+v", id, want, s)
		}
	}
	for _, id := range []string{"customfield_106", "customfield_109", "customfield_110", "customfield_112", "parent"} {
		if s := suggestionOf(states, id); s != nil {
			t.Errorf("%s: nothing fits, got %+v", id, s)
		}
	}

	sev := suggestionOf(states, "customfield_100")
	if sev.Row.Transform.Map["info"] != "Informational" || sev.Matched != 5 || sev.Total != 5 || sev.Reason != SuggestValues {
		t.Errorf("severity: %+v", sev)
	}
	pri := suggestionOf(states, "priority").Row.Transform.Map
	for k, v := range map[string]string{"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"} {
		if pri[k] != v {
			t.Errorf("priority %s: want %s, got %s", k, v, pri[k])
		}
	}

	src := suggestionOf(states, "customfield_102")
	wantSrc := map[string]string{"pentest": "Pentest", "red_team": "Redteam", "scanner": "VA scan", "ci": "CI scan",
		"attack_surface": "Khảo sát bề mặt", "configuration": "Đánh giá cấu hình", "retest": "Xác minh lại", "threat_intel": "Threat intel"}
	for k, v := range wantSrc {
		if src.Row.Transform.Map[k] != v {
			t.Errorf("source kind %s: want %q, got %q", k, v, src.Row.Transform.Map[k])
		}
	}
	if src.Row.Transform.Default != "Loại khác" || src.Matched != 8 || src.Total != 9 {
		t.Errorf("source kind fallback and counts: %+v", src)
	}

	env := suggestionOf(states, "customfield_103").Row.Transform.Map
	if env["production"] != "Production" || env["staging"] != "Staging" || env["test"] != "UAT" {
		t.Errorf("environment: %+v", env)
	}

	sys := suggestionOf(states, "customfield_101")
	if sys.Reason != SuggestCodes || sys.Matched != 280 || sys.Total != 280 || sys.Fallback != "Hệ thống mới" ||
		sys.Row.Transform.Map["app042"] != "APP042/Cổng dịch vụ số 42" {
		t.Errorf("systems: reason %s %d/%d fallback %q", sys.Reason, sys.Matched, sys.Total, sys.Fallback)
	}

	if d := suggestionOf(states, "description"); d == nil || d.Row.Source.Kind != SourceTemplate || d.Reason != SuggestTemplate {
		t.Errorf("description at the summary level: %+v", d)
	}
	if s := suggestionOf(states, "customfield_107"); s == nil || !s.Strong {
		t.Errorf("an optional field gets a strong suggestion only: %+v", s)
	}
}

// A suggestion never uses data above the level: at title_only nothing of
// the summary tier is proposed, at full the description itself is.
func TestSuggest_StaysWithinTheDataLevel(t *testing.T) {
	meta := shapedScreen()
	for _, st := range FieldStates(ObjectFinding, Spec{Minimization: MinTitleOnly}, meta) {
		if st.Suggestion == nil || st.Suggestion.Row.Source.Kind != SourceAttr {
			continue
		}
		a, _ := LookupAttr(ObjectFinding, st.Suggestion.Row.Source.Attr)
		if !MinTitleOnly.Allows(a.Tier) {
			t.Errorf("%s: %s is above title_only", st.FieldID, a.Path)
		}
	}
	full := FieldStates(ObjectFinding, Spec{Minimization: MinFull}, meta)
	if d := suggestionOf(full, "description"); d == nil || d.Row.Source.Attr != "finding.description" {
		t.Errorf("full level: %+v", d)
	}
}

func TestSuggest_SourcesFromTheObject(t *testing.T) {
	if got := SystemCodes([]string{"system:APP-042", "app:Cổng Dịch vụ", "owner:x", "system:app042"}); len(got) != 2 || got[0] != "app042" || got[1] != "cong dich vu" {
		t.Errorf("system codes: %v", got)
	}
	for _, c := range []struct {
		prop string
		tags []string
		want string
	}{
		{"production", nil, "production"},
		{"", []string{"env:prod"}, "production"},
		{"", []string{"environment:Staging"}, "staging"},
		{"", []string{"team:a", "uat"}, "test"},
		{"", []string{"dev"}, "test"},
		{"", []string{"team:prod"}, ""},
		{"dr", nil, ""},
	} {
		if got := Environment(c.prop, c.tags); got != c.want {
			t.Errorf("Environment(%q, %v) = %q, want %q", c.prop, c.tags, got, c.want)
		}
	}
	for src, want := range map[string]string{"pentest": "pentest", "red_team": "red_team", "va": "scanner", "dast": "scanner",
		"sast": "ci", "secret": "ci", "easm": "attack_surface", "cspm": "configuration", "threat_intel": "threat_intel", "manual": "other"} {
		if got := FindingSourceKind(src, nil); got != want {
			t.Errorf("%s: want %s, got %s", src, want, got)
		}
	}
	if FindingSourceKind("dast", []string{"Retest"}) != "retest" {
		t.Error("a retest tag marks a retest")
	}
}

// The rendered issue carries the suggested choice values, and the data level
// still decides on the server: below "summary" the derived values never leave.
func TestSuggest_RenderedValuesAndLevel(t *testing.T) {
	meta := shapedScreen()
	var rows []Row
	for _, st := range FieldStates(ObjectFinding, Spec{Minimization: MinSummary}, meta) {
		if st.Suggestion != nil && st.Required {
			rows = append(rows, st.Suggestion.Row)
		}
	}
	values := Values{
		"finding.title": Text("SQL injection"), "finding.severity": Text("info"),
		attrSourceKind: Text("attack_surface"), attrEnvironment: Text("test"),
		attrAssetSystems: List("app007", "zzz999"), "finding.asset_name": Text("portal.example.com"),
		"finding.location": Text("/login"),
	}
	r := RenderOutbound(ObjectFinding, Spec{Minimization: MinSummary, Fields: rows}, values, &meta, RenderOptions{})
	if fmt.Sprint(r.Fields["customfield_100"]) != "map[id:5]" {
		t.Errorf("severity info: %v", r.Fields["customfield_100"])
	}
	if fmt.Sprint(r.Fields["customfield_102"]) != "map[id:5]" || fmt.Sprint(r.Fields["customfield_103"]) != "map[id:3]" {
		t.Errorf("source kind / environment: %v %v", r.Fields["customfield_102"], r.Fields["customfield_103"])
	}
	if fmt.Sprint(r.Fields["customfield_101"]) != "[map[id:30007] map[id:39999]]" {
		t.Errorf("systems with the new-system fallback: %v", r.Fields["customfield_101"])
	}

	low := RenderOutbound(ObjectFinding, Spec{Minimization: MinTitleOnly, Fields: rows}, values, &meta, RenderOptions{})
	for _, id := range []string{"customfield_101", "customfield_102", "customfield_103", "customfield_104", "customfield_105"} {
		if v, ok := low.Fields[id]; ok {
			t.Errorf("%s sent below its data level: %v", id, v)
		}
	}
}

// A site's automation may rewrite the summary (a prefix, a key): the
// summary is written once, on create, by every preset and suggestion, and a
// later render for an update leaves it out.
func TestSummary_SetOnlyOnCreate(t *testing.T) {
	for _, kind := range []ObjectKind{ObjectFinding, ObjectTask} {
		for _, p := range Presets(kind) {
			for _, r := range p.Spec.Fields {
				if r.Target.FieldID == summaryField && r.Sync != SyncCreate {
					t.Errorf("%s preset %s: summary sync = %q, want create", kind, p.ID, r.Sync)
				}
			}
		}
		meta := ProjectMeta{Fields: []FieldMeta{{ID: summaryField, Name: "Summary", Required: true, Schema: schemaString}}}
		s, _ := Suggest(kind, meta.Fields[0], MinSummary)
		if s.Row.Sync != SyncCreate {
			t.Errorf("%s: suggested summary sync = %q, want create", kind, s.Row.Sync)
		}
		spec := Spec{Minimization: MinSummary, Fields: []Row{{ID: "s", Source: s.Row.Source, Target: s.Row.Target, Direction: DirOut, Sync: s.Row.Sync}}}
		vals := Values{TitleAttr(kind): Text("A title")}
		if got := RenderOutbound(kind, spec, vals, &meta, RenderOptions{Creating: true}); got.Fields[summaryField] == nil {
			t.Errorf("%s: create must set the summary", kind)
		}
		if got := RenderOutbound(kind, spec, vals, &meta, RenderOptions{Creating: false}); got.Fields[summaryField] != nil {
			t.Errorf("%s: an update must not send the summary, got %v", kind, got.Fields[summaryField])
		}
	}
}
