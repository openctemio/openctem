package ticketmap

import (
	"testing"
)

// findingScreen is a create screen like the ones real projects have: no
// priority, labels, due date or assignee, and required custom fields named in
// Vietnamese and English.
func findingScreen() *ProjectMeta {
	return &ProjectMeta{
		ProjectKey: "SEC", IssueTypeID: "10100", IssueType: "Finding",
		Fields: []FieldMeta{
			{ID: "summary", Name: "Summary", Required: true, Schema: FieldSchema{Type: "string", System: "summary"}},
			{ID: "description", Name: "Description", Schema: FieldSchema{Type: "string", System: "description"}},
			{ID: "customfield_1", Name: "Severity", Required: true, Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
				{ID: "1", Name: "Nghiêm trọng"}, {ID: "2", Name: "Cao"}, {ID: "3", Name: "Trung bình"}, {ID: "4", Name: "Thấp"}}},
			{ID: "customfield_2", Name: "Hệ thống bị ảnh hưởng", Required: true, Schema: FieldSchema{Type: "string"}},
			{ID: "customfield_3", Name: "Finding Source", Required: true, Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
				{ID: "31", Name: "SAST"}, {ID: "32", Name: "DAST"}, {ID: "33", Name: "Pentest"}, {ID: "34", Name: "Khác"}}},
			{ID: "customfield_4", Name: "Location Finding", Required: true, Schema: FieldSchema{Type: "string"}},
			{ID: "customfield_5", Name: "Target Environment", Required: true, Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
				{ID: "51", Name: "Production"}, {ID: "52", Name: "UAT"}}},
		},
		Workflow: simpleWorkflow(),
	}
}

func rowFor(s Spec, field string) (Row, bool) {
	for _, r := range s.Fields {
		if r.Target.FieldID == field {
			return r, true
		}
	}
	return Row{}, false
}

func TestFitToProject_PresetOnAProjectScreen(t *testing.T) {
	meta := findingScreen()
	p, _ := PresetByID(ObjectFinding, "security_bug")
	spec, notes := FitToProject(ObjectFinding, p.Spec, *meta)

	// Rows whose field is not on the screen are left out, each with a note.
	left := map[string]bool{}
	for _, n := range notes {
		if n.Code != "row_left_out" || n.Severity != IssueInfo {
			t.Fatalf("unexpected note %+v", n)
		}
		if n.Params["project"] != "SEC" || n.Params["issue_type"] != "Finding" {
			t.Fatalf("params: %v", n.Params)
		}
		left[n.FieldID] = true
	}
	for _, f := range []string{"priority", "labels", "duedate", "assignee"} {
		if !left[f] {
			t.Errorf("%s not left out: %v", f, left)
		}
		if _, ok := rowFor(spec, f); ok {
			t.Errorf("%s still mapped", f)
		}
	}
	for _, f := range []string{"summary", "description"} {
		if r, ok := rowFor(spec, f); !ok || r.Suggested {
			t.Errorf("%s: kept %v, suggested %v", f, ok, r.Suggested)
		}
	}

	// Required fields whose meaning is clear are filled and marked.
	want := map[string]string{
		"customfield_1": "finding.severity",
		"customfield_2": "finding.asset_name",
		"customfield_3": "finding.source",
		"customfield_4": "finding.location",
	}
	for f, attr := range want {
		r, ok := rowFor(spec, f)
		if !ok || r.Source.Attr != attr || !r.Suggested {
			t.Errorf("%s: want suggested row from %s, got %+v (found %v)", f, attr, r, ok)
		}
	}
	sev, _ := rowFor(spec, "customfield_1")
	wantMap := map[string]string{"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}
	for k, v := range wantMap {
		if sev.Transform.Map[k] != v {
			t.Errorf("severity %s: want %q, got %q", k, v, sev.Transform.Map[k])
		}
	}
	if _, ok := sev.Transform.Map["info"]; ok || sev.Transform.Default != "Trung bình" {
		t.Errorf("info falls to the default (medium's option): %+v", sev.Transform)
	}
	src, _ := rowFor(spec, "customfield_3")
	if src.Transform.Map["sast"] != "SAST" || src.Transform.Map["pentest"] != "Pentest" || src.Transform.Default != "Khác" {
		t.Errorf("source map: %+v", src.Transform)
	}

	// The environment comes from the asset's environment; staging has no
	// option here and is left out with a warning, never sent as a guess.
	env, ok := rowFor(spec, "customfield_5")
	if !ok || env.Source.Attr != attrEnvironment || env.Transform.Map["production"] != "Production" || env.Transform.Map["test"] != "UAT" || env.Transform.Default != "" {
		t.Fatalf("environment: %+v", env)
	}
	issues := Validate(ObjectFinding, spec, meta)
	var errs []Issue
	got := map[string]int{}
	for _, i := range issues {
		got[i.Code]++
		if i.Severity == IssueError {
			errs = append(errs, i)
		}
	}
	if len(errs) != 0 {
		t.Fatalf("every required field is suggested, got %+v", errs)
	}
	if got["suggested_row"] != 5 {
		t.Errorf("want 5 suggested_row notes, got %d", got["suggested_row"])
	}
	if got["value_map_default"] < 1 {
		t.Errorf("the severity map's unmatched level is not reported: %v", got)
	}
	if err := spec.CheckShape(ObjectFinding); err != nil {
		t.Fatalf("fitted spec has a bad shape: %v", err)
	}
}

// A preset on a screen that has every field keeps all rows and adds nothing
// for an unmatched required field.
func TestFitToProject_FullScreenKeepsRows(t *testing.T) {
	p, _ := PresetByID(ObjectFinding, "security_bug")
	spec, notes := FitToProject(ObjectFinding, p.Spec, *secMeta())
	if len(notes) != 0 || len(spec.Fields) != len(p.Spec.Fields) {
		t.Fatalf("notes %v, rows %d of %d", notes, len(spec.Fields), len(p.Spec.Fields))
	}
	// "Team" (Payments, Search) has no clear meaning: still an error.
	if !codes(Validate(ObjectFinding, spec, secMeta()))["required_unmapped"] {
		t.Fatalf("Team should stay required_unmapped")
	}
}

func TestSuggestRows_EnglishNamesAndOptionMaps(t *testing.T) {
	meta := ProjectMeta{ProjectKey: "SEC", IssueType: "Bug", Fields: []FieldMeta{
		{ID: "customfield_10", Name: "SEVERITY level", Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Critical"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}, {ID: "5", Name: "Informational"}}},
		{ID: "priority", Name: "Priority", Schema: FieldSchema{Type: "priority"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Highest"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}, {ID: "5", Name: "Lowest"}}},
		{ID: "customfield_11", Name: "Affected application", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_12", Name: "URL / path", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_13", Name: "Scanner", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_14", Name: "Remediation deadline", Schema: FieldSchema{Type: "date"}},
		{ID: "customfield_15", Name: "CVSSv3", Schema: FieldSchema{Type: "number"}},
		{ID: "customfield_16", Name: "Squad", Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{{ID: "1", Name: "Payments"}}},
	}}
	rows := SuggestRows(ObjectFinding, Spec{}, meta)
	by := map[string]Row{}
	for _, r := range rows {
		by[r.Target.FieldID] = r
	}
	checks := map[string]string{
		"customfield_10": "finding.severity",
		"priority":       "finding.severity",
		"customfield_11": "finding.asset_name",
		"customfield_12": "finding.location",
		"customfield_13": "finding.tool",
		"customfield_14": "finding.sla_deadline",
		"customfield_15": "finding.cvss_score",
	}
	for f, attr := range checks {
		if by[f].Source.Attr != attr {
			t.Errorf("%s: want %s, got %+v", f, attr, by[f])
		}
	}
	if _, ok := by["customfield_16"]; ok {
		t.Errorf("an unrelated option field was suggested: %+v", by["customfield_16"])
	}
	sev := by["customfield_10"].Transform
	if len(sev.Map) != 5 || sev.Map["info"] != "Informational" || sev.Default != "" {
		t.Errorf("all five levels match by name: %+v", sev)
	}
	pr := by["priority"].Transform
	if pr.Map["critical"] != "Highest" || pr.Map["info"] != "Lowest" || pr.Map["high"] != "High" {
		t.Errorf("priority map: %+v", pr)
	}
}

func TestSuggestRows_VietnameseNamesAnyCase(t *testing.T) {
	meta := ProjectMeta{Fields: []FieldMeta{
		{ID: "customfield_20", Name: "MỨC ĐỘ", Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Rất cao"}, {ID: "2", Name: "cao"}, {ID: "3", Name: "TRUNG BÌNH"}, {ID: "4", Name: "Thap"}, {ID: "5", Name: "Thông tin"}}},
		{ID: "customfield_21", Name: "Đường dẫn", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_22", Name: "nguồn phát hiện", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_23", Name: "Ứng dụng", Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_24", Name: "Hạn xử lý", Schema: FieldSchema{Type: "date"}},
		{ID: "customfield_25", Name: "Môi trường", Schema: FieldSchema{Type: "string"}},
	}}
	by := map[string]Row{}
	for _, r := range SuggestRows(ObjectFinding, Spec{}, meta) {
		by[r.Target.FieldID] = r
	}
	want := map[string]string{
		"customfield_20": "finding.severity",
		"customfield_21": "finding.location",
		"customfield_22": "finding.source",
		"customfield_23": "finding.asset_name",
		"customfield_24": "finding.sla_deadline",
	}
	for f, attr := range want {
		if by[f].Source.Attr != attr {
			t.Errorf("%s: want %s, got %+v", f, attr, by[f])
		}
	}
	if _, ok := by["customfield_25"]; ok {
		t.Errorf("a text field gets no environment guess: %+v", by["customfield_25"])
	}
	m := by["customfield_20"].Transform.Map
	wantMap := map[string]string{"critical": "Rất cao", "high": "cao", "medium": "TRUNG BÌNH", "low": "Thap", "info": "Thông tin"}
	for k, v := range wantMap {
		if m[k] != v {
			t.Errorf("%s: want %q, got %q", k, v, m[k])
		}
	}
}

// An option field whose options match no level is not suggested.
func TestSuggestRows_NoMatchingOptionsNoRow(t *testing.T) {
	meta := ProjectMeta{Fields: []FieldMeta{
		{ID: "customfield_30", Name: "Severity", Required: true, Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "S1"}, {ID: "2", Name: "S2"}}},
	}}
	spec, _ := FitToProject(ObjectFinding, Spec{Minimization: MinSummary}, meta)
	if len(spec.Fields) != 0 {
		t.Fatalf("nothing should be filled: %+v", spec.Fields)
	}
	if !codes(Validate(ObjectFinding, spec, &meta))["required_unmapped"] {
		t.Fatalf("an unmatched required field stays an error")
	}
}

func TestSuggestRows_TaskPriority(t *testing.T) {
	meta := ProjectMeta{Fields: []FieldMeta{
		{ID: "priority", Name: "Priority", Schema: FieldSchema{Type: "priority"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Highest"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}}},
	}}
	rows := SuggestRows(ObjectTask, Spec{}, meta)
	if len(rows) != 1 || rows[0].Source.Attr != "task.priority" || rows[0].Transform.Map["critical"] != "Highest" {
		t.Fatalf("%+v", rows)
	}
}

func TestNormalizeWords(t *testing.T) {
	cases := map[string]string{
		"Hệ thống bị ảnh hưởng": "he thong bi anh huong",
		"ĐƯỜNG DẪN":             "duong dan",
		"Location/Finding":      "location finding",
		"  CVSS-v3 ":            "cvss v3",
	}
	for in, want := range cases {
		if got := normalizeWords(in); got != want {
			t.Errorf("%q: want %q, got %q", in, want, got)
		}
	}
}

func TestUniqueRowID(t *testing.T) {
	taken := map[string]bool{"suggest-x": true}
	if got := uniqueRowID("suggest-x", taken); got != "suggest-x-2" {
		t.Fatalf("got %q", got)
	}
	long := "suggest-" + string(make([]byte, 80))
	if got := uniqueRowID(long, map[string]bool{}); len(got) > 64 {
		t.Fatalf("too long: %d", len(got))
	}
}
