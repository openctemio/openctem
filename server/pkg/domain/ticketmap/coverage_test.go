package ticketmap

import (
	"fmt"
	"strings"
	"testing"
)

// localizedScreen is a create screen with Vietnamese names, a name with a
// trailing space, custom field ids, a required Description and a required
// select with 279 options.
func localizedScreen() ProjectMeta {
	systems := make([]AllowedValue, 0, 279)
	for i := range 279 {
		systems = append(systems, AllowedValue{ID: fmt.Sprint(20000 + i), Name: fmt.Sprintf("Hệ thống %03d", i)})
	}
	return ProjectMeta{
		ProjectKey: "CTEM", IssueTypeID: "10010", IssueType: "Finding",
		Fields: []FieldMeta{
			{ID: "project", Name: "Project", Required: true, Schema: FieldSchema{Type: "project"}},
			{ID: "issuetype", Name: "Issue Type", Required: true, Schema: FieldSchema{Type: "issuetype"}},
			{ID: "summary", Name: "Summary", Required: true, Schema: FieldSchema{Type: "string", System: "summary"}},
			{ID: "description", Name: "Description", Required: true, Schema: FieldSchema{Type: "string", System: "description"}},
			{ID: "priority", Name: "Priority", Required: true, HasDefault: true, Default: "Medium", Schema: FieldSchema{Type: "priority"},
				AllowedValues: []AllowedValue{{ID: "1", Name: "Highest"}, {ID: "3", Name: "Medium"}, {ID: "5", Name: "Lowest"}}},
			{ID: "customfield_10039", Name: "Severity", Required: true, Schema: FieldSchema{Type: "option"},
				AllowedValues: []AllowedValue{{ID: "1", Name: "Critical"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}, {ID: "5", Name: "Info"}}},
			{ID: "customfield_10566", Name: "He\u0302\u0323 tho\u0302\u0301ng bi\u0323 a\u0309nh hu\u031bo\u031b\u0309ng", Required: true, Schema: FieldSchema{Type: "option"}, AllowedValues: systems},
			{ID: "customfield_10601", Name: "Location Finding ", Required: true, Schema: FieldSchema{Type: "option"},
				AllowedValues: []AllowedValue{{ID: "1", Name: "Internet"}, {ID: "2", Name: "Internal"}}},
			{ID: "customfield_10577", Name: "Công ty", Schema: FieldSchema{Type: "option"}},
		},
	}
}

func stateOf(states []FieldState, id string) FieldState {
	for _, s := range states {
		if s.FieldID == id {
			return s
		}
	}
	return FieldState{}
}

func issuesFor(issues []Issue, field string) []string {
	var out []string
	for _, i := range issues {
		if i.FieldID == field && i.Severity == IssueError {
			out = append(out, i.Code)
		}
	}
	return out
}

// The check and the field list read the same states: a field the list shows
// as mapped is never reported as unmapped, and the reverse.
func TestFieldStates_CheckAgreesWithList(t *testing.T) {
	meta := localizedScreen()
	spec := Spec{Minimization: MinSummary}
	// The reload fills what it can, like the prod editor did.
	fitted, _ := FitToProject(ObjectFinding, spec, meta)

	states := FieldStates(ObjectFinding, fitted, meta)
	issues := Validate(ObjectFinding, fitted, &meta)
	for _, st := range states {
		errs := issuesFor(issues, st.FieldID)
		needs := st.State == FieldNeedsYou
		if needs != (len(errs) > 0) {
			t.Errorf("%s: state %s but check errors %v", st.FieldID, st.State, errs)
		}
	}

	if st := stateOf(states, "customfield_10039"); st.State != FieldMapped || st.Source != "finding.severity" || !st.Suggested {
		t.Errorf("Severity is filled in automatically: %+v", st)
	}
	if st := stateOf(states, "summary"); st.State != FieldMapped || st.Source != "finding.title" {
		t.Errorf("Summary comes from the finding title: %+v", st)
	}
	if st := stateOf(states, "description"); st.State != FieldMapped || st.Source != string(SourceTemplate) {
		t.Errorf("Description gets the summary-level template: %+v", st)
	}
	for id, auto := range map[string]string{"project": AutoProject, "issuetype": AutoIssueType, "priority": AutoJiraDefault} {
		if st := stateOf(states, id); st.State != FieldAuto || st.Auto != auto {
			t.Errorf("%s: want auto %s, got %+v", id, auto, st)
		}
	}
	for _, id := range []string{"customfield_10566", "customfield_10601"} {
		if st := stateOf(states, id); st.State != FieldNeedsYou || st.Reason != ReasonUnmapped {
			t.Errorf("%s: want needs_you, got %+v", id, st)
		}
	}
	if st := stateOf(states, "priority"); st.Default != "Medium" {
		t.Errorf("the Jira default is named: %+v", st)
	}
	if st := stateOf(states, "customfield_10577"); st.State != FieldOptional {
		t.Errorf("optional field: %+v", st)
	}
	// Names are shown NFC-normalised and trimmed.
	if st := stateOf(states, "customfield_10601"); st.Name != "Location Finding" {
		t.Errorf("trailing space kept: %q", st.Name)
	}
	if st := stateOf(states, "customfield_10566"); st.Name != "Hệ thống bị ảnh hưởng" {
		t.Errorf("not NFC: %q", st.Name)
	}
	for _, i := range issues {
		if strings.Contains(i.Message, "Finding \"") || i.Code == "summary_default" {
			t.Errorf("unexpected issue %+v", i)
		}
	}
}

// A required field whose only source the data level blocks would reach the
// tracker empty: it needs the admin, and the suggestion stays within the level.
func TestFieldStates_RequiredBlockedByDataLevel(t *testing.T) {
	meta := localizedScreen()
	spec := Spec{Minimization: MinSummary, Fields: []Row{
		attrRow("desc", "finding.description", "description", DirOut, Transform{}),
	}}
	st := stateOf(FieldStates(ObjectFinding, spec, meta), "description")
	if st.State != FieldNeedsYou || st.Reason != ReasonMinimized || st.Attr != "finding.description" || st.RowID != "desc" {
		t.Fatalf("want needs_you/minimized, got %+v", st)
	}
	if st.Suggestion == nil || st.Suggestion.Row.Source.Kind != SourceTemplate || st.Suggestion.Row.ID != "desc" {
		t.Fatalf("want the description template replacing the row, got %+v", st.Suggestion)
	}
	if !templateAllowed(ObjectFinding, st.Suggestion.Row.Source.Template, MinSummary) {
		t.Fatal("the suggested template uses data above the level")
	}
	issues := Validate(ObjectFinding, spec, &meta)
	if got := issuesFor(issues, "description"); len(got) != 1 || got[0] != "required_minimized" {
		t.Fatalf("want one required_minimized error, got %v", got)
	}
	for _, i := range issues {
		if i.Code == "minimized" && i.RowID == "desc" {
			t.Fatal("the warning is replaced by the error")
		}
	}
	if !HasErrors(issues) {
		t.Fatal("publishing must be blocked")
	}

	// With the full level the same row covers the field.
	spec.Minimization = MinFull
	if st := stateOf(FieldStates(ObjectFinding, spec, meta), "description"); st.State != FieldMapped {
		t.Fatalf("full level: %+v", st)
	}
	// An optional field above the level stays a warning, not an error.
	meta.Fields[3].Required = false
	spec.Minimization = MinSummary
	if got := issuesFor(Validate(ObjectFinding, spec, &meta), "description"); len(got) != 0 {
		t.Fatalf("optional field: %v", got)
	}
}

// Suggestions never pick an attribute above the data level.
func TestSuggestRows_RespectDataLevel(t *testing.T) {
	meta := ProjectMeta{Fields: []FieldMeta{
		{ID: "description", Name: "Description", Required: true, Schema: FieldSchema{Type: "string"}},
		{ID: "customfield_1", Name: "Affected system", Required: true, Schema: FieldSchema{Type: "string"}},
	}}
	for _, level := range []Minimization{MinTitleOnly, MinSummary, MinFull} {
		for _, r := range SuggestRows(ObjectFinding, Spec{Minimization: level}, meta) {
			switch r.Source.Kind {
			case SourceAttr:
				if a, _ := LookupAttr(ObjectFinding, r.Source.Attr); !level.Allows(a.Tier) {
					t.Errorf("%s: %s is above the level", level, r.Source.Attr)
				}
			case SourceTemplate:
				if !templateAllowed(ObjectFinding, r.Source.Template, level) {
					t.Errorf("%s: template above the level", level)
				}
			}
		}
	}
	// At title_only the asset name is blocked: nothing is proposed for it.
	for _, r := range SuggestRows(ObjectFinding, Spec{Minimization: MinTitleOnly}, meta) {
		if r.Target.FieldID == "customfield_1" {
			t.Errorf("suggested %s at title_only", r.Source.Attr)
		}
	}
}

// Without a summary row the finding title is the summary, cut on a word
// boundary to the tracker's 255 characters.
func TestRender_SummaryDefaultsToTitle(t *testing.T) {
	long := strings.Repeat("word ", 80) + "end"
	r := RenderOutbound(ObjectFinding, Spec{Minimization: MinTitleOnly}, Values{"finding.title": Text(long)}, nil, RenderOptions{Creating: true})
	got, _ := r.Fields["summary"].(string)
	if got == "" || len([]rune(got)) > 255 || !strings.HasSuffix(got, "word…") {
		t.Fatalf("summary %q (%d runes)", got, len([]rune(got)))
	}
	r = RenderOutbound(ObjectFinding, Spec{Minimization: MinTitleOnly}, Values{"finding.title": Text("SQL injection")}, nil, RenderOptions{Creating: true})
	if r.Fields["summary"] != "SQL injection" {
		t.Fatalf("summary %v", r.Fields["summary"])
	}
}

func TestTruncateWords(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"alpha beta gamma", 12, "alpha beta…"},
		{"abcdefghijklmnop", 8, "abcdefg…"},
		{"Lỗ hổng nghiêm trọng", 12, "Lỗ hổng…"},
	} {
		if got := truncateWords(c.in, c.n); got != c.want {
			t.Errorf("truncateWords(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}
