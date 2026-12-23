package ticketmap

import (
	"reflect"
	"strings"
	"testing"
)

// A Jira field named Priority is filled from the priority class (P0 to P3),
// not from severity: severity says how bad the weakness is, the class says
// how soon to act.

func priorityMeta(options ...string) ProjectMeta {
	av := make([]AllowedValue, 0, len(options))
	for i, o := range options {
		av = append(av, AllowedValue{ID: string(rune('1' + i)), Name: o})
	}
	return ProjectMeta{Fields: []FieldMeta{
		{ID: "priority", Name: "Priority", Schema: FieldSchema{Type: "priority"}, AllowedValues: av},
	}}
}

func priorityRow(t *testing.T, meta ProjectMeta) Row {
	t.Helper()
	for _, r := range SuggestRows(ObjectFinding, Spec{}, meta) {
		if r.Target.FieldID == "priority" {
			return r
		}
	}
	t.Fatal("no row suggested for Priority")
	return Row{}
}

func TestSuggest_PriorityFieldReadsThePriorityClass(t *testing.T) {
	cases := []struct {
		name    string
		options []string
		want    map[string]string
	}{
		{"jira stock", []string{"Highest", "High", "Medium", "Low", "Lowest"},
			map[string]string{"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}},
		{"critical major minor: P2 takes Major explicitly", []string{"Critical", "Major", "Minor"},
			map[string]string{"P0": "Critical", "P1": "Major", "P2": "Major", "P3": "Minor"}},
		{"two options", []string{"Highest", "Lowest"},
			map[string]string{"P0": "Highest", "P1": "Highest", "P2": "Highest", "P3": "Lowest"}},
		{"vietnamese", []string{"Rất cao", "Cao", "Trung bình", "Thấp"},
			map[string]string{"P0": "Rất cao", "P1": "Cao", "P2": "Trung bình", "P3": "Thấp"}},
		{"old jira list: Blocker is P0, Major serves P1 and P2, Minor is P3", []string{"Blocker", "Critical", "Major", "Minor", "Trivial"},
			map[string]string{"P0": "Blocker", "P1": "Major", "P2": "Major", "P3": "Minor"}},
		{"options named P0 to P3 match themselves", []string{"P0", "P1", "P2", "P3"},
			map[string]string{"P0": "P0", "P1": "P1", "P2": "P2", "P3": "P3"}},
		{"a class name wins over the word lists", []string{"P1 Medium", "P2 High", "P0", "P3"},
			map[string]string{"P0": "P0", "P1": "P1 Medium", "P2": "P2 High", "P3": "P3"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := priorityRow(t, priorityMeta(c.options...))
			if r.Source.Attr != "finding.priority_class" {
				t.Fatalf("Priority reads %q, want finding.priority_class", r.Source.Attr)
			}
			if !reflect.DeepEqual(r.Transform.Map, c.want) {
				t.Errorf("map = %v, want %v", r.Transform.Map, c.want)
			}
			if r.Transform.Default != "" {
				t.Errorf("a class row carries no Otherwise value, got %q", r.Transform.Default)
			}
		})
	}
}

func TestSuggest_SeverityFieldKeepsSeverity(t *testing.T) {
	meta := ProjectMeta{Fields: []FieldMeta{
		{ID: "customfield_10", Name: "Severity", Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Critical"}, {ID: "2", Name: "High"}, {ID: "3", Name: "Medium"}, {ID: "4", Name: "Low"}}},
		{ID: "customfield_11", Name: "Mức độ", Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
			{ID: "1", Name: "Cao"}, {ID: "2", Name: "Thấp"}}},
	}}
	for _, r := range SuggestRows(ObjectFinding, Spec{}, meta) {
		if r.Source.Attr != "finding.severity" {
			t.Errorf("%s reads %q, want finding.severity", r.Target.Name, r.Source.Attr)
		}
	}
}

func TestSuggest_VietnamesePriorityNames(t *testing.T) {
	for _, name := range []string{"Ưu tiên", "Mức ưu tiên", "Độ ưu tiên"} {
		meta := ProjectMeta{Fields: []FieldMeta{
			{ID: "customfield_9", Name: name, Schema: FieldSchema{Type: "option"}, AllowedValues: []AllowedValue{
				{ID: "1", Name: "Cao"}, {ID: "2", Name: "Thấp"}}},
		}}
		rows := SuggestRows(ObjectFinding, Spec{}, meta)
		if len(rows) != 1 || rows[0].Source.Attr != "finding.priority_class" {
			t.Errorf("%q: %+v", name, rows)
		}
	}
}

func TestPresets_PriorityComesFromThePriorityClass(t *testing.T) {
	want := map[string]string{"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}
	for _, id := range []string{"security_bug", "service_desk_incident"} {
		p, ok := PresetByID(ObjectFinding, id)
		if !ok {
			t.Fatalf("no preset %s", id)
		}
		var row *Row
		for i := range p.Spec.Fields {
			if p.Spec.Fields[i].Target.FieldID == "priority" {
				row = &p.Spec.Fields[i]
			}
		}
		if row == nil {
			t.Fatalf("%s: no priority row", id)
		}
		if row.Source.Attr != "finding.priority_class" || row.Sync != SyncAlways ||
			!reflect.DeepEqual(row.Transform.Map, want) || row.Transform.Default != "" {
			t.Errorf("%s: %+v", id, *row)
		}
		if strings.Contains(strings.ToLower(p.Description), "severity as priority") {
			t.Errorf("%s: the description still says severity is the priority: %q", id, p.Description)
		}
	}
	p, _ := PresetByID(ObjectFinding, "security_bug")
	if !strings.Contains(p.Description, "priority class as priority") {
		t.Errorf("description: %q", p.Description)
	}
}

// A preset is a copy when applied: the stored version never follows a later
// change of the preset text, and two reads share nothing.
func TestPresets_AreIndependentCopies(t *testing.T) {
	a, _ := PresetByID(ObjectFinding, "security_bug")
	b, _ := PresetByID(ObjectFinding, "security_bug")
	a.Spec.Fields[0].Target.Name = "changed"
	a.Spec.Fields[2].Transform.Map["P0"] = "changed"
	if b.Spec.Fields[0].Target.Name == "changed" || b.Spec.Fields[2].Transform.Map["P0"] == "changed" {
		t.Fatal("two reads of a preset share their rows or maps")
	}
}

func TestRender_PriorityFromTheClass_AndNoneWhenUnclassified(t *testing.T) {
	p, _ := PresetByID(ObjectFinding, "security_bug")
	meta := secMeta()
	opt := RenderOptions{Creating: true}
	got := RenderOutbound(ObjectFinding, p.Spec, Values{
		"finding.title": Text("t"), "finding.display_title": Text("t"),
		"finding.severity": Text("critical"), "finding.priority_class": Text("P2"),
	}, meta, opt)
	if f, ok := got.Fields["priority"].(map[string]string); !ok || f["id"] != "3" {
		t.Fatalf("class P2 sends %v, want Medium (id 3), not the severity's Highest (id 1)", got.Fields["priority"])
	}
	none := RenderOutbound(ObjectFinding, p.Spec, Values{
		"finding.title": Text("t"), "finding.display_title": Text("t"), "finding.severity": Text("critical"),
	}, meta, opt)
	if _, ok := none.Fields["priority"]; ok {
		t.Fatalf("no class: Priority is left out (Jira's own default applies), got %v", none.Fields["priority"])
	}
}

func TestValidate_NotesWhenSeveralClassesShareOneOption(t *testing.T) {
	row := Row{ID: "p", Source: Source{Kind: SourceAttr, Attr: "finding.priority_class"},
		Target:    Target{FieldID: "priority", Name: "Priority", Schema: FieldSchema{Type: "priority"}},
		Direction: DirOut, Sync: SyncAlways,
		Transform: Transform{Kind: TransformValueMap, Map: map[string]string{"P0": "Highest", "P1": "High", "P2": "High", "P3": "Low"}}}
	issues := Validate(ObjectFinding, Spec{Minimization: MinSummary, Fields: []Row{row}}, secMeta())
	var found *Issue
	for i := range issues {
		if issues[i].Code == "priority_classes_share_option" {
			found = &issues[i]
		}
		if issues[i].Code == "value_map_gap" || issues[i].Code == "value_map_default" {
			t.Errorf("a fully mapped class table must not warn: %+v", issues[i])
		}
	}
	if found == nil || found.Severity != IssueInfo || found.RowID != "p" {
		t.Fatalf("want an info note on the row, got %+v in %v", found, issues)
	}
	row.Transform.Map["P2"] = "Medium"
	for _, i := range Validate(ObjectFinding, Spec{Minimization: MinSummary, Fields: []Row{row}}, secMeta()) {
		if i.Code == "priority_classes_share_option" {
			t.Errorf("no sharing, no note: %+v", i)
		}
	}
}

// The choice does not depend on the order Jira lists the options in: inside a
// class the word that comes first in the list wins.
func TestSuggest_PriorityMapIsIndependentOfOptionOrder(t *testing.T) {
	for _, options := range [][]string{
		{"Highest", "High", "Medium", "Low", "Lowest"},
		{"Lowest", "Low", "Medium", "High", "Highest"},
		{"Critical", "Highest", "High", "Medium", "Low", "Lowest"},
		{"Lowest", "Low", "Medium", "High", "Highest", "Critical"},
		{"Thấp", "Rất thấp", "Trung bình", "Cao", "Rất cao"},
		{"Rất thấp", "Thấp", "Trung bình", "Cao", "Rất cao"},
	} {
		got := priorityRow(t, priorityMeta(options...)).Transform.Map
		if strings.Contains(options[0], "ấp") {
			if got["P3"] != "Thấp" || got["P0"] != "Rất cao" {
				t.Errorf("%v: %v", options, got)
			}
			continue
		}
		if got["P3"] != "Low" || got["P0"] != "Highest" {
			t.Errorf("%v: P3 %q, P0 %q (want Low and Highest)", options, got["P3"], got["P0"])
		}
	}
}

func TestClassesSharingOption_NamesClassesWithoutWords(t *testing.T) {
	got := classesSharingOption(map[string]string{"P0": "Highest", "P1": "Major", "P2": "Major", "P3": "Minor"})
	if got != "P1, P2: Major" {
		t.Errorf("got %q, want %q", got, "P1, P2: Major")
	}
}
