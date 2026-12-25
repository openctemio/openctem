package ticketmap

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const flowURL = "https://console.example.com/findings/1?org=2"

func flowValues(flow string) Values {
	v := Values{"finding.title": Text("SQL injection"), "finding.url": Text(flowURL),
		"finding.location": Text("src/db.go:40"), "finding.asset_name": Text("api")}
	if flow != "" {
		v["finding.data_flow"] = Text(flow)
		v["finding.data_flow_code"] = Text("1. src/a.go:3\nx := q")
	}
	return v
}

func jiraOptions() RenderOptions {
	return RenderOptions{Creating: true, Redact: safetext.RedactSecrets, EncodeBlock: safetext.JiraWikiBlock,
		EncodeInline: safetext.JiraWikiInline, EncodeSummary: safetext.SingleLine}
}

func descriptionOf(t *testing.T, level Minimization, template string, v Values) string {
	t.Helper()
	spec := Spec{Minimization: level, Fields: []Row{{ID: "description", Direction: DirOut, Sync: SyncCreate,
		Source: Source{Kind: SourceTemplate, Template: template}, Target: Target{FieldID: "description", Schema: schemaDesc}}}}
	out, _ := RenderOutbound(ObjectFinding, spec, v, nil, jiraOptions()).Fields["description"].(string)
	return out
}

func TestCatalog_DataFlow(t *testing.T) {
	loc, _ := LookupAttr(ObjectFinding, "finding.location")
	flow, ok := LookupAttr(ObjectFinding, "finding.data_flow")
	if !ok || flow.Tier != loc.Tier || flow.Type != TypeText || flow.Inbound != InboundNever {
		t.Errorf("finding.data_flow = %+v", flow)
	}
	code, ok := LookupAttr(ObjectFinding, "finding.data_flow_code")
	if !ok || code.Tier != MinFull || code.Inbound != InboundNever {
		t.Errorf("finding.data_flow_code = %+v", code)
	}
	for _, kind := range []ObjectKind{ObjectFinding, ObjectTask} {
		for _, p := range Presets(kind) {
			for _, r := range p.Spec.Fields {
				if strings.Contains(r.Source.Template+r.Source.Attr, "data_flow_code") {
					t.Errorf("preset %s sends code by default", p.ID)
				}
			}
		}
	}
	if _, ok := LookupAttr(ObjectTask, "task.data_flow"); ok {
		t.Error("a task has no data flow")
	}
}

func TestPreset_DataFlowFollowsTheLocation(t *testing.T) {
	const flow = "Data flow:\n1. source, src/a.go:3: reads q\n2. sink, src/db.go:40\n2 more data flows. All steps in OpenCTEM: " + flowURL
	got := descriptionOf(t, MinSummary, DescriptionTemplate(ObjectFinding), flowValues(flow))
	if !strings.Contains(got, "Location: src/db.go:40\nData flow:\n1. source, src/a.go:3: reads q\n2. sink, src/db.go:40\n") {
		t.Fatalf("description:\n%s", got)
	}
	if !strings.Contains(got, "All steps in OpenCTEM: "+flowURL+"\nCVE: ") {
		t.Errorf("the platform's link cannot be clicked, or the next line is glued to it:\n%s", got)
	}
}

func TestPreset_NoDataFlowLeavesNoTrace(t *testing.T) {
	got := descriptionOf(t, MinSummary, DescriptionTemplate(ObjectFinding), flowValues(""))
	if !strings.Contains(got, "Location: src/db.go:40\nCVE: ") || strings.Contains(got, "Data flow") {
		t.Fatalf("description:\n%s", got)
	}
}

func TestDataFlow_DataLevels(t *testing.T) {
	const both = `[{{ finding.data_flow }}] [{{ finding.data_flow_code }}]`
	v := flowValues("Data flow:\n1. source")
	if got := descriptionOf(t, MinTitleOnly, both, v); strings.Contains(got, "source") || strings.Contains(got, "x :=") {
		t.Errorf("title only: %s", got)
	}
	if got := descriptionOf(t, MinSummary, both, v); !strings.Contains(got, "1. source") || strings.Contains(got, "x :=") {
		t.Errorf("summary: %s", got)
	}
	if got := descriptionOf(t, MinFull, both, v); !strings.Contains(got, "1. source") || !strings.Contains(got, "x :=") {
		t.Errorf("full: %s", got)
	}
}

func TestDataFlow_ScannerTextAddsNoMarkup(t *testing.T) {
	flow := "Data flow:\n1. source, src/[x|https://evil.test].go: [~admin] {html} !https://evil.test/p.png! token=abcdef123456\n" +
		"1 more step. All steps in OpenCTEM: " + flowURL
	got := descriptionOf(t, MinSummary, "{{ finding.data_flow }}", flowValues(flow))
	for _, bad := range []string{"https://evil.test", "[~admin]", "{html}", "[x|", "abcdef123456"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in:\n%s", bad, got)
		}
	}
	if strings.Count(got, "https://") != 1 || !strings.HasSuffix(got, " "+flowURL) {
		t.Errorf("only the platform's link may be a link:\n%s", got)
	}
}

// The attribute mapped to a field on its own keeps its lines and its link.
func TestDataFlow_AsAFieldOfItsOwn(t *testing.T) {
	spec := Spec{Minimization: MinSummary, Fields: []Row{{ID: "f", Direction: DirOut, Sync: SyncCreate,
		Source: Source{Kind: SourceAttr, Attr: "finding.data_flow"}, Target: Target{FieldID: "customfield_1", Schema: FieldSchema{Type: "string"}}}}}
	v := flowValues("Data flow:\n1. source, [a|b]\n1 more step. All steps in OpenCTEM: " + flowURL)
	got, _ := RenderOutbound(ObjectFinding, spec, v, nil, jiraOptions()).Fields["customfield_1"].(string)
	if got != "Data flow:\n1. source, \\[a\\|b\\]\n1 more step. All steps in OpenCTEM: "+flowURL {
		t.Fatalf("field:\n%s", got)
	}
}

func TestTemplate_PrefixFilter(t *testing.T) {
	tpl, err := ParseTemplate(ObjectFinding, `a{{ finding.tool | prefix:"\nTool: " }}{{ finding.cve_ids | join:" " | prefix:"\nCVE: " }}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := tpl.Render(Values{"finding.tool": Text("semgrep"), "finding.cve_ids": List()}); got != "a\nTool: semgrep" {
		t.Fatalf("got %q", got)
	}
}

// A template saved before renders what it rendered before.
func TestDataFlow_SavedTemplateIsUntouched(t *testing.T) {
	const saved = "Asset: {{ finding.asset_name | default:\"-\" }}\nLocation: {{ finding.location | default:\"-\" }}\nOpen in OpenCTEM: {{ finding.url }}"
	with := descriptionOf(t, MinFull, saved, flowValues("Data flow:\n1. source"))
	if with != descriptionOf(t, MinFull, saved, flowValues("")) || with != "Asset: api\nLocation: src/db.go:40\nOpen in OpenCTEM: "+flowURL {
		t.Fatalf("description:\n%s", with)
	}
}
