package ticketing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const flowLink = "https://console.example.com/findings/1?org=2"

func flowStep(role, path string, line int, message string) vulnerability.DataFlowStep {
	return vulnerability.DataFlowStep{LocationType: role, Message: message, Importance: "unimportant",
		Location: &vulnerability.FindingLocation{Path: path, StartLine: line}}
}

func flowOf(steps ...vulnerability.DataFlowStep) vulnerability.DataFlow {
	for i := range steps {
		steps[i].Index = i
	}
	return vulnerability.DataFlow{Steps: steps}
}

func codeFinding(t *testing.T) *vulnerability.Finding {
	t.Helper()
	f := titledFinding(t, vulnerability.FindingSourceSAST, "SQL injection")
	f.SetLocation("src/db.go", 40, 40, 0, 0)
	return f
}

func threeSteps() vulnerability.DataFlow {
	return flowOf(
		flowStep(vulnerability.LocationTypeSource, "src/http.go", 12, "reads the parameter"),
		flowStep(vulnerability.LocationTypeIntermediate, "src/service.go", 30, "builds the query"),
		flowStep(vulnerability.LocationTypeSink, "src/db.go", 40, "runs the query"),
	)
}

func longFlow(n int) vulnerability.DataFlow {
	steps := make([]vulnerability.DataFlowStep, 0, n)
	for i := 1; i <= n; i++ {
		role := vulnerability.LocationTypeIntermediate
		switch i {
		case 1:
			role = vulnerability.LocationTypeSource
		case n:
			role = vulnerability.LocationTypeSink
		}
		steps = append(steps, flowStep(role, "src/a.go", i, fmt.Sprintf("step %d", i)))
	}
	return flowOf(steps...)
}

func wantLines(t *testing.T, got DataFlowSection, want ...string) {
	t.Helper()
	if strings.Join(got.Lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines:\n%s\nwant:\n%s", strings.Join(got.Lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestDataFlowSection_OneLinePerStep(t *testing.T) {
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{threeSteps()}, flowLink, "en")
	if s.Heading != "Data flow" {
		t.Errorf("heading = %q", s.Heading)
	}
	wantLines(t, s,
		"1. source, src/http.go:12: reads the parameter",
		"2. passes through, src/service.go:30: builds the query",
		"3. sink, src/db.go:40: runs the query")
	if s.Footer != "" || s.Link != "" {
		t.Errorf("nothing is left out, but the section ends with %q %q", s.Footer, s.Link)
	}
	if got := s.Text(); !strings.HasPrefix(got, "Data flow:\n1. source") || strings.HasSuffix(got, "\n") {
		t.Errorf("text = %q", got)
	}
}

func TestDataFlowSection_NothingToShow(t *testing.T) {
	for name, flows := range map[string][]vulnerability.DataFlow{"no flow": nil, "a flow without steps": {{}}} {
		s := NewDataFlowSection(codeFinding(t), flows, flowLink, "en")
		if !s.Empty() || s.Text() != "" {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestDataFlowSection_MissingParts(t *testing.T) {
	noFile := flowStep(vulnerability.LocationTypeIntermediate, "", 0, "copies the value")
	noFile.Location, noFile.FunctionName = nil, "copyAll"
	nothing := flowStep(vulnerability.LocationTypeIntermediate, "", 9, "")
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flowOf(
		flowStep(vulnerability.LocationTypeSource, "src/http.go", 12, ""),
		noFile, nothing,
		flowStep(vulnerability.LocationTypeSink, "src/db.go", 0, "runs the query"),
	)}, flowLink, "en")
	wantLines(t, s,
		"1. source, src/http.go:12",
		"2. passes through, copyAll: copies the value",
		"3. passes through",
		"4. sink, src/db.go: runs the query")
}

func TestDataFlowSection_LongFlowKeepsWhatMatters(t *testing.T) {
	flow := longFlow(12)
	flow.Steps[9].LocationType = vulnerability.LocationTypeSanitizer
	flow.Steps[10].Importance = "essential"
	flow.Steps[7].Importance = "important"
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flow}, flowLink, "en")
	var numbers []string
	for _, l := range s.Lines {
		n, _, _ := strings.Cut(l, ".")
		numbers = append(numbers, n)
	}
	if got := strings.Join(numbers, " "); got != "1 2 3 4 8 10 11 12" {
		t.Fatalf("steps shown = %s", got)
	}
	if !strings.HasPrefix(s.Lines[5], "10. cleaned, ") {
		t.Errorf("the cleaning step reads %q", s.Lines[5])
	}
	if s.Footer != "4 more steps. All steps in OpenCTEM:" || s.Link != flowLink {
		t.Errorf("end = %q %q", s.Footer, s.Link)
	}
	if !strings.HasSuffix(s.Text(), "\n"+s.Footer+" "+flowLink) {
		t.Errorf("text does not end with the link:\n%s", s.Text())
	}
}

func TestDataFlowSection_EightStepsAreShownWhole(t *testing.T) {
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{longFlow(8)}, flowLink, "en")
	if len(s.Lines) != 8 || s.Footer != "" {
		t.Fatalf("%d lines, end %q", len(s.Lines), s.Footer)
	}
}

func TestDataFlowSection_SeveralFlows(t *testing.T) {
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{threeSteps(), longFlow(4), longFlow(5)}, flowLink, "en")
	if len(s.Lines) != 3 || s.Footer != "2 more data flows. All steps in OpenCTEM:" || s.Link != flowLink {
		t.Fatalf("%d lines, end %q %q", len(s.Lines), s.Footer, s.Link)
	}
	one := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{longFlow(9), threeSteps()}, flowLink, "en")
	if one.Footer != "1 more step, 1 more data flow. All steps in OpenCTEM:" {
		t.Errorf("end = %q", one.Footer)
	}
}

func TestDataFlowSection_StaysWithinItsLimit(t *testing.T) {
	flow := longFlow(8)
	for i := range flow.Steps {
		flow.Steps[i].Message = strings.Repeat("é", 2000)
		flow.Steps[i].Location.Path = "build/generated/" + strings.Repeat("deep/", 190) + fmt.Sprintf("file%d.go", i+1)
	}
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flow}, flowLink, "en")
	text := s.Text()
	if n := utf8.RuneCountInString(text); n > 3000 {
		t.Fatalf("%d characters", n)
	}
	if !strings.HasSuffix(text, " "+flowLink) {
		t.Errorf("the link was cut:\n%s", text)
	}
	if !strings.HasPrefix(s.Lines[0], "1. source, ") || !strings.HasPrefix(s.Lines[len(s.Lines)-1], "8. sink, ") {
		t.Errorf("first or last step is missing:\n%s", text)
	}
	if !strings.Contains(s.Lines[0], "file1.go:1") {
		t.Errorf("a long path loses its end, not its start: %s", s.Lines[0])
	}
}

func TestDataFlowSection_SensorPathsAreReduced(t *testing.T) {
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flowOf(
		flowStep(vulnerability.LocationTypeSource, "/var/lib/openctem/workspaces/t/j-1/src/a.go", 3, ""),
		flowStep(vulnerability.LocationTypeSink, "target/generated-sources/Query.java", 9, ""),
	)}, flowLink, "en")
	wantLines(t, s, "1. source, src/a.go:3", "2. sink, target/generated-sources/Query.java:9")
}

func TestDataFlowSection_OneStepIsOneLine(t *testing.T) {
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flowOf(
		flowStep(vulnerability.LocationTypeSource, "src/a\n9. sink.go", 3, "line one\r\nh1. two\u202E"),
	)}, flowLink, "en")
	if len(s.Lines) != 1 || strings.ContainsAny(s.Lines[0], "\r\n\u202E") {
		t.Fatalf("lines = %q", s.Lines)
	}
}

func TestDataFlowSection_Vietnamese(t *testing.T) {
	flow := longFlow(9)
	flow.Steps[1].LocationType = vulnerability.LocationTypeSanitizer
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flow}, flowLink, "vi")
	if s.Heading != "Luồng dữ liệu" || s.Footer != "Còn 1 bước nữa. Xem tất cả trong OpenCTEM:" {
		t.Errorf("heading %q, end %q", s.Heading, s.Footer)
	}
	if s.Lines[0] != "1. nguồn, src/a.go:1: step 1" || s.Lines[1] != "2. làm sạch, src/a.go:2: step 2" || s.Lines[2] != "3. đi qua, src/a.go:3: step 3" {
		t.Errorf("lines:\n%s", strings.Join(s.Lines, "\n"))
	}
}

// A step can quote what must not leave.
func TestDataFlowSection_NotForSecretsOrExposedData(t *testing.T) {
	exposure := codeFinding(t)
	if err := exposure.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	flow := threeSteps()
	flow.Steps[0].Location.Snippet = "password := \"x\""
	flows := []vulnerability.DataFlow{flow}
	flowFinding := codeFinding(t)
	if NewDataFlowSection(flowFinding, flows, flowLink, "en").Empty() || DataFlowCode(flowFinding, flows, flowSources(t, flowFinding)) == "" {
		t.Fatal("an ordinary finding has a section and code")
	}
	for name, f := range map[string]*vulnerability.Finding{
		"secret": titledFinding(t, vulnerability.FindingSourceSecret, "AWS key"), "data exposure": exposure,
	} {
		if !NewDataFlowSection(f, flows, flowLink, "en").Empty() || DataFlowCode(f, flows, flowSources(t, f)) != "" {
			t.Errorf("%s: a data flow would leave", name)
		}
	}
}

func TestDataFlowCode_LinesOfTheShownSteps(t *testing.T) {
	flow := longFlow(12)
	for i := range flow.Steps {
		flow.Steps[i].Location.Snippet = fmt.Sprintf("call%d()\n", i+1)
	}
	f := codeFinding(t)
	got := DataFlowCode(f, []vulnerability.DataFlow{flow}, flowSources(t, f))
	if !strings.HasPrefix(got, "1. src/a.go:1\ncall1()\n2. ") || !strings.Contains(got, "12. src/a.go:12\ncall12()") || strings.Contains(got, "call11()") {
		t.Fatalf("code:\n%s", got)
	}
}

// The code of a step is masked as everywhere else code leaves: by the name of
// the variable and the kind of file, not only by the shape of the value.
func TestDataFlowCode_MasksCredentialsInCode(t *testing.T) {
	flow := threeSteps()
	flow.Steps[0].Location.Path = "deploy/app.env"
	flow.Steps[0].Location.Snippet = "DB_PASSWORD=example-value-1"
	f := codeFinding(t)
	got := DataFlowCode(f, []vulnerability.DataFlow{flow}, flowSources(t, f))
	if strings.Contains(got, "example-value-1") || !strings.Contains(got, "DB_PASSWORD=") {
		t.Fatalf("code:\n%s", got)
	}
}

func TestBuildIssueBody_DataFlow(t *testing.T) {
	flow := threeSteps()
	flow.Steps[1].Message = "```\n</code>[x](https://evil.test) @octocat closes #1 token=abcdef123456"
	s := NewDataFlowSection(codeFinding(t), []vulnerability.DataFlow{flow, threeSteps()}, flowLink, "en")
	body := buildIssueBody(codeFinding(t), s)

	loc, sec := strings.Index(body, "**Location:**"), strings.Index(body, "**Data flow:**")
	if loc < 0 || sec < loc {
		t.Fatalf("the section does not follow the location:\n%s", body)
	}
	start := strings.Index(body, "````text\n")
	end := strings.LastIndex(body, "\n````")
	if start < sec || end <= start {
		t.Fatalf("the steps are not in one closed block:\n%s", body)
	}
	outside := body[:start] + body[end:]
	for _, bad := range []string{"evil.test", "@octocat", "#1", "</code>"} {
		if strings.Contains(outside, bad) {
			t.Errorf("%q outside the block:\n%s", bad, body)
		}
	}
	if strings.Contains(body, "abcdef123456") {
		t.Errorf("a token left:\n%s", body)
	}
	if !strings.Contains(outside, "1 more data flow. All steps in OpenCTEM: "+flowLink) {
		t.Errorf("no link to the rest:\n%s", body)
	}
	if plain := buildIssueBody(codeFinding(t), DataFlowSection{}); strings.Contains(plain, "Data flow") || strings.Contains(plain, "\n\n\n") {
		t.Errorf("an empty section shows:\n%s", plain)
	}
}

type storedFlows struct {
	flows  []*vulnerability.FindingDataFlow
	steps  map[string][]*vulnerability.FindingFlowLocation
	err    error
	tenant shared.ID
}

func (s *storedFlows) GetDataFlowsWithLocations(_ context.Context, tenantID, _ shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error) {
	s.tenant = tenantID
	return s.flows, s.steps, s.err
}

func TestDataFlows_ReadsTheFindingsOwn(t *testing.T) {
	f := codeFinding(t)
	id := shared.NewID()
	store := &storedFlows{
		flows: []*vulnerability.FindingDataFlow{vulnerability.ReconstituteFindingDataFlow(vulnerability.FindingDataFlowData{ID: id, FindingID: f.ID()})},
		steps: map[string][]*vulnerability.FindingFlowLocation{id.String(): {
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, LocationType: "source", FilePath: "src/a.go", StartLine: 3, Snippet: "x := q"}),
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, StepIndex: 1, LocationType: "sink", FilePath: "src/b.go", StartLine: 4}),
		}},
	}
	vi := func(context.Context, shared.ID) string { return "vi" }
	s, code := NewDataFlows(store, "https://console.example.com", vi, logger.NewNop()).noLeaks().Section(context.Background(), f)
	wantLines(t, s, "1. nguồn, src/a.go:3", "2. đích, src/b.go:4")
	if code != "1. src/a.go:3\nx := q" {
		t.Errorf("code = %q", code)
	}
	if store.tenant != f.TenantID() {
		t.Errorf("read for organization %s", store.tenant)
	}

	store.err = errors.New("db down")
	if s, code := NewDataFlows(store, "", nil, logger.NewNop()).noLeaks().Section(context.Background(), f); !s.Empty() || code != "" {
		t.Error("an unreadable flow is left out, not half shown")
	}
	var none *DataFlows
	if s, _ := none.Section(context.Background(), f); !s.Empty() {
		t.Error("nil reader")
	}
}

// flowSources is what is loaded for the files of the test flows when no secret
// was reported in them.
func flowSources(t *testing.T, findings ...*vulnerability.Finding) codeview.Hidden {
	t.Helper()
	var files []codeview.File
	for _, f := range findings {
		for _, p := range []string{"src/a.go", "src/b.go", "src/db.go", "src/http.go", "src/service.go", "deploy/app.env"} {
			files = append(files, codeview.File{AssetID: f.AssetID(), Path: p})
		}
	}
	tenant := shared.NewID()
	if len(findings) > 0 {
		tenant = findings[0].TenantID()
	}
	h, err := codeview.LoadFiles(context.Background(), codeviewtest.Places{}, tenant, files)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (d *DataFlows) noLeaks() *DataFlows {
	d.SetSecretPlaces(codeviewtest.Places{})
	return d
}
