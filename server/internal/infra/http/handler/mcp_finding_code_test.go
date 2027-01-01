package handler

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const codeRepo = "git.example.com/team/shop"

// noEvidence is a store with nothing in it.
type noEvidence struct{}

func (noEvidence) ForAI(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]evidencedom.ForAI, error) {
	out := map[shared.ID]evidencedom.ForAI{}
	for _, id := range ids {
		out[id] = evidencedom.ForAI{}
	}
	return out, nil
}

func (noEvidence) CountForAI(context.Context, shared.ID, shared.ID) (int, error) { return 0, nil }

// codeHandler is get_finding with the real details, for a static analysis
// finding of a repository.
func codeHandler(t *testing.T, path string) (*MCPHandler, *fakeFindingReader, *vulnerability.Finding) {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.MustIDFromString(detailsTenant), shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	f.SetLocation(path, 14, 14, 0, 0)
	f.SetSnippet("rows = db.execute(q)")
	f.SetContextSnippet("# " + strings.Repeat("a", 1500) + "\nrows = db.execute(q)\n# the end")
	f.SetContextStartLine(13)
	f.SetBranchInfo("main", "0123456789abcdef0123456789abcdef01234567")
	repo, err := assetdom.NewAsset(codeRepo, assetdom.AssetTypeRepository, assetdom.CriticalityHigh)
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeFindingReader{finding: f}
	h := newTestMCP(fr)
	h.assets = &oneAsset{asset: repo}
	details := findingdetails.NewService(noEvidence{}, nil, nil)
	details.SetSecretPlaces(codeviewtest.Places{})
	h.SetFindingDetails(details, 0)
	return h, fr, f
}

const withCode = `{` + findingArg + `,"include":["location","evidence"]}`

func TestMCPGetFinding_Code(t *testing.T) {
	h, _, _ := codeHandler(t, "app/db.py")
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withCode)
	d := detailsOf(out)
	loc, _ := d["location"].(map[string]any)
	ev, _ := d["evidence"].(map[string]any)
	around, _ := ev["around"].(map[string]any)
	text, _ := around["text"].(string)
	// The short cap of the guard (1,024 characters) does not cut the lines.
	if failed || loc["repository"] != codeRepo || loc["branch"] != "main" || around["first_line"] != float64(13) || !strings.HasSuffix(text, "# the end") {
		t.Fatalf("%v", out)
	}
	a, _ := out["code_access"].(map[string]any)
	if a["recorded"] != "around" || a["complete"] != false || a["pinned"] != true {
		t.Errorf("code_access: %v", a)
	}
	if out, _ := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", `{`+findingArg+`}`); out["code_access"] != nil {
		t.Errorf("said without evidence: %v", out["code_access"])
	}
}

func TestMCPGetFinding_CodeFollowsTheSwitch(t *testing.T) {
	check := func(name string, out map[string]any) {
		t.Helper()
		text, _ := out["text"].(string)
		if out["code_access"] != nil || detailsOf(out) != nil || strings.Contains(text, "db.execute") || strings.Contains(text, `"repository"`) || strings.Contains(text, `"commit"`) {
			t.Errorf("%s: %s", name, text)
		}
	}
	for name, access := range map[string]mcpoauthapp.DetailsAccess{"off": mcpoauthapp.DetailsOff, "no consent": mcpoauthapp.DetailsNotConsented, "key": "key"} {
		h, _, _ := codeHandler(t, "app/db.py")
		out, _ := callAs(t, h, access, "get_finding", withCode)
		check(name, out)
	}
	h, fr, _ := codeHandler(t, "app/db.py")
	fr.scopeErr = shared.ErrNotFound // out of the data scope, or of another organization
	out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withCode)
	if !failed {
		t.Errorf("a hidden finding was read: %v", out)
	}
	check("out of scope", out)
}

func TestCodeAccess_OnlyFixedValues(t *testing.T) {
	fixed := []string{"around", "line", "none", "clone", "own_git", "not_sent", "not_in_repository"}
	for _, path := range []string{"app/db.py", "-x", ":x", "a;b", "$(x)", "../x", "a..b", "/etc/passwd", "a\nb"} {
		h, _, f := codeHandler(t, path)
		out, failed := callAs(t, h, mcpoauthapp.DetailsAllowed, "get_finding", withCode)
		a, _ := out["code_access"].(map[string]any)
		if failed || a == nil {
			t.Fatalf("%q: %v", path, out)
		}
		for k, v := range a {
			values, _ := v.([]any)
			if s, ok := v.(string); ok && k != "say" {
				values = []any{s}
			}
			for _, s := range values {
				if !slices.Contains(fixed, s.(string)) {
					t.Errorf("%q: %s = %v", path, k, s)
				}
			}
		}
		if (a["also"] != nil) != (path == "app/db.py") {
			t.Errorf("%q: also = %v", path, a["also"])
		}
		loc, _ := detailsOf(out)["location"].(map[string]any)
		if loc["file"] == nil {
			t.Errorf("%q: the file is not shown: %v", f.FilePath(), loc)
		}
		if say, _ := a["say"].(string); strings.Contains(say, path) && path != "a..b" {
			t.Errorf("%q: the path is in a sentence: %s", path, say)
		}
		if _, err := json.Marshal(a); err != nil {
			t.Fatal(err)
		}
	}
}

// The texts of a data flow keep the long cap of code on the way out.
func TestGuard_DataFlowKeepsItsTexts(t *testing.T) {
	long := strings.Repeat("x = 1\n", 300)
	d := findingdetails.Details{Evidence: &findingdetails.Texts{Flow: &findingdetails.DataFlow{
		Steps: long, Code: []findingdetails.FlowCode{{File: "a.py", Label: "Code of step 1", Text: long}},
	}}}
	got := guardUntrusted(d).(map[string]any)["evidence"].(map[string]any)["flow"].(map[string]any)
	code := got["code"].([]any)[0].(map[string]any)
	if len(got["steps"].(string)) < 1500 || len(code["text"].(string)) < 1500 {
		t.Errorf("cut: %d, %d", len(got["steps"].(string)), len(code["text"].(string)))
	}
	short := eachText(d, func(name, s string) string {
		if name != "flow" {
			return s
		}
		return ""
	})
	if short.Evidence != nil {
		t.Errorf("%+v", short.Evidence.Flow)
	}
}
