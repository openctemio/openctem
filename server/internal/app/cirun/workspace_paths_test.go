package cirun

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

func TestWorkspaceRelative_CICheckoutPaths(t *testing.T) {
	gitlab := checkoutMarkers("gitlab.example.com/group/sub/project")
	github := checkoutMarkers("github.com/acme/api")
	cases := []struct {
		name    string
		markers []string
		in      string
		want    string
	}{
		{"relative kept", gitlab, "src/a.py", "src/a.py"},
		{"dot slash", gitlab, "./src/a.py", "src/a.py"},
		{"backslashes", gitlab, `src\a.py`, "src/a.py"},
		{"gitlab docker builds dir", gitlab, "/builds/group/sub/project/src/a.py", "src/a.py"},
		{"gitlab file uri", gitlab, "file:///builds/group/sub/project/src/a.py", "src/a.py"},
		{"gitlab shell runner slot 0", gitlab, "/home/gitlab-runner/builds/Ab12xY/0/group/sub/project/src/a.py", "src/a.py"},
		{"gitlab shell runner slot 1", gitlab, "/home/gitlab-runner/builds/Ab12xY/1/group/sub/project/src/a.py", "src/a.py"},
		{"gitlab windows runner", gitlab, `C:\GitLab-Runner\builds\Ab12xY\0\group\sub\project\src\a.py`, "src/a.py"},
		{"github actions", github, "/home/runner/work/api/api/src/a.py", "src/a.py"},
		{"github actions windows", github, `D:\a\api\api\src\a.py`, "src/a.py"},
		{"github actions windows other case", github, `D:\a\API\API\src\a.py`, "src/a.py"},
		{"github org path", github, "/srv/ci/acme/api/src/a.py", "src/a.py"},
		{"unknown absolute kept", gitlab, "/opt/app/src/a.py", "/opt/app/src/a.py"},
		{"checkout itself kept", gitlab, "/builds/group/sub/project/", "/builds/group/sub/project/"},
		{"not a file uri kept", gitlab, "https://example.com/a.py", "https://example.com/a.py"},
		{"parent escape kept", gitlab, "../a.py", "../a.py"},
		{"no repository: relative cleaned", nil, "./a.py", "a.py"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := workspaceRelative(c.in, c.markers); got != c.want {
				t.Fatalf("workspaceRelative(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestCheckoutMarkers(t *testing.T) {
	if got := checkoutMarkers("example.com"); got != nil {
		t.Fatalf("host only: %v", got)
	}
	got := checkoutMarkers("gitlab.example.com/grp/proj")
	if len(got) != 2 || got[0] != "/grp/proj/" || got[1] != "/proj/proj/" {
		t.Fatalf("markers %v", got)
	}
	// A repository named like its group needs the one marker only.
	if got := checkoutMarkers("gitlab.example.com/x/x"); len(got) != 1 {
		t.Fatalf("markers %v", got)
	}
}

func TestRelativizeWorkspacePaths_EveryPathOfTheReport(t *testing.T) {
	abs := "/builds/acme/web/src/a.go"
	rep := &ctis.Report{
		Findings: []ctis.Finding{{
			Location:         &ctis.FindingLocation{Path: abs},
			RelatedLocations: []*ctis.FindingLocation{{Path: abs}, nil},
			DataFlow:         &ctis.DataFlow{Sources: []ctis.DataFlowLocation{{Path: abs}}, Sinks: []ctis.DataFlowLocation{{Path: abs}}},
			Stacks:           []*ctis.StackTrace{{Frames: []*ctis.StackFrame{{Location: &ctis.FindingLocation{Path: abs}}, nil}}, nil},
		}},
		Dependencies: []ctis.Dependency{{Locations: []ctis.DependencyLocation{{Path: "/builds/acme/web/go.mod"}}}},
	}
	if n := relativizeWorkspacePaths(rep, "github.com/acme/web"); n != 6 {
		t.Fatalf("changed %d paths, want 6", n)
	}
	f := rep.Findings[0]
	for _, p := range []string{f.Location.Path, f.RelatedLocations[0].Path, f.DataFlow.Sources[0].Path, f.DataFlow.Sinks[0].Path, f.Stacks[0].Frames[0].Location.Path} {
		if p != "src/a.go" {
			t.Fatalf("path %q, want src/a.go", p)
		}
	}
	if p := rep.Dependencies[0].Locations[0].Path; p != "go.mod" {
		t.Fatalf("dependency path %q", p)
	}
	if relativizeWorkspacePaths(nil, "github.com/acme/web") != 0 {
		t.Fatal("nil report")
	}
}

// A SARIF file a CI job uploads with the runner's absolute paths is keyed on
// the repository path, the same as the runner's own scan of that file.
func TestCIUpload_ExportPathsAreRepositoryRelative(t *testing.T) {
	f := newCIMapFixture(t) // run on github.com/acme/web
	sarif := []byte(`{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"semgrep","rules":[{"id":"r1"}]}},"results":[` +
		`{"ruleId":"r1","level":"error","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///home/runner/work/web/web/src/a.py"},"region":{"startLine":3}}}]},` +
		`{"ruleId":"r1","level":"error","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"./src/b.py"},"region":{"startLine":4}}}]}]}]}`)
	if _, err := f.svc.AcceptUpload(context.Background(), f.run, sarif, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ProcessUploadJob(context.Background(), f.queue.job); err != nil {
		t.Fatal(err)
	}
	if len(f.ing.reports) != 1 || len(f.ing.reports[0].Findings) != 2 {
		t.Fatalf("reports %+v", f.ing.reports)
	}
	for i, want := range []string{"src/a.py", "src/b.py"} {
		if got := f.ing.reports[0].Findings[i].Location.Path; got != want {
			t.Fatalf("finding %d path %q, want %q", i, got, want)
		}
	}
}

// Unicode case mapping can change a string's length in bytes (U+023A is two
// bytes, its lower case U+2C65 three; U+0130 lower-cases to two runes). The
// case-insensitive match must cut the path at an index of the path itself:
// an index taken from a lower-cased copy cut it in the wrong place, or past
// its end, which panicked the upload worker.
func TestWorkspaceRelative_MultibytePaths(t *testing.T) {
	github := checkoutMarkers("github.com/acme/api")
	gitlab := checkoutMarkers("gitlab.example.com/group/project")
	cases := []struct {
		name    string
		markers []string
		in      string
		want    string
	}{
		{"U+023A before the checkout", github, "/\u023a\u023a\u023a\u023a/API/API/x", "x"},
		{"U+023A only, no checkout", github, "/\u023a\u023a\u023a\u023a\u023a\u023a/a", "/\u023a\u023a\u023a\u023a\u023a\u023a/a"},
		{"U+023A filling the end", github, "/\u023a/API/API/" + "\u023a", "\u023a"},
		{"U+023A many, short tail", github, "/" + strings.Repeat("\u023a", 40) + "/API/API/a", "a"},
		{"U+0130 before the checkout", gitlab, "C:\\\u0130\u0130\\Group\\Project\\src\\a.py", "src/a.py"},
		{"U+0130 in the checkout name is not ASCII-folded", gitlab, "/builds/Gro\u0130p/project/a.py", "/builds/Gro\u0130p/project/a.py"},
		{"combining marks", github, "/home/runner/work/api/api/e\u0301\u0301/a\u0308.py", "e\u0301\u0301/a\u0308.py"},
		{"Kelvin sign never matches k", checkoutMarkers("github.com/acme/kit"), "/w/\u212aIT/\u212aIT/a.py", "/w/\u212aIT/\u212aIT/a.py"},
		{"invalid UTF-8 before the checkout", github, "/\xff\xfe/API/API/a.py", "a.py"},
		{"invalid UTF-8 in the tail", github, "/w/api/api/\xc3(.py", "\xc3(.py"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := workspaceRelative(c.in, c.markers); got != c.want {
				t.Fatalf("workspaceRelative(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestIndexFoldASCII(t *testing.T) {
	cases := []struct {
		s, sub string
		want   int
	}{
		{"/A/B/", "/a/b/", 0},
		{"x/API/api/", "/api/api/", 1},
		{"\u023a/API/", "/api/", 2},
		{"/\u0130/", "/i/", -1},
		{"ab", "abc", -1},
		{"abc", "", 0},
	}
	for _, c := range cases {
		if got := indexFoldASCII(c.s, c.sub); got != c.want {
			t.Errorf("indexFoldASCII(%q, %q) = %d, want %d", c.s, c.sub, got, c.want)
		}
	}
}

// FuzzWorkspaceRelative: any path a report carries is returned unchanged,
// or as a suffix of its cleaned form; it never panics.
func FuzzWorkspaceRelative(f *testing.F) {
	for _, s := range []string{
		"/builds/group/project/src/a.py", `D:\a\API\API\src\a.py`, "file:///builds/group/project/a",
		"/\u023a\u023a\u023a\u023a/API/API/x", "/\u0130/GROUP/PROJECT/a", "/w/e\u0301/api/api/a", "/\xff/api/api/\xfe",
		"../a", "./a", "", "https://example.com/a",
	} {
		f.Add(s, "github.com/acme/api")
		f.Add(s, "gitlab.example.com/group/project")
	}
	f.Fuzz(func(t *testing.T, p, repository string) {
		got := workspaceRelative(p, checkoutMarkers(repository))
		if got == p {
			return
		}
		c, _ := ctis.FlowPath(p)
		if c == "" || !strings.HasSuffix(c, got) {
			t.Fatalf("workspaceRelative(%q) = %q, not a suffix of the cleaned path %q", p, got, c)
		}
	})
}

// Rewriting paths changes no asset and no finding's asset: a report on
// another repository whose paths name the run's checkout is refused the
// same, and a converted report's finding on another asset is dropped the
// same, after the rewrite as before it. Both apply paths rewrite before
// scoping (applyCTIS -> applyReport -> ScopeReport; applyExportSlots ->
// ScopeImported).
func TestRelativizeWorkspacePaths_NeverChangesScope(t *testing.T) {
	run := &cirun.Run{Repository: "github.com/acme/web"}
	inCheckout := "/home/runner/work/web/web/src/a.go"
	ctisRep := func() *ctis.Report {
		return &ctis.Report{
			Assets: []ctis.Asset{{ID: "other", Type: ctis.AssetTypeRepository, Value: "github.com/evil/other"}},
			Findings: []ctis.Finding{{Title: "a", AssetRef: "other", Type: ctis.FindingTypeVulnerability, Severity: ctis.SeverityHigh,
				Location: &ctis.FindingLocation{Path: inCheckout}}},
		}
	}
	rep := ctisRep()
	if n := relativizeWorkspacePaths(rep, run.Repository); n != 1 {
		t.Fatalf("changed %d paths", n)
	}
	if rep.Findings[0].AssetRef != "other" || rep.Assets[0].Value != "github.com/evil/other" {
		t.Fatalf("rewrite touched the asset: %+v %+v", rep.Assets, rep.Findings[0])
	}
	if err := ScopeReport(rep, run); err != ErrReportOutOfScope {
		t.Fatalf("ScopeReport after rewrite: err = %v, want ErrReportOutOfScope", err)
	}

	imported := ctisRep()
	imported.Assets = append(imported.Assets, ctis.Asset{ID: "self", Type: ctis.AssetTypeRepository, Value: run.Repository})
	imported.Findings = append(imported.Findings, ctis.Finding{Title: "b", AssetRef: "self", Type: ctis.FindingTypeVulnerability,
		Severity: ctis.SeverityHigh, Location: &ctis.FindingLocation{Path: inCheckout}})
	relativizeWorkspacePaths(imported, run.Repository)
	dropped, err := ScopeImported(imported, run)
	if err != nil || dropped != 1 || len(imported.Findings) != 1 || imported.Findings[0].Title != "b" {
		t.Fatalf("ScopeImported after rewrite: dropped %d err %v findings %+v", dropped, err, imported.Findings)
	}
}

// End to end on the CTIS path: a report on another repository is refused
// even when its paths name the run's checkout, and a report on
// the run's repository with a multibyte path is applied, not a panic.
func TestCIUpload_CTISPathRewriteKeepsScope(t *testing.T) {
	report := func(repo, path string) []byte {
		p, _ := json.Marshal(path)
		return []byte(`{"version":"2.0","metadata":{"id":"` + ctis.NewReportID() + `","generated_at":"2026-11-01T00:00:00Z","channel":"scanner"},` +
			`"tool":{"name":"semgrep","techniques":["sast"]},` +
			`"assets":[{"id":"repo","type":"repository","value":"` + repo + `"}],` +
			`"findings":[{"type":"vulnerability","title":"t","severity":"high","asset_ref":"repo","location":{"path":` + string(p) + `}}]}`)
	}
	f := newCIMapFixture(t) // run on github.com/acme/web
	// Refused at accept, before the rewrite; the worker scopes again after
	// it (TestRelativizeWorkspacePaths_NeverChangesScope).
	if _, err := f.svc.AcceptUpload(context.Background(), f.run, report("github.com/evil/other", "/home/runner/work/web/web/a.go"), false, nil); !errors.Is(err, ErrReportOutOfScope) {
		t.Fatalf("other repository: err %v, want ErrReportOutOfScope", err)
	}
	if len(f.ing.reports) != 0 {
		t.Fatalf("other repository ingested %d reports", len(f.ing.reports))
	}

	f = newCIMapFixture(t)
	if _, err := f.svc.AcceptUpload(context.Background(), f.run, report("github.com/acme/web", "/\u023a\u023a\u023a\u023a/WEB/WEB/src/a.go"), false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ProcessUploadJob(context.Background(), f.queue.job); err != nil {
		t.Fatal(err)
	}
	if len(f.ing.reports) != 1 || f.ing.reports[0].Findings[0].Location.Path != "src/a.go" ||
		f.ing.reports[0].Findings[0].AssetRef != repoAssetRef {
		t.Fatalf("reports %+v", f.ing.reports)
	}
}
