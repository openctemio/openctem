package cirun

import (
	"context"
	"testing"

	"github.com/openctemio/ctis/v2"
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
