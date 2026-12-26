package skillpack

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/openctemio/openctem/server/internal/testneed"
)

// The embedded copy is the repository's skills/ folder, byte for byte.
func TestEmbeddedCopyMatchesRoot(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..", "skills")
	if _, err := os.Stat(root); err != nil {
		testneed.Skipf(t, "no repository skills/ next to this module: %v", err)
	}
	const again = "run python3 scripts/skills_manifest.py"
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		want, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		if got, ok := Default.files[filepath.ToSlash(rel)]; !ok || !bytes.Equal(got, want) {
			t.Errorf("%s differs from its copy in files/; %s", rel, again)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != len(Default.files) {
		t.Errorf("files/ has %d files, skills/ has %d; %s", len(Default.files), n, again)
	}
}

func unzip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		out[f.Name] = string(text)
	}
	return out
}

func TestZip_IsTheWholeFolderAndStaysTheSame(t *testing.T) {
	a, err := Default.Zip()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Default.Zip()
	if !bytes.Equal(a, b) {
		t.Error("two archives of the same files differ")
	}
	got := unzip(t, a)
	if len(got) != len(Default.files) {
		t.Errorf("%d files in the archive, want %d", len(got), len(Default.files))
	}
	for name, want := range Default.files {
		if got[ZipRoot+"/"+name] != string(want) {
			t.Errorf("%s is missing or differs", name)
		}
	}
}

func TestSkillZip_HoldsOneSkillFolder(t *testing.T) {
	for _, s := range Default.Skills {
		b, err := Default.SkillZip(s.Name)
		if err != nil {
			t.Fatal(err)
		}
		got := unzip(t, b)
		if got[s.Name+"/SKILL.md"] == "" {
			t.Errorf("%s: no SKILL.md in its folder", s.Name)
		}
		for name := range got {
			if !strings.HasPrefix(name, s.Name+"/") {
				t.Errorf("%s: holds %s", s.Name, name)
			}
		}
	}
	for _, name := range []string{"", "x", "../openctem-check-cve", "openctem-check-cve/"} {
		if _, err := Default.SkillZip(name); err == nil {
			t.Errorf("%q gave an archive", name)
		}
	}
}

// The guide is complete without the folder: no header, and every file the
// instructions point to is below them.
func TestGuide_IsCompleteWithoutTheFolder(t *testing.T) {
	var names []string
	for _, s := range Default.Skills {
		names = append(names, s.Name)
		text := s.Guide.String()
		if strings.HasPrefix(text, "---") || strings.Contains(text, "openctem-min-version") {
			t.Errorf("%s: the guide holds the header", s.Name)
		}
		if !strings.Contains(text, "The file references/answer-example.md:") {
			t.Errorf("%s: the guide misses its example", s.Name)
		}
		if s.Summary == "" || s.Version == "" {
			t.Errorf("%s: summary %q, version %q", s.Name, s.Summary, s.Version)
		}
	}
	if !slices.IsSorted(names) {
		t.Errorf("order %v", names)
	}
}

func TestLoad_RefusesABrokenPackage(t *testing.T) {
	for label, src := range map[string]fstest.MapFS{
		"no manifest": {"files/README.md": {Data: []byte("x")}},
		"no skill":    {"files/manifest.json": {Data: []byte(`{"version":"1.0.0"}`)}},
		"missing":     {"files/manifest.json": {Data: []byte(`{"skills":[{"name":"openctem-x"}]}`)}},
	} {
		if _, err := load(src); err == nil {
			t.Errorf("%s: loaded", label)
		}
	}
}
