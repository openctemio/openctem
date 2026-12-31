package skillpack

import (
	"archive/zip"
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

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

// The guide works without the folder: no header, and each file is either in it
// or named with the way to get it.
func TestGuide_WorksWithoutTheFolder(t *testing.T) {
	var names []string
	for _, s := range Default.Skills {
		names = append(names, s.Name)
		text := s.Guide.String()
		if strings.HasPrefix(text, "---") || strings.Contains(text, "openctem-min-version") {
			t.Errorf("%s: the guide holds the header", s.Name)
		}
		_, rest, listed := strings.Cut(text, "\nFiles not included here: ")
		if listed && !strings.Contains(rest, `{"name": "`+s.Name+`", "file": "`) {
			t.Errorf("%s: the guide does not say how to get a file", s.Name)
		}
		list, _, _ := strings.Cut(rest, ". Ask")
		for _, f := range s.Files {
			got, ok := Default.File(s.Name, f)
			in := strings.Contains(text, "\n# File: "+f+"\n")
			if in == slices.Contains(strings.Split(list, ", "), f) || !ok || got.String() != string(Default.files["skills/"+s.Name+"/"+f]) {
				t.Errorf("%s: %s is neither in the guide nor named, or both, or cannot be read", s.Name, f)
			}
		}
		if len(s.Files) == 0 || s.Summary == "" || s.Version == "" {
			t.Errorf("%s: %d files, summary %q, version %q", s.Name, len(s.Files), s.Summary, s.Version)
		}
	}
	if !slices.IsSorted(names) {
		t.Errorf("order %v", names)
	}
}

// Bundle takes names and kinds out of fixed lists only.
func TestBundle_TakesOnlyFixedKinds(t *testing.T) {
	const verify = "openctem-verify-findings"
	for _, kind := range Kinds() {
		if text, ok := Default.Bundle(verify, []string{kind}); !ok || text.String() == "" {
			t.Errorf("%s: no file for it in the package", kind)
		}
	}
	all, _ := Default.Bundle(verify, nil)
	for _, k := range kindFiles {
		if !strings.Contains(all.String(), "\n# File: "+k.file+"\n") {
			t.Errorf("without kinds: no %s", k.file)
		}
	}
	for _, kinds := range [][]string{{""}, {"SKILL.md"}, {"../code"}, {"web", "x"}, Kinds()[:5]} {
		if text, ok := Default.Bundle(verify, kinds); ok || text.String() != "" {
			t.Errorf("%q gave %d characters", kinds, len(text.String()))
		}
	}
	if text, ok := Default.Bundle("x", nil); ok || text.String() != "" {
		t.Error("an unknown skill gave a text")
	}
}

// Only a file of that skill, by its exact name.
func TestFile_IsNoWayToOtherFiles(t *testing.T) {
	one, other := Default.Skills[0], Default.Skills[1]
	for _, c := range [][2]string{
		{one.Name, ""}, {one.Name, "SKILL.md"}, {one.Name, "../" + other.Name + "/SKILL.md"}, {one.Name, "../../LICENSE"},
		{one.Name, "references/../SKILL.md"}, {one.Name, "references"}, {"", "LICENSE"}, {"..", "LICENSE"}, {"x", one.Files[0]},
	} {
		if text, ok := Default.File(c[0], c[1]); ok || text.String() != "" {
			t.Errorf("%q gave %d characters", c, len(text.String()))
		}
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
