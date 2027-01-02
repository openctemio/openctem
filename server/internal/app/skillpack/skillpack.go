// Package skillpack is the skills built into the server
// (server/docs/specs/agent-skills.md). files/ is a copy of one commit of
// their own repository (pack.lock.json), under a license of its own
// (files/LICENSE). Never change it here: scripts/skills_manifest.py replaces it.
//
// The text is the same for every organization and holds no data of one.
package skillpack

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

//go:embed all:files
var embedded embed.FS

// ZipRoot is the folder inside the archive of the whole package.
const ZipRoot = "openctem-skills"

const skillFile = "SKILL.md"

// commonFiles are read by every run of a job, so the guide holds them, where
// the skill has them. Small models open a file they are only sent to in about
// one run of four, so what decides the next step is here and not left out.
var commonFiles = []string{
	"references/working-rules.md", "references/openctem-tools.md", "references/openctem.md", "references/next-step.md",
}

const (
	// kindSkill is the one skill with a file for each kind of finding.
	kindSkill = "openctem-verify-findings"
	// fixSkill changes code, so its guide always says how to read a repository.
	fixSkill = "openctem-fix-findings"
	// repositoryFile holds those steps.
	repositoryFile = "references/repository.md"
	// MaxKinds is the most kinds a call names; one that wants more names none
	// and gets the files of all of them.
	MaxKinds = 4
)

// kindFiles are those files, by the name of the kind.
var kindFiles = []struct{ kind, file string }{
	{"web", "references/web-and-network.md"},
	{"port", "references/open-port.md"},
	{"package", "references/package.md"},
	{"code", "references/code.md"},
	{"secret", "references/secret.md"},
	{"configuration", "references/configuration.md"},
	{"pentest", "references/pentest.md"},
	{"reported_fixed", "references/reported-fixed.md"},
	{"requests", "references/waiting-requests.md"},
}

// Kinds are the kinds of finding Bundle takes.
func Kinds() []string {
	out := make([]string, len(kindFiles))
	for i, k := range kindFiles {
		out[i] = k.kind
	}
	return out
}

// Text is text that was compiled into the server. Its content cannot be set
// from outside this package, so a value of this type never holds data of an
// organization or of a scanned system.
type Text struct{ s string }

func (t Text) String() string { return t.s }

// MarshalJSON writes the text as a string.
func (t Text) MarshalJSON() ([]byte, error) { return json.Marshal(t.s) }

// Skill is one skill.
type Skill struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Summary is the first sentence of the description.
	Summary string `json:"description"`
	// Files are the files the instructions point to, for Pack.File.
	Files []string `json:"files"`
	// Guide is the skill to read without installing it: the instructions, the
	// files the job reads, and how to get the others. Those are needed for
	// some work only.
	Guide Text `json:"-"`
}

// Pack is the whole package.
type Pack struct {
	Version string  `json:"version"`
	Skills  []Skill `json:"skills"`
	files   map[string][]byte
	names   []string
}

// Default is the embedded package. A broken one is a build error: loading it
// fails every test of every package that imports it.
var Default = mustLoad()

func mustLoad() *Pack {
	p, err := load(embedded)
	if err != nil {
		panic("skillpack: " + err.Error())
	}
	return p
}

func load(src fs.FS) (*Pack, error) {
	p := &Pack{files: map[string][]byte{}}
	err := fs.WalkDir(src, "files", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(src, name)
		rel := strings.TrimPrefix(name, "files/")
		p.files[rel] = b
		p.names = append(p.names, rel) // WalkDir is sorted
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(p.files["manifest.json"], p); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	if len(p.Skills) == 0 {
		return nil, fmt.Errorf("manifest.json lists no skill")
	}
	for i := range p.Skills {
		s := &p.Skills[i]
		dir := "skills/" + s.Name + "/"
		s.Files = []string{}
		for _, f := range p.names {
			if ref, ok := strings.CutPrefix(f, dir); ok && ref != skillFile {
				s.Files = append(s.Files, ref)
			}
		}
		// Without kinds named, the guide holds the files of all of them.
		var extra []string
		for _, k := range kindFiles {
			if s.Name == kindSkill && slices.Contains(s.Files, k.file) {
				extra = append(extra, k.file)
			}
		}
		if s.Name == fixSkill {
			extra = append(extra, repositoryFile)
		}
		guide, err := p.guide(*s, extra...)
		if err != nil {
			return nil, err
		}
		s.Guide = Text{guide}
	}
	return p, nil
}

// guide is SKILL.md without its header, then the common files and those in
// extra, each under its name, then how to get the rest.
func (p *Pack) guide(s Skill, extra ...string) (string, error) {
	rest, ok := strings.CutPrefix(string(p.files["skills/"+s.Name+"/"+skillFile]), "---\n")
	_, body, end := strings.Cut(rest, "\n---\n")
	if !ok || !end {
		return "", fmt.Errorf("%s: %s has no header", s.Name, skillFile)
	}
	guide := strings.TrimSpace(body) + "\n"
	var others []string
	for _, f := range s.Files {
		if !slices.Contains(commonFiles, f) && !slices.Contains(extra, f) {
			others = append(others, f)
		}
	}
	for _, f := range slices.Concat(commonFiles, extra) {
		if slices.Contains(s.Files, f) {
			guide += "\n# File: " + f + "\n\n" + strings.TrimSpace(string(p.files["skills/"+s.Name+"/"+f])) + "\n"
		}
	}
	if len(others) > 0 {
		guide += fmt.Sprintf("\n---\n\nFiles not included here: %s. Ask for one with file only when you need it: "+
			"{\"name\": %q, \"file\": %q}.\n", strings.Join(others, ", "), s.Name, others[0])
	}
	return guide, nil
}

// readInCode are the kinds that are checked by reading the repository.
var readInCode = []string{"code", "configuration"}

// Bundle is the guide of a skill with, of the files for each kind of finding,
// only those of kinds. When all of them are read in code, the steps for reading a
// repository come too; beside other kinds there is no room for them. Without kinds it is the whole guide. Only one skill has
// such files; the others give their guide. A kind outside Kinds, or more than
// MaxKinds, gives nothing.
func (p *Pack) Bundle(skill string, kinds []string) (Text, bool) {
	s, ok := p.Find(skill)
	if !ok {
		return Text{}, false
	}
	if skill != kindSkill || len(kinds) == 0 {
		return s.Guide, true
	}
	var extra []string
	for _, k := range kindFiles {
		if slices.Contains(kinds, k.kind) && slices.Contains(s.Files, k.file) {
			extra = append(extra, k.file)
		}
	}
	// Every kind asked for found its file, and none was asked twice.
	if len(extra) != len(kinds) || len(extra) > MaxKinds {
		return Text{}, false
	}
	if !slices.ContainsFunc(kinds, func(k string) bool { return !slices.Contains(readInCode, k) }) {
		extra = append(extra, repositoryFile)
	}
	guide, err := p.guide(s, extra...)
	return Text{guide}, err == nil
}

// File is one of the files of a skill.
func (p *Pack) File(skill, file string) (Text, bool) {
	s, ok := p.Find(skill)
	if !ok || !slices.Contains(s.Files, file) {
		return Text{}, false
	}
	return Text{string(p.files["skills/"+skill+"/"+file])}, true
}

// Find returns the skill of that name.
func (p *Pack) Find(name string) (Skill, bool) {
	for _, s := range p.Skills {
		if s.Name == name {
			return s, true
		}
	}
	return Skill{}, false
}

// Zip is the whole package in one folder.
func (p *Pack) Zip() ([]byte, error) { return p.zip("", ZipRoot) }

// SkillZip is the folder of one skill, for applications that take one skill
// for each file.
func (p *Pack) SkillZip(name string) ([]byte, error) {
	if _, ok := p.Find(name); !ok {
		return nil, fmt.Errorf("%w: no such skill", shared.ErrNotFound)
	}
	return p.zip("skills/"+name+"/", name)
}

// zip packs the files below prefix into the folder root. The same files give
// the same bytes.
func (p *Pack) zip(prefix, root string) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range p.names {
		rel, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		h := &zip.FileHeader{Name: path.Join(root, rel), Method: zip.Deflate, Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(0o644)
		f, err := w.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(p.files[name]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
