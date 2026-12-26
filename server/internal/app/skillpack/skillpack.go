// Package skillpack is the skills built into the server: a copy of the
// repository's skills/ folder (server/docs/specs/agent-skills.md), embedded at
// build time.
//
// skills/ lives outside the Go module, and an embed pattern cannot reach
// outside the module. So scripts/skills_manifest.py writes a byte-for-byte
// copy into files/, its --check fails CI while the two differ, and
// TestEmbeddedCopyMatchesRoot fails the Go tests too.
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
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

//go:embed all:files
var embedded embed.FS

// ZipRoot is the folder inside the archive of the whole package.
const ZipRoot = "openctem-skills"

const skillFile = "SKILL.md"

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
	// Guide is the skill to read without installing it: the instructions
	// with the files they point to below them.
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
		guide, err := p.guide(p.Skills[i].Name)
		if err != nil {
			return nil, err
		}
		p.Skills[i].Guide = Text{guide}
	}
	return p, nil
}

// guide is SKILL.md without its header, then each file it points to.
func (p *Pack) guide(name string) (string, error) {
	dir := "skills/" + name + "/"
	rest, ok := strings.CutPrefix(string(p.files[dir+skillFile]), "---\n")
	_, body, end := strings.Cut(rest, "\n---\n")
	if !ok || !end {
		return "", fmt.Errorf("%s%s has no header", dir, skillFile)
	}
	var b strings.Builder
	b.WriteString(strings.TrimSpace(body))
	for _, f := range p.names {
		ref, ok := strings.CutPrefix(f, dir)
		if !ok || ref == skillFile {
			continue
		}
		b.WriteString("\n\n---\n\nThe file " + ref + ":\n\n" + strings.TrimSpace(string(p.files[f])))
	}
	b.WriteString("\n")
	return b.String(), nil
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
